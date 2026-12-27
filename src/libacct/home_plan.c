#include "home_plan.h"

#include <string.h>

static acct_rc configuration(ac_def_rc rc)
{
    switch (rc) {
    case AC_DEF_ARGUMENT:
        return ACCT_INVALID;
    case AC_DEF_LIMIT:
        return ACCT_LIMIT;
    case AC_DEF_UNSUPPORTED:
    case AC_DEF_MISSING:
        return ACCT_UNSUPPORTED;
    default:
        return ACCT_FORMAT;
    }
}

static acct_rc project(const ac_user_source *src, ac_home_intent intent, ac_home_plan *out,
                       ac_home_issue *issue)
{
    ac_user_defaults defaults;
    ac_user_issue where = {0};
    ac_def_rc parsed_defaults = ac_user_defaults_read(src, &defaults, &where);
    if (parsed_defaults) {
        *issue = (ac_home_issue){.origin = AC_HOME_USER_FILE,
                                 .source = src->source,
                                 .reason = parsed_defaults,
                                 .user = where};
        return configuration(parsed_defaults);
    }
    issue->origin = AC_HOME_PROJECTION;
    ac_def_value policy = src->login->values[AC_DEF_CREATE_HOME];
    if (policy.value > 1 || (policy.value && !policy.origin))
        return ACCT_INVALID;

    ac_span base = intent.base.size ? intent.base : defaults.values[AC_UD_HOME];
    ac_span skel = intent.skel.size ? intent.skel : defaults.values[AC_UD_SKEL];
    /* Validate the destination independently of the parsers' field limits.
     * Keep one byte for the separator before subtracting the login length. */
    if (intent.name.size > sizeof(out->name) || intent.directory.size > sizeof(out->home) ||
        skel.size > sizeof(out->skel))
        return ACCT_LIMIT;
    if (!intent.directory.size && (intent.name.size >= sizeof(out->home) ||
                                   base.size >= sizeof(out->home) - intent.name.size))
        return ACCT_LIMIT;
    out->source = defaults.source;
    out->login_source = defaults.login_source;
    out->system = intent.system;
    out->name_size = intent.name.size;
    memcpy(out->name, intent.name.data, intent.name.size);
    if (intent.directory.size) {
        out->home_size = intent.directory.size;
        memcpy(out->home, intent.directory.data, intent.directory.size);
    } else {
        memcpy(out->home, base.data, base.size);
        out->home[base.size] = '/';
        memcpy(out->home + base.size + 1, intent.name.data, intent.name.size);
        out->home_size = base.size + 1 + intent.name.size;
    }
    out->create = intent.make_home || (!intent.no_home && !intent.system && policy.value);
    if (out->create) {
        out->mode = defaults.home_mode;
        out->skel_size = skel.size;
        memcpy(out->skel, skel.data, skel.size);
    }
    issue->origin = AC_HOME_NO_ISSUE;
    return ACCT_OK;
}

acct_rc ac_home_resolve(const ac_user_source *src, const ac_span *argv, size_t argc,
                        ac_home_plan *out)
{
    if (!out)
        return ACCT_INVALID;
    memset(out, 0, sizeof(*out));
    if (!src)
        return ACCT_INVALID;
    ac_home_intent intent;
    acct_rc rc = ac_cmd_home_options(argv, argc, &intent);
    ac_home_issue ignored = {0};
    return rc ? rc : project(src, intent, out, &ignored);
}

acct_rc ac_home_preflight(const ac_home_config *config, const ac_span *argv, size_t argc,
                          ac_home_plan *out, ac_home_issue *issue)
{
    ac_home_issue ignored;
    if (!issue)
        issue = &ignored;
    *issue = (ac_home_issue){0};
    if (!out)
        return ACCT_INVALID;
    memset(out, 0, sizeof(*out));
    if (!config)
        return ACCT_INVALID;
    ac_home_intent intent;
    acct_rc rc = ac_cmd_home_options(argv, argc, &intent);
    if (rc) {
        issue->origin = AC_HOME_OPTIONS;
        return rc;
    }
    ac_defaults login;
    ac_def_issue where = {0};
    ac_def_rc reason = ac_defaults_parse(config->login, config->login_source, &login, &where);
    if (reason) {
        *issue = (ac_home_issue){.origin = AC_HOME_LOGIN_FILE,
                                 .reason = reason,
                                 .source = config->login_source,
                                 .login = where};
        return configuration(reason);
    }
    ac_user_source src = {.file = config->user,
                          .source = config->user_source,
                          .login = &login,
                          .index = config->index,
                          .mail_default = config->mail_default};
    return project(&src, intent, out, issue);
}

const char *ac_home_duplicate_key(const ac_home_issue *issue)
{
    if (!issue || !issue->source || issue->reason != AC_DEF_DUPLICATE)
        return NULL;
    if (issue->origin == AC_HOME_LOGIN_FILE) {
        const ac_def_issue *d = &issue->login;
        if (d->source != issue->source || !d->other_line || d->other_line >= d->line ||
            d->other != d->key)
            return NULL;
        switch (d->key) {
        case AC_DEF_CREATE_HOME:
            return "CREATE_HOME";
        case AC_DEF_HOME_MODE:
            return "HOME_MODE";
        case AC_DEF_UMASK:
            return "UMASK";
        default:
            return NULL;
        }
    }
    if (issue->origin == AC_HOME_USER_FILE) {
        const ac_user_issue *u = &issue->user;
        if (!u->previous || u->previous >= u->line)
            return NULL;
        if (u->key == AC_UD_SKEL)
            return "SKEL";
        if (u->key == AC_UD_HOME)
            return "HOME";
    }
    return NULL;
}
