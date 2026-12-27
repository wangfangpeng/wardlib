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
    if (rc)
        return rc;
    ac_user_defaults defaults;
    ac_def_rc parsed_defaults = ac_user_defaults_read(src, &defaults, NULL);
    if (parsed_defaults)
        return configuration(parsed_defaults);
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
    return ACCT_OK;
}
