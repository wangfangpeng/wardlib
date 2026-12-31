#include "settings.h"

#include <stdio.h>
#include <string.h>

static int problem(const char *path, ac_def_rc rc, size_t line, size_t other, const char *key)
{
    fprintf(stderr, "%s: %s %s at line %zu", path,
            rc == AC_DEF_DUPLICATE     ? "duplicate"
            : rc == AC_DEF_UNSUPPORTED ? "unsupported"
                                       : "invalid",
            key ? key : "setting", line);
    if (other)
        fprintf(stderr, " (related line %zu)", other);
    fputc('\n', stderr);
    return 1;
}

/* Neither login.defs nor a command-line override grants another class of
 * identities. Only a subset of the fixed HOST range can be selected. */
static int ranges(ac_defaults *defs)
{
    for (int key = AC_DEF_UID_MIN; key <= AC_DEF_SYS_GID_MIN; key += 2) {
        int system = key >= AC_DEF_SYS_UID_MIN;
        uint64_t lo = system ? CLI_SYS_FIRST : CLI_FIRST;
        uint64_t hi = system ? CLI_SYS_LAST : CLI_LAST;
        ac_def_value *pair = &defs->values[key];
        if (!pair[0].origin && !pair[1].origin) {
            pair[0] = (ac_def_value){lo, 0, AC_DEF_PRODUCT};
            pair[1] = (ac_def_value){hi, 0, AC_DEF_PRODUCT};
        } else if (pair[0].value < lo || pair[1].value > hi) {
            return problem("login.defs", AC_DEF_RANGE, pair[0].line, pair[1].line,
                           "workspace ID range");
        }
    }
    return !ac_defaults_consistent(defs);
}

static int settings(const acct_view *view, const ac_scratch *index, cli_config *out, int quiet)
{
    *out = (cli_config){0};
    ac_api_settings files;
    if (ac_api_settings_read(view, &files) != ACCT_OK)
        return 1;
    out->generation = files.generation;
    ac_def_issue bad;
    ac_def_rc rc = ac_defaults_parse(files.login, files.generation, &out->login, &bad);
    if (rc) {
        static const char *const names[AC_DEF_KEYS + 1] = {[AC_DEF_CREATE_HOME] = "CREATE_HOME",
                                                           [AC_DEF_HOME_MODE] = "HOME_MODE",
                                                           [AC_DEF_UMASK] = "UMASK"};
        return problem("login.defs", rc, bad.line, bad.other_line, names[bad.key]);
    }
    if (ranges(&out->login))
        return 1;
    if (!quiet && out->login.warnings)
        fprintf(stderr, "login.defs: %zu unknown settings, first at line %zu\n",
                out->login.warnings, out->login.first_unknown);
    if (!index)
        return 0;
    out->has_user = files.has_user;
    out->source = (ac_user_source){.file = files.user,
                                   .source = files.generation,
                                   .login = &out->login,
                                   .index = index,
                                   .mail_default = AC_UD_MAIL_NO};
    ac_user_issue issue;
    rc = ac_user_defaults_read(&out->source, &out->user, &issue);
    if (rc) {
        static const char *const names[AC_UD_KEYS + 1] = {[AC_UD_HOME] = "HOME",
                                                          [AC_UD_SKEL] = "SKEL",
                                                          [AC_UD_GROUP] = "GROUP",
                                                          [AC_UD_GROUPS] = "GROUPS"};
        return problem("default/useradd", rc, issue.line, issue.previous, names[issue.key]);
    }
    if (out->user.warnings)
        fprintf(stderr, "default/useradd: %zu unknown settings, first at line %zu\n",
                out->user.warnings, out->user.first_unknown);
    return 0;
}

int cli_settings(const acct_view *view, const ac_scratch *index, cli_config *out)
{
    return settings(view, index, out, 0);
}

int cli_validate_login(const acct_view *view, int quiet)
{
    cli_config cfg;
    return settings(view, NULL, &cfg, quiet);
}

int cli_same_settings(const acct_view *view, uint64_t generation)
{
    ac_api_settings current;
    return ac_api_settings_read(view, &current) == ACCT_OK && current.generation == generation;
}

int cli_defaults(const cli_config *config, char *const *args, size_t n, char *text,
                 cli_request *out)
{
    /* One -D and at most five option/value pairs. No implicit conversion
     * from a malformed creation command into a defaults edit. */
    ac_span argv[12] = {{"useradd", 7}};
    if (!n || n >= sizeof(argv) / sizeof(argv[0]))
        return 2;
    for (size_t i = 0; i < n; ++i)
        argv[i + 1] = (ac_span){args[i], strlen(args[i])};
    ac_user_result result;
    ac_user_issue issue;
    ac_def_rc rc = ac_user_defaults_command(&config->source, argv, n + 1, text, AC_LINE_BYTES,
                                            &result, &issue);
    if (rc != AC_DEF_OK) {
        if (issue.key == AC_UD_GROUP && rc == AC_DEF_MISSING && strcmp(args[n - 1], "-g") &&
            strcmp(args[n - 1], "--gid"))
            return 6;
        if ((rc == AC_DEF_FORMAT || rc == AC_DEF_RANGE) && issue.key != AC_UD_KEYS)
            return 3;
        return 2;
    }
    if (result.action == AC_UD_EDIT && (result.selected & (1u << AC_UD_GROUP))) {
        ac_user_source candidate = config->source;
        candidate.file = (ac_span){text, result.length};
        ac_user_defaults parsed;
        if (ac_user_defaults_read(&candidate, &parsed, NULL) ||
            parsed.group < config->login.values[AC_DEF_GID_MIN].value ||
            parsed.group > config->login.values[AC_DEF_GID_MAX].value)
            return 6;
    }
    out->mode = result.action == AC_UD_SHOW ? CLI_SHOW_DEFAULTS : CLI_EDIT_DEFAULTS;
    out->rendered = (ac_span){text, result.length};
    return 0;
}
