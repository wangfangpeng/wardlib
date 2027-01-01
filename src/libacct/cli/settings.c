#include "settings.h"
#include "output.h"

#include <stdio.h>
#include <string.h>

static int problem(const char *path, ac_def_rc rc, size_t line, size_t other, const char *key)
{
    cli_message(stderr, "%s: %s %s at line %zu", path,
                rc == AC_DEF_DUPLICATE     ? "duplicate"
                : rc == AC_DEF_UNSUPPORTED ? "unsupported"
                                           : "invalid",
                key ? key : "setting", line);
    if (other)
        cli_message(stderr, " (related line %zu)", other);
    fputc('\n', stderr);
    return 1;
}

static int ranges(ac_defaults *defs)
{
    size_t lines[2] = {0};
    if (ac_host_ranges(defs, lines))
        return 0;
    return problem("login.defs", AC_DEF_RANGE, lines[0], lines[1], "workspace ID range");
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
        cli_message(stderr, "login.defs: %zu unknown settings, first at line %zu\n",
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
                                                          [AC_UD_USRSKEL] = "USRSKEL",
                                                          [AC_UD_GROUP] = "GROUP",
                                                          [AC_UD_GROUPS] = "GROUPS"};
        return problem("default/useradd", rc, issue.line, issue.previous, names[issue.key]);
    }
    if (out->user.warnings)
        cli_message(stderr, "default/useradd: %zu unknown settings, first at line %zu\n",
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

/* Reproduce the observed -D diagnostics only for a single bare argument.
 * Never echo paths, free text, or data looked up in the account files. */
static void defaults_issue(cli_request *out, ac_user_key key, ac_span value)
{
    if (!value.size || value.size >= sizeof(out->issue.name))
        return;
    if ((key == AC_UD_EXPIRE || key == AC_UD_INACTIVE) && cli_bad_age_word(value)) {
        out->issue.cause = key == AC_UD_EXPIRE ? CLI_BAD_DATE : CLI_BAD_INACTIVE;
    } else if (key == AC_UD_INACTIVE) {
        if (value.size < 2 || value.size > 20 || value.data[0] != '-')
            return;
        for (size_t i = 1; i < value.size; ++i)
            if (value.data[i] < '0' || value.data[i] > '9')
                return;
        out->issue.cause = CLI_BAD_INACTIVE;
    } else {
        if (key != AC_UD_HOME && key != AC_UD_SHELL && key != AC_UD_GROUP)
            return;
        for (size_t i = 0; i < value.size; ++i) {
            unsigned char c = (unsigned char)value.data[i];
            if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
                c != '_' && !(i && c == '-'))
                return;
        }
        out->issue.cause = key == AC_UD_GROUP  ? CLI_GROUP_MISSING
                           : key == AC_UD_HOME ? CLI_BAD_HOME
                                               : CLI_BAD_SHELL;
    }
    memcpy(out->issue.name, value.data, value.size);
    out->issue.name[value.size] = '\0';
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
    size_t argc = n + 1;
    int status = cli_user_options(argv, &argc, config, out, NULL);
    if (status)
        return status;
    ac_user_result result;
    ac_user_issue issue;
    ac_def_rc rc =
        ac_user_defaults_command(&config->source, argv, argc, text, AC_LINE_BYTES, &result, &issue);
    if (rc != AC_DEF_OK) {
        if (issue.key == AC_UD_GROUP && rc == AC_DEF_MISSING) {
            if (n == 3 && argc == 4 && issue.argument == 4)
                defaults_issue(out, issue.key, argv[3]);
            return 6;
        }
        if ((rc == AC_DEF_FORMAT || rc == AC_DEF_RANGE) && issue.key != AC_UD_KEYS) {
            if (n == 3 && argc == 4 && issue.argument == 4 && issue.key != AC_UD_GROUP)
                defaults_issue(out, issue.key, argv[3]);
            return 3;
        }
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
