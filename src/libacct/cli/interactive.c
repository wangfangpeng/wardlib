#include "interactive.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* Keep the six age answers separate from command-line option discovery.
 * Empty lines retain the current value. A partial field is never accepted. */
enum { FIELD_CAP = 21 };

static int answer(char text[FIELD_CAP])
{
    size_t n = 0;
    int tail = 0;
    for (size_t read = 0; read < 128; ++read) {
        int ch = fgetc(stdin);
        if (ch == '\n') {
            text[n] = '\0';
            return 0;
        }
        if (ch == ' ' || ch == '\t' || ch == '\r') {
            tail = n != 0;
            continue;
        }
        if (ch == EOF || tail || n + 1 == FIELD_CAP || (ch != '-' && (ch < '0' || ch > '9')))
            return 1;
        text[n++] = (char)ch;
    }
    return 1;
}

static int current_value(int64_t days, int date, char text[FIELD_CAP])
{
    int n;
    if (date && days >= 0) {
        /* The shared calendar validator has already bounded this to 9999. */
        int64_t seconds = days * INT64_C(86400);
        time_t instant = (time_t)seconds;
        struct tm utc;
        if ((int64_t)instant != seconds || !gmtime_r(&instant, &utc))
            return 1;
        n = snprintf(text, FIELD_CAP, "%04d-%02d-%02d", utc.tm_year + 1900, utc.tm_mon + 1,
                     utc.tm_mday);
    } else {
        n = snprintf(text, FIELD_CAP, "%" PRId64, days);
    }
    return n < 0 || n >= FIELD_CAP;
}

/* Read without an operation ID or storage lock. The caller compares epoch
 * and configuration again before applying the single resulting edit. */
int cli_age_dialog(const acct_view *view, const ac_scratch *index, const cli_config *cfg,
                   char *name, cli_request *out)
{
    static const struct {
        unsigned field;
        char *flag;
        const char *label;
    } prompts[] = {{1, "-m", "Minimum Password Age"},
                   {2, "-M", "Maximum Password Age"},
                   {0, "-d", "Last Password Change (YYYY-MM-DD)"},
                   {3, "-W", "Password Expiration Warning"},
                   {4, "-I", "Password Inactive"},
                   {5, "-E", "Account Expiration Date (YYYY-MM-DD)"}};
    if (!strcmp(name, "root"))
        return 2;
    char *list[] = {"-l", name};
    int rc = cli_parse("chage", list, 2, index, cfg, out);
    if (rc)
        return rc;
    ac_span raw[6];
    int64_t days[6];
    if (ac_api_age(view, out->target, raw) != ACCT_OK)
        return 1;
    for (size_t i = 0; i < 6; ++i)
        if (cli_read_days(raw[i], &days[i]))
            return 1;
    if (cli_age_validate(days))
        return 1;
    if (printf("Changing the aging information for %s\n"
               "Enter the new value, or press ENTER for the default\n\n",
               name) < 0)
        return 1;
    char input[6][FIELD_CAP];
    char *args[13];
    size_t count = 0;
    for (size_t i = 0; i < 6; ++i) {
        char current[FIELD_CAP];
        unsigned k = prompts[i].field;
        if (current_value(days[k], k == 0 || k == 5, current) ||
            printf("\t%s [%s]: ", prompts[i].label, current) < 0 || fflush(stdout))
            return 1;
        if (answer(input[i]))
            return 1;
        if (input[i][0]) {
            args[count++] = prompts[i].flag;
            args[count++] = input[i];
        }
    }
    if (!count) {
        out->mode = CLI_UNCHANGED;
        return 0;
    }
    /* cli_parse materializes all age values in out->days. */
    args[count++] = name;
    return cli_parse("chage", args, count, index, cfg, out) != 0;
}
