#include "age_adapter.h"
#include "age_display.h"
#include "command.h"
#include <string.h>

_Static_assert((int)CLI_AGE_TEXT_CAP == (int)AC_AGE_TEXT_CAP, "age output capacity");

int cli_age_display(const int64_t days[6], int iso8601, char *destination, size_t capacity,
                    size_t *length)
{
    return ac_age_display(days, iso8601, destination, capacity, length) != ACCT_OK;
}

int cli_age_validate(const int64_t days[6])
{
    return ac_age_validate(days) != ACCT_OK;
}

/* Only the existing list grammar is available to the self-service reader.
 * Keep the parser's private model types out of the executor interface. */
int cli_self_target(char *const *args, size_t n, ac_span *target, int *iso)
{
    if (!target || !iso)
        return 2;
    *target = (ac_span){0};
    *iso = 0;
    if (!args || !n || n >= AC_CMD_ARGS)
        return 2;
    ac_span argv[AC_CMD_ARGS] = {{"chage", 5}};
    for (size_t i = 0; i < n; ++i) {
        if (!args[i])
            return 2;
        argv[i + 1] = (ac_span){args[i], strlen(args[i])};
    }
    ac_cmd_request r;
    if (ac_cmd_parse(argv, n + 1, &r) != ACCT_OK || r.tool != AC_TOOL_CHAGE ||
        r.kind != AC_CMD_LIST_AGE || r.count)
        return 2;
    *target = r.target;
    *iso = r.iso8601;
    return 0;
}
