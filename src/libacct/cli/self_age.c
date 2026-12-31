#include "executor.h"
#include "age_adapter.h"
#include <stdio.h>

/* Dedicated monitor-only route. No admin snapshot, dialog or generic
 * command dispatch is available to this actor. */
int cli_self_age(acct_domain *domain, const acct_actor *actor, char *const *args, size_t n)
{
    ac_span name;
    int iso;
    if (cli_self_target(args, n, &name, &iso))
        return 2;
    int64_t days[6];
    if (ac_api_self_age(domain, actor, name, days) != ACCT_OK)
        return 1;
    char text[CLI_AGE_TEXT_CAP];
    size_t length = 0;
    if (cli_age_display(days, iso, text, sizeof(text), &length))
        return 1;
    return fwrite(text, 1, length, stdout) != length || fflush(stdout) != 0;
}
