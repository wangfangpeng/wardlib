#ifndef WARD_ACCT_OPTION_PROBES_H
#define WARD_ACCT_OPTION_PROBES_H
#include "command.h"
#include "ward_test.h"
#include <string.h>

/* Original argv use ASCII and @marker stands for a synthetic, non-login
 * fixture. Observed effects remain separate from candidate expectations. */
typedef struct {
    const char *id, *probe, *input, *outer, *target, *home;
    int code;
    size_t output, error;
    const char *args[AC_CMD_ARGS + 1];
} option_probe;
#define PROBE(id, probe, input, outer, target, home, code, output, error, ...)                     \
    {id, probe, input, outer, target, home, code, output, error, {__VA_ARGS__}},
static const option_probe probes[] = {
#include "option_observations.inc"
};
#undef PROBE
enum { PROBE_COUNT = sizeof(probes) / sizeof(probes[0]) };
_Static_assert(PROBE_COUNT == 104, "expected two probes for each of 52 options");
static size_t probe_arguments(const option_probe *p, ac_span out[AC_CMD_ARGS])
{
    size_t count = 0;
    while (count < AC_CMD_ARGS && p->args[count]) {
        out[count] = (ac_span){p->args[count], strlen(p->args[count])};
        ++count;
    }
    return p->args[count] ? 0 : count;
}
#endif
