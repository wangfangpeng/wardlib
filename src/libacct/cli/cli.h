#ifndef WARD_CLI_H
#define WARD_CLI_H

#include "age_adapter.h"
#include "image.h"

/* Only this projection crosses from the command grammar into the new executor.
 * No domain, authority, reservation or private command object crosses with it. */
enum { CLI_BATCH = 16 };
typedef enum {
    CLI_EDIT,
    CLI_UNCHANGED,
    CLI_CHECK,
    CLI_AGE,
    CLI_FAIL_QUERY,
    CLI_FAIL_CLEAR
} cli_mode;
typedef struct {
    cli_mode mode;
    int iso, make_home;
    ac_span target;
    size_t count;
    ac_change changes[CLI_BATCH];
    char days[6][20];
    char members[AC_MEMBERS * (AC_ID_NAME_MAX + 1)];
    char home[4096];
} cli_request;

/* Parse against one read snapshot (NULL only for targeted failure operations).
 * On success keep argv and out alive
 * and fixed in memory through preparation. Discard all output on failure. */
int cli_parse(const char *tool, char *const *args, size_t n, const ac_scratch *index,
              cli_request *out);
#endif
