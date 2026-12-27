#ifndef WARD_ACCT_GROUP_CLI_H
#define WARD_ACCT_GROUP_CLI_H
#include "dispatch.h"

typedef enum {
    AC_GROUP_CLI_NONE,
    AC_GROUP_CLI_USAGE,
    AC_GROUP_CLI_NUMERIC_NAME,
    AC_GROUP_CLI_GID,
    AC_GROUP_CLI_MISSING_GROUP,
    AC_GROUP_CLI_PRIMARY,
    AC_GROUP_CLI_NAME_TAKEN,
    AC_GROUP_CLI_MISSING_MEMBER,
    AC_GROUP_CLI_POLICY
} ac_group_reason;

typedef struct {
    ac_dispatch_result edit;
    ac_span output, error; /* Static, read-only HOST text. */
    ac_group_reason reason;
    int has_exit, exit_code; /* No CLI attribution means 0, -1. */
} ac_group_cli_result;

/* Private HOST adapter for groupadd, groupdel, groupmod only. No process
 * output or generic rc-to-exit conversion. Retain edit.id on uncertainty.
 * The original dispatch entry and receipt lookup have no new behavior. */
acct_rc ac_group_cli_run(const ac_dispatch_profile *profile, const ac_span *argv, size_t argc,
                         uint64_t request, uint64_t until, ac_group_cli_result *out);
#endif
