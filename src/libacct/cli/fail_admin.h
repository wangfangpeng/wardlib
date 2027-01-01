#ifndef WARD_CLI_FAIL_ADMIN_H
#define WARD_CLI_FAIL_ADMIN_H
#include "api_internal.h"

enum { CLI_FAIL_REPORTED = 258 }; /* Missing target already diagnosed. */

/* The caller retains base->fd through the last policy and time sample. */
int cli_fail_admin(const acct_config *base, const acct_actor *owner, char *const *args, size_t n);
#endif
