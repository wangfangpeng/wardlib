#ifndef WARD_ACCT_CLI_PASSWORD_H
#define WARD_ACCT_CLI_PASSWORD_H
#include "api_internal.h"
/* Only the executable appends its profile-specific usage text. */
enum { CLI_BATCH_USAGE = 259 };
int cli_password(acct_domain *d, const acct_actor *actor, char *const *args, size_t n);
#endif
