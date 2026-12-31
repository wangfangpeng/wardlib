#ifndef WARD_CLI_ADMIN_H
#define WARD_CLI_ADMIN_H
#include "api_internal.h"
/* The read-only check has already emitted a bounded diagnostic. */
enum { CLI_CHECK_UNAVAILABLE = 256, CLI_CHECK_INVALID };
int cli_uncertain(const acct_id *id);
/* -1 lets the regular command grammar handle the arguments. */
int cli_admin(acct_domain *domain, const acct_actor *actor, const char *tool, char *const *args,
              size_t n);
#endif
