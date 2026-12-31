#ifndef WARD_CLI_ADMIN_H
#define WARD_CLI_ADMIN_H
#include "api_internal.h"
int cli_uncertain(const acct_id *id);
/* -1 lets the regular command grammar handle the arguments. */
int cli_admin(int fd, acct_domain *domain, const acct_actor *actor, const char *tool,
              char *const *args, size_t n);
#endif
