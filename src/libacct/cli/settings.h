#ifndef WARD_CLI_SETTINGS_H
#define WARD_CLI_SETTINGS_H

#include "api_internal.h"

/* Only the optional sources relative to the initialized workspace. */
int cli_defaults(int fd, acct_domain *domain, const acct_actor *actor, int show);
int cli_builtin_only(int fd);

#endif
