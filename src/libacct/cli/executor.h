#ifndef WARD_CLI_EXECUTOR_H
#define WARD_CLI_EXECUTOR_H
#include "api_internal.h"
#include "cli.h"

int cli_main(int argc, char **argv);
int cli_execute(acct_domain *domain, const acct_actor *actor, const char *tool, int prefix,
                char *const *args, size_t n);
int cli_commit(acct_domain *domain, const acct_actor *actor, const cli_request *request,
               uint64_t epoch, uint64_t generation);
int cli_system_force(acct_domain *domain, const acct_actor *actor, char *const *args, size_t n);
int cli_self_age(acct_domain *domain, const acct_actor *actor, char *const *args, size_t n);
int cli_delegate(acct_domain *domain, const acct_actor *actor, char *const *args, size_t n);

#endif
