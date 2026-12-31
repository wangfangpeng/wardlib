#ifndef WARD_CLI_SETTINGS_H
#define WARD_CLI_SETTINGS_H

#include "cli.h"
#include "api_settings.h"

/* Parse the domain's immutable sources. A non-NULL index selects useradd. */
int cli_settings(const acct_view *view, const ac_scratch *index, cli_config *out);
int cli_defaults(const cli_config *config, char *const *args, size_t n, char *text,
                 cli_request *out);
int cli_validate_login(const acct_view *view, int quiet);
int cli_same_settings(const acct_view *view, uint64_t generation);

#endif
