#ifndef WARD_CLI_INTERACTIVE_H
#define WARD_CLI_INTERACTIVE_H

#include "api_internal.h"
#include "cli.h"

int cli_read_days(ac_span value, int64_t *out);
int cli_age_dialog(const acct_view *view, const ac_scratch *index, const cli_config *cfg,
                   char *name, cli_request *out);

#endif
