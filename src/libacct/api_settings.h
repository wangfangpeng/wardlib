#ifndef WARD_ACCT_API_SETTINGS_H
#define WARD_ACCT_API_SETTINGS_H

#include "api_internal.h"

/* Views borrow the two source spans until acct_view_drop. A missing source
 * and a zero-length file are different configurations. Never log raw text. */
typedef struct {
    ac_span login, user;
    int has_login, has_user;
    uint64_t generation;
} ac_api_settings;

int ac_api_ordinary_ids(const acct_view *v, uint64_t uid, uint64_t gid);
acct_rc ac_api_settings_read(const acct_view *v, ac_api_settings *out);
acct_rc ac_api_defaults_plan(const acct_view *v, ac_span candidate, acct_plan **out);
acct_rc ac_api_cli_defaults_plan(const acct_view *v, ac_span candidate, acct_plan **out);

#endif
