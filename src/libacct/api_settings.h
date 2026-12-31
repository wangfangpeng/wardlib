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

acct_rc ac_api_settings_read(const acct_view *v, ac_api_settings *out);
acct_rc ac_api_defaults_plan(const acct_view *v, ac_span candidate, acct_plan **out);

#endif
