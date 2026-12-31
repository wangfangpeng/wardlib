#ifndef WARD_ACCT_API_FAIL_SETTINGS_H
#define WARD_ACCT_API_FAIL_SETTINGS_H
#include "api_internal.h"

/* Optional configuration is only an assertion about this HOST domain.
 * These logical names are never passed to an OS pathname resolver. */
typedef struct ac_api_fail_settings ac_api_fail_settings;
int ac_api_fail_selector(ac_span argument, int directory);
acct_rc ac_api_fail_pin(int fd, int explicit_file, const ac_fail_policy *policy,
                        ac_api_fail_settings **out, size_t *bad_line);
/* Suitable for the store lock: no monitor, ambient path or client callback. */
acct_rc ac_api_fail_current_at(const ac_api_fail_settings *pin, int workspace_fd);
acct_rc ac_api_fail_current(const ac_api_fail_settings *pin);
void ac_api_fail_unpin(ac_api_fail_settings **pin);
#endif
