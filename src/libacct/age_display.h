#ifndef WARD_ACCT_AGE_DISPLAY_H
#define WARD_ACCT_AGE_DISPLAY_H

#include "domain.h"

/* Private HOST formatter for a successful, authorized acct_age_summary.
 * UTC days in shadow order: last, min, max, warn, inactive, expire. -1 means
 * unset. iso8601=1 selects YYYY-MM-DD. Zero selects fixed English months.
 * No clock, locale, filesystem, credentials, output stream or authorization.
 * Inputs and outputs must be disjoint. Output is a byte sequence without
 * trailing NUL. On error length is zero and destination is unchanged. */
enum { AC_AGE_TEXT_CAP = 512 };
acct_rc ac_age_display(const int64_t days[6], int iso8601, char *destination, size_t capacity,
                       size_t *length);

/* Apply the same calendar bounds to the final candidate, before publication. */
acct_rc ac_age_validate(const int64_t days[6]);
#endif
