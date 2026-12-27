#ifndef WARD_ACCT_ARCHIVE_COMPENSATE_H
#define WARD_ACCT_ARCHIVE_COMPENSATE_H
#include "archive_home.h"

/* HOST only. A durable BEGIN and its exact OLD resolution are required.
 * The dedicated authority can remove only the original empty stage.
 * A prior MUTATING without DONE always requires independent review. */
typedef struct {
    int complete, repeated;
} ac_archive_compensate_result;
acct_rc acct_archive_home_compensate(acct_domain *d, acct_id original,
                                     const ac_archive_home_access *access,
                                     ac_archive_compensate_result *out);
#endif
