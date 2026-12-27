#ifndef WARD_ACCT_ARCHIVE_CROSS_H
#define WARD_ACCT_ARCHIVE_CROSS_H

#include "archive_seal.h"

/* Called only from the locked archive coordinator after the account
 * receipt and the caller's operation-specific authority are checked. */
ac_home_rc ac_cross_visit(acct_domain *d, acct_execution *who, size_t slot,
                          const ac_archive_home_access *access, const ac_archive_seal *seal,
                          ac_home_notice *notice, ac_home_report *report);
int ac_cross_done(acct_domain *d, acct_execution *who, size_t slot,
                  const ac_archive_home_access *access, const ac_archive_seal *seal);
int ac_cross_applied(acct_domain *d, const ac_archive_seal *seal);
int ac_cross_destination(acct_domain *d, acct_execution *who, const ac_archive_seal *seal,
                         uint64_t expires);

#endif
