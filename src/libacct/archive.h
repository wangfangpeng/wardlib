#ifndef WARD_ACCT_ARCHIVE_H
#define WARD_ACCT_ARCHIVE_H

#include "domain.h"

/* Trusted HOST fixtures only. The exclusively held directory and lock set
 * are owned by the opening thread until close. No fork, reentry, external
 * callbacks, or real account data. The monitor is local and nonblocking.
 * Supply seed tables for a fresh fixture only. NULL reopens without import
 * or rebinding by name. Interrupted writes require close and reopen. */
acct_rc acct_archive_open(const acct_config *cfg, int fixture_fd, const ac_span seed[AC_TABLES],
                          acct_domain **out);
acct_rc acct_archive_close(acct_domain **domain);

#endif
