#ifndef WARD_ACCT_JOURNAL_H
#define WARD_ACCT_JOURNAL_H

#include "storage.h"
#include "transaction.h"

/* Offline fixture only. One physical synthetic record and its backup plus
 * scalar metadata, audit and outbox references. No untrusted paths or bytes.
 * Keep on the acquiring thread. Close and reopen after an uncertain write. */
typedef struct {
    ac_storage_guard guard;
    ac_tx_store store;
    ac_storage_value base;
    uint64_t sequence;
    int fd, blocked;
} ac_journal;

ac_tx_rc ac_journal_open(ac_journal *j, int fixture_fd, uint64_t age, int initialize);
ac_tx_rc ac_journal_close(ac_journal *j);
ac_tx_rc ac_journal_plan(ac_journal *j, ac_tx_request owner, ac_tx_id id, uint64_t token,
                         ac_tx_plan *out);
ac_tx_rc ac_journal_read(ac_journal *j, ac_storage_value *out);
#endif
