#ifndef WARD_ACCT_ARCHIVE_PEER_INTERNAL_H
#define WARD_ACCT_ARCHIVE_PEER_INTERNAL_H
#include "archive_peer.h"
#include "domain_state.h"
#include "storage.h"

typedef struct {
    ac_storage_guard guard;
    ac_archive_peer authority;
    int attached, blocked;
} ac_peer_binding;

/* Access only while holding the primary domain lock. */
ac_peer_binding *ac_archive_companion(acct_domain *d);
acct_rc ac_peer_validate(acct_domain *d, acct_execution *who, uint64_t ticket);
#endif
