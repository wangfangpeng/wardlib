#ifndef WARD_ACCT_ARCHIVE_PEER_H
#define WARD_ACCT_ARCHIVE_PEER_H
#include "archive.h"

/* The trusted HOST monitor supplies the primary account domain and one
 * private auxiliary fixture. The four identity fields on each side are
 * observations of pinned descriptors, never command-line path selectors.
 * Same-device fixtures exercise the protocol only. Linux requires mount IDs. */
typedef struct {
    ac_domain key;
    uint64_t grant, session, service, boot, ticket, issued, expires;
    uint64_t source_device, source_root, source_child, source_mount;
    uint64_t device, root, child, mount;
} ac_archive_peer;

/* Read-only. Populate just the indicated four fields on success.
 * The caller keeps both private root descriptors until attachment. */
acct_rc ac_archive_peer_source(int root, ac_archive_peer *peer);
acct_rc ac_archive_peer_identity(int root, ac_archive_peer *peer);

/* Attach once per handle. Release both guards by closing the domain.
 * All authority is process- and thread-local and must be supplied again
 * after a restart. A successful attachment does not authorize any edit. */
acct_rc acct_archive_attach_peer(acct_domain *d, int fixture_fd, const ac_archive_peer *peer);
acct_rc acct_archive_peer_check(acct_domain *d, uint64_t ticket);
#endif
