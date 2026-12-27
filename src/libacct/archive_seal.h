#ifndef WARD_ACCT_ARCHIVE_SEAL_H
#define WARD_ACCT_ARCHIVE_SEAL_H

#include "archive_home.h"
#include "domain_state.h"
#include "home_tree.h"

const ac_storage_guard *ac_archive_guard(const acct_domain *d);

/* One creation ticket is selected by the transaction checkpoint. A pair
 * of immutable fixture files contains the full bounded tree and projection.
 * These copies detect accidental damage, not malicious replay or forgery. */
typedef struct {
    ac_home_stage_plan stage;
    ac_home_job job;
    ward_block_t data;
    size_t offset, size, source_end;
    /* Cross-volume frames bind both independently captured endpoints. */
    uint64_t source_root, source_mount, target_device, target_root;
    uint64_t target_parent, target_mount, target_inode;
    size_t index;      /* physical sidecar, including earlier OLD entries */
    size_t generation; /* logical release index */
    ac_transfer transfer;
} ac_archive_seal;
enum {
    AC_SIDECAR_SEAL,
    AC_SIDECAR_COPY,
    AC_SIDECAR_RESULT,
    AC_SIDECAR_RETIRE,
    AC_SIDECAR_TARGET,
    AC_SIDECARS
};
size_t ac_seal_next(const acct_domain *d);
const ac_old_record *ac_old_ticket(const acct_domain *d, uint64_t ticket);
int ac_old_pending(const acct_domain *d);
int ac_old_transition(acct_domain *d, ac_tx_step step, const ac_tx_state *next);
int ac_seal_old(const acct_domain *d, size_t index, ac_archive_seal *seal);
const char *ac_sidecar(size_t index, unsigned file);
ac_home_leaf ac_transfer_leaf(ac_transfer transfer, int installed);
int ac_seal_available(const ac_storage_guard *g, size_t index);
int ac_seal_current_copy(const acct_domain *d, const ac_archive_seal *seal);
int ac_seal_removed(const acct_domain *d, size_t index, ac_archive_seal *seal);
int ac_seal_applied(acct_domain *d, const ac_archive_seal *seal, uint64_t completion);
/* Rewalk the fixed recycle root. Return a live, independently enumerated
 * tree and the next leaf within it. Names from disk evidence are never used
 * as filesystem operands. */
int ac_seal_remaining(const ac_storage_guard *g, const ac_archive_seal *seal, size_t removed,
                      ac_home_stage_result *view, size_t *next);
int ac_seal_previous(const acct_domain *d, ac_archive_seal *seal);
int ac_seal_write(acct_domain *d, const ac_image *candidate, const ac_home_plan *plan,
                  const ac_home_stage_result *tree, uint64_t ticket, acct_id id, uint64_t actor,
                  ac_transfer transfer, const ac_home_stage_result *target);
int ac_seal_read(const acct_domain *d, size_t slot, const ac_image *image, ac_archive_seal *seal);
void ac_seal_drop(ac_archive_seal *seal);
int ac_seal_selected(acct_domain *d, const ac_image *image, uint64_t id, uint64_t epoch);
int ac_seal_validate(const ac_storage_guard *g, const ac_archive_seal *seal, int installed,
                     int *parent);
int ac_seal_target(acct_domain *d, const ac_archive_seal *seal, int installed);
int ac_seal_cross_path(ac_span home);
int ac_seal_route(ac_home_parent location, ac_span home);
#endif
