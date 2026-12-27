#include "archive_compensate.h"
#include "archive_release.h"
#include "archive_seal.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

typedef struct {
    acct_id original;
    ac_archive_home_access access;
    ac_archive_compensate_result *out;
} request;

static int fresh(acct_domain *d, acct_execution *who, const request *r)
{
    return !acct_refresh(d, who, (acct_deadline){r->access.issued, r->access.expires}) &&
           d->check(d);
}

static int absent(int parent, const char *name)
{
    struct stat st;
    return fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

static int unused(const ac_storage_guard *g, size_t slot)
{
    for (unsigned kind = AC_SIDECAR_RESULT; kind < AC_SIDECARS; kind++)
        if (!absent(g->dir.fd, ac_sidecar(slot, kind)))
            return 0;
    return 1;
}

/* All physical paths are resolved from the fixed fixture and the original
 * parent chain. The current account table is not the failed candidate. */
static int empty_stage(const acct_domain *d, size_t index, int remove_it)
{
    ac_archive_seal seal;
    if (!ac_seal_old(d, index, &seal))
        return 0;
    const ac_storage_guard *g = ac_archive_guard(d);
    const char *stage = ac_home_leaf_name(AC_LEAF_STAGE), *home = ac_home_leaf_name(AC_LEAF_HOME);
    int parent = -1;
    int ok = !seal.job.entries && unused(g, seal.index) && ac_seal_validate(g, &seal, 0, &parent) &&
             absent(parent, home);
    if (ok && remove_it) {
        struct stat st;
        ok = !fstatat(parent, stage, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode) &&
             st.st_ino == seal.job.inode && st.st_dev == g->device && st.st_uid == g->dir.owner &&
             (st.st_mode & 07777) == 0700 && !unlinkat(parent, stage, AT_REMOVEDIR) &&
             !fsync(parent) && absent(parent, stage) && absent(parent, home) &&
             unused(g, seal.index) && !ac_storage_revalidate(g, AC_STORAGE_A);
    }
    if (parent >= 0 && close(parent))
        ok = 0;
    ac_seal_drop(&seal);
    return ok;
}

static int record(acct_domain *d, ac_old_record *r, ac_old_phase phase)
{
    r->phase = phase;
    r->clock = d->store.now;
    d->tx.checkpoint = d->store.now;
    return !d->save(d, AC_TX_RESYNC, &d->tx);
}

static acct_rc compensate(acct_domain *d, acct_execution *who, void *ctx)
{
    request *r = ctx;
    if (!ac_home_authority(&r->access, r->original, who, AC_HOME_COMPENSATE_OLD))
        return ACCT_DENIED;
    size_t i = 0;
    while (i < d->old_count && d->old[i].ticket != r->access.ticket)
        i++;
    if (i == d->old_count || !ac_home_same_id(r->original, d->old[i].original))
        return ACCT_CONFLICT;
    ac_old_record *old = &d->old[i];
    int repeated = old->phase == AC_OLD_DONE;
    if (!repeated) {
        if (old->phase != AC_OLD_QUEUED)
            return ACCT_RECOVERY;
        if (acct_held(d))
            return ACCT_BUSY;
        if (old->entries)
            return ACCT_UNSUPPORTED;
        if (!empty_stage(d, i, 0))
            return ACCT_CONFLICT;
        if (!fresh(d, who, r))
            return ACCT_DENIED;
        if (!record(d, old, AC_OLD_MUTATING) || !fresh(d, who, r) || !empty_stage(d, i, 1) ||
            !record(d, old, AC_OLD_DONE))
            return ACCT_RECOVERY;
    }
    if (!fresh(d, who, r))
        return ACCT_DENIED;
    *r->out = (ac_archive_compensate_result){1, repeated};
    return ACCT_OK;
}

acct_rc acct_archive_home_compensate(acct_domain *d, acct_id original,
                                     const ac_archive_home_access *access,
                                     ac_archive_compensate_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_archive_compensate_result){0};
    if (!d || !access || !access->ticket || !original.number.number)
        return ACCT_INVALID;
    request r = {original, *access, out};
    return acct_locked(d, &r, compensate);
}
