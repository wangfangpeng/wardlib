#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "archive_retire.h"
#include "archive_release.h"
#include "archive_cross.h"
#include "archive_seal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The fixture is private and under the archive lock. A rename or unlink
 * may only be attempted by the call that durably entered that phase.
 * Neither a missing entry nor the current layout proves past execution. */
typedef enum { INITIAL, MUTATING, ISOLATED, DELETING, REMOVED, DONE } phase;
typedef struct {
    struct stat file;
    uint64_t clock;
    size_t removed;
    phase step;
} progress;
typedef struct {
    acct_domain *domain;
    const ac_storage_guard *guard;
    const ac_release_record *record;
    ac_archive_seal seal;
    const char *recycle;
    ward_leaf_t name;
    progress current;
} retirement;

enum { STEP, COUNT, CLOCK, WORDS = 24, HALF = 8 * WORDS, LENGTH = 2 * HALF };
static int encode(const retirement *t, const progress *p, unsigned char data[LENGTH])
{
    const ac_release_record *r = t->record;
    const ac_home_job *job = &t->seal.job;
    uint64_t elements[WORDS] = {p->step,
                                p->removed,
                                p->clock,
                                UINT64_C(0x3154455243434141),
                                r->owner.domain.root,
                                r->owner.domain.ns,
                                r->owner.domain.id,
                                r->owner.account,
                                r->owner.serial,
                                r->original.number.number,
                                r->original.request,
                                r->original.scope,
                                r->id.number.number,
                                r->id.request,
                                r->epoch,
                                r->ticket,
                                r->completion,
                                r->transfer,
                                t->seal.index,
                                job->parent,
                                job->inode,
                                job->mount,
                                job->entries,
                                t->seal.size};
    for (size_t i = 0; i < WORDS; i++)
        if (ward_store_le(data, HALF, 8 * i, 8, elements[i]))
            return 0;
    for (size_t i = 0; i < HALF; i++)
        data[HALF + i] = (unsigned char)~data[i];
    return 1;
}

static int load(const retirement *t, progress *p)
{
    *p = (progress){0};
    ward_blob_t data = {0};
    ward_err_t rc = ward_fs_read_file(t->guard->dir, t->name, LENGTH, &data);
    if (rc)
        return rc == WARD_NOENT;
    uint64_t step, count;
    size_t total = (size_t)t->seal.job.entries + 1;
    unsigned char expected[LENGTH];
    int ok = data.length == LENGTH && data.info.st_dev == t->guard->device &&
             data.info.st_nlink == 1 && (data.info.st_mode & 07777) == 0600 &&
             !ward_load_le(data.block.data, HALF, STEP * 8, 8, &step) && step >= MUTATING &&
             step <= DONE && !ward_load_le(data.block.data, HALF, COUNT * 8, 8, &count) &&
             count <= total && !ward_load_le(data.block.data, HALF, CLOCK * 8, 8, &p->clock) &&
             p->clock && p->clock <= t->domain->store.now;
    if (ok) {
        p->step = (phase)step;
        p->removed = (size_t)count;
        p->file = data.info;
        ok = (step <= ISOLATED   ? !count
              : step == DELETING ? count < total
              : step == REMOVED  ? count != 0
                                 : count == total) &&
             encode(t, p, expected) && !memcmp(expected, data.block.data, LENGTH) &&
             !fsync(t->guard->dir.fd);
    }
    return !ward_free_zero(&data.block) && ok;
}

static int unchanged(const retirement *t)
{
    progress p;
    const progress *old = &t->current;
    return load(t, &p) && p.step == old->step && p.clock == old->clock &&
           p.removed == old->removed && (!old->step || ward_fs_same_version(&p.file, &old->file));
}

static int store(retirement *t, phase step, size_t removed)
{
    progress intended = {.clock = t->domain->store.now, .removed = removed, .step = step};
    unsigned char data[LENGTH];
    ward_publish_t options = {
        .mode = 0600, .group = getegid(), .expected = t->current.step ? &t->current.file : NULL};
    ward_publish_result_t result;
    return t->domain->check(t->domain) && unchanged(t) && encode(t, &intended, data) &&
           !ward_fs_atomic_write(t->guard->dir, t->name, data, sizeof(data), options, &result) &&
           result.state == WARD_DURABLE && !result.cleanup_errno && load(t, &t->current) &&
           t->current.step == step && t->current.removed == removed &&
           t->current.clock == intended.clock;
}

static int select_record(acct_domain *d, size_t index, retirement *t)
{
    if (index >= AC_HOME_HISTORY)
        return 0;
    *t = (retirement){.domain = d, .guard = ac_archive_guard(d), .record = acct_released(d, index)};
    if (!ac_seal_removed(d, index, &t->seal))
        return 0;
    const char *name = ac_sidecar(t->seal.index, AC_SIDECAR_RETIRE);
    t->name = (ward_leaf_t){name, strlen(name)};
    t->recycle = ac_home_leaf_name((ac_home_leaf)(AC_LEAF_RECYCLE + t->seal.index));
    if (!ac_seal_applied(d, &t->seal, t->record->completion) || !load(t, &t->current) ||
        !!t->current.step != !!(d->retire_mask & (UINT64_C(1) << index))) {
        ac_seal_drop(&t->seal);
        return 0;
    }
    return 1;
}

static int absent(int parent, const char *name)
{
    struct stat st;
    return fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

/* A detached but unfinished tree is still the responsibility of the
 * most recent removal. Never borrow its vacant slot by inspection alone. */
static size_t last_removal(const acct_domain *d)
{
    size_t count = acct_releases(d);
    while (count) {
        if (ac_transfer_quarantines(acct_released(d, --count)->transfer))
            return count;
    }
    return AC_HOME_HISTORY;
}

int ac_archive_quarantine_free(acct_domain *d)
{
    size_t next = ac_seal_next(d);
    if (next >= AC_HOME_HISTORY ||
        !absent(ac_archive_guard(d)->dir.fd,
                ac_home_leaf_name((ac_home_leaf)(AC_LEAF_RECYCLE + next))))
        return 0;
    size_t index = last_removal(d);
    if (index == AC_HOME_HISTORY)
        return 1;
    retirement t;
    if (!select_record(d, index, &t))
        return 0;
    int ready = t.current.step == DONE && absent(t.guard->dir.fd, t.recycle);
    ac_seal_drop(&t.seal);
    return ready;
}

typedef struct {
    acct_id original, release;
    ac_archive_home_access access;
    ac_archive_retire_result *out;
} request;

static int refresh(const retirement *t, acct_execution *who, const request *r)
{
    acct_domain *d = t->domain;
    ac_archive_seal fresh;
    if (acct_refresh(d, who, (acct_deadline){r->access.issued, r->access.expires}) ||
        !d->check(d) || !unchanged(t) || !ac_seal_removed(d, t->seal.generation, &fresh))
        return 0;
    int ok = fresh.size == t->seal.size &&
             !memcmp(fresh.data.data, t->seal.data.data, t->seal.size) &&
             ac_seal_applied(d, &fresh, t->record->completion) &&
             (fresh.transfer != AC_MOVE_COPY || t->current.step == DONE ||
              ac_cross_destination(d, who, &fresh, r->access.expires));
    ac_seal_drop(&fresh);
    return ok;
}

/* Anchor every started operation before changing any tree. Losing a
 * progress file can never turn an earlier attempt back into INITIAL. */
static int anchor(retirement *t)
{
    acct_domain *d = t->domain;
    d->retire_mask |= UINT64_C(1) << t->seal.generation;
    d->tx.checkpoint = d->store.now;
    return !d->save(d, AC_TX_RESYNC, &d->tx);
}

static int exclusive(int dir, const char *from, const char *to)
{
#if defined(__APPLE__)
    return renameatx_np(dir, from, dir, to, RENAME_EXCL);
#elif defined(__linux__)
    return renameat2(dir, from, dir, to, RENAME_NOREPLACE);
#else
    (void)dir;
    (void)from;
    (void)to;
    errno = ENOTSUP;
    return -1;
#endif
}

static int ready(const retirement *t)
{
    int parent = -1;
    return absent(t->guard->dir.fd, t->recycle) &&
           ac_seal_validate(t->guard, &t->seal, 1, &parent) && !close(parent);
}

static int isolate(const retirement *t)
{
    const char *from = ac_home_leaf_name(AC_LEAF_RETIRED);
    int parent = t->guard->dir.fd;
    if (!ready(t))
        return 0;
    int fd = openat(parent, from, O_CLOEXEC | O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    struct stat st;
    int ok = !fstat(fd, &st) && st.st_ino == t->seal.job.inode && st.st_dev == t->guard->device &&
             !exclusive(parent, from, t->recycle) && !fsync(fd) && !fsync(parent) &&
             absent(parent, from) && !fstatat(parent, t->recycle, &st, AT_SYMLINK_NOFOLLOW) &&
             st.st_ino == t->seal.job.inode && st.st_dev == t->guard->device;
    return !close(fd) && ok;
}

/* Resolve only components named by the fresh validated walk. The parent
 * chain and the final entry must still be those exact observations. */
static int discard_node(int parent, const ac_home_tree *tree, const size_t *path, size_t depth)
{
    const entry *e = &tree->nodes[path[depth]];
    const char *name = path[depth] ? e->name : tree->capture_root;
    struct stat st;
    if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) ||
        !ward_fs_same_version(&st, &e->original) || st.st_nlink != e->original.st_nlink)
        return 0;
    if (!depth)
        return !unlinkat(parent, name, S_ISDIR(st.st_mode) ? AT_REMOVEDIR : 0) && !fsync(parent) &&
               absent(parent, name);
    int fd = openat(parent, name, O_CLOEXEC | O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    int ok = !fstat(fd, &st) && ward_fs_same_version(&st, &e->original) &&
             discard_node(fd, tree, path, depth - 1);
    return !close(fd) && ok;
}

static int remaining(const retirement *t, int act)
{
    ac_home_stage_result view;
    size_t next;
    if (!absent(t->guard->dir.fd, ac_home_leaf_name(AC_LEAF_RETIRED)) ||
        !ac_seal_remaining(t->guard, &t->seal, t->current.removed, &view, &next))
        return 0;
    int ok = 1;
    if (act) {
        const ac_home_tree *tree = view.evidence;
        size_t depth = 0, path[AC_STAGE_DEPTH + 1] = {next};
        while (path[depth] && depth < AC_STAGE_DEPTH) {
            path[depth + 1] = tree->nodes[path[depth]].parent;
            depth++;
        }
        ok = !path[depth] && discard_node(t->guard->dir.fd, tree, path, depth);
    }
    ac_home_stage_drop(&view);
    return ok;
}

static acct_rc execute(retirement *t, acct_execution *who, const request *r)
{
    size_t total = (size_t)t->seal.job.entries + 1;
    int repeated = t->current.step == DONE;
    if (t->current.step == MUTATING || t->current.step == DELETING)
        return ACCT_RECOVERY;
    if (!repeated) {
        if (t->seal.generation != last_removal(t->domain))
            return ACCT_CONFLICT;
        if (acct_held(t->domain))
            return ACCT_BUSY;
        if (t->current.step == INITIAL) {
            if (!ready(t))
                return ACCT_CONFLICT;
            if (!refresh(t, who, r))
                return ACCT_DENIED;
            if (!store(t, MUTATING, 0) || !anchor(t) || !refresh(t, who, r) || !isolate(t) ||
                !store(t, ISOLATED, 0))
                return ACCT_RECOVERY;
        }
        while (t->current.removed < total) {
            if (!remaining(t, 0))
                return ACCT_RECOVERY;
            if (!refresh(t, who, r))
                return ACCT_DENIED;
            if (!store(t, DELETING, t->current.removed) || !refresh(t, who, r) ||
                !remaining(t, 1) || !store(t, REMOVED, t->current.removed + 1))
                return ACCT_RECOVERY;
        }
        if (!refresh(t, who, r))
            return ACCT_DENIED;
        if (!absent(t->guard->dir.fd, t->recycle) ||
            !absent(t->guard->dir.fd, ac_home_leaf_name(AC_LEAF_RETIRED)) || !store(t, DONE, total))
            return ACCT_RECOVERY;
    }
    if (!refresh(t, who, r))
        return ACCT_DENIED;
    *r->out = (ac_archive_retire_result){total, 1, 1, repeated};
    return ACCT_OK;
}

static acct_rc retire(acct_domain *d, acct_execution *who, void *ctx)
{
    request *r = ctx;
    if (!ac_home_authority(&r->access, r->original, who, AC_HOME_RETIRE))
        return ACCT_DENIED;
    size_t index = 0;
    while (index < acct_releases(d) && acct_released(d, index)->ticket != r->access.ticket)
        index++;
    if (index == acct_releases(d))
        return ACCT_CONFLICT;
    const ac_release_record *record = acct_released(d, index);
    if (!ac_transfer_quarantines(record->transfer) ||
        !ac_home_same_id(r->original, record->original) || !ac_home_same_id(r->release, record->id))
        return ACCT_CONFLICT;
    retirement t;
    if (!select_record(d, index, &t))
        return ACCT_RECOVERY;
    acct_rc rc = execute(&t, who, r);
    ac_seal_drop(&t.seal);
    return rc;
}

acct_rc acct_archive_home_retire(acct_domain *d, acct_id original, acct_id release,
                                 const ac_archive_home_access *access,
                                 ac_archive_retire_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_archive_retire_result){0};
    if (!d || !original.number.number || !release.number.number || !access || !access->ticket)
        return ACCT_INVALID;
    request r = {original, release, *access, out};
    return acct_locked(d, &r, retire);
}
