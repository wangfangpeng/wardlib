#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "archive_cross.h"
#include "archive_peer_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The account decision remains on the primary. The two physical effects
 * are NOT a cross-device rename. A lost acknowledgement of either one
 * must never advance the next effect merely by observing the two names. */
enum { TARGET = 1, SOURCE = 2, WORDS = 26, HALF = 8 * WORDS, LENGTH = 2 * HALF };

typedef struct {
    acct_domain *d;
    acct_execution *who;
    const ac_archive_home_access *access;
    const ac_archive_seal *seal;
    size_t slot;
} operation_pair;

static ward_leaf_t receipt_name(const ac_archive_seal *s, unsigned part)
{
    const char *name = ac_sidecar(s->index, part == TARGET ? AC_SIDECAR_TARGET : AC_SIDECAR_RESULT);
    return (ward_leaf_t){name, strlen(name)};
}

static int encode(const ac_archive_seal *s, unsigned part, unsigned char data[LENGTH])
{
    const ac_home_job *j = &s->job;
    const uint64_t binding[WORDS] = {UINT64_C(0x31564f4d43434141),
                                     AC_MOVE_COPY,
                                     part,
                                     AC_HOME_APPLIED,
                                     j->subject.domain.root,
                                     j->subject.domain.ns,
                                     j->subject.domain.id,
                                     j->subject.account,
                                     j->subject.serial,
                                     j->operation.number,
                                     j->request.request,
                                     j->request.scope,
                                     j->epoch,
                                     j->config,
                                     j->ticket,
                                     s->index,
                                     j->mount,
                                     s->source_root,
                                     j->parent,
                                     s->source_mount,
                                     j->inode,
                                     s->target_device,
                                     s->target_root,
                                     s->target_parent,
                                     s->target_mount,
                                     s->target_inode};
    for (size_t i = 0; i < WORDS; i++)
        if (ward_store_le(data, HALF, 8 * i, 8, binding[i]))
            return 0;
    for (size_t i = 0; i < HALF; i++)
        data[HALF + i] = (unsigned char)~data[i];
    return 1;
}

static int receipt(acct_domain *d, const ac_archive_seal *s, unsigned part, int required)
{
    const ac_storage_guard *g = ac_archive_guard(d);
    ward_blob_t b = {0};
    ward_err_t rc = ward_fs_read_file(g->dir, receipt_name(s, part), LENGTH, &b);
    if (rc)
        return !required && rc == WARD_NOENT;
    unsigned char data[LENGTH];
    int ok = required && b.length == LENGTH && b.info.st_dev == g->device && b.info.st_nlink == 1 &&
             (b.info.st_mode & 07777u) == 0600 && encode(s, part, data) &&
             !memcmp(b.block.data, data, LENGTH) && !fsync(g->dir.fd);
    return !ward_free_zero(&b.block) && ok;
}

static int publish(const operation_pair *a, unsigned part)
{
    const ac_storage_guard *g = ac_archive_guard(a->d);
    ward_publish_t options = {.mode = 0600, .group = getegid()};
    ward_publish_result_t result;
    unsigned char data[LENGTH];
    return encode(a->seal, part, data) &&
           !ward_fs_atomic_write(g->dir, receipt_name(a->seal, part), data, LENGTH, options,
                                 &result) &&
           result.state == WARD_DURABLE && !result.cleanup_errno;
}

int ac_cross_applied(acct_domain *d, const ac_archive_seal *s)
{
    return s->transfer == AC_MOVE_COPY && receipt(d, s, TARGET, 1) && receipt(d, s, SOURCE, 1);
}

static int absent(int parent, ac_home_leaf leaf)
{
    struct stat st;
    return fstatat(parent, ac_home_leaf_name(leaf), &st, AT_SYMLINK_NOFOLLOW) < 0 &&
           errno == ENOENT;
}

static int target(acct_domain *d, const ac_archive_seal *s, int installed)
{
    const ac_storage_guard *g = &ac_archive_companion(d)->guard;
    return ac_seal_target(d, s, installed) &&
           absent(g->dir.fd, installed ? AC_LEAF_STAGE : AC_LEAF_MOVED);
}

/* Once the account is released, do not retire any part of its old
 * source unless the exact destination remains available and unchanged. */
int ac_cross_destination(acct_domain *d, acct_execution *who, const ac_archive_seal *s,
                         uint64_t expires)
{
    return ac_seal_current_copy(d, s) && !ac_peer_validate(d, who, s->job.ticket) &&
           who->now < expires && target(d, s, 1);
}

static int authorized(const operation_pair *a)
{
    return !ac_peer_validate(a->d, a->who, a->seal->job.ticket) && a->who->now < a->access->expires;
}

/* Re-read the immutable binding after each checkpoint. A new attachment
 * using a different but otherwise valid root pair cannot adopt this work. */
static int consistent(const operation_pair *a, unsigned moved, unsigned proved)
{
    acct_domain *d = a->d;
    const ac_archive_seal *s = a->seal;
    const ac_storage_guard *g = ac_archive_guard(d);
    ac_archive_seal pinned;
    if (!d->check(d) || !ac_seal_read(d, a->slot, d->current, &pinned))
        return 0;
    int same = s->size == pinned.size && !memcmp(s->data.data, pinned.data.data, s->size);
    ac_seal_drop(&pinned);
    int parent = -1;
    return same && receipt(d, s, TARGET, proved >= TARGET) &&
           receipt(d, s, SOURCE, proved >= SOURCE) && target(d, s, moved >= TARGET) &&
           ac_seal_validate(g, s, moved >= SOURCE, &parent) && !close(parent) &&
           absent(g->dir.fd, moved >= SOURCE ? AC_LEAF_HOME : AC_LEAF_RETIRED);
}

static int checkpoint(const operation_pair *a, unsigned intent, unsigned completion)
{
    acct_domain *d = a->d;
    d->ops[a->slot].attempt = intent;
    d->ops[a->slot].completion = completion;
    d->tx.checkpoint = a->who->now;
    return !d->save(d, AC_TX_RESYNC, &d->tx);
}

static int exclusive(int parent, const char *from, const char *to)
{
#if defined(__APPLE__)
    return !renameatx_np(parent, from, parent, to, RENAME_EXCL);
#elif defined(__linux__)
    return !renameat2(parent, from, parent, to, RENAME_NOREPLACE);
#else
    (void)parent;
    (void)from;
    (void)to;
    return 0;
#endif
}

/* Only this stack frame, immediately after saving its own intent, may
 * perform one rename. The two exclusive operations are device-local. */
static int move_tree(const operation_pair *a, unsigned part)
{
    const ac_archive_seal *s = a->seal;
    int first = part == TARGET;
    const ac_storage_guard *g = first ? &ac_archive_companion(a->d)->guard : ac_archive_guard(a->d);
    int parent = g->dir.fd;
    const char *from = ac_home_leaf_name(first ? AC_LEAF_STAGE : AC_LEAF_HOME);
    const char *to = ac_home_leaf_name(first ? AC_LEAF_MOVED : AC_LEAF_RETIRED);
    int fd = openat(parent, from, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
    if (fd < 0)
        return 0;
    struct stat st;
    int ok = !fstat(fd, &st) && st.st_dev == g->device &&
             st.st_ino == (first ? s->target_inode : s->job.inode) &&
             (!first || (!fchmod(fd, (mode_t)s->stage.home_mode) && !fsync(fd))) &&
             exclusive(parent, from, to) && !fsync(fd) && !fsync(parent);
    return !close(fd) && ok;
}

static int advance(const operation_pair *a, unsigned part)
{
    if (!checkpoint(a, part, 0) || !authorized(a) || !consistent(a, part - 1, part - 1) ||
        !move_tree(a, part))
        return 0;
    return authorized(a) && consistent(a, part, part - 1) && publish(a, part) && authorized(a) &&
           consistent(a, part, part);
}

int ac_cross_done(acct_domain *d, acct_execution *who, size_t slot,
                  const ac_archive_home_access *access, const ac_archive_seal *s)
{
    operation_pair a = {d, who, access, s, slot};
    return d->ops[slot].attempt == SOURCE && d->ops[slot].completion == SOURCE && authorized(&a) &&
           consistent(&a, SOURCE, SOURCE);
}

ac_home_rc ac_cross_visit(acct_domain *d, acct_execution *who, size_t slot,
                          const ac_archive_home_access *access, const ac_archive_seal *s,
                          ac_home_notice *notice, ac_home_report *report)
{
    operation_pair a = {d, who, access, s, slot};
    const operation *op = &d->ops[slot];
    int allowed = authorized(&a);
    int valid = allowed && op->attempt <= SOURCE &&
                (!op->completion || (op->attempt == SOURCE && op->completion == SOURCE)) &&
                consistent(&a, (unsigned)op->attempt, (unsigned)op->attempt);
    if (notice) {
        /* A fresh account authorization still permits the account result
         * when the destination authority is absent or no longer valid. */
        if (acct_refresh(d, who, (acct_deadline){access->issued, access->expires}))
            return AC_HOME_DENIED;
        if (valid && who->now >= ac_archive_companion(d)->authority.expires)
            valid = 0;
        notice->account = AC_TX_NEW;
        notice->operation = s->job.operation;
        notice->restricted = 1;
        notice->progress = !valid           ? AC_HOME_UNRESOLVED
                           : op->completion ? AC_HOME_COMPLETE
                                            : AC_HOME_WAITING;
        return AC_HOME_OK;
    }
    if (!allowed)
        return AC_HOME_DENIED;
    *report = (ac_home_report){
        .account = AC_TX_NEW, .restricted = 1, .pending = 1, .attempt = op->attempt};
    if (!valid)
        return AC_HOME_UNKNOWN;
    while (op->attempt < SOURCE)
        if (!advance(&a, (unsigned)op->attempt + 1))
            return AC_HOME_UNKNOWN;
    if (!op->completion &&
        (!checkpoint(&a, SOURCE, SOURCE) || !ac_cross_done(d, who, slot, access, s)))
        return AC_HOME_UNKNOWN;
    report->attempt = SOURCE;
    report->pending = 0;
    return AC_HOME_OK;
}
