#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "archive_seal.h"
#include "archive_release.h"
#include "archive_cross.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    acct_domain *d;
    acct_execution *who;
    ac_archive_home_access access;
    acct_id id;
    size_t k;
    ac_archive_seal seal;
    ac_home_notice *notice;
    ac_home_report *report;
    ac_home_rc status;
} delivery;

enum {
    F_MAGIC,
    F_ROOT,
    F_NS,
    F_DOMAIN,
    F_NUMBER,
    F_EPOCH,
    F_TICKET,
    F_ATTEMPT,
    F_OUTCOME,
    F_OCCUPANT,
    F_MARKER,
    F_WORDS,
    HALF = 8 * F_WORDS,
    PROOF_SIZE = 2 * HALF
};

static int encode(const ac_home_job *job, uint64_t attempt, ac_home_delivery outcome,
                  uint64_t occupant, unsigned char data[PROOF_SIZE])
{
    ac_domain key = job->subject.domain;
    const uint64_t values[F_WORDS] = {UINT64_C(0x31544c5352434341),
                                      key.root,
                                      key.ns,
                                      key.id,
                                      job->operation.number,
                                      job->epoch,
                                      job->ticket,
                                      attempt,
                                      outcome,
                                      occupant,
                                      attempt};
    for (size_t i = 0; i < F_WORDS; i++)
        if (ward_store_le(data, HALF, 8 * i, 8, values[i]))
            return 0;
    for (size_t i = 0; i < HALF; i++)
        data[i + HALF] = (unsigned char)~data[i];
    return 1;
}

typedef struct {
    struct stat file;
    ac_home_proof value;
    uint64_t occupant;
} receipt;

static int proof(delivery *a, receipt *r)
{
    *r = (receipt){0};
    const ac_storage_guard *g = ac_archive_guard(a->d);
    const char *result_name = ac_sidecar(a->seal.index, AC_SIDECAR_RESULT);
    ward_leaf_t leaf = {result_name, strlen(result_name)};
    ward_blob_t blob = {0};
    ward_err_t rc = ward_fs_read_file(g->dir, leaf, PROOF_SIZE, &blob);
    if (rc)
        return rc == WARD_NOENT;
    uint64_t attempt, outcome, occupant;
    unsigned char expected[PROOF_SIZE];
    const ac_home_job *j = &a->seal.job;
    int ok = blob.length == PROOF_SIZE && blob.info.st_dev == g->device &&
             (blob.info.st_mode & 07777) == 0600 && blob.info.st_nlink == 1 &&
             !ward_load_le(blob.block.data, HALF, F_ATTEMPT * 8, 8, &attempt) && attempt &&
             !ward_load_le(blob.block.data, HALF, F_OUTCOME * 8, 8, &outcome) &&
             outcome >= AC_HOME_NO_EFFECT && outcome <= AC_HOME_FAILED &&
             !ward_load_le(blob.block.data, HALF, F_OCCUPANT * 8, 8, &occupant) &&
             (outcome == AC_HOME_FAILED) == !!occupant &&
             encode(j, attempt, (ac_home_delivery)outcome, occupant, expected) &&
             !memcmp(expected, blob.block.data, sizeof(expected)) && !fsync(g->dir.fd);
    if (ok) {
        r->value = (ac_home_proof){
            (ac_home_delivery)outcome, AC_HOME_INSTALL, j->operation, j->ticket, attempt, attempt};
        r->file = blob.info;
        r->occupant = occupant;
    }
    return !ward_free_zero(&blob.block) && ok;
}

int ac_seal_applied(acct_domain *d, const ac_archive_seal *seal, uint64_t completion)
{
    if (seal->transfer == AC_MOVE_COPY)
        return completion == 2 && ac_cross_applied(d, seal);
    delivery a = {.d = d, .seal = *seal};
    receipt r;
    return completion && proof(&a, &r) && r.value.outcome == AC_HOME_APPLIED &&
           r.value.attempt == completion && r.value.marker == completion;
}

/* A new attempt can replace only the immediately preceding NO_EFFECT.
 * If a crash leaves that old record, it never applies to the new attempt. */
static int publish(delivery *a, ac_home_delivery outcome, uint64_t occupant)
{
    const ac_storage_guard *g = ac_archive_guard(a->d);
    uint64_t attempt = a->d->ops[a->k].attempt;
    receipt prior;
    if (!proof(a, &prior) || (attempt == 1 ? prior.value.attempt != 0
                                           : prior.value.outcome != AC_HOME_NO_EFFECT ||
                                                 prior.value.attempt != attempt - 1))
        return 0;
    unsigned char data[PROOF_SIZE];
    const char *result_name = ac_sidecar(a->seal.index, AC_SIDECAR_RESULT);
    ward_leaf_t leaf = {result_name, strlen(result_name)};
    ward_publish_t options = {
        .mode = 0600, .group = getegid(), .expected = prior.value.attempt ? &prior.file : NULL};
    ward_publish_result_t result;
    return encode(&a->seal.job, attempt, outcome, occupant, data) &&
           !ac_storage_revalidate(g, AC_STORAGE_A) &&
           !ward_fs_atomic_write(g->dir, leaf, data, sizeof(data), options, &result) &&
           result.state == WARD_DURABLE && !result.cleanup_errno;
}

static ac_home_node slot_node(const ac_home_job *j, uint64_t name, int present)
{
    ac_home_node n = {.kind = AC_HOME_ABSENT,
                      .mount = j->mount,
                      .parent = j->parent,
                      .parent_birth = j->parent_birth,
                      .name = name};
    if (present) {
        n.kind = AC_HOME_DIRECTORY;
        n.inode = j->inode;
        n.birth = j->birth;
        n.seal = j->seal;
        n.entries = j->entries;
        n.created_by = j->operation;
        n.owner = j->subject;
    }
    return n;
}

/* Both slots must be in the same revalidated parent. Do not open or
 * claim a foreign occupant. A positive observation alone is never a
 * receipt, and the directory names are fixed by this test backend. */
static int layout(delivery *a, ac_home_sample *s, int *pinned)
{
    const ac_storage_guard *g = ac_archive_guard(a->d);
    const ac_home_job *j = &a->seal.job;
    int fd = -1;
    int installed = !ac_seal_validate(g, &a->seal, 0, &fd);
    if (installed && !ac_seal_validate(g, &a->seal, 1, &fd))
        return 0;
    struct stat st;
    const char *name = ac_home_leaf_name(ac_transfer_leaf(a->seal.transfer, !installed));
    int other = fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW);
    if (other ? errno != ENOENT
              : installed || st.st_dev != g->device || st.st_ino == j->inode ||
                    st.st_ino == j->parent || !st.st_ino) {
        (void)close(fd);
        return 0;
    }
    s->stage = slot_node(j, j->staging, !installed);
    s->final = slot_node(j, j->destination, installed);
    if (!other) {
        s->final.kind = AC_HOME_OTHER;
        s->final.inode = st.st_ino;
    }
    if (!pinned)
        return !close(fd);
    *pinned = fd;
    return 1;
}

static int fresh(delivery *a)
{
    if (!a->d->check(a->d) ||
        acct_refresh(a->d, a->who, (acct_deadline){a->access.issued, a->access.expires}))
        return 0;
    ac_archive_seal live;
    if (!ac_seal_read(a->d, a->k, a->d->current, &live))
        return 0;
    int same = live.size == a->seal.size && !memcmp(live.data.data, a->seal.data.data, live.size);
    ac_seal_drop(&live);
    return same;
}

int ac_home_same_id(acct_id x, acct_id y)
{
    return x.key.root == y.key.root && x.key.ns == y.key.ns && x.key.id == y.key.id &&
           x.number.domain == y.number.domain && x.number.number == y.number.number &&
           x.request == y.request && x.scope == y.scope;
}

static ac_home_io lookup(void *ctx, ac_tx_id op, ac_home_grant *out)
{
    delivery *a = ctx;
    const ac_archive_home_access *access = &a->access;
    if (op.number != a->id.number.number || op.domain != a->id.number.domain || !fresh(a))
        return AC_HOME_REVOKED;
    *out = (ac_home_grant){
        {a->seal.job, access->use, access->grant, access->session, access->service, access->boot},
        access->issued,
        access->expires};
    return AC_HOME_IO_OK;
}

static ac_home_io observe(void *ctx, ac_tx_id op, ac_home_sample *s)
{
    delivery *a = ctx;
    ac_home_grant grant;
    if (lookup(a, op, &grant) != AC_HOME_IO_OK)
        return AC_HOME_REVOKED;
    const operation *o = &a->d->ops[a->k];
    ac_home_phase phase = o->completion ? AC_HOME_DONE
                          : o->attempt  ? AC_HOME_IN_FLIGHT
                                        : AC_HOME_QUEUED;
    *s = (ac_home_sample){.task = {a->seal.job, phase, o->attempt ? AC_TX_NEW : AC_TX_PENDING,
                                   o->attempt, o->completion},
                          .hold = o->ticket,
                          .current = grant.access,
                          .receipt = a->d->tx.slots[a->k].result};
    receipt r;
    int valid = proof(a, &r) && layout(a, s, NULL);
    if (valid && r.value.outcome == AC_HOME_FAILED)
        valid = s->final.kind == AC_HOME_OTHER && r.occupant == s->final.inode;
    if (valid && o->completion)
        valid = r.value.outcome == AC_HOME_APPLIED && r.value.marker == o->completion;
    if (!valid) {
        /* Keep the independently known account and restriction visible,
         * without accepting a missing proof as a terminal receipt. */
        s->stage = (ac_home_node){0};
        s->final = (ac_home_node){0};
        if (a->report)
            return AC_HOME_UNAVAILABLE;
    } else {
        s->proof = r.value;
    }
    if (!fresh(a))
        return AC_HOME_REVOKED;
    s->now = a->who->now;
    return AC_HOME_IO_OK;
}

static ac_home_io persist(delivery *a, const ac_home_sample *expected, uint64_t attempt,
                          uint64_t completion)
{
    ac_home_sample current;
    ac_home_io io = observe(a, a->id.number, &current);
    if (io != AC_HOME_IO_OK)
        return io;
    if (current.task.attempt != expected->task.attempt ||
        current.task.completion != expected->task.completion ||
        current.proof.outcome != expected->proof.outcome ||
        current.proof.attempt != expected->proof.attempt ||
        current.stage.kind != expected->stage.kind || current.final.kind != expected->final.kind ||
        current.final.inode != expected->final.inode)
        return AC_HOME_REPLACED;
    acct_domain *d = a->d;
    d->ops[a->k].attempt = attempt;
    d->ops[a->k].completion = completion;
    d->tx.checkpoint = a->who->now;
    return d->save(d, AC_TX_RESYNC, &d->tx) ? AC_HOME_UNAVAILABLE : AC_HOME_IO_OK;
}

static ac_home_io save(void *ctx, const ac_home_sample *expected, const ac_home_task *next)
{
    return persist(ctx, expected, next->attempt, next->completion);
}

static int install(int fd, const char *from, const char *to)
{
#ifdef __APPLE__
    return renameatx_np(fd, from, fd, to, RENAME_EXCL);
#elif defined(__linux__)
    return renameat2(fd, from, fd, to, RENAME_NOREPLACE);
#else
    (void)fd;
    (void)from;
    (void)to;
    errno = ENOTSUP;
    return -1;
#endif
}

/* One invocation may act only after its own successful IN_FLIGHT save.
 * Even a perfect final image is inconclusive after an interrupted call. */
static ac_home_rc attempt(delivery *a, uint64_t failure_only)
{
    ac_home_sample s = {0};
    int parent = -1;
    if (!layout(a, &s, &parent))
        return AC_HOME_UNKNOWN;
    ac_home_delivery result = AC_HOME_UNCERTAIN;
    int tree = -1;
    if (s.stage.kind == AC_HOME_DIRECTORY && fresh(a)) {
        if (s.final.kind == AC_HOME_OTHER) {
            if (!failure_only || failure_only == s.final.inode)
                result = AC_HOME_FAILED;
        } else if (!failure_only) {
            struct stat st;
            const char *from = ac_home_leaf_name(ac_transfer_leaf(a->seal.transfer, 0));
            const char *to = ac_home_leaf_name(ac_transfer_leaf(a->seal.transfer, 1));
            tree = openat(parent, from, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
            if (tree >= 0 && !fstat(tree, &st) && st.st_ino == a->seal.job.inode &&
                st.st_dev == ac_archive_guard(a->d)->device) {
                if (!install(parent, from, to)) {
                    if ((a->seal.transfer != AC_INSTALL ||
                         !fchmod(tree, (mode_t)a->seal.stage.home_mode)) &&
                        !fsync(tree) && !fsync(parent))
                        result = AC_HOME_APPLIED;
                } else if (errno == EEXIST || errno == ENOTEMPTY) {
                    result = AC_HOME_FAILED;
                } else if (errno == ENOTSUP || errno == ENOSYS || errno == EACCES ||
                           errno == EPERM) {
                    result = AC_HOME_NO_EFFECT;
                }
            }
        }
    }
    if (tree >= 0 && close(tree))
        result = AC_HOME_UNCERTAIN;
    if (close(parent) || result == AC_HOME_UNCERTAIN)
        return AC_HOME_UNKNOWN;
    ac_home_sample after = {0};
    ac_home_kind required = result == AC_HOME_APPLIED  ? AC_HOME_DIRECTORY
                            : result == AC_HOME_FAILED ? AC_HOME_OTHER
                                                       : AC_HOME_ABSENT;
    if (!layout(a, &after, NULL) || after.final.kind != required ||
        (s.final.kind == AC_HOME_OTHER && s.final.inode != after.final.inode) || !fresh(a))
        return AC_HOME_UNKNOWN;
    uint64_t occupant = result == AC_HOME_FAILED ? after.final.inode : 0;
    if (!publish(a, result, occupant))
        return AC_HOME_UNKNOWN;
    return result == AC_HOME_APPLIED ? AC_HOME_OK : AC_HOME_REVIEW;
}

static ac_home_rc finish(delivery *a, const ac_home_store *store)
{
    ac_home_report *r = a->report;
    ac_home_rc rc = ac_home_step(store, a->id.number, r);
    if (rc == AC_HOME_CHANGED) {
        /* A late foreign occupant prevents dispatch. Only a failure-only
         * attempt may be recorded. It cannot rename, even if the leaf
         * becomes vacant between observations. */
        ac_home_sample s;
        if (observe(a, a->id.number, &s) == AC_HOME_IO_OK && s.task.phase == AC_HOME_QUEUED &&
            !s.proof.attempt && s.final.kind == AC_HOME_OTHER) {
            if (persist(a, &s, 1, 0) != AC_HOME_IO_OK)
                return AC_HOME_UNKNOWN;
            r->attempt = 1;
            return attempt(a, s.final.inode);
        }
        return rc;
    }
    if (rc || r->action != AC_HOME_INSTALL)
        return rc;
    r->action = AC_HOME_NONE;
    rc = attempt(a, 0);
    return rc ? rc : ac_home_step(store, a->id.number, r);
}

static ac_home_rc inspect(delivery *a, const ac_home_store *store)
{
    ac_home_sample sample;
    ac_home_progress progress;
    ac_home_rc rc = ac_home_inspection_sample(store, a->id.number, &sample, &progress);
    if (rc)
        return rc;
    ac_home_notice *n = a->notice;
    n->account = sample.receipt.outcome;
    n->operation = sample.receipt.id;
    n->restricted = 1;
    n->progress = progress;
    if (progress == AC_HOME_COMPENSATE && a->seal.transfer == AC_INSTALL &&
        !ac_home_failure_notice(n))
        n->progress = AC_HOME_UNRESOLVED;
    return AC_HOME_OK;
}

int ac_home_authority(const ac_archive_home_access *p, acct_id id, const acct_execution *who,
                      ac_home_use use)
{
    /* This isolated monitor models one boot. Revocation rotates grant. */
    return p->use == use && ac_home_same_id(p->id, id) && p->grant == who->grant &&
           p->session == who->session && p->service == who->service && p->boot == 1 && p->issued &&
           p->issued <= who->now && p->expires > who->now && p->expires <= who->expires;
}

/* The release path has independent authority. Recheck both the immutable
 * account decision and the exact installed image on every authorization. */
int ac_archive_done(acct_domain *d, acct_execution *who, acct_id original,
                    const ac_archive_home_access *access, ac_home_job *job, uint64_t *completion)
{
    if (!ac_home_authority(access, original, who, AC_HOME_RELEASE))
        return 0;
    size_t k = 0;
    while (k < AC_TX_SLOTS && d->tx.slots[k].result.id.number != original.number.number)
        ++k;
    if (k == AC_TX_SLOTS || !d->ops[k].completion || d->ops[k].ticket != access->ticket)
        return 0;
    const ac_tx_slot *slot = &d->tx.slots[k];
    acct_id current = {d->cfg.key, slot->result.id, slot->owner.request,
                       (acct_scope)slot->owner.scope};
    delivery a = {.d = d, .who = who, .access = *access, .id = original, .k = k};
    if (!ac_home_same_id(current, original) || slot->result.outcome != AC_TX_NEW ||
        slot->result.epoch != d->tx.epoch || !ac_seal_read(d, k, d->current, &a.seal))
        return 0;
    if (a.seal.transfer == AC_MOVE_COPY) {
        int done = ac_cross_done(d, who, k, access, &a.seal);
        if (done) {
            *job = a.seal.job;
            *completion = d->ops[k].completion;
        }
        ac_seal_drop(&a.seal);
        return done;
    }
    ac_home_sample sample;
    int confirmed = observe(&a, original.number, &sample) == AC_HOME_IO_OK &&
                    sample.task.phase == AC_HOME_DONE && sample.stage.kind == AC_HOME_ABSENT &&
                    sample.final.kind == AC_HOME_DIRECTORY &&
                    sample.proof.outcome == AC_HOME_APPLIED &&
                    sample.proof.attempt == sample.task.attempt &&
                    sample.proof.marker == sample.task.completion;
    if (confirmed) {
        *job = a.seal.job;
        *completion = sample.task.completion;
    }
    ac_seal_drop(&a.seal);
    return confirmed;
}

static acct_rc coordinate(acct_domain *d, acct_execution *who, void *ctx)
{
    delivery *a = ctx;
    const ac_archive_home_access *p = &a->access;
    if (!ac_home_authority(p, a->id, who, a->report ? AC_HOME_FINISH : AC_HOME_INSPECT))
        return ACCT_DENIED;
    const ac_release_record *r = acct_by_ticket(d, p->ticket);
    if (r) {
        int first = ac_home_same_id(a->id, r->original);
        if (a->report || (!first && !ac_home_same_id(a->id, r->id)) || p->ticket != r->ticket ||
            acct_refresh(d, who, (acct_deadline){p->issued, p->expires}))
            return ACCT_DENIED;
        a->notice->account = AC_TX_NEW;
        a->notice->operation = a->id.number;
        acct_id related = first ? r->id : r->original;
        a->notice->related = related.number;
        a->notice->related_request = related.request;
        a->notice->related_scope = related.scope;
        a->notice->progress = AC_HOME_RELEASED;
        a->status = AC_HOME_OK;
        return ACCT_OK;
    }
    size_t k = 0;
    while (k < AC_TX_SLOTS && d->tx.slots[k].result.id.number != a->id.number.number)
        ++k;
    if (k != AC_TX_SLOTS && (d->ops[k].event.changed_tables >> ACCT_HOME_SHIFT) == AC_MOVE_COPY &&
        d->ops[k].ticket != p->ticket)
        return ACCT_DENIED;
    if (k == AC_TX_SLOTS || !p->ticket || d->ops[k].ticket != p->ticket ||
        !(d->ops[k].event.changed_tables & ACCT_HOME_BIT))
        return ACCT_NOT_FOUND;
    const ac_tx_slot *slot = &d->tx.slots[k];
    acct_id current = {d->cfg.key, slot->result.id, slot->owner.request,
                       (acct_scope)slot->owner.scope};
    if (!ac_home_same_id(current, a->id) || slot->result.outcome != AC_TX_NEW ||
        slot->result.epoch != d->tx.epoch || !ac_seal_read(d, k, d->current, &a->seal))
        return ACCT_RECOVERY;
    a->d = d;
    a->who = who;
    a->k = k;
    ac_home_store store = {a, lookup, observe, save};
    a->status = a->seal.transfer == AC_MOVE_COPY
                    ? ac_cross_visit(d, who, k, p, &a->seal, a->notice, a->report)
                : a->report ? finish(a, &store)
                            : inspect(a, &store);
    ac_seal_drop(&a->seal);
    return ACCT_OK;
}

ac_home_rc acct_archive_home_inspect(acct_domain *d, acct_id id,
                                     const ac_archive_home_access *access, ac_home_notice *notice)
{
    if (!notice)
        return AC_HOME_INVALID;
    *notice = (ac_home_notice){.exit_code = AC_HOME_NO_EXIT};
    if (!d || !access || !id.number.number)
        return AC_HOME_INVALID;
    delivery a = {.access = *access, .id = id, .notice = notice};
    return acct_locked(d, &a, coordinate) ? AC_HOME_UNKNOWN : a.status;
}

ac_home_rc acct_archive_home_step(acct_domain *d, acct_id id, const ac_archive_home_access *access,
                                  ac_home_report *report)
{
    if (!report)
        return AC_HOME_INVALID;
    *report = (ac_home_report){0};
    if (!d || !access || !id.number.number)
        return AC_HOME_INVALID;
    delivery a = {.access = *access, .id = id, .report = report};
    acct_rc rc = acct_locked(d, &a, coordinate);
    if (rc == ACCT_DENIED)
        return AC_HOME_DENIED;
    return rc ? AC_HOME_UNKNOWN : a.status;
}
