#include "journal_io.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>

/* Both checkpoints must be intact and adjacent. A torn checkpoint blocks
 * recovery instead of silently selecting an older decision. The inverted
 * copy detects accidental damage only. A product requires trusted integrity. */
enum {
    WORDS = 128,
    PAGE = WORDS * 8,
    FRAME = 2 * PAGE,
    BYTES = 2 * FRAME,
    HEADER = 24,
    FIELDS = 9,
    PRIMARY = 0,
    BACKUP = 2
};
static const char leaf[] = ".fixture-journal";
static const ac_domain domain = {1, 1, 1};
static const uint64_t magic = UINT64_C(0x314c4e524a585441);

static ac_tx_rc convert(ward_err_t rc)
{
    switch (rc) {
    case WARD_OK:
        return AC_TX_OK;
    case WARD_BUSY:
        return AC_TX_BUSY;
    case WARD_INVALID:
        return AC_TX_INVALID;
    case WARD_CORRUPT:
    case WARD_TRUST:
    case WARD_CONCURRENT_MOD:
    case WARD_TOO_LARGE:
    case WARD_NOENT:
        return AC_TX_MAINTENANCE;
    default:
        return AC_TX_RESTRICT;
    }
}

static int same(ac_storage_value x, ac_storage_value y)
{
    return x.operation == y.operation && x.generation == y.generation && x.token == y.token;
}

static ac_tx_plan layout(ac_tx_request owner, ac_tx_id id, uint64_t epoch, uint64_t prior,
                         uint64_t token)
{
    uint64_t next = epoch + 1;
    return (ac_tx_plan){.id = id,
                        .owner = owner,
                        .epoch = epoch,
                        .manifest = token,
                        .recipients = 1,
                        .count = 5,
                        .items = {{AC_TX_PASSWD, 1, prior, next},
                                  {AC_TX_META, 1, epoch, next},
                                  {AC_TX_PASSWD_BACKUP, 1, prior, next},
                                  {AC_TX_AUDIT, 1, epoch, next},
                                  {AC_TX_OUTBOX, 1, epoch, next}}};
}

static ac_storage_change change(const ac_journal *j, const ac_tx_log *log)
{
    return (ac_storage_change){
        AC_STORAGE_A, j->base, {log->id.number, log->plan.epoch + 1, log->plan.manifest}};
}

static int encode(unsigned char *frame, uint64_t seq, ac_storage_value base, const ac_tx_state *s)
{
    const ac_tx_log *l = &s->log;
    uint64_t w[WORDS] = {magic,
                         seq,
                         s->epoch,
                         s->page,
                         s->issued,
                         s->last_request,
                         s->checkpoint,
                         base.operation,
                         base.generation,
                         base.token,
                         s->images[AC_TX_META].version,
                         s->images[AC_TX_AUDIT].version,
                         s->images[AC_TX_OUTBOX].version,
                         (uint64_t)l->area,
                         (uint64_t)l->marker,
                         l->id.number,
                         l->owner.request,
                         l->owner.actor,
                         l->owner.scope,
                         l->plan.epoch,
                         l->plan.manifest,
                         l->staged,
                         (uint64_t)l->ready,
                         domain.id};
    for (size_t i = 0; i < AC_TX_SLOTS; ++i) {
        const ac_tx_slot *slot = &s->slots[i];
        size_t start = HEADER + i * FIELDS;
        w[start] = slot->owner.request;
        w[start + 1] = slot->owner.actor;
        w[start + 2] = slot->owner.scope;
        w[start + 3] = slot->result.id.number;
        w[start + 4] = (uint64_t)slot->result.outcome;
        w[start + 5] = slot->result.epoch;
        w[start + 6] = slot->result.pending;
        w[start + 7] = slot->until;
        w[start + 8] = slot->recipients;
    }
    for (size_t i = 0; i < WORDS; ++i)
        if (ward_store_le(frame, PAGE, i * 8, 8, w[i]))
            return 0;
    for (size_t i = 0; i < PAGE; ++i)
        frame[i + PAGE] = (unsigned char)~frame[i];
    return 1;
}

static int unpack(const unsigned char *frame, uint64_t w[WORDS])
{
    for (size_t i = 0; i < PAGE; ++i)
        if ((unsigned)frame[i + PAGE] + frame[i] != UCHAR_MAX)
            return 0;
    for (size_t i = 0; i < WORDS; ++i)
        if (ward_load_le(frame, PAGE, i * 8, 8, &w[i]) ||
            (i >= HEADER + AC_TX_SLOTS * FIELDS && w[i]))
            return 0;
    return w[0] == magic && w[23] == domain.id;
}

static int decode(const uint64_t *w, ac_tx_state *s, ac_storage_value *base)
{
    if (!w[2] || w[13] > AC_TX_RETIRED || w[14] > AC_TX_DURABLE || w[21] > 31 || w[22] > 1)
        return 0;
    *s = (ac_tx_state){.domain = domain,
                       .epoch = w[2],
                       .page = w[3],
                       .issued = w[4],
                       .last_request = w[5],
                       .checkpoint = w[6]};
    *base = (ac_storage_value){w[7], w[8], w[9]};
    s->images[AC_TX_META] = (ac_tx_image){1, w[10]};
    s->images[AC_TX_AUDIT] = (ac_tx_image){1, w[11]};
    s->images[AC_TX_OUTBOX] = (ac_tx_image){1, w[12]};
    if (w[13]) {
        ac_tx_log *l = &s->log;
        l->area = (ac_tx_area)w[13];
        l->marker = (ac_tx_marker)w[14];
        l->id = (ac_tx_id){domain.id, w[15]};
        l->owner = (ac_tx_request){domain, w[16], w[17], w[18]};
        if (!w[19] || w[19] == UINT64_MAX || !w[20])
            return 0;
        l->plan = layout(l->owner, l->id, w[19], base->generation, w[20]);
        l->staged = (uint32_t)w[21];
        l->ready = (int)w[22];
    } else {
        for (size_t i = 14; i <= 22; ++i)
            if (w[i])
                return 0;
        if (w[10] != s->epoch || w[11] != s->epoch || w[12] != s->epoch)
            return 0;
    }
    uint64_t previous = w[13] ? w[19] : s->epoch;
    if (previous == 1 ? (base->operation || base->generation || base->token)
                      : (!base->operation || base->generation != previous || !base->token))
        return 0;
    for (size_t i = 0; i < AC_TX_SLOTS; ++i) {
        size_t start = HEADER + i * FIELDS;
        ac_tx_slot *slot = &s->slots[i];
        if (w[start + 4] > AC_TX_NEW)
            return 0;
        slot->owner = (ac_tx_request){domain, w[start], w[start + 1], w[start + 2]};
        slot->result.id = (ac_tx_id){w[start + 3] ? domain.id : 0, w[start + 3]};
        slot->result.outcome = (ac_tx_outcome)w[start + 4];
        slot->result.epoch = w[start + 5];
        slot->result.pending = w[start + 6];
        slot->until = w[start + 7];
        slot->recipients = w[start + 8];
    }
    return 1;
}

static ac_checkpoint_file journal_file(const ac_journal *j)
{
    return (ac_checkpoint_file){&j->guard, j->fd, 0};
}

int ac_checkpoint_pinned(ac_checkpoint_file file)
{
    const ac_storage_guard *guard = file.guard;
    const char *name = file.archive ? AC_ARCHIVE_NAME : leaf;
    off_t size = file.archive ? 2 * AC_ARCHIVE_FRAME : BYTES;
    struct stat actual, named;
    return ac_storage_owned(guard) && !ac_storage_revalidate(guard, AC_STORAGE_A) &&
           !fstat(file.fd, &actual) && !fstatat(guard->dir.fd, name, &named, AT_SYMLINK_NOFOLLOW) &&
           actual.st_dev == guard->device && S_ISREG(actual.st_mode) &&
           (actual.st_mode & 07777) == 0600 && actual.st_uid == guard->dir.owner &&
           actual.st_nlink == 1 && actual.st_size == size && actual.st_dev == named.st_dev &&
           actual.st_ino == named.st_ino;
}

ac_tx_rc ac_checkpoint_load(ac_checkpoint_file file, unsigned char *bytes, size_t size)
{
    if (size != (file.archive ? 2 * AC_ARCHIVE_FRAME : BYTES) || !ac_checkpoint_pinned(file))
        return AC_TX_MAINTENANCE;
    for (size_t offset = 0; offset < size;) {
        ssize_t n = pread(file.fd, bytes + offset, size - offset, (off_t)offset);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return AC_TX_RESTRICT;
        offset += (size_t)n;
    }
    return ac_checkpoint_pinned(file) ? AC_TX_OK : AC_TX_MAINTENANCE;
}

static ac_tx_rc read_checkpoint(ac_journal *j, ac_tx_state *s)
{
    unsigned char bytes[BYTES];
    ac_tx_rc rc = ac_checkpoint_load(journal_file(j), bytes, sizeof(bytes));
    if (rc)
        return rc;
    uint64_t a[WORDS], b[WORDS];
    if (!unpack(bytes, a) || !unpack(bytes + FRAME, b) || (a[1] & 1u) || !(b[1] & 1u) ||
        (a[1] > b[1] ? a[1] - b[1] : b[1] - a[1]) != 1)
        return AC_TX_MAINTENANCE;
    const uint64_t *latest = a[1] > b[1] ? a : b;
    if (latest[1] < j->sequence || !decode(latest, s, &j->base))
        return AC_TX_MAINTENANCE;
    j->sequence = latest[1];
    return AC_TX_OK;
}

/* G drops the durable marker before the last directory checkpoint. In
 * this one window the retired NEW receipt and stable page prove the change
 * even though the encoded base still describes the preceding generation. */
static int cleaned_new(const ac_tx_state *s)
{
    const ac_tx_log *l = &s->log;
    if (l->area != AC_TX_RETIRED || l->marker != AC_TX_NONE || l->ready || l->staged ||
        s->page != s->epoch || s->epoch != l->plan.epoch + 1)
        return 0;
    for (size_t i = 0; i < AC_TX_SLOTS; ++i) {
        const ac_tx_result *r = &s->slots[i].result;
        if (r->id.number == l->id.number && r->outcome == AC_TX_NEW && r->epoch == s->epoch)
            return 1;
    }
    return 0;
}

static ac_tx_rc load(void *ctx, ac_tx_state *s)
{
    ac_journal *j = ctx;
    if (j->blocked)
        return AC_TX_RESTRICT;
    ac_storage_evidence data;
    ward_err_t e = ac_storage_observe(&j->guard, AC_STORAGE_A, &data);
    if (e)
        return convert(e);
    ac_tx_rc rc = read_checkpoint(j, s);
    if (rc != AC_TX_OK)
        return rc;
    const ac_storage_change c = change(j, &s->log);
    int cleaned = cleaned_new(s);
    for (size_t i = 0; i < 2; ++i) {
        size_t slot = i == 0 ? PRIMARY : BACKUP;
        ac_tx_target target = i == 0 ? AC_TX_PASSWD : AC_TX_PASSWD_BACKUP;
        int prior = same(data.live[i], j->base);
        /* Neither P nor a merely published decision can install a name.
         * No legal replacement prefix has the backup ahead of the primary. */
        if (prior && cleaned)
            return AC_TX_MAINTENANCE;
        if (!prior && ((s->log.marker != AC_TX_DURABLE && !cleaned) ||
                       !same(data.live[i], c.after) || (i && same(data.live[0], j->base))))
            return AC_TX_MAINTENANCE;
        s->images[target] = (ac_tx_image){1, data.live[i].generation};
        uint32_t mask = UINT32_C(1) << slot;
        if (data.staged[i].generation) {
            if (s->log.area == AC_TX_IDLE || !same(data.staged[i], c.after) || !prior)
                return AC_TX_MAINTENANCE;
            s->log.staged |= mask;
        } else {
            s->log.staged &= ~mask;
        }
    }
    return AC_TX_OK;
}

ac_tx_rc ac_checkpoint_save(ac_checkpoint_file file, const unsigned char *frame, size_t size,
                            uint64_t sequence, ac_tx_step step)
{
    if (size != (file.archive ? AC_ARCHIVE_FRAME : FRAME))
        return AC_TX_MAINTENANCE;
    size_t start = (sequence & 1u) ? size : 0;
    for (size_t offset = 0; offset < size;) {
        if (!ac_checkpoint_pinned(file))
            return AC_TX_MAINTENANCE;
        ssize_t n = pwrite(file.fd, frame + offset, size - offset, (off_t)(start + offset));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return AC_TX_RESTRICT;
        offset += (size_t)n;
    }
    if (!ac_checkpoint_pinned(file))
        return AC_TX_MAINTENANCE;
    if (step != AC_TX_PUBLISH && (fsync(file.fd) || fsync(file.guard->dir.fd)))
        return AC_TX_RESTRICT;
    return AC_TX_OK;
}

static ac_tx_rc write_checkpoint(ac_journal *j, ac_tx_step step, const ac_tx_state *next)
{
    if (j->sequence == UINT64_MAX)
        return AC_TX_MAINTENANCE;
    unsigned char frame[FRAME];
    uint64_t seq = j->sequence + 1;
    if (!encode(frame, seq, j->base, next))
        return AC_TX_MAINTENANCE;
    ac_tx_rc rc = ac_checkpoint_save(journal_file(j), frame, sizeof(frame), seq, step);
    if (!rc)
        j->sequence = seq;
    return rc;
}

static int supported(const ac_journal *j, const ac_tx_plan *p)
{
    ac_tx_plan canonical = layout(p->owner, p->id, p->epoch, j->base.generation, p->manifest);
    if (p->count != canonical.count || p->recipients != canonical.recipients)
        return 0;
    for (size_t i = 0; i < p->count; ++i) {
        ac_tx_item a = p->items[i], b = canonical.items[i];
        if (a.target != b.target || a.mount != b.mount || a.before != b.before ||
            a.after != b.after)
            return 0;
    }
    return 1;
}

static ac_tx_rc persist(void *ctx, ac_tx_step step, size_t index, const ac_tx_state *next)
{
    ac_journal *j = ctx;
    const ac_tx_log *l = &next->log;
    if (j->blocked || (step == AC_TX_RESERVE && j->sequence > UINT64_MAX - 64))
        return AC_TX_RESTRICT;
    if (!ac_checkpoint_pinned(journal_file(j))) {
        j->blocked = 1;
        return AC_TX_MAINTENANCE;
    }
    if (step == AC_TX_BEGIN && !supported(j, &l->plan))
        return AC_TX_MAINTENANCE;
    ac_storage_change c = change(j, l);
    ward_err_t e = WARD_OK;
    if (step == AC_TX_STAGE && index == PRIMARY)
        e = ac_storage_stage(&j->guard, &c);
    if (step == AC_TX_SYNC && (fsync(j->fd) || fsync(j->guard.dir.fd)))
        e = WARD_UNCERTAIN;
    if (step == AC_TX_REPLACE && (index == PRIMARY || index == BACKUP))
        e = ac_storage_install(&j->guard, &c,
                               index == PRIMARY ? AC_STORAGE_PRIMARY : AC_STORAGE_COPY);
    if (step == AC_TX_CLEAN_STAGE && l->marker == AC_TX_NONE)
        e = ac_storage_discard(&j->guard, &c);
    if (step == AC_TX_CLEAN_DIR) {
        e = ac_storage_read(&j->guard, AC_STORAGE_A, &j->base);
        if (e == WARD_NOENT && next->epoch == 1)
            e = WARD_OK;
    }
    ac_tx_rc rc = e ? convert(e) : write_checkpoint(j, step, next);
    if (rc != AC_TX_OK)
        j->blocked = 1;
    return rc;
}

static ac_tx_rc create(ac_journal *j)
{
    ac_storage_evidence data;
    ward_err_t e = ac_storage_observe(&j->guard, AC_STORAGE_A, &data);
    if (e)
        return convert(e);
    for (size_t i = 0; i < 2; ++i)
        if (data.live[i].generation || data.staged[i].generation)
            return AC_TX_MAINTENANCE;
    unsigned char bytes[BYTES];
    ac_tx_state empty = {.domain = domain, .epoch = 1, .page = 1};
    empty.images[AC_TX_META].version = 1;
    empty.images[AC_TX_AUDIT].version = 1;
    empty.images[AC_TX_OUTBOX].version = 1;
    if (!encode(bytes, 0, (ac_storage_value){0}, &empty) ||
        !encode(bytes + FRAME, 1, (ac_storage_value){0}, &empty))
        return AC_TX_MAINTENANCE;
    ward_publish_result_t result = {0};
    ward_publish_t options = {.group = getegid(), .mode = 0600};
    e = ac_storage_revalidate(&j->guard, AC_STORAGE_A);
    if (e)
        return convert(e);
    e = ward_fs_atomic_write(j->guard.dir, (ward_leaf_t){leaf, sizeof(leaf) - 1}, bytes,
                             sizeof(bytes), options, &result);
    if (result.cleanup_errno || result.state == WARD_VERIFY)
        return AC_TX_RESTRICT;
    return convert(e);
}

ac_tx_rc ac_journal_open(ac_journal *j, int fixture_fd, uint64_t age, int initialize)
{
    if (!j || age == UINT64_MAX || (initialize != 0 && initialize != 1))
        return AC_TX_INVALID;
    ward_err_t e = ac_storage_acquire(fixture_fd, 1, &j->guard);
    if (e)
        return convert(e);
    j->fd = -1;
    j->sequence = 0;
    j->blocked = 0;
    j->store = (ac_tx_store){j, domain, age, 30, load, persist, NULL};
    ac_tx_rc rc = initialize ? create(j) : AC_TX_OK;
    if (rc == AC_TX_OK) {
        struct stat st;
        if (fstatat(j->guard.dir.fd, leaf, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode) ||
            st.st_uid != j->guard.dir.owner || (st.st_mode & 07777) != 0600 || st.st_nlink != 1 ||
            st.st_size != BYTES || st.st_dev != j->guard.device)
            rc = AC_TX_MAINTENANCE;
        else {
            j->fd = openat(j->guard.dir.fd, leaf, O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            if (j->fd < 0)
                rc = AC_TX_RESTRICT;
            else if (!ac_checkpoint_pinned(journal_file(j)))
                rc = AC_TX_MAINTENANCE;
            else if (fsync(j->fd) || fsync(j->guard.dir.fd))
                rc = AC_TX_RESTRICT;
            else {
                ac_tx_state current;
                rc = load(j, &current);
            }
        }
    }
    if (rc != AC_TX_OK)
        (void)ac_journal_close(j);
    return rc;
}

ac_tx_rc ac_journal_close(ac_journal *j)
{
    if (!j || !ac_storage_owned(&j->guard) || j->fd < -1)
        return AC_TX_INVALID;
    int failed = j->fd >= 0 && close(j->fd);
    j->fd = -1;
    j->blocked = 1;
    if (ac_storage_release(&j->guard) || failed)
        return AC_TX_RESTRICT;
    return AC_TX_OK;
}

ac_tx_rc ac_journal_plan(ac_journal *j, ac_tx_request owner, ac_tx_id id, uint64_t token,
                         ac_tx_plan *out)
{
    if (!out)
        return AC_TX_INVALID;
    *out = (ac_tx_plan){0};
    if (!j || !token)
        return AC_TX_INVALID;
    ac_tx_result r;
    ac_tx_rc rc = ac_tx_lookup(&j->store, owner, id, &r);
    if (rc != AC_TX_OK)
        return rc;
    if (r.outcome != AC_TX_RESERVED)
        return AC_TX_CONFLICT;
    uint64_t epoch;
    rc = ac_tx_visible(&j->store, &epoch);
    if (rc != AC_TX_OK)
        return rc;
    if (epoch == UINT64_MAX)
        return AC_TX_LIMIT;
    /* The fixture starts at epoch one with no file. Every subsequent
     * visible epoch has that exact generation on both verified live names.
     * The old base is retained for replay until CLEAN_DIR, not for planning. */
    *out = layout(owner, id, epoch, epoch == 1 ? 0 : epoch, token);
    return AC_TX_OK;
}

ac_tx_rc ac_journal_read(ac_journal *j, ac_storage_value *out)
{
    if (!out)
        return AC_TX_INVALID;
    *out = (ac_storage_value){0};
    if (!j)
        return AC_TX_INVALID;
    uint64_t epoch;
    ac_tx_rc rc = ac_tx_visible(&j->store, &epoch);
    if (rc != AC_TX_OK)
        return rc;
    ward_err_t e = ac_storage_read(&j->guard, AC_STORAGE_A, out);
    if (e == WARD_NOENT && epoch == 1)
        return AC_TX_UNKNOWN;
    if (e)
        return convert(e);
    if (out->generation != epoch) {
        *out = (ac_storage_value){0};
        return AC_TX_MAINTENANCE;
    }
    return AC_TX_OK;
}
