#include "archive.h"
#include "archive_codec.h"
#include "domain_internal.h"
#include "ward_test.h"
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
static const ac_span seed[AC_TABLES] = {S("root:x:0:0:::\na:x:1:10:::"),
                                        S("root:!:::::::\na:!:::::::"),
                                        S("root:x:0:\nusers:x:10:a"), S("users:!:a:a\nroot:!::")};

typedef struct {
    char name[64];
    int root, dir;
    acct_config cfg;
    acct_execution actor;
} fixture;

static acct_rc current(void *ctx, acct_execution *out)
{
    *out = *(acct_execution *)ctx;
    return ACCT_OK;
}

static int fresh(fixture *f, int paired)
{
    *f = (fixture){.name = "acct-archive-XXXXXX",
                   .actor = {.grant = 1,
                             .session = 2,
                             .service = 3,
                             .now = 10,
                             .expires = 1000,
                             .role = ACCT_ADMIN}};
    f->cfg = (acct_config){.key = {9, 8, 7},
                           .current = current,
                           .context = &f->actor,
                           .retention = 20,
                           .recipients = 3,
                           .gshadow = paired};
    WARD_CHECK(mkdtemp(f->name));
    f->root = open(f->name, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(f->root >= 0 && !mkdirat(f->root, "offline-fixture", 0700));
    f->dir = openat(f->root, "offline-fixture", O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(f->dir >= 0);
    ac_span data[AC_TABLES] = {seed[0], seed[1], seed[2], paired ? seed[3] : S("")};
    acct_domain *d = NULL;
    WARD_CHECK(!acct_archive_open(&f->cfg, f->root, data, &d));
    WARD_CHECK(!acct_archive_close(&d) && !d);
    return 0;
}

static int cleanup(fixture *f)
{
    const char *fixed[] = {".domain",         ".mode",         ".alpha",
                           ".beta",           AC_ARCHIVE_NAME, ".archive-0",
                           ".archive-0.copy", ".archive-1",    ".archive-1.copy"};
    for (size_t i = 0; i < sizeof(fixed) / sizeof(*fixed); i++)
        WARD_CHECK(!unlinkat(f->dir, fixed[i], 0) || errno == ENOENT);
    WARD_CHECK(!close(f->dir) && !unlinkat(f->root, "offline-fixture", AT_REMOVEDIR) &&
               !close(f->root) && !rmdir(f->name));
    return 0;
}

static int reload(fixture *f, acct_domain **d)
{
    if (*d)
        WARD_CHECK(!acct_archive_close(d));
    ++f->actor.now;
    WARD_CHECK(!acct_archive_open(&f->cfg, f->root, NULL, d) && *d);
    return 0;
}

static int prepare(acct_domain *d, uint64_t request, const ac_change *ops, size_t count,
                   acct_id *id, acct_plan **plan)
{
    acct_view *v = NULL;
    WARD_CHECK(!acct_issue_op(d, request, ACCT_MIXED, 500, id));
    WARD_CHECK(!acct_snapshot(d, id, &v));
    WARD_CHECK(!acct_prepare(d, v, ops, count, plan));
    acct_view_drop(&v);
    return 0;
}

static const ac_change rename_pair[] = {{.kind = AC_USER_NAME, .name = S("a"), .value = S("b")},
                                        {.kind = AC_USER_ID, .name = S("b"), .id = 23},
                                        {.kind = AC_GROUP_ID, .name = S("users"), .id = 30}};

static int same(ac_span x, ac_span y)
{
    return x.size == y.size && (!x.size || !memcmp(x.data, y.data, x.size));
}

static int verify(acct_domain *d, int committed)
{
    acct_view *v = NULL;
    acct_summary sum;
    WARD_CHECK(!acct_snapshot(d, NULL, &v) && !acct_status(v, &sum) && sum.accounts == 2 &&
               sum.group_rows == 2);
    acct_view_drop(&v);
    const ac_span after[] = {S("root:x:0:0:::\nb:x:23:30:::\n"), S("root:!:::::::\nb:!:::::::\n"),
                             S("root:x:0:\nusers:x:30:b\n"), S("users:!:b:b\nroot:!::\n")};
    for (int i = 0; i < AC_TABLES; i++) {
        ac_span wanted = committed ? after[i] : seed[i];
        if (i == AC_GSHADOW && !d->cfg.gshadow)
            wanted = S("");
        WARD_CHECK(same(ac_image_table(d->current, (ac_kind)i), wanted));
    }
    return 0;
}

static acct_rc ready(void *ctx, const ac_image *image, const acct_execution *who, const acct_id *id,
                     ac_image *candidate)
{
    (void)ctx;
    (void)image;
    (void)who;
    (void)id;
    (void)candidate;
    return ACCT_OK;
}

/* Nonempty, synthetic history to distinguish a restore from a fresh seed. */
static acct_rc history(void *ctx, const ac_image *image, const acct_execution *who,
                       const acct_id *id, ac_image *candidate)
{
    (void)ctx;
    (void)who;
    (void)id;
    ac_id_snapshot target;
    if (ac_id_read(&image->ids, S("a"), &target) ||
        ac_id_apply(&candidate->ids, &target, (ac_id_edit){.op = AC_CREDENTIAL}))
        return ACCT_CONFLICT;
    ac_span row = S("a:1:1:.............\n");
    memcpy(candidate->history[1].data, row.data, row.size);
    candidate->history[1].length = row.size;
    return ACCT_OK;
}

static int roundtrip(int paired)
{
    fixture f;
    WARD_CHECK(!fresh(&f, paired));
    acct_domain *d = NULL;
    WARD_CHECK(!reload(&f, &d) && !verify(d, 0));
    acct_id id;
    acct_view *v = NULL;
    ac_tx_result receipt;
    acct_audit_record audit;
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_ACCOUNTS, 500, &id));
    WARD_CHECK(!acct_snapshot(d, &id, &v));
    WARD_CHECK(!acct_protected_update(d, v, (ac_span[]){S("a")}, 1, &f, ready, history, &receipt));
    acct_view_drop(&v);
    ac_owner owner = d->current->ids.rows[1].owner;
    WARD_CHECK(!reload(&f, &d) && !acct_audit_lookup(d, id, &audit));
    WARD_CHECK(audit.kind == ACCT_AUDIT_ADMIN_NO_OLD && audit.old_skipped == 1);
    acct_plan *plan = NULL;
    WARD_CHECK(!prepare(d, 2, rename_pair, 3, &id, &plan) && !acct_apply(d, &plan, &receipt));
    WARD_CHECK(receipt.epoch == 3 && receipt.outcome == AC_TX_NEW);
    WARD_CHECK(!reload(&f, &d) && !verify(d, 1));
    WARD_CHECK(d->tx.epoch == 3 && d->current->ids.version.epoch == 6 &&
               !ac_id_bound(&d->current->ids, owner) && d->current->ids.rows[1].credential == 2);
    ac_history_row *h = &d->current->history[1];
    WARD_CHECK(same((ac_span){h->data, h->length}, S("b:23:1:.............\n")));
    const ac_change replace[] = {{.kind = AC_USER_DROP, .name = S("b")},
                                 {.kind = AC_USER_CREATE, .name = S("b"), .id = 23, .primary = 30}};
    WARD_CHECK(!prepare(d, 3, replace, 2, &id, &plan) && !acct_apply(d, &plan, &receipt));
    WARD_CHECK(!reload(&f, &d) && d->tx.epoch == 4 && d->current->ids.version.issued == 3);
    WARD_CHECK(ac_id_bound(&d->current->ids, owner) == AC_ID_CONFLICT);
    h = &d->current->history[1];
    WARD_CHECK(h->owner.account != owner.account &&
               same((ac_span){h->data, h->length}, S("b:23:0:\n")));
    WARD_CHECK(!acct_archive_close(&d) && !cleanup(&f));
    return 0;
}

static int reservations(void)
{
    fixture f;
    WARD_CHECK(!fresh(&f, 1));
    acct_domain *d = NULL;
    WARD_CHECK(!reload(&f, &d));
    acct_id id;
    acct_plan *plan = NULL;
    WARD_CHECK(!prepare(d, 1, rename_pair, 3, &id, &plan));
    acct_plan_drop(&plan);
    WARD_CHECK(!reload(&f, &d));
    acct_view *v = NULL;
    ac_tx_result result;
    WARD_CHECK(acct_snapshot(d, &id, &v) == ACCT_CONFLICT && !v);
    WARD_CHECK(!acct_cancel_op(d, id, &result) && result.outcome == AC_TX_OLD);
    int unchanged = 1;
    WARD_CHECK(!reload(&f, &d) && !acct_lookup_edit(d, id, &result, &unchanged) && !unchanged);
    WARD_CHECK(!acct_issue_op(d, 2, ACCT_GROUPS, 500, &id) && !acct_snapshot(d, &id, &v));
    WARD_CHECK(!acct_group_unchanged(v, 1, S("users"), 10, &result));
    acct_view_drop(&v);
    WARD_CHECK(!reload(&f, &d) && !acct_lookup_edit(d, id, &result, &unchanged) && unchanged);
    WARD_CHECK(result.outcome == AC_TX_OLD && result.epoch == 1);
    f.actor.now += 21;
    WARD_CHECK(!reload(&f, &d) && acct_lookup(d, id, &result) == ACCT_UNKNOWN);
    WARD_CHECK(!acct_issue_op(d, 3, ACCT_ACCOUNTS, f.actor.now + 1, &id) && id.number.number == 3);
    WARD_CHECK(!reload(&f, &d) && !acct_lookup(d, id, &result) && result.outcome == AC_TX_OLD);
    WARD_CHECK(!acct_archive_close(&d) && !cleanup(&f));
    return 0;
}

static ac_tx_rc (*persist)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_step stop;
static ac_tx_rc interrupt_after(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = persist(d, step, next);
    if (!rc && step == stop)
        _exit(67);
    return rc;
}

static int interrupted(ac_tx_step step, int missing_copy)
{
    fixture f;
    WARD_CHECK(!fresh(&f, 1));
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        acct_domain *d = NULL;
        if (acct_archive_open(&f.cfg, f.root, NULL, &d))
            _exit(2);
        persist = d->save;
        stop = step;
        d->save = interrupt_after;
        acct_plan *plan = NULL;
        acct_id id;
        ac_tx_result result;
        if (prepare(d, 1, rename_pair, 3, &id, &plan) || acct_apply(d, &plan, &result))
            _exit(3);
        _exit(4);
    }
    int status;
    WARD_CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 67);
    acct_domain *d = NULL;
    int committed = step >= AC_TX_PUBLISH && step <= AC_TX_CLEAN_DIR;
    if (missing_copy) {
        WARD_CHECK(!unlinkat(f.dir, ".archive-0.copy", 0));
        if (committed) {
            WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &d) == ACCT_RECOVERY && !d);
            WARD_CHECK(!cleanup(&f));
            return 0;
        }
    }
    int reserved = step == AC_TX_RESERVE || step == AC_TX_RESYNC;
    acct_id id = {f.cfg.key, {f.cfg.key.id, 1}, 1, ACCT_MIXED};
    for (int pass = 0; pass < 2; pass++) {
        WARD_CHECK(!reload(&f, &d) && !verify(d, committed));
        WARD_CHECK(d->tx.log.area == AC_TX_IDLE && d->tx.epoch == (committed ? 2u : 1u));
        ac_tx_result result;
        WARD_CHECK(!acct_lookup(d, id, &result));
        WARD_CHECK(result.outcome ==
                   (committed ? AC_TX_NEW : (reserved ? AC_TX_RESERVED : AC_TX_OLD)));
        acct_audit_record audit;
        WARD_CHECK(acct_audit_lookup(d, id, &audit) == (committed ? ACCT_OK : ACCT_NOT_FOUND));
        if (committed)
            WARD_CHECK(result.pending == 3 && audit.changes == 3 && audit.epoch == 2);
    }
    WARD_CHECK(!acct_archive_close(&d) && !cleanup(&f));
    return 0;
}

static int flip(int dir, const char *name, off_t offset)
{
    int fd = openat(dir, name, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    unsigned char b;
    WARD_CHECK(fd >= 0 && pread(fd, &b, 1, offset) == 1);
    b ^= 1u;
    WARD_CHECK(pwrite(fd, &b, 1, offset) == 1 && !fsync(fd) && !close(fd));
    return 0;
}

static int errors(void)
{
    fixture f;
    WARD_CHECK(!fresh(&f, 1));
    acct_domain *d = NULL;
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, seed, &d) == ACCT_RECOVERY && !d);
    ++f.cfg.key.id;
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &d) == ACCT_RECOVERY && !d);
    --f.cfg.key.id;
    f.actor.role = ACCT_INSPECT;
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &d) == ACCT_DENIED && !d);
    f.actor.role = ACCT_ADMIN;
    --f.actor.now;
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &d) == ACCT_RECOVERY && !d);
    ++f.actor.now;
    WARD_CHECK(!flip(f.dir, AC_ARCHIVE_NAME, 8));
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &d) == ACCT_RECOVERY && !d);
    WARD_CHECK(!flip(f.dir, AC_ARCHIVE_NAME, 8));
    /* Even a consistent mirror of an older frame from a different domain
     * cannot participate in the two-page checkpoint. */
    WARD_CHECK(!flip(f.dir, AC_ARCHIVE_NAME, 48) &&
               !flip(f.dir, AC_ARCHIVE_NAME, AC_ARCHIVE_PAGE + 48));
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &d) == ACCT_RECOVERY && !d);
    WARD_CHECK(!flip(f.dir, AC_ARCHIVE_NAME, 48) &&
               !flip(f.dir, AC_ARCHIVE_NAME, AC_ARCHIVE_PAGE + 48));
    WARD_CHECK(!flip(f.dir, ".archive-1", 72));
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &d) == ACCT_RECOVERY && !d);
    WARD_CHECK(!flip(f.dir, ".archive-1", 72));
    WARD_CHECK(!reload(&f, &d));
    acct_domain *other = NULL;
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &other) == ACCT_BUSY && !other);
    WARD_CHECK(!unlinkat(f.dir, ".archive-1.copy", 0));
    acct_view *v = NULL;
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_RECOVERY && !v);
    WARD_CHECK(!acct_archive_close(&d));
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, NULL, &d) == ACCT_RECOVERY && !d);
    WARD_CHECK(!unlinkat(f.dir, AC_ARCHIVE_NAME, 0) &&
               !renameat(f.dir, ".archive-1", f.dir, ".archive-1.copy"));
    WARD_CHECK(acct_archive_open(&f.cfg, f.root, seed, &d) == ACCT_RECOVERY && !d);
    struct stat st;
    WARD_CHECK(fstatat(f.dir, ".archive-1", &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT);
    WARD_CHECK(!cleanup(&f));
    return 0;
}

static int incomplete(void)
{
    fixture f;
    WARD_CHECK(!fresh(&f, 1));
    acct_domain *d = NULL;
    WARD_CHECK(!reload(&f, &d));
    acct_id id;
    acct_plan *plan = NULL;
    WARD_CHECK(!prepare(d, 1, rename_pair, 3, &id, &plan));
    WARD_CHECK(!mkdirat(f.dir, ".archive-0.copy", 0700));
    ac_tx_result result;
    WARD_CHECK(acct_apply(d, &plan, &result) == ACCT_RECOVERY && !plan);
    WARD_CHECK(!unlinkat(f.dir, ".archive-0.copy", AT_REMOVEDIR));
    WARD_CHECK(acct_lookup(d, id, &result) == ACCT_RECOVERY);
    WARD_CHECK(!reload(&f, &d) && !verify(d, 0));
    WARD_CHECK(!acct_lookup(d, id, &result) && result.outcome == AC_TX_RESERVED);
    WARD_CHECK(!acct_cancel_op(d, id, &result) && result.outcome == AC_TX_OLD);
    WARD_CHECK(!prepare(d, 2, rename_pair, 3, &id, &plan) && !acct_apply(d, &plan, &result));
    WARD_CHECK(!reload(&f, &d) && !verify(d, 1));
    acct_close(&d);
    WARD_CHECK(!d && !cleanup(&f));
    return 0;
}

static int image_codec(acct_domain *d)
{
    static unsigned char primary[AC_ARCHIVE_LIMIT], copy[AC_ARCHIVE_LIMIT];
    static ac_image restored;
    static ac_id_map expected;
    size_t n = 0;
    WARD_CHECK(ac_archive_encode(d->current, &d->cfg, 1, 0, NULL, primary, &n));
    WARD_CHECK(n > 128 && n < AC_ARCHIVE_LIMIT);
    memcpy(copy, primary, n);
    for (size_t size = 0; size < n; size++)
        WARD_CHECK(
            !ac_archive_decode(&restored, &expected, &d->cfg, 1, 0, NULL, primary, copy, size));
    WARD_CHECK(!ac_archive_decode(&restored, &expected, &d->cfg, 1, 0, NULL, primary, copy, n + 1));
    WARD_CHECK(!ac_archive_decode(&restored, &expected, &d->cfg, 1, 0, NULL, primary, copy,
                                  AC_ARCHIVE_LIMIT + 1));
    copy[n - 1] ^= 1u;
    WARD_CHECK(!ac_archive_decode(&restored, &expected, &d->cfg, 1, 0, NULL, primary, copy, n));
    copy[n - 1] ^= 1u;
    /* Header, first subject width, flags, UID and bound on number of rows.
     * Both replicas match, so framing/semantic checks must catch these. */
    const size_t words[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 19, 20, 21, 22};
    for (size_t j = 0; j < sizeof(words) / sizeof(words[0]); j++) {
        size_t pos = 8 * words[j] + 7;
        primary[pos] ^= 0x80u;
        copy[pos] ^= 0x80u;
        WARD_CHECK(!ac_archive_decode(&restored, &expected, &d->cfg, 1, 0, NULL, primary, copy, n));
        primary[pos] ^= 0x80u;
        copy[pos] ^= 0x80u;
    }
    WARD_CHECK(ac_archive_decode(&restored, &expected, &d->cfg, 1, 0, NULL, primary, copy, n));
    acct_config cfg = d->cfg;
    for (int i = 0; i < 5; i++) {
        cfg = d->cfg;
        if (i == 0)
            ++cfg.key.root;
        if (i == 1)
            ++cfg.key.ns;
        if (i == 2)
            ++cfg.key.id;
        if (i == 3)
            cfg.split = !cfg.split;
        if (i == 4)
            cfg.gshadow = !cfg.gshadow;
        WARD_CHECK(!ac_archive_encode(&restored, &cfg, 1, 0, NULL, primary, &n));
    }
    restored.tables[AC_GROUP].length = AC_TABLE_BYTES + 1;
    WARD_CHECK(!ac_archive_encode(&restored, &d->cfg, 1, 0, NULL, primary, &n));
    restored.tables[AC_GROUP].length = 0;
    restored.history[0].length = AC_HISTORY_BYTES + 1;
    WARD_CHECK(!ac_archive_encode(&restored, &d->cfg, 1, 0, NULL, primary, &n));
    ac_image_clear(&restored);
    return 0;
}

static int frame_codec(void)
{
    fixture f;
    WARD_CHECK(!fresh(&f, 1));
    acct_domain *d = NULL;
    WARD_CHECK(!reload(&f, &d) && !image_codec(d));
    acct_id id;
    acct_plan *plan = NULL;
    WARD_CHECK(!prepare(d, 1, rename_pair, 3, &id, &plan));
    ac_tx_result result;
    WARD_CHECK(!acct_apply(d, &plan, &result));
    unsigned char pair[2 * AC_ARCHIVE_FRAME];
    uint64_t op, seq;
    acct_domain restored = {.cfg = d->cfg};
    WARD_CHECK(ac_archive_pack(d, &d->tx, 1, 0, pair));
    WARD_CHECK(ac_archive_pack(d, &d->tx, 1, 1, pair + AC_ARCHIVE_FRAME));
    WARD_CHECK(ac_archive_unpack(&restored, &op, &seq, pair) && op == 1 && seq == 1);
    /* Pair adjacency, page parity, inversion and reserved tail. */
    for (unsigned i = 0; i < 4; i++) {
        unsigned char *page = i == 0 ? pair : pair + AC_ARCHIVE_FRAME;
        unsigned char x = i == 2 ? 2u : 1u;
        size_t pos = i == 3 ? AC_ARCHIVE_PAGE - 1 : 8;
        page[pos] ^= x;
        page[AC_ARCHIVE_PAGE + pos] ^= x;
        WARD_CHECK(!ac_archive_unpack(&restored, &op, &seq, pair));
        page[pos] ^= x;
        page[AC_ARCHIVE_PAGE + pos] ^= x;
    }
    pair[AC_ARCHIVE_FRAME] ^= 1u;
    WARD_CHECK(!ac_archive_unpack(&restored, &op, &seq, pair));
    WARD_CHECK(!ac_archive_pack(d, &d->tx, 0, 3, pair));
    WARD_CHECK(!ac_archive_pack(d, &d->tx, 2, 3, pair));

    /* The codec has no authority to normalize inconsistent state into a
     * valid record. Drive its range checks with copied fixture fields. */
    ac_tx_state state;
    operation saved = d->ops[0];
#define INVALID_RECORD(modification)                                                               \
    do {                                                                                           \
        state = d->tx;                                                                             \
        d->ops[0] = saved;                                                                         \
        modification;                                                                              \
        WARD_CHECK(!ac_archive_pack(d, &state, 1, 3, pair));                                       \
    } while (0)
    INVALID_RECORD(state.epoch = 0);
    INVALID_RECORD(state.images[AC_TX_META].version = 1);
    INVALID_RECORD(state.images[AC_TX_AUDIT].version = 1);
    INVALID_RECORD(state.images[AC_TX_OUTBOX].version = 1);
    INVALID_RECORD(state.images[AC_TX_PASSWD].version = 0);
    INVALID_RECORD(state.images[AC_TX_GROUP].version = 3);
    INVALID_RECORD(state.slots[0].result.outcome = (ac_tx_outcome)99);
    INVALID_RECORD(state.slots[0].owner.scope = ACCT_SCOPE_NONE);
    INVALID_RECORD(state.slots[0].owner.scope = ACCT_SCOPE_END);
    INVALID_RECORD(state.slots[0].owner.actor++);
    INVALID_RECORD(state.slots[0].recipients++);
    INVALID_RECORD(state.slots[0].result.outcome = AC_TX_RESERVED; state.slots[0].until = 1001);
    INVALID_RECORD(d->ops[0].issuer.grant = 0);
    INVALID_RECORD(d->ops[0].issuer.service = 0);
    INVALID_RECORD(d->ops[0].issuer.session = 0);
    INVALID_RECORD(d->ops[0].issuer.now = 900);
    INVALID_RECORD(d->ops[0].issuer.expires = 1);
    INVALID_RECORD(d->ops[0].issuer.real_uid = 1);
    INVALID_RECORD(d->ops[0].issuer.effective_uid = 1);
    INVALID_RECORD(d->ops[0].issuer.real_gid = UINT32_MAX);
    INVALID_RECORD(d->ops[0].issuer.effective_gid = UINT32_MAX);
    INVALID_RECORD(d->ops[0].issuer.role = ACCT_DELIVER);
    INVALID_RECORD(d->ops[0].issuer.role = (acct_role)99);
    INVALID_RECORD(d->ops[0].prepared = 0);
    INVALID_RECORD(d->ops[0].prepared = 2);
    INVALID_RECORD(d->ops[0].unchanged = 1);
    INVALID_RECORD(d->ops[0].unchanged = 2);
    INVALID_RECORD(d->ops[0].unchanged = 1; d->ops[0].prepared = 0);
    INVALID_RECORD(d->ops[0].unchanged = 1; d->ops[0].prepared = 0;
                   state.slots[0].result.outcome = AC_TX_OLD);
    INVALID_RECORD(d->ops[0].event.changes = 0);
    INVALID_RECORD(d->ops[0].event.changes = ACCT_BATCH_MAX + 1);
    INVALID_RECORD(d->ops[0].event.changed_tables = UINT_MAX);
    INVALID_RECORD(d->ops[0].audit.old_skipped = 4);
    INVALID_RECORD(state.log.area = (ac_tx_area)99);
    INVALID_RECORD(state.log.area = AC_TX_ACTIVE; state.log.marker = (ac_tx_marker)99);
    INVALID_RECORD(state.log.area = AC_TX_ACTIVE; state.log.ready = 2);
    INVALID_RECORD(state.log.area = AC_TX_ACTIVE; state.log.plan.count = AC_TX_LIMIT_ITEMS + 1);
    INVALID_RECORD(state.log.area = AC_TX_ACTIVE);
    INVALID_RECORD(state.log.area = AC_TX_ACTIVE; state.log.plan.epoch = UINT64_MAX);
    INVALID_RECORD(state.log.area = AC_TX_ACTIVE; state.log.plan.epoch = 1);
    const ac_tx_log log = {.area = AC_TX_ACTIVE, .id = {7, 2}, .plan = {.count = 1, .epoch = 1}};
    INVALID_RECORD(state.log = log);
    INVALID_RECORD(state.log = log; state.log.plan.items[0].target = AC_TX_END);
    INVALID_RECORD(state.log = log; state.log.plan.items[0].before = 2);
    INVALID_RECORD(state.log = log; state.log.plan.items[0].before = 1);
#undef INVALID_RECORD
    d->ops[0] = saved;
    WARD_CHECK(!acct_archive_close(&d) && !cleanup(&f));
    return 0;
}

int main(void)
{
    if (!geteuid())
        return 77;
    WARD_CHECK(acct_archive_close(NULL) == ACCT_INVALID);
    WARD_CHECK(!frame_codec());
    WARD_CHECK(!roundtrip(1) && !roundtrip(0));
    WARD_CHECK(!reservations());
    WARD_CHECK(!errors());
    WARD_CHECK(!incomplete());
    for (int i = AC_TX_RESERVE; i <= AC_TX_RESYNC; i++)
        if (i != AC_TX_ACK)
            WARD_CHECK(!interrupted((ac_tx_step)i, 0));
    WARD_CHECK(!interrupted(AC_TX_BUSY_PAGE, 1));
    WARD_CHECK(!interrupted(AC_TX_PUBLISH, 1));
    return 0;
}
