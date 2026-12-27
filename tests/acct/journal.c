#include "journal.h"
#include "ward_test.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef ACCT_JOURNAL_FAULTS
#include "journal_fault.h"

typedef enum {
    IO_CLEAR,
    IO_READ_INTR,
    IO_READ_SHORT,
    IO_READ_EOF,
    IO_READ_ERROR,
    IO_WRITE_INTR,
    IO_WRITE_SHORT,
    IO_WRITE_ZERO,
    IO_WRITE_SPACE,
    IO_WRITE_READONLY,
    IO_WRITE_TORN,
    IO_SYNC_FILE,
    IO_SYNC_DIR,
    IO_FOREIGN_DEVICE
} fault;
static fault inject;
static fault at_write;

static int observed(int rc, struct stat *out)
{
    if (!rc && inject == IO_FOREIGN_DEVICE && S_ISREG(out->st_mode))
        out->st_dev = out->st_dev ? 0 : 1;
    return rc;
}

int journal_fstat(int fd, struct stat *out)
{
    return observed(fstat(fd, out), out);
}

int journal_statat(int fd, const char *path, struct stat *out, int flags)
{
    return observed(fstatat(fd, path, out, flags), out);
}

ssize_t journal_pread(int fd, void *buf, size_t size, off_t offset)
{
    switch (inject) {
    case IO_READ_INTR:
        inject = IO_READ_SHORT;
        errno = EINTR;
        return -1;
    case IO_READ_SHORT:
        inject = IO_CLEAR;
        return pread(fd, buf, size < 17 ? size : 17, offset);
    case IO_READ_EOF:
        inject = IO_CLEAR;
        return 0;
    case IO_READ_ERROR:
        inject = IO_CLEAR;
        errno = EIO;
        return -1;
    default:
        return pread(fd, buf, size, offset);
    }
}

ssize_t journal_pwrite(int fd, const void *buf, size_t size, off_t offset)
{
    /* AC_TX_SYNC has its own barriers before writing the checkpoint.
     * Arm the checkpoint fault only after reaching its first write. */
    if (at_write != IO_CLEAR) {
        inject = at_write;
        at_write = IO_CLEAR;
    }
    switch (inject) {
    case IO_WRITE_INTR:
        inject = IO_WRITE_SHORT;
        errno = EINTR;
        return -1;
    case IO_WRITE_SHORT:
    case IO_WRITE_TORN:
        inject = inject == IO_WRITE_TORN ? IO_WRITE_SPACE : IO_CLEAR;
        return pwrite(fd, buf, size < 17 ? size : 17, offset);
    case IO_WRITE_ZERO:
        inject = IO_CLEAR;
        return 0;
    case IO_WRITE_SPACE:
    case IO_WRITE_READONLY:
        errno = inject == IO_WRITE_SPACE ? ENOSPC : EROFS;
        inject = IO_CLEAR;
        return -1;
    default:
        return pwrite(fd, buf, size, offset);
    }
}

int journal_fsync(int fd)
{
    if (inject == IO_SYNC_FILE || inject == IO_SYNC_DIR) {
        struct stat st;
        if (fstat(fd, &st))
            return -1;
        if (inject == (S_ISDIR(st.st_mode) ? IO_SYNC_DIR : IO_SYNC_FILE)) {
            inject = IO_CLEAR;
            errno = EIO;
            return -1;
        }
    }
    return fsync(fd);
}
#endif

static const ac_tx_request first = {{1, 1, 1}, 1, 91, 1};
static const ac_tx_request second = {{1, 1, 1}, 2, 91, 1};
static const ac_tx_id id = {1, 2};
static const char child[] = "offline-fixture";

typedef struct {
    char name[48];
    int root, dir;
} fixture;

static int fresh(fixture *f)
{
    *f = (fixture){.name = "acct-journal-XXXXXX"};
    WARD_CHECK(mkdtemp(f->name));
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    f->root = open(f->name, flags);
    WARD_CHECK(f->root >= 0 && !mkdirat(f->root, child, 0700));
    f->dir = openat(f->root, child, flags);
    WARD_CHECK(f->dir >= 0);
    return 0;
}

static int start(fixture *f)
{
    WARD_CHECK(!fresh(f));
    ac_journal j;
    WARD_CHECK(ac_journal_open(&j, f->root, 3, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(ac_journal_open(&j, f->root, 3, 1) == AC_TX_OK);
    ac_storage_value out;
    WARD_CHECK(ac_journal_read(&j, &out) == AC_TX_UNKNOWN && !out.generation);
    ac_tx_result r;
    WARD_CHECK(ac_tx_reserve(&j.store, first, 40, &r) == AC_TX_OK && r.id.number == 1);
    ac_tx_plan p;
    WARD_CHECK(ac_journal_plan(&j, first, r.id, 11, &p) == AC_TX_OK);
    WARD_CHECK(ac_tx_apply(&j.store, first, p.id, &p, &r) == AC_TX_OK);
    WARD_CHECK(r.outcome == AC_TX_NEW && r.epoch == 2 && r.pending == 1);
    WARD_CHECK(ac_journal_read(&j, &out) == AC_TX_OK && out.token == 11);
    WARD_CHECK(ac_tx_ack(&j.store, 1, p.id) == AC_TX_OK);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(ac_journal_open(&j, f->root, 4, 1) == AC_TX_MAINTENANCE);
    return 0;
}

static int cleanup(fixture *f)
{
    const char *fixed[] = {".domain",           ".mode",           ".alpha",
                           "alpha.dat",         "alpha.copy",      ".alpha.stage",
                           ".alpha.copy.stage", ".fixture-journal"};
    for (size_t i = 0; i < sizeof(fixed) / sizeof(*fixed); ++i)
        WARD_CHECK(!unlinkat(f->dir, fixed[i], 0) || errno == ENOENT);
    WARD_CHECK(!close(f->dir) && !unlinkat(f->root, child, AT_REMOVEDIR) && !close(f->root));
    WARD_CHECK(!rmdir(f->name));
    return 0;
}

typedef struct {
    ac_journal *j;
    ac_tx_step at;
    size_t index;
    int physical;
} boundary;

static ac_tx_rc observe(void *ctx, ac_tx_state *s)
{
    boundary *b = ctx;
    return b->j->store.read(b->j, s);
}

static ac_tx_rc interrupt_after(void *ctx, ac_tx_step step, size_t index, const ac_tx_state *next)
{
    boundary *b = ctx;
    int stop = b->at == step && (step != AC_TX_REPLACE || b->index == index);
    if (stop && b->physical) {
        /* Lose the writer between a real replacement and its checkpoint. */
        ac_storage_change c = {AC_STORAGE_A, {1, 2, 11}, {2, 3, 22}};
        if (ac_storage_install(&b->j->guard, &c, index ? AC_STORAGE_COPY : AC_STORAGE_PRIMARY))
            _exit(5);
        _exit(57);
    }
    ac_tx_rc rc = b->j->store.persist(b->j, step, index, next);
    if (rc == AC_TX_OK && stop)
        _exit(57);
    return rc;
}

static int stop_writer(const fixture *f, ac_tx_step at, size_t index, int physical, int recovery)
{
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        ac_journal j;
        if (ac_journal_open(&j, f->root, recovery ? 22 : 5, 0))
            _exit(1);
        boundary b = {&j, at, index, physical};
        ac_tx_store store = j.store;
        store.read = observe;
        store.persist = interrupt_after;
        store.context = &b;
        if (at == AC_TX_ACK) {
            (void)ac_tx_ack(&store, 1, id);
        } else if (recovery) {
            (void)ac_tx_recover(&store);
        } else {
            ac_tx_plan plan;
            ac_tx_result r;
            if (ac_tx_reserve(&store, second, 20, &r) || r.id.number != 2 ||
                ac_journal_plan(&j, second, r.id, 22, &plan))
                _exit(2);
            (void)ac_tx_apply(&store, second, r.id, &plan, &r);
        }
        _exit(3);
    }
    int status;
    WARD_CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 57);
    return 0;
}

static int confirm_delivery(const fixture *f, int committed, int pending)
{
    ac_journal j;
    WARD_CHECK(ac_journal_open(&j, f->root, 23, 0) == AC_TX_OK);
    ac_tx_result r;
    ac_storage_value data;
    WARD_CHECK(ac_tx_recover(&j.store) == AC_TX_OK);
    WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_OK);
    WARD_CHECK(data.operation == (committed ? 2u : 1u) && data.token == (committed ? 22u : 11u));
    WARD_CHECK(data.generation == (committed ? 3u : 2u));
    WARD_CHECK(ac_tx_lookup(&j.store, second, id, &r) == AC_TX_OK);
    WARD_CHECK(r.epoch == data.generation && r.outcome == (committed ? AC_TX_NEW : AC_TX_OLD) &&
               r.pending == (uint64_t)pending);
    ac_tx_id event;
    if (pending) {
        WARD_CHECK(ac_tx_next(&j.store, 1, &event) == AC_TX_OK && event.number == 2);
    }
    if (committed)
        WARD_CHECK(ac_tx_ack(&j.store, 1, id) == AC_TX_OK);
    WARD_CHECK(ac_tx_next(&j.store, 1, &event) == AC_TX_UNKNOWN);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(ac_journal_open(&j, f->root, 24, 0) == AC_TX_OK);
    WARD_CHECK(ac_tx_cancel(&j.store, second, id, &r) == AC_TX_OK &&
               r.outcome == (committed ? AC_TX_NEW : AC_TX_OLD) && !r.pending);
    WARD_CHECK(ac_tx_next(&j.store, 1, &event) == AC_TX_UNKNOWN);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    return 0;
}

static int confirm(const fixture *f, int committed)
{
    return confirm_delivery(f, committed, committed);
}

/* Interrupt before a checkpoint or change a fixture name between the
 * coordinator's successful read and its next persistence step. */
typedef enum { PAUSE, REBIND_DIR, REBIND_LOCK } disturbance;
typedef struct {
    ac_journal *journal;
    ac_tx_step at;
    disturbance action;
    int fired, unchanged;
#ifdef ACCT_JOURNAL_FAULTS
    fault failure;
    size_t index;
#endif
} checkpoint;

static ac_tx_rc window_read(void *ctx, ac_tx_state *state)
{
    checkpoint *w = ctx;
    return w->journal->store.read(w->journal, state);
}

static ac_tx_rc window_write(void *ctx, ac_tx_step step, size_t index, const ac_tx_state *next)
{
    checkpoint *w = ctx;
    ac_journal *j = w->journal;
    if (step != w->at)
        return j->store.persist(j, step, index, next);
#ifdef ACCT_JOURNAL_FAULTS
    if (w->failure != IO_CLEAR) {
        if ((step != AC_TX_STAGE && step != AC_TX_REPLACE) || index == w->index) {
            ++w->fired;
            at_write = w->failure;
        }
        return j->store.persist(j, step, index, next);
    }
#endif
    ++w->fired;
    if (w->action == PAUSE)
        return AC_TX_RESTRICT;
    int dir = w->action == REBIND_DIR;
    int parent = dir ? j->guard.parent : j->guard.dir.fd;
    const char *name = dir ? child : ".alpha";
    if (renameat(parent, name, parent, "saved"))
        return AC_TX_INVALID;
    if (dir) {
        if (mkdirat(parent, name, 0700))
            return AC_TX_INVALID;
    } else {
        int fd = openat(parent, name, O_CREAT | O_EXCL | O_CLOEXEC | O_WRONLY, 0600);
        if (fd < 0 || close(fd))
            return AC_TX_INVALID;
    }
    uint64_t seq = j->sequence;
#ifdef ACCT_JOURNAL_FAULTS
    if (step == AC_TX_SYNC)
        inject = IO_SYNC_FILE;
#endif
    ac_tx_rc rc = j->store.persist(j, step, index, next);
    w->unchanged = seq == j->sequence;
#ifdef ACCT_JOURNAL_FAULTS
    if (step == AC_TX_SYNC) {
        /* Refuse even the first sync before touching the journal. */
        w->unchanged = w->unchanged && inject == IO_SYNC_FILE;
        inject = IO_CLEAR;
    }
#endif
    if (unlinkat(parent, name, dir ? AT_REMOVEDIR : 0) || renameat(parent, "saved", parent, name))
        return AC_TX_INVALID;
    return rc;
}

static ac_tx_store window_store(checkpoint *w)
{
    ac_tx_store store = w->journal->store;
    store.context = w;
    store.read = window_read;
    store.persist = window_write;
    return store;
}

static int rebound(void)
{
    const ac_tx_step stops[] = {AC_TX_PUBLISH, AC_TX_SYNC, AC_TX_ACK};
    for (size_t i = 0; i < sizeof(stops) / sizeof(*stops); ++i) {
        for (int dir = 0; dir <= 1; ++dir) {
            fixture f;
            WARD_CHECK(!start(&f));
            ac_journal j;
            ac_tx_plan plan;
            ac_tx_result r;
            WARD_CHECK(!ac_journal_open(&j, f.root, 5, 0));
            WARD_CHECK(!ac_tx_reserve(&j.store, second, 20, &r));
            WARD_CHECK(!ac_journal_plan(&j, second, r.id, 22, &plan));
            checkpoint w = {
                .journal = &j, .at = stops[i], .action = dir ? REBIND_DIR : REBIND_LOCK};
            ac_tx_store store = window_store(&w);
            if (stops[i] == AC_TX_ACK) {
                WARD_CHECK(!ac_tx_apply(&j.store, second, id, &plan, &r));
                WARD_CHECK(ac_tx_ack(&store, 1, id) == AC_TX_MAINTENANCE);
            } else {
                WARD_CHECK(ac_tx_apply(&store, second, id, &plan, &r) == AC_TX_MAINTENANCE);
            }
            WARD_CHECK(w.fired == 1 && w.unchanged && j.blocked);
            WARD_CHECK(ac_tx_recover(&j.store) == AC_TX_RESTRICT);
            WARD_CHECK(!ac_journal_close(&j));
            /* Before PUBLISH the old decision wins. SYNC has a published
             * marker already. Refused ACK must leave the notification due. */
            WARD_CHECK(!confirm(&f, stops[i] != AC_TX_PUBLISH) && !cleanup(&f));
        }
    }
    return 0;
}

static int two_reservations(int commit)
{
    const ac_tx_step stops[] = {AC_TX_STABLE_PAGE, AC_TX_CLEAN_STAGE, AC_TX_CLEAN_PREPARE,
                                AC_TX_CLEAN_MARKER, AC_TX_CLEAN_DIR};
    for (size_t i = 0; i < sizeof(stops) / sizeof(*stops); ++i) {
        if (!commit && stops[i] == AC_TX_CLEAN_MARKER)
            continue; /* An OLD transaction has no commit marker to remove. */
        for (int existing = 0; existing <= 1; ++existing) {
            fixture f;
            WARD_CHECK(!(existing ? start(&f) : fresh(&f)));
            ac_journal j;
            ac_tx_request a = existing ? second : first, b = a;
            ++b.request;
            ac_tx_result one, two, done;
            ac_tx_plan p;
            uint64_t before = (existing ? 2u : 1u) + (uint64_t)commit;
            uint64_t prior = before == 1 ? 0 : before;
            WARD_CHECK(!ac_journal_open(&j, f.root, 5, !existing));
            WARD_CHECK(!ac_tx_reserve(&j.store, a, 40, &one));
            WARD_CHECK(!ac_tx_reserve(&j.store, b, 40, &two));
            WARD_CHECK(!ac_journal_plan(&j, a, one.id, 22, &p));
            WARD_CHECK(p.items[0].before == (existing ? 2u : 0u));
            checkpoint w = {
                .journal = &j, .at = commit ? stops[i] : AC_TX_PUBLISH, .action = PAUSE};
            ac_tx_store store = window_store(&w);
            WARD_CHECK(ac_tx_apply(&store, a, one.id, &p, &done) == AC_TX_RESTRICT && w.fired == 1);
            if (!commit) {
                w.at = stops[i];
                w.fired = 0;
                WARD_CHECK(ac_tx_recover(&store) == AC_TX_RESTRICT && w.fired == 1);
            }
            WARD_CHECK(!ac_journal_close(&j) && !ac_journal_open(&j, f.root, 6, 0));
            if (stops[i] == AC_TX_STABLE_PAGE) {
                WARD_CHECK(ac_journal_plan(&j, b, two.id, 33, &p) == AC_TX_RESTRICT && !p.count);
                WARD_CHECK(!ac_tx_recover(&j.store));
            } else {
                WARD_CHECK(j.base.generation == (existing ? 2u : 0u));
            }
            ac_storage_value data;
            WARD_CHECK(!ac_tx_lookup(&j.store, a, one.id, &done) && done.epoch == before &&
                       done.outcome == (commit ? AC_TX_NEW : AC_TX_OLD) &&
                       done.pending == (uint64_t)commit);
            WARD_CHECK(ac_journal_read(&j, &data) == (prior ? AC_TX_OK : AC_TX_UNKNOWN) &&
                       data.generation == prior &&
                       data.token == (commit     ? 22u
                                      : existing ? 11u
                                                 : 0u));
            WARD_CHECK(!ac_journal_plan(&j, b, two.id, 33, &p));
            WARD_CHECK(p.epoch == before && p.items[0].before == prior &&
                       p.items[2].before == prior);
            /* Apply finishes earlier housekeeping before checking the plan. */
            WARD_CHECK(!ac_tx_apply(&j.store, b, two.id, &p, &done) && done.outcome == AC_TX_NEW);
            WARD_CHECK(done.epoch == before + 1 && !ac_journal_close(&j));
            WARD_CHECK(!ac_journal_open(&j, f.root, 7, 0) && !ac_tx_recover(&j.store));
            WARD_CHECK(!ac_journal_read(&j, &data) && data.generation == before + 1 &&
                       data.token == 33);
            ac_tx_id event;
            WARD_CHECK(!ac_tx_next(&j.store, 1, &event) &&
                       event.number == (commit ? one.id.number : two.id.number));
            WARD_CHECK(!ac_journal_close(&j) && !cleanup(&f));
        }
    }
    return 0;
}

static int publish_number(ac_journal *j, uint64_t number)
{
    ac_tx_request who = first;
    who.request = number;
    ac_tx_result r;
    ac_tx_plan p;
    WARD_CHECK(!ac_tx_reserve(&j->store, who, j->store.now + 10, &r) && r.id.number == number);
    WARD_CHECK(!ac_journal_plan(j, who, r.id, 100 + number, &p) && p.epoch == number);
    WARD_CHECK(!ac_tx_apply(&j->store, who, p.id, &p, &r));
    WARD_CHECK(r.outcome == AC_TX_NEW && r.epoch == number + 1 && r.pending == 1);
    return 0;
}

static int pending_slots(void)
{
    fixture f;
    ac_journal j;
    WARD_CHECK(!fresh(&f) && !ac_journal_open(&j, f.root, 3, 1));
    for (uint64_t n = 1; n <= AC_TX_SLOTS; ++n)
        WARD_CHECK(!publish_number(&j, n));
    uint64_t expires = j.store.now + j.store.retention;
    WARD_CHECK(!ac_journal_close(&j) && !ac_journal_open(&j, f.root, expires, 0));
    /* Expiry denies receipt lookup but preserves the outbox and its slots. */
    const ac_tx_id oldest = {1, 1};
    ac_tx_id event;
    ac_tx_result r;
    ac_tx_request next = first;
    next.request = AC_TX_SLOTS + 1;
    uint64_t seq = j.sequence;
    WARD_CHECK(ac_tx_lookup(&j.store, first, oldest, &r) == AC_TX_UNKNOWN && !r.id.number);
    WARD_CHECK(!ac_tx_next(&j.store, 1, &event) && event.number == oldest.number);
    WARD_CHECK(ac_tx_reserve(&j.store, next, expires + 10, &r) == AC_TX_LIMIT && !r.id.number);
    WARD_CHECK(j.sequence == seq);
    ac_storage_value data;
    WARD_CHECK(!ac_journal_read(&j, &data) && data.generation == next.request &&
               data.operation == AC_TX_SLOTS && data.token == 100 + AC_TX_SLOTS);
    WARD_CHECK(!ac_tx_ack(&j.store, 1, oldest));
    WARD_CHECK(!ac_journal_close(&j) && !ac_journal_open(&j, f.root, expires + 1, 0));
    WARD_CHECK(!publish_number(&j, next.request));
    WARD_CHECK(!ac_journal_close(&j) && !ac_journal_open(&j, f.root, expires + 2, 0));
    ac_tx_state s;
    WARD_CHECK(!j.store.read(&j, &s) && s.issued == next.request &&
               s.slots[0].result.id.number == next.request);
    seq = j.sequence;
    WARD_CHECK(ac_tx_reserve(&j.store, first, expires + 10, &r) == AC_TX_UNKNOWN && !r.id.number);
    WARD_CHECK(ac_tx_ack(&j.store, 1, oldest) == AC_TX_UNKNOWN && j.sequence == seq);
    /* The newest event occupies slot zero. Deliver by id, not slot order. */
    for (uint64_t n = 2; n <= next.request; ++n) {
        WARD_CHECK(!ac_tx_next(&j.store, 1, &event) && event.number == n);
        WARD_CHECK(!ac_tx_ack(&j.store, 1, event));
    }
    WARD_CHECK(!ac_journal_close(&j) && !ac_journal_open(&j, f.root, expires + 3, 0));
    WARD_CHECK(ac_tx_next(&j.store, 1, &event) == AC_TX_UNKNOWN && !event.number);
    WARD_CHECK(!ac_tx_lookup(&j.store, next, (ac_tx_id){1, next.request}, &r) &&
               r.outcome == AC_TX_NEW && !r.pending && r.epoch == next.request + 1);
    WARD_CHECK(!ac_journal_read(&j, &data) && data.generation == r.epoch &&
               data.operation == next.request && data.token == 100 + next.request);
    WARD_CHECK(!ac_journal_close(&j) && !cleanup(&f));
    return 0;
}

static int wrong_order(void)
{
    const ac_tx_step stops[] = {AC_TX_BUSY_PAGE, AC_TX_PUBLISH, AC_TX_SYNC};
    for (size_t i = 0; i < sizeof(stops) / sizeof(*stops); ++i) {
        fixture f;
        WARD_CHECK(!start(&f));
        WARD_CHECK(!stop_writer(&f, stops[i], 0, 0, 0));
        ac_journal j;
        WARD_CHECK(!ac_journal_open(&j, f.root, 7, 0));
        /* Even an exact after-image cannot precede the durable commit.
         * After SYNC the backup still cannot lead the primary. */
        if (stops[i] == AC_TX_SYNC)
            WARD_CHECK(!renameat(f.dir, ".alpha.copy.stage", f.dir, "alpha.copy"));
        else
            WARD_CHECK(!renameat(f.dir, ".alpha.stage", f.dir, "alpha.dat"));
        ac_tx_state state;
        WARD_CHECK(j.store.read(&j, &state) == AC_TX_MAINTENANCE);
        WARD_CHECK(ac_tx_recover(&j.store) == AC_TX_MAINTENANCE);
        WARD_CHECK(!ac_journal_close(&j));
        WARD_CHECK(ac_journal_open(&j, f.root, 8, 0) == AC_TX_MAINTENANCE);
        WARD_CHECK(!cleanup(&f));
    }
    return 0;
}

static int interrupted(void)
{
    const ac_tx_step steps[] = {
        AC_TX_RESERVE,     AC_TX_BEGIN,         AC_TX_STAGE,        AC_TX_PREPARE,
        AC_TX_BUSY_PAGE,   AC_TX_PUBLISH,       AC_TX_SYNC,         AC_TX_REPLACE,
        AC_TX_EPOCH,       AC_TX_RECEIPT,       AC_TX_RETIRE,       AC_TX_STABLE_PAGE,
        AC_TX_CLEAN_STAGE, AC_TX_CLEAN_PREPARE, AC_TX_CLEAN_MARKER, AC_TX_CLEAN_DIR};
    for (size_t i = 0; i < sizeof(steps) / sizeof(*steps); ++i) {
        fixture f;
        WARD_CHECK(!start(&f));
        WARD_CHECK(!stop_writer(&f, steps[i], 0, 0, 0));
        ac_journal j;
        WARD_CHECK(ac_journal_open(&j, f.root, 21, 0) == AC_TX_OK);
        if (steps[i] < AC_TX_STABLE_PAGE) {
            ac_storage_value data;
            if (steps[i] == AC_TX_RESERVE)
                WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_OK && data.token == 11);
            else
                WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_RESTRICT && !data.token);
            ac_tx_result r;
            WARD_CHECK(ac_tx_lookup(&j.store, second, id, &r) == AC_TX_OK &&
                       r.outcome == AC_TX_PENDING);
        }
        WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
        if (steps[i] == AC_TX_BUSY_PAGE || steps[i] == AC_TX_SYNC)
            WARD_CHECK(!stop_writer(&f, AC_TX_RETIRE, 0, 0, 1));
        WARD_CHECK(!confirm(&f, steps[i] >= AC_TX_PUBLISH));
        WARD_CHECK(!cleanup(&f));
    }
    for (size_t i = 0; i <= 2; i += 2) {
        fixture f;
        WARD_CHECK(!start(&f));
        WARD_CHECK(!stop_writer(&f, AC_TX_REPLACE, i, 1, 0));
        WARD_CHECK(!confirm(&f, 1));
        WARD_CHECK(!cleanup(&f));
    }
    fixture f;
    WARD_CHECK(!start(&f));
    WARD_CHECK(!stop_writer(&f, AC_TX_CLEAN_DIR, 0, 0, 0));
    WARD_CHECK(!stop_writer(&f, AC_TX_ACK, 0, 0, 1));
    ac_journal j;
    WARD_CHECK(ac_journal_open(&j, f.root, 23, 0) == AC_TX_OK);
    ac_tx_result result;
    WARD_CHECK(ac_tx_lookup(&j.store, second, id, &result) == AC_TX_OK &&
               result.outcome == AC_TX_NEW && !result.pending);
    WARD_CHECK(ac_tx_ack(&j.store, 1, id) == AC_TX_OK);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(!cleanup(&f));
    return 0;
}

static int damaged(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    WARD_CHECK(!stop_writer(&f, AC_TX_SYNC, 0, 0, 0));
    WARD_CHECK(!unlinkat(f.dir, ".alpha.copy.stage", 0));
    ac_journal j;
    WARD_CHECK(ac_journal_open(&j, f.root, 8, 0) == AC_TX_OK);
    WARD_CHECK(ac_tx_recover(&j.store) == AC_TX_MAINTENANCE);
    ac_storage_value data;
    WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_MAINTENANCE && !data.token);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(!cleanup(&f));
    WARD_CHECK(!start(&f));
    int fd = openat(f.dir, ".fixture-journal", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(fd >= 0 && pwrite(fd, "x", 1, 0) == 1 && !fsync(fd) && !close(fd));
    WARD_CHECK(ac_journal_open(&j, f.root, 8, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!cleanup(&f));
    return 0;
}

static int arguments(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    ac_journal j, other;
    WARD_CHECK(ac_journal_open(NULL, f.root, 5, 0) == AC_TX_INVALID);
    WARD_CHECK(ac_journal_open(&j, -1, 5, 0) == AC_TX_INVALID);
    WARD_CHECK(ac_journal_open(&j, f.root, UINT64_MAX, 0) == AC_TX_INVALID);
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 2) == AC_TX_INVALID);
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_OK);
    WARD_CHECK(ac_journal_open(&other, f.root, 5, 0) == AC_TX_BUSY);
    ac_storage_value v;
    WARD_CHECK(ac_journal_read(NULL, &v) == AC_TX_INVALID && !v.generation);
    WARD_CHECK(ac_journal_read(&j, NULL) == AC_TX_INVALID);
    ac_tx_plan plan;
    WARD_CHECK(ac_journal_plan(NULL, second, id, 22, &plan) == AC_TX_INVALID && !plan.count);
    WARD_CHECK(ac_journal_plan(&j, second, id, 0, &plan) == AC_TX_INVALID && !plan.count);
    WARD_CHECK(ac_journal_plan(&j, second, id, 22, NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_journal_plan(&j, second, id, 22, &plan) == AC_TX_UNKNOWN && !plan.count);
    WARD_CHECK(ac_journal_plan(&j, first, (ac_tx_id){1, 1}, 22, &plan) == AC_TX_CONFLICT);
    WARD_CHECK(ac_journal_close(NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_INVALID);
    WARD_CHECK(!cleanup(&f));
    return 0;
}

static int named_evidence(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    const char *log = ".fixture-journal";
    ac_journal j;
    ac_storage_value data;
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_OK);
    WARD_CHECK(!fchmodat(f.dir, log, 0644, 0));
    WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_MAINTENANCE && !data.token);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!fchmodat(f.dir, log, 0600, 0));
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_OK);
    WARD_CHECK(!linkat(f.dir, log, f.dir, "alias", 0));
    WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_MAINTENANCE);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!unlinkat(f.dir, "alias", 0));
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_OK);
    WARD_CHECK(!renameat(f.dir, log, f.dir, "moved"));
    WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_MAINTENANCE);
    WARD_CHECK(!mkdirat(f.dir, log, 0700));
    WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_MAINTENANCE);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!unlinkat(f.dir, log, AT_REMOVEDIR) && !renameat(f.dir, "moved", f.dir, log));
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_OK);
    int fd = openat(f.dir, log, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && !ftruncate(fd, 4095) && !close(fd));
    WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_MAINTENANCE);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!cleanup(&f));
    return 0;
}

/* Synthetic format fixtures. The two halves have to encode the same bad
 * field, otherwise only the earlier torn-write check would be exercised. */
enum { PAGE_BYTES = 1024, FRAME_BYTES = 2048, LOG_BYTES = 4096 };
typedef struct {
    size_t word;
    uint64_t value;
} invalid_word;
static int bad_frames(const fixture *f, const invalid_word *cases, size_t count)
{
    const char *log = ".fixture-journal";
    int fd = openat(f->dir, log, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    unsigned char saved[LOG_BYTES], bytes[LOG_BYTES];
    WARD_CHECK(fd >= 0 && pread(fd, saved, sizeof(saved), 0) == LOG_BYTES);
    uint64_t a, b;
    WARD_CHECK(!ward_load_le(saved, sizeof(saved), 8, 8, &a));
    WARD_CHECK(!ward_load_le(saved, sizeof(saved), FRAME_BYTES + 8, 8, &b));
    size_t newest = a > b ? 0 : FRAME_BYTES;
    for (size_t i = 0; i < count + 4; ++i) {
        memcpy(bytes, saved, sizeof(bytes));
        if (i == count + 3) {
            bytes[FRAME_BYTES] ^= 1;
        } else {
            size_t start = i < count ? newest : i == count + 1 ? FRAME_BYTES : 0;
            size_t offset = i < count ? cases[i].word * 8 : 8;
            uint64_t value = i < count        ? cases[i].value
                             : i == count     ? 1
                             : i == count + 1 ? 2
                                              : b + 3;
            WARD_CHECK(!ward_store_le(bytes + start, PAGE_BYTES, offset, 8, value));
            for (size_t k = 0; k < 8; ++k)
                bytes[start + PAGE_BYTES + offset + k] = (unsigned char)~bytes[start + offset + k];
        }
        WARD_CHECK(pwrite(fd, bytes, sizeof(bytes), 0) == LOG_BYTES);
        ac_journal j;
        WARD_CHECK(ac_journal_open(&j, f->root, 8, 0) == AC_TX_MAINTENANCE);
    }
    WARD_CHECK(pwrite(fd, saved, sizeof(saved), 0) == LOG_BYTES && !fsync(fd) && !close(fd));
    return 0;
}

static int invalid_checkpoints(void)
{
    fixture f;
    ac_journal j;
    WARD_CHECK(!fresh(&f));
    WARD_CHECK(ac_journal_open(&j, f.root, 3, 1) == AC_TX_OK && ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(ac_journal_open(&j, f.root, 4, 1) == AC_TX_MAINTENANCE);
    const invalid_word empty[] = {{7, 1}, {8, 1}, {9, 1}};
    WARD_CHECK(!bad_frames(&f, empty, sizeof(empty) / sizeof(*empty)) && !cleanup(&f));
    WARD_CHECK(!start(&f));
    const invalid_word idle[] = {{0, 0},  {2, 0},  {7, 0},  {8, 0},  {9, 0},  {10, 1},
                                 {11, 1}, {12, 1}, {13, 9}, {14, 9}, {15, 2}, {21, 32},
                                 {22, 2}, {23, 2}, {28, 9}, {127, 1}};
    WARD_CHECK(!bad_frames(&f, idle, sizeof(idle) / sizeof(*idle)));
    WARD_CHECK(!stop_writer(&f, AC_TX_SYNC, 0, 0, 0));
    const invalid_word active[] = {{19, 0}, {19, UINT64_MAX}, {20, 0}};
    WARD_CHECK(!bad_frames(&f, active, sizeof(active) / sizeof(*active)));
    WARD_CHECK(!confirm(&f, 1) && !cleanup(&f));
    return 0;
}

static int physical_evidence(void)
{
    fixture f;
    ac_journal j;
    WARD_CHECK(!fresh(&f));
    ac_storage_guard g;
    ac_storage_change c = {AC_STORAGE_A, {0}, {7, 2, 17}};
    WARD_CHECK(!ac_storage_acquire(f.root, 1, &g));
    WARD_CHECK(!ac_storage_stage(&g, &c) && !ac_storage_release(&g));
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 1) == AC_TX_MAINTENANCE);
    WARD_CHECK(!fchmodat(f.dir, ".alpha.stage", 0644, 0));
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 1) == AC_TX_MAINTENANCE);
    WARD_CHECK(!cleanup(&f));
    WARD_CHECK(!start(&f));
    WARD_CHECK(!renameat(f.dir, "alpha.dat", f.dir, ".alpha.stage"));
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!renameat(f.dir, ".alpha.stage", f.dir, "alpha.dat"));
    c = (ac_storage_change){AC_STORAGE_A, {1, 2, 11}, {2, 3, 22}};
    WARD_CHECK(!ac_storage_acquire(f.root, 1, &g));
    WARD_CHECK(!ac_storage_stage(&g, &c) && !ac_storage_release(&g));
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!cleanup(&f));
    WARD_CHECK(!start(&f));
    WARD_CHECK(!stop_writer(&f, AC_TX_SYNC, 0, 0, 0));
    int fd = openat(f.dir, ".alpha.stage", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && pwrite(fd, "z", 1, 24) == 1 && !close(fd));
    WARD_CHECK(ac_journal_open(&j, f.root, 7, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!renameat(f.dir, ".alpha.stage", f.dir, "alpha.dat"));
    WARD_CHECK(ac_journal_open(&j, f.root, 7, 0) == AC_TX_MAINTENANCE);
    WARD_CHECK(!cleanup(&f));
    return 0;
}

#ifdef ACCT_JOURNAL_FAULTS
static int checkpoint_io(void)
{
    fixture f;
    ac_journal j;
    ac_tx_result r;
    ac_storage_value data;
    WARD_CHECK(!start(&f));
    inject = IO_FOREIGN_DEVICE;
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_MAINTENANCE);
    inject = IO_CLEAR;
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_OK);
    inject = IO_FOREIGN_DEVICE;
    WARD_CHECK(ac_tx_reserve(&j.store, second, 20, &r) == AC_TX_MAINTENANCE);
    inject = IO_CLEAR;
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    inject = IO_SYNC_FILE;
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_RESTRICT && inject == IO_CLEAR);
    inject = IO_SYNC_DIR;
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_RESTRICT && inject == IO_CLEAR);
    inject = IO_READ_EOF;
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_RESTRICT && inject == IO_CLEAR);
    inject = IO_READ_ERROR;
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_RESTRICT && inject == IO_CLEAR);
    inject = IO_READ_INTR;
    WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_OK && inject == IO_CLEAR);
    inject = IO_WRITE_INTR;
    WARD_CHECK(ac_tx_reserve(&j.store, second, 20, &r) == AC_TX_OK && inject == IO_CLEAR);
    WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
    WARD_CHECK(!confirm(&f, 0));
    WARD_CHECK(!cleanup(&f));

    const fault failures[] = {IO_WRITE_ZERO, IO_WRITE_SPACE, IO_WRITE_READONLY,
                              IO_WRITE_TORN, IO_SYNC_FILE,   IO_SYNC_DIR};
    for (size_t i = 0; i < sizeof(failures) / sizeof(*failures); ++i) {
        WARD_CHECK(!start(&f));
        WARD_CHECK(ac_journal_open(&j, f.root, 5, 0) == AC_TX_OK);
        inject = failures[i];
        WARD_CHECK(ac_tx_reserve(&j.store, second, 20, &r) == AC_TX_RESTRICT);
        WARD_CHECK(inject == IO_CLEAR && !r.id.number && !r.outcome);
        WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_RESTRICT && !data.token);
        WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
        if (failures[i] == IO_WRITE_TORN) {
            WARD_CHECK(ac_journal_open(&j, f.root, 6, 0) == AC_TX_MAINTENANCE);
        } else {
            WARD_CHECK(ac_journal_open(&j, f.root, 6, 0) == AC_TX_OK);
            /* A complete reservation survives a failed barrier on this live host. */
            int written = failures[i] == IO_SYNC_FILE || failures[i] == IO_SYNC_DIR;
            WARD_CHECK(ac_tx_lookup(&j.store, second, id, &r) ==
                       (written ? AC_TX_OK : AC_TX_UNKNOWN));
            WARD_CHECK(!written || r.outcome == AC_TX_RESERVED);
            WARD_CHECK(ac_tx_reserve(&j.store, second, 20, &r) == AC_TX_OK);
            WARD_CHECK(r.id.number == 2 && r.outcome == AC_TX_RESERVED);
            WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_OK && data.token == 11);
            WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
        }
        WARD_CHECK(!cleanup(&f));
    }
    return 0;
}

static int decision_io(void)
{
    const fault barriers[] = {IO_SYNC_FILE, IO_SYNC_DIR};
    for (size_t i = 0; i < sizeof(barriers) / sizeof(*barriers); ++i) {
        fixture f;
        WARD_CHECK(!start(&f));
        WARD_CHECK(!stop_writer(&f, AC_TX_PUBLISH, 0, 0, 0));
        ac_journal j;
        WARD_CHECK(ac_journal_open(&j, f.root, 7, 0) == AC_TX_OK);
        inject = barriers[i];
        WARD_CHECK(ac_tx_recover(&j.store) == AC_TX_RESTRICT && inject == IO_CLEAR);
        ac_storage_value data;
        WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_RESTRICT && !data.token);
        WARD_CHECK(ac_journal_close(&j) == AC_TX_OK);
        WARD_CHECK(!confirm(&f, 1));
        WARD_CHECK(!cleanup(&f));
    }
    return 0;
}

static int failed_checkpoint(ac_tx_step step, size_t index, fault failure)
{
    fixture f;
    ac_journal j;
    ac_tx_plan p;
    ac_tx_result r;
    WARD_CHECK(!start(&f) && !ac_journal_open(&j, f.root, 5, 0));
    WARD_CHECK(!ac_tx_reserve(&j.store, second, 20, &r) && r.id.number == id.number);
    WARD_CHECK(!ac_journal_plan(&j, second, id, 22, &p));
    checkpoint w = {.journal = &j, .at = step, .failure = failure, .index = index};
    ac_tx_store store = window_store(&w);
    if (step == AC_TX_ACK) {
        WARD_CHECK(!ac_tx_apply(&j.store, second, id, &p, &r) && r.pending == 1);
        WARD_CHECK(ac_tx_ack(&store, 1, id) == AC_TX_RESTRICT);
    } else {
        WARD_CHECK(ac_tx_apply(&store, second, id, &p, &r) == AC_TX_RESTRICT && !r.outcome);
    }
    WARD_CHECK(w.fired == 1 && at_write == IO_CLEAR && inject == IO_CLEAR && j.blocked);
    ac_storage_value data;
    WARD_CHECK(ac_journal_read(&j, &data) == AC_TX_RESTRICT && !data.token);
    WARD_CHECK(ac_tx_lookup(&j.store, second, id, &r) == AC_TX_RESTRICT && !r.outcome);
    WARD_CHECK(ac_tx_recover(&j.store) == AC_TX_RESTRICT && !ac_journal_close(&j));
    if (failure == IO_WRITE_TORN) {
        WARD_CHECK(ac_journal_open(&j, f.root, 23, 0) == AC_TX_MAINTENANCE);
    } else {
        /* At PUBLISH a failed write leaves no marker. A later failure can
         * still see that complete marker on the same, live filesystem.
         * An ACK checkpoint is visible only if its entire write happened. */
        int committed = step > AC_TX_PUBLISH;
        int ack = step == AC_TX_ACK && (failure == IO_SYNC_FILE || failure == IO_SYNC_DIR);
        WARD_CHECK(!confirm_delivery(&f, committed, committed && !ack));
    }
    WARD_CHECK(!cleanup(&f));
    return 0;
}

static int checkpoint_windows(void)
{
    /* Staging the primary also creates the backup stage. Its physical
     * observation supplies bit 2, so there is no separate STAGE(2) write. */
    static const struct {
        ac_tx_step step;
        size_t index;
    } points[] = {
        {AC_TX_BEGIN, 0},       {AC_TX_STAGE, 0},         {AC_TX_STAGE, 1},
        {AC_TX_STAGE, 3},       {AC_TX_STAGE, 4},         {AC_TX_PREPARE, 0},
        {AC_TX_BUSY_PAGE, 0},   {AC_TX_PUBLISH, 0},       {AC_TX_SYNC, 0},
        {AC_TX_REPLACE, 0},     {AC_TX_REPLACE, 1},       {AC_TX_REPLACE, 2},
        {AC_TX_REPLACE, 3},     {AC_TX_REPLACE, 4},       {AC_TX_EPOCH, 0},
        {AC_TX_RECEIPT, 0},     {AC_TX_RETIRE, 0},        {AC_TX_STABLE_PAGE, 0},
        {AC_TX_CLEAN_STAGE, 0}, {AC_TX_CLEAN_PREPARE, 0}, {AC_TX_CLEAN_MARKER, 0},
        {AC_TX_CLEAN_DIR, 0},   {AC_TX_ACK, 0},
    };
    const fault failures[] = {IO_WRITE_ZERO, IO_WRITE_SPACE, IO_WRITE_READONLY,
                              IO_WRITE_TORN, IO_SYNC_FILE,   IO_SYNC_DIR};
    for (size_t i = 0; i < sizeof(points) / sizeof(*points); ++i) {
        for (size_t k = 0; k < sizeof(failures) / sizeof(*failures); ++k) {
            if (points[i].step == AC_TX_PUBLISH &&
                (failures[k] == IO_SYNC_FILE || failures[k] == IO_SYNC_DIR))
                continue; /* The decision barrier has a separate SYNC step. */
            WARD_CHECK(!failed_checkpoint(points[i].step, points[i].index, failures[k]));
        }
    }
    return 0;
}
#endif

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    WARD_CHECK(!rebound());
    WARD_CHECK(!two_reservations(1) && !two_reservations(0));
    WARD_CHECK(!pending_slots());
    WARD_CHECK(!wrong_order());
    WARD_CHECK(!interrupted());
    WARD_CHECK(!damaged());
    WARD_CHECK(!arguments());
    WARD_CHECK(!named_evidence());
    WARD_CHECK(!invalid_checkpoints());
    WARD_CHECK(!physical_evidence());
#ifdef ACCT_JOURNAL_FAULTS
    WARD_CHECK(!checkpoint_io());
    WARD_CHECK(!decision_io());
    WARD_CHECK(!checkpoint_windows());
#endif
    return 0;
}
