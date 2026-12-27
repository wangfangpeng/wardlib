#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "archive_lifecycle.h"
#include "archive_retire.h"
#include "archive_retire_fault.h"
#include "archive_release_fixture.h"

/* One file plus its parent. A pipe handshake checks exclusion before
 * terminating the worker after each real write, rename and unlink. */
enum boundary {
    BEFORE_RENAME = 1,
    AFTER_RENAME,
    ISOLATED,
    BEFORE_FILE,
    AFTER_FILE,
    FILE_RECEIPT,
    BEFORE_ROOT,
    AFTER_ROOT,
    ROOT_RECEIPT,
    FINISHED
};
static unsigned stop, calls, failed, fault;
static int inject(void)
{
    if (fault && ++calls == fault) {
        failed++;
        errno = EIO;
        return 1;
    }
    return 0;
}
static int ready[2], resume[2];

static int anchored;
static void pause_worker(void)
{
    char c;
    if (write(ready[1], "R", 1) != 1 || read(resume[0], &c, 1) != 1 || c != 'X')
        _exit(71);
    _exit(72);
}

static ac_tx_rc (*backend)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_rc after_start(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = backend(d, step, next);
    if (!rc && step == AC_TX_RESYNC) {
        if (calls != 1)
            _exit(73);
        pause_worker();
    }
    return rc;
}

static void checkpoint(char kind)
{
    static const char kinds[] = " wrwwuwwuww";
    if (!stop)
        return;
    if (++calls > FINISHED || kind != kinds[calls])
        _exit(70);
    if (calls == stop && !anchored)
        pause_worker();
}

int archive_retire_rename(int src, const char *old, int dst, const char *target, unsigned flags)
{
#if defined(__APPLE__)
    int rc = inject() ? -1 : renameatx_np(src, old, dst, target, flags);
#elif defined(__linux__)
    int rc = inject() ? -1 : renameat2(src, old, dst, target, flags);
#else
    (void)src;
    (void)old;
    (void)dst;
    (void)target;
    (void)flags;
    errno = ENOTSUP;
    int rc = -1;
#endif
    if (!rc)
        checkpoint('r');
    return rc;
}

int archive_retire_unlink(int dir, const char *name, int flags)
{
    int rc = inject() ? -1 : unlinkat(dir, name, flags);
    if (!rc)
        checkpoint('u');
    return rc;
}

ward_err_t archive_retire_write(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t length,
                                ward_publish_t options, ward_publish_result_t *result)
{
    if (inject())
        return WARD_IO;
    ward_err_t rc = ward_fs_atomic_write(dir, leaf, data, length, options, result);
    if (!rc)
        checkpoint('w');
    return rc;
}

static int complete(home_case *f, acct_id id, ac_archive_release_result *release)
{
    ac_home_notice n;
    ac_home_report report;
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_WAITING);
    WARD_CHECK(!home_step(f, id, &report) && !report.pending && report.restricted);
    WARD_CHECK(!home_release(f, id, id.request + 1, release) && !release->repeated &&
               !acct_held(f->d));
    return 0;
}

static int add(home_case *f, uint64_t ticket, uint64_t request)
{
    f->setup.ticket = ticket;
    ac_archive_home_result created;
    ac_archive_release_result release;
    WARD_CHECK(!home_create(f, request, &created));
    return complete(f, created.edit.id, &release);
}

typedef struct {
    acct_id original, release;
    uint64_t ticket;
    ino_t inode;
} retired;

static int drop(home_case *f, uint64_t ticket, uint64_t request, retired *pair)
{
    ac_id_snapshot owner;
    WARD_CHECK(!ac_id_read(&f->d->current->ids, S("c"), &owner));
    ac_archive_lifecycle_setup setup = {.owner = owner.target.owner,
                                        .epoch = f->d->tx.epoch,
                                        .config = owner.version.config,
                                        .ticket = ticket,
                                        .previous = f->d->released.ticket,
                                        .uid = owner.target.uid,
                                        .from = S("/home/c")};
    WARD_CHECK(!ac_defaults_parse(f->setup.login, f->setup.login_source, &f->creation.login, NULL));
    const ac_span args[] = {S("userdel"), S("-r"), S("c")};
    ac_archive_lifecycle_result out;
    acct_rc rc = ac_archive_lifecycle(&f->profile, &setup, args, 3, request, 500, &out);
    if (!pair) {
        WARD_CHECK(rc && !out.edit.id.number.number && !acct_held(f->d));
        return 0;
    }
    ac_archive_release_result release;
    f->setup.ticket = ticket;
    WARD_CHECK(!rc && !complete(f, out.edit.id, &release));
    struct stat st;
    WARD_CHECK(!fstatat(f->dir, ".home-retired", &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
    *pair = (retired){out.edit.id, release.id, ticket, st.st_ino};
    return 0;
}

static acct_rc retire(home_case *f, retired pair, ac_archive_retire_result *out)
{
    f->setup.ticket = pair.ticket;
    ac_archive_home_access access = home_access(f, pair.original, AC_HOME_RETIRE);
    return acct_archive_home_retire(f->d, pair.original, pair.release, &access, out);
}

static int interrupt(int root, const acct_config *cfg, retired pair, unsigned cut)
{
    WARD_CHECK(!pipe(ready) && !pipe(resume));
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        home_case f;
        if (close(ready[0]) || close(resume[1]) || home_open(&f, root, 0))
            _exit(1);
        ac_archive_retire_result out;
        if (anchored) {
            backend = f.d->save;
            f.d->save = after_start;
        }
        calls = 0;
        stop = cut;
        (void)retire(&f, pair, &out);
        _exit(2);
    }
    char mark;
    WARD_CHECK(!close(ready[1]) && !close(resume[0]));
    WARD_CHECK(read(ready[0], &mark, 1) == 1 && mark == 'R');
    acct_domain *second = NULL;
    acct_rc rc = acct_archive_open(cfg, root, NULL, &second);
    WARD_CHECK(write(resume[1], "X", 1) == 1 && !close(ready[0]) && !close(resume[1]));
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 72);
    WARD_CHECK(rc == ACCT_BUSY && !second);
    return 0;
}

static int location(home_case *f, retired pair, unsigned cut, int clean)
{
    WARD_CHECK(pair.ticket == 88 || pair.ticket == 122);
    const char *paths[] = {".home-retired",
                           pair.ticket == 88 ? ".home-recycle-1" : ".home-recycle-3"};
    for (unsigned i = 0; i < 2; i++) {
        int dir = openat(f->dir, paths[i], DIR_FLAGS);
        if (cut >= AFTER_ROOT || i != (unsigned)(cut >= AFTER_RENAME)) {
            WARD_CHECK(dir < 0 && errno == ENOENT);
            continue;
        }
        struct stat st;
        WARD_CHECK(dir >= 0 && !fstat(dir, &st) && st.st_ino == pair.inode);
        int file = openat(dir, "item", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (cut >= AFTER_FILE)
            WARD_CHECK(file < 0 && errno == ENOENT);
        else {
            char bytes[5];
            WARD_CHECK(file >= 0 && read(file, bytes, sizeof(bytes)) == 4 &&
                       !memcmp(bytes, "data", 4) && !close(file));
            if (clean)
                WARD_CHECK(!unlinkat(dir, "item", 0));
        }
        WARD_CHECK(!close(dir));
        if (clean)
            WARD_CHECK(!unlinkat(f->dir, paths[i], AT_REMOVEDIR));
    }
    return 0;
}

static unsigned attempt;
static int io_error;
static int run(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !add(&f, 77, 101));
    retired pair;
    WARD_CHECK(!drop(&f, 88, 210, &pair) && !home_close(&f));
    unsigned boundary = attempt;
    if (io_error) {
        ac_archive_retire_result partial;
        WARD_CHECK(!home_open(&f, root, 0));
        calls = failed = 0;
        fault = attempt;
        WARD_CHECK(retire(&f, pair, &partial) == ACCT_RECOVERY && failed == 1 && !partial.complete);
        fault = 0;
        WARD_CHECK(!home_close(&f));
        /* No side effect for the failing syscall. */
        boundary--;
    } else {
        WARD_CHECK(!interrupt(root, &f.cfg, pair, boundary));
        if (anchored == 2) {
            int dir = openat(root, "offline-fixture", DIR_FLAGS);
            WARD_CHECK(dir >= 0 && !unlinkat(dir, ac_sidecar(1, AC_SIDECAR_RETIRE), 0) &&
                       !fsync(dir) && !close(dir));
        }
    }
    int ambiguous = boundary == BEFORE_RENAME || boundary == AFTER_RENAME ||
                    boundary == BEFORE_FILE || boundary == AFTER_FILE || boundary == BEFORE_ROOT ||
                    boundary == AFTER_ROOT;
    ac_archive_retire_result out;
    for (int pass = 0; pass < 2; pass++) {
        WARD_CHECK(!home_open(&f, root, 0) && !acct_held(f.d));
        unsigned cut = pass && !ambiguous ? FINISHED : boundary;
        WARD_CHECK(!location(&f, pair, cut, 0));
        acct_rc rc = retire(&f, pair, &out);
        if (ambiguous) {
            WARD_CHECK(rc == ACCT_RECOVERY && !out.complete && !out.repeated);
            WARD_CHECK(!location(&f, pair, cut, 0));
        } else {
            WARD_CHECK(!rc && out.isolated && out.complete && out.removed == 2 &&
                       out.repeated == (cut == FINISHED));
            WARD_CHECK(!location(&f, pair, FINISHED, 0));
        }
        WARD_CHECK(!acct_held(f.d) && f.d->tx.issued == 4 && f.d->tx.epoch == 5);
        WARD_CHECK(!home_close(&f));
    }

    /* A missing quarantine alone never grants permission to reuse it. */
    WARD_CHECK(!home_open(&f, root, 0) && !add(&f, 111, 301));
    if (ambiguous) {
        WARD_CHECK(!drop(&f, 122, 410, NULL));
        WARD_CHECK(!location(&f, pair, boundary, 1));
    } else {
        retired next;
        WARD_CHECK(!drop(&f, 122, 410, &next) && !home_close(&f));
        WARD_CHECK(!home_open(&f, root, 0));
        WARD_CHECK(!retire(&f, pair, &out) && out.repeated && out.complete);
        WARD_CHECK(!location(&f, next, BEFORE_RENAME, 0));
        WARD_CHECK(!retire(&f, next, &out) && !out.repeated && out.complete && out.removed == 2);
        WARD_CHECK(!location(&f, next, FINISHED, 0));
    }
    return home_close(&f);
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    for (io_error = 0; io_error <= 1; ++io_error)
        for (attempt = BEFORE_RENAME; attempt <= FINISHED; attempt++)
            WARD_CHECK(!home_suite(run));
    io_error = 0;
    attempt = BEFORE_RENAME;
    for (anchored = 1; anchored <= 2; anchored++)
        WARD_CHECK(!home_suite(run));
    return 0;
}
