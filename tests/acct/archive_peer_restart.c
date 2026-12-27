#include "archive_peer_fixture.h"

/* Fork before either process takes a guard. Test both roots with real
 * kernel locks, including the retry after a failed second acquisition. */
static int pipe_mark(int descriptor, char mark)
{
    return write(descriptor, &mark, 1) == 1;
}
static int pipe_expect(int descriptor, char mark)
{
    char received;
    return read(descriptor, &received, 1) == 1 && received == mark;
}

static int contention(int root, peer_case *p, int abrupt)
{
    int ready[2], resume[2];
    WARD_CHECK(!pipe(ready) && !pipe(resume));
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        home_case f;
        if (close(ready[0]) || close(resume[1]) || home_open(&f, root, 0))
            _exit(1);
        ac_archive_peer alias = p->binding;
        if (ac_archive_peer_identity(root, &alias) ||
            acct_archive_attach_peer(f.d, root, &alias) != ACCT_CONFLICT)
            _exit(2);
        if (!pipe_mark(ready[1], 'A') || !pipe_expect(resume[0], 'B'))
            _exit(3);
        if (acct_archive_attach_peer(f.d, p->root, &p->binding) != ACCT_BUSY)
            _exit(4);
        if (!pipe_mark(ready[1], 'C') || !pipe_expect(resume[0], 'D'))
            _exit(5);
        if (acct_archive_attach_peer(f.d, p->root, &p->binding))
            _exit(6);
        if (acct_archive_attach_peer(f.d, p->root, &p->binding) != ACCT_BUSY ||
            acct_archive_peer_check(f.d, p->binding.ticket))
            _exit(9);
        if (!pipe_mark(ready[1], 'E') || !pipe_expect(resume[0], 'F'))
            _exit(7);
        if (!abrupt && home_close(&f))
            _exit(8);
        _exit(0);
    }
    ac_storage_guard other;
    WARD_CHECK(!close(ready[1]) && !close(resume[0]) && pipe_expect(ready[0], 'A'));
    WARD_CHECK(ac_storage_acquire(root, 3, &other) == WARD_BUSY);
    WARD_CHECK(!ac_storage_acquire(p->root, 3, &other));
    WARD_CHECK(pipe_mark(resume[1], 'B') && pipe_expect(ready[0], 'C'));
    WARD_CHECK(!ac_storage_release(&other));
    WARD_CHECK(ac_storage_acquire(root, 3, &other) == WARD_BUSY);
    WARD_CHECK(pipe_mark(resume[1], 'D') && pipe_expect(ready[0], 'E'));
    WARD_CHECK(ac_storage_acquire(root, 3, &other) == WARD_BUSY);
    WARD_CHECK(ac_storage_acquire(p->root, 3, &other) == WARD_BUSY);
    WARD_CHECK(pipe_mark(resume[1], 'F') && !close(resume[1]) && !close(ready[0]));
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 0);
    WARD_CHECK(!ac_storage_acquire(p->root, 3, &other) && !ac_storage_release(&other));
    WARD_CHECK(!ac_storage_acquire(root, 3, &other) && !ac_storage_release(&other));
    return 0;
}

/* Both processes hold their own primary and ask for the other one.
 * They must both return BUSY without dropping either primary. */
static int opposite(int root, peer_case *p)
{
    home_case f;
    WARD_CHECK(!home_open(&f, p->root, 1) && !home_close(&f));
    ac_archive_peer reverse = p->binding;
    WARD_CHECK(!ac_archive_peer_source(p->root, &reverse) &&
               !ac_archive_peer_identity(root, &reverse));
    int ready[2], resume[2];
    WARD_CHECK(!pipe(ready) && !pipe(resume));
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        if (close(ready[0]) || close(resume[1]) || home_open(&f, root, 0))
            _exit(1);
        if (!pipe_mark(ready[1], 'A') || !pipe_expect(resume[0], 'B'))
            _exit(2);
        if (acct_archive_attach_peer(f.d, p->root, &p->binding) != ACCT_BUSY)
            _exit(3);
        if (!pipe_mark(ready[1], 'C') || !pipe_expect(resume[0], 'D'))
            _exit(4);
        if (acct_archive_attach_peer(f.d, p->root, &p->binding) != ACCT_BUSY || home_close(&f))
            _exit(5);
        _exit(0);
    }
    WARD_CHECK(!close(ready[1]) && !close(resume[0]) && pipe_expect(ready[0], 'A'));
    WARD_CHECK(!home_open(&f, p->root, 0) && pipe_mark(resume[1], 'B'));
    WARD_CHECK(acct_archive_attach_peer(f.d, root, &reverse) == ACCT_BUSY);
    WARD_CHECK(pipe_expect(ready[0], 'C'));
    WARD_CHECK(acct_archive_attach_peer(f.d, root, &reverse) == ACCT_BUSY);
    WARD_CHECK(pipe_mark(resume[1], 'D') && !close(resume[1]) && !close(ready[0]));
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 0);
    WARD_CHECK(!home_close(&f) && !close(p->dir) && !home_dispose_fixture(p->root));
    WARD_CHECK(!close(p->root) && !rmdir(p->path));
    return 0;
}

static int run(int root)
{
    home_case f;
    peer_case target, other;
    WARD_CHECK(!home_open(&f, root, 1) && !home_close(&f));
    WARD_CHECK(!peer_create(&target, root, 80) && !peer_create(&other, root, 80));
    for (int abrupt = 0; abrupt <= 1; abrupt++) {
        WARD_CHECK(!contention(root, &target, abrupt));
        WARD_CHECK(!home_open(&f, root, 0));
        WARD_CHECK(acct_archive_peer_check(f.d, target.binding.ticket) != ACCT_OK);
        WARD_CHECK(acct_archive_attach_peer(f.d, other.root, &target.binding) == ACCT_CONFLICT);
        struct stat st;
        WARD_CHECK(fstatat(other.dir, ".domain", &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT);
        WARD_CHECK(!renameat(target.root, "offline-fixture", target.root, "parked"));
        WARD_CHECK(!mkdirat(target.root, "offline-fixture", 0700));
        WARD_CHECK(acct_archive_attach_peer(f.d, target.root, &target.binding) == ACCT_CONFLICT);
        WARD_CHECK(!unlinkat(target.root, "offline-fixture", AT_REMOVEDIR));
        WARD_CHECK(!renameat(target.root, "parked", target.root, "offline-fixture"));
        WARD_CHECK(!acct_archive_attach_peer(f.d, target.root, &target.binding));
        WARD_CHECK(!acct_archive_peer_check(f.d, target.binding.ticket));
        WARD_CHECK(acct_archive_peer_check(f.d, target.binding.ticket + 1) == ACCT_DENIED);
        WARD_CHECK(f.d->tx.epoch == 1 && !f.d->tx.issued && !acct_held(f.d) && !home_close(&f));
    }
    WARD_CHECK(!peer_drop(&target) && !opposite(root, &other));
    return 0;
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    (void)home_create;
    (void)home_step;
    (void)home_inspect;
    WARD_CHECK(!home_suite(run));
    return 0;
}
