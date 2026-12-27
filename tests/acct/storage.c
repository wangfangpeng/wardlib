#include "storage.h"
#include "ward_test.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const char child[] = "offline-fixture";

static void *contend(void *ctx)
{
    int root = *(int *)ctx;
    ac_storage_guard g;
    ward_err_t rc = ac_storage_acquire(root, 1, &g);
    if (rc == WARD_OK)
        (void)ac_storage_release(&g);
    return rc == WARD_BUSY ? NULL : ctx;
}

static void *foreign_guard(void *ctx)
{
    ac_storage_guard *other = ctx;
    ac_storage_value v;
    if (ac_storage_owned(other) || ac_storage_read(other, AC_STORAGE_A, &v) != WARD_INVALID ||
        ac_storage_release(other) != WARD_INVALID)
        return ctx;
    return NULL;
}

static int thread_lock(int root)
{
    ac_storage_guard g;
    sigset_t before, during, after;
    WARD_CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &before));
    WARD_CHECK(ac_storage_acquire(root, 3, &g) == WARD_OK);
    WARD_CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &during));
    WARD_CHECK(ac_storage_acquire(root, 1, &g) == WARD_BUSY);
    pthread_t worker;
    WARD_CHECK(!pthread_create(&worker, NULL, contend, &root));
    void *status;
    WARD_CHECK(!pthread_join(worker, &status) && !status);
    WARD_CHECK(!pthread_create(&worker, NULL, foreign_guard, &g));
    WARD_CHECK(!pthread_join(worker, &status) && !status && ac_storage_owned(&g));
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    WARD_CHECK(ac_storage_release(&g) == WARD_INVALID);
    WARD_CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &after));
    const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGTSTP};
    for (size_t i = 0; i < sizeof(signals) / sizeof(*signals); ++i) {
        WARD_CHECK(sigismember(&during, signals[i]) == 1);
        WARD_CHECK(sigismember(&before, signals[i]) == sigismember(&after, signals[i]));
    }
    return 0;
}

static int process_lock(int root)
{
    int start[2], finish[2];
    WARD_CHECK(!pipe(start) && !pipe(finish));
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        (void)close(start[0]);
        (void)close(finish[1]);
        ac_storage_guard locked;
        char c;
        if (ac_storage_acquire(root, 1, &locked) != WARD_OK || write(start[1], "x", 1) != 1 ||
            read(finish[0], &c, 1) != 1)
            _exit(1);
        _exit(0); /* writer died while holding the kernel lock */
    }
    WARD_CHECK(!close(start[1]) && !close(finish[0]));
    char c;
    WARD_CHECK(read(start[0], &c, 1) == 1);
    ac_storage_guard g;
    ward_err_t status = ac_storage_acquire(root, 2, &g);
    WARD_CHECK(write(finish[1], "x", 1) == 1);
    WARD_CHECK(!close(start[0]) && !close(finish[1]));
    int result;
    WARD_CHECK(waitpid(pid, &result, 0) == pid && WIFEXITED(result) && !WEXITSTATUS(result));
    WARD_CHECK(status == WARD_BUSY);
    WARD_CHECK(ac_storage_acquire(root, 2, &g) == WARD_OK);
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    return 0;
}

static int publication(int root, int dir)
{
    ac_storage_guard g;
    ac_storage_value v;
    ac_storage_change first = {AC_STORAGE_A, {0}, {4, 1, 34}};
    ac_storage_change next = {AC_STORAGE_A, first.after, {8, 2, 45}};
    WARD_CHECK(ac_storage_acquire(root, 1, &g) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_INVALID);
    const ac_storage_change invalid[] = {
        {AC_STORAGE_A, {0}, {0, 2, 5}},       {AC_STORAGE_A, {2, 0, 8}, {3, 2, 4}},
        {AC_STORAGE_A, {2, 2, 8}, {3, 2, 4}}, {AC_STORAGE_A, {2, 4, 8}, {3, 2, 4}},
        {AC_STORAGE_A, {2, 1, 8}, {2, 2, 4}}, {AC_STORAGE_COUNT, {0}, {2, 2, 4}}};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
        WARD_CHECK(ac_storage_stage(&g, &invalid[i]) == WARD_INVALID);
        WARD_CHECK(ac_storage_discard(&g, &invalid[i]) == WARD_INVALID);
        WARD_CHECK(ac_storage_install(&g, &invalid[i], AC_STORAGE_COPY) == WARD_INVALID);
    }
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_NOENT && !v.token);
    WARD_CHECK(ac_storage_install(&g, &first, AC_STORAGE_PRIMARY) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_stage(&g, &first) == WARD_OK);
    WARD_CHECK(ac_storage_stage(&g, &first) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_NOENT);
    WARD_CHECK(ac_storage_install(&g, &first, AC_STORAGE_COPY) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_install(&g, &first, AC_STORAGE_PRIMARY) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_UNCERTAIN && !v.generation);
    WARD_CHECK(ac_storage_install(&g, &first, AC_STORAGE_COPY) == WARD_OK);
    WARD_CHECK(ac_storage_install(&g, &first, AC_STORAGE_COPY) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_OK && v.token == 34);
    WARD_CHECK(ac_storage_stage(&g, &first) == WARD_CONCURRENT_MOD);
    WARD_CHECK(ac_storage_stage(&g, &next) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_OK && v.generation == 1);
    ac_storage_change conflict = next;
    conflict.after.token++;
    WARD_CHECK(ac_storage_stage(&g, &conflict) == WARD_CONCURRENT_MOD);
    WARD_CHECK(ac_storage_discard(&g, &conflict) == WARD_CONCURRENT_MOD);
    WARD_CHECK(ac_storage_discard(&g, &next) == WARD_OK);
    WARD_CHECK(ac_storage_discard(&g, &next) == WARD_OK);
    WARD_CHECK(ac_storage_stage(&g, &next) == WARD_OK);
    WARD_CHECK(!unlinkat(dir, ".alpha.copy.stage", 0));
    WARD_CHECK(ac_storage_install(&g, &next, AC_STORAGE_PRIMARY) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_OK && v.generation == 1);
    WARD_CHECK(ac_storage_stage(&g, &next) == WARD_OK);
    WARD_CHECK(ac_storage_install(&g, &next, AC_STORAGE_PRIMARY) == WARD_OK);
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_INVALID);
    WARD_CHECK(ac_storage_acquire(root, 3, &g) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_UNCERTAIN && !v.token);
    WARD_CHECK(ac_storage_discard(&g, &next) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_install(&g, &next, AC_STORAGE_PRIMARY) == WARD_OK);
    WARD_CHECK(ac_storage_install(&g, &next, AC_STORAGE_COPY) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_OK && v.generation == 2 &&
               v.token == 45 && v.operation == 8);
    WARD_CHECK(ac_storage_install(&g, &first, AC_STORAGE_PRIMARY) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_NOENT);
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    return 0;
}

static int trust(int root, int dir)
{
    ac_storage_guard g;
    ac_storage_value v;
    WARD_CHECK(ac_storage_acquire(root, 0, &g) == WARD_INVALID);
    WARD_CHECK(ac_storage_acquire(root, 4, &g) == WARD_INVALID);
    WARD_CHECK(!fchmod(root, 0750));
    WARD_CHECK(ac_storage_acquire(root, 1, &g) == WARD_TRUST);
    WARD_CHECK(!fchmod(root, 0700));
    WARD_CHECK(!fchmod(dir, 0750));
    WARD_CHECK(ac_storage_acquire(root, 1, &g) == WARD_TRUST);
    WARD_CHECK(!fchmod(dir, 0700));
    WARD_CHECK(!fchmodat(dir, ".mode", 0644, 0));
    WARD_CHECK(ac_storage_acquire(root, 1, &g) == WARD_TRUST);
    WARD_CHECK(!fchmodat(dir, ".mode", 0600, 0));
    WARD_CHECK(ac_storage_acquire(root, 3, &g) == WARD_OK);
    WARD_CHECK(!fchmod(root, 0750));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_TRUST);
    WARD_CHECK(!fchmod(root, 0700));
    WARD_CHECK(!symlinkat("alpha.dat", dir, "beta.dat"));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_TRUST);
    WARD_CHECK(!unlinkat(dir, "beta.dat", 0));
    WARD_CHECK(!linkat(dir, "alpha.dat", dir, "beta.dat", 0));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_TRUST);
    WARD_CHECK(!unlinkat(dir, "beta.dat", 0));
    WARD_CHECK(!fchmodat(dir, "alpha.dat", 0644, 0));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_TRUST);
    WARD_CHECK(!fchmodat(dir, "alpha.dat", 0600, 0));
    int broken = openat(dir, "beta.dat", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    WARD_CHECK(broken >= 0 && !close(broken));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_CORRUPT);
    WARD_CHECK(!unlinkat(dir, "beta.dat", 0));
    WARD_CHECK(!renameat(root, child, root, "moved") && !mkdirat(root, child, 0700));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_TRUST);
    WARD_CHECK(!unlinkat(root, child, AT_REMOVEDIR) && !renameat(root, "moved", root, child));
    WARD_CHECK(!renameat(dir, ".alpha", dir, ".moved-lock"));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_TRUST);
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    WARD_CHECK(!renameat(dir, ".moved-lock", dir, ".alpha"));
    return 0;
}

static int rejected_inputs(int root, int dir)
{
    ac_storage_guard g;
    ac_storage_value v;
    ac_storage_evidence proof;
    WARD_CHECK(!ac_storage_owned(NULL));
    WARD_CHECK(ac_storage_acquire(root, 1, NULL) == WARD_INVALID);
    WARD_CHECK(ac_storage_acquire(-1, 1, &g) == WARD_INVALID);
    WARD_CHECK(ac_storage_acquire(dir, 1, &g) == WARD_NOENT);
    int fd = openat(dir, "alpha.dat", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(fd >= 0 && ac_storage_acquire(fd, 1, &g) == WARD_TRUST && !close(fd));
    WARD_CHECK(ac_storage_acquire(root, 2, &g) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, NULL) == WARD_INVALID);
    WARD_CHECK(ac_storage_observe(&g, AC_STORAGE_B, NULL) == WARD_INVALID);
    WARD_CHECK(ac_storage_observe(&g, AC_STORAGE_A, &proof) == WARD_INVALID);
    WARD_CHECK(ac_storage_stage(&g, NULL) == WARD_INVALID);
    WARD_CHECK(ac_storage_discard(&g, NULL) == WARD_INVALID);
    WARD_CHECK(ac_storage_install(&g, NULL, AC_STORAGE_PRIMARY) == WARD_INVALID);
    ac_storage_change c = {AC_STORAGE_B, {0}, {2, 1, 0}};
    WARD_CHECK(ac_storage_stage(&g, &c) == WARD_INVALID);
    c.after.token = 9;
    WARD_CHECK(ac_storage_observe(&g, AC_STORAGE_B, &proof) == WARD_OK);
    WARD_CHECK(!proof.live[0].token && !proof.staged[1].operation);
    WARD_CHECK(!renameat(root, child, root, "gone"));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_TRUST);
    WARD_CHECK(!renameat(root, "gone", root, child));
    WARD_CHECK(!fchmod(dir, 0750));
    WARD_CHECK(ac_storage_stage(&g, &c) == WARD_TRUST);
    WARD_CHECK(!fchmod(dir, 0700));
    WARD_CHECK(!fchmodat(dir, ".beta", 0644, 0));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_TRUST);
    WARD_CHECK(!fchmodat(dir, ".beta", 0600, 0));
    WARD_CHECK(!renameat(dir, ".beta", dir, "old-lock"));
    int other = openat(dir, ".beta", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    WARD_CHECK(other >= 0 && !close(other));
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_TRUST);
    WARD_CHECK(!unlinkat(dir, ".beta", 0) && !renameat(dir, "old-lock", dir, ".beta"));
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    fd = openat(dir, ".beta", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(fd >= 0 && write(fd, "x", 1) == 1 && !close(fd));
    WARD_CHECK(ac_storage_acquire(root, 2, &g) == WARD_TRUST);
    WARD_CHECK(!unlinkat(dir, ".beta", 0) && !symlinkat(".alpha", dir, ".beta"));
    WARD_CHECK(ac_storage_acquire(root, 2, &g) == WARD_TRUST);
    WARD_CHECK(!unlinkat(dir, ".beta", 0));
    WARD_CHECK(ac_storage_acquire(root, 2, &g) == WARD_OK);
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    return 0;
}

static int evidence(int root, int dir)
{
    ac_storage_guard g;
    ac_storage_change c = {AC_STORAGE_B, {0}, {42, 4, 17}};
    ac_storage_evidence e;
    ac_storage_value v;
    WARD_CHECK(ac_storage_acquire(root, 2, &g) == WARD_OK);
    WARD_CHECK(ac_storage_stage(&g, &c) == WARD_OK);
    WARD_CHECK(ac_storage_observe(&g, AC_STORAGE_B, &e) == WARD_OK);
    WARD_CHECK(!e.live[0].generation && e.staged[0].token == 17 && e.staged[1].operation == 42);
    int fd = openat(dir, ".beta.copy.stage", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    unsigned char bytes[32];
    WARD_CHECK(fd >= 0 && pread(fd, bytes, sizeof(bytes), 0) == (ssize_t)sizeof(bytes));
    const off_t fields[] = {0, 4, 8, 16, 24};
    for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); ++i) {
        off_t p = fields[i];
        WARD_CHECK(pwrite(fd, "\0", 1, p) == 1);
        WARD_CHECK(ac_storage_observe(&g, AC_STORAGE_B, &e) == WARD_CORRUPT);
        WARD_CHECK(!e.staged[0].token && !e.staged[1].token && !e.live[0].generation);
        WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_PRIMARY) == WARD_CORRUPT);
        WARD_CHECK(ac_storage_discard(&g, &c) == WARD_CORRUPT);
        WARD_CHECK(pwrite(fd, bytes + p, 1, p) == 1);
    }
    WARD_CHECK(!close(fd));
    /* Only the primary may be published first. A misplaced backup or a
     * duplicate staged image cannot be treated as an idempotent success. */
    WARD_CHECK(!renameat(dir, ".beta.copy.stage", dir, "beta.copy"));
    WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_PRIMARY) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_UNCERTAIN && !v.token);
    WARD_CHECK(!renameat(dir, "beta.copy", dir, ".beta.copy.stage"));
    WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_PRIMARY) == WARD_OK);
    WARD_CHECK(ac_storage_stage(&g, &c) == WARD_UNCERTAIN);
    fd = openat(dir, ".beta.stage", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    WARD_CHECK(fd >= 0 && write(fd, bytes, sizeof(bytes)) == (ssize_t)sizeof(bytes) && !close(fd));
    WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_PRIMARY) == WARD_UNCERTAIN);
    WARD_CHECK(!unlinkat(dir, ".beta.stage", 0));
    WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_COPY) == WARD_OK);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_B, &v) == WARD_OK && v.token == 17);
    fd = openat(dir, "beta.copy", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && pwrite(fd, "x", 1, 0) == 1 && !close(fd));
    WARD_CHECK(ac_storage_observe(&g, AC_STORAGE_B, &e) == WARD_CORRUPT && !e.live[0].token);
    WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_COPY) == WARD_CORRUPT);
    WARD_CHECK(!unlinkat(dir, "beta.dat", 0) && !unlinkat(dir, "beta.copy", 0));
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    char name[] = "acct-storage-XXXXXX";
    WARD_CHECK(mkdtemp(name));
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int root = open(name, flags);
    WARD_CHECK(root >= 0 && !mkdirat(root, child, 0700));
    int dir = openat(root, child, flags);
    WARD_CHECK(dir >= 0);
    WARD_CHECK(!process_lock(root));
    WARD_CHECK(!thread_lock(root));
    WARD_CHECK(!publication(root, dir));
    WARD_CHECK(!trust(root, dir));
    WARD_CHECK(!rejected_inputs(root, dir));
    WARD_CHECK(!evidence(root, dir));
    const char *names[] = {".domain", ".mode", ".alpha", ".beta", "alpha.dat", "alpha.copy"};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i)
        WARD_CHECK(!unlinkat(dir, names[i], 0));
    WARD_CHECK(!close(dir) && !unlinkat(root, child, AT_REMOVEDIR) && !close(root));
    WARD_CHECK(!rmdir(name));
    return 0;
}
