#include "storage.h"
#include "storage_fault.h"
#include "ward_test.h"

#include <errno.h>
#include <stdlib.h>

/* One ordinary-user fixture, one thread. Inject failures or conflicting
 * device evidence, never a successful substitute operation. A failing
 * close or restoration still performs the real cleanup exactly once. */
typedef enum {
    STAT_FD,
    STAT_NAME,
    LOCK,
    SYNC,
    CLOSE,
    MOVE,
    UNLINK,
    EMPTY,
    ADD,
    MASK,
    CANCEL,
    UNLOCK,
    SITES
} site;
static unsigned pending[SITES];
static enum { LOCAL_DEVICE, MOVED_LOCK, MOVED_PARENT } device;

static int observed(int rc, struct stat *out)
{
    /* Descriptor and name still agree with each other, but not with the
     * pinned device. No mounts or changes to real metadata are needed. */
    if (!rc && ((device == MOVED_LOCK && S_ISREG(out->st_mode)) ||
                (device == MOVED_PARENT && S_ISDIR(out->st_mode))))
        out->st_dev = out->st_dev ? 0 : 1;
    return rc;
}

static int trip(site where)
{
    if (!pending[where] || --pending[where])
        return 0;
    errno = EIO;
    return 1;
}

int test_store_fstat(int fd, struct stat *out)
{
    return trip(STAT_FD) ? -1 : observed(fstat(fd, out), out);
}
int test_store_statat(int fd, const char *path, struct stat *out, int flags)
{
    return trip(STAT_NAME) ? -1 : observed(fstatat(fd, path, out, flags), out);
}
int test_store_lock(int fd, int cmd, struct flock *lock)
{
    return trip(LOCK) ? -1 : fcntl(fd, cmd, lock);
}
int test_store_sync(int fd)
{
    return trip(SYNC) ? -1 : fsync(fd);
}
int test_store_close(int fd)
{
    int rc = close(fd);
    return trip(CLOSE) ? -1 : rc;
}
int test_store_rename(int from, const char *old_name, int to, const char *new_name)
{
    return trip(MOVE) ? -1 : renameat(from, old_name, to, new_name);
}
int test_store_unlink(int fd, const char *name, int flags)
{
    return trip(UNLINK) ? -1 : unlinkat(fd, name, flags);
}
int test_store_empty(sigset_t *set)
{
    return trip(EMPTY) ? -1 : sigemptyset(set);
}
int test_store_add(sigset_t *set, int number)
{
    return trip(ADD) ? -1 : sigaddset(set, number);
}
int test_store_mask(int how, const sigset_t *set, sigset_t *old)
{
    if (how == SIG_BLOCK && trip(MASK))
        return EIO;
    int rc = pthread_sigmask(how, set, old);
    return how == SIG_SETMASK && trip(MASK) ? EIO : rc;
}
int test_store_cancel(int state, int *old)
{
    if (old && trip(CANCEL))
        return EIO;
    int rc = pthread_setcancelstate(state, old);
    return !old && trip(CANCEL) ? EIO : rc;
}
int test_store_unlock(pthread_mutex_t *mutex)
{
    int rc = pthread_mutex_unlock(mutex);
    return trip(UNLOCK) ? EIO : rc;
}

static int restored(int root)
{
    ac_storage_guard g;
    for (unsigned i = 0; i < SITES; ++i)
        WARD_CHECK(!pending[i]);
    WARD_CHECK(!ac_storage_acquire(root, 1, &g));
    WARD_CHECK(ac_storage_owned(&g));
    WARD_CHECK(!ac_storage_release(&g));
    return 0;
}

static int guards(int root)
{
    const struct {
        site where;
        unsigned at;
        ward_err_t expected;
    } acquisition[] = {
        {EMPTY, 1, WARD_INTERNAL},  {ADD, 1, WARD_INTERNAL}, {ADD, 2, WARD_INTERNAL},
        {ADD, 3, WARD_INTERNAL},    {ADD, 4, WARD_INTERNAL}, {MASK, 1, WARD_INTERNAL},
        {CANCEL, 1, WARD_INTERNAL}, {STAT_FD, 1, WARD_IO},   {STAT_FD, 2, WARD_IO},
        {STAT_FD, 3, WARD_TRUST},   {STAT_NAME, 1, WARD_IO}, {STAT_NAME, 2, WARD_IO},
        {LOCK, 1, WARD_IO},         {LOCK, 3, WARD_IO}};
    ac_storage_guard g;
    for (size_t i = 0; i < sizeof(acquisition) / sizeof(*acquisition); ++i) {
        pending[acquisition[i].where] = acquisition[i].at;
        WARD_CHECK(ac_storage_acquire(root, 1, &g) == acquisition[i].expected);
        WARD_CHECK(!ac_storage_owned(&g) && !restored(root));
    }
    device = MOVED_LOCK;
    WARD_CHECK(ac_storage_acquire(root, 1, &g) == WARD_TRUST);
    device = LOCAL_DEVICE;
    WARD_CHECK(!ac_storage_acquire(root, 1, &g));
    device = MOVED_LOCK;
    WARD_CHECK(ac_storage_revalidate(&g, AC_STORAGE_A) == WARD_TRUST);
    device = MOVED_PARENT;
    WARD_CHECK(ac_storage_revalidate(&g, AC_STORAGE_A) == WARD_TRUST);
    device = LOCAL_DEVICE;
    WARD_CHECK(!ac_storage_revalidate(&g, AC_STORAGE_A) && !ac_storage_release(&g));
    const site release[] = {CLOSE, CLOSE, CLOSE, UNLOCK, MASK, CANCEL};
    const unsigned call[] = {1, 4, 5, 1, 1, 1};
    for (size_t i = 0; i < sizeof(release) / sizeof(*release); ++i) {
        WARD_CHECK(!ac_storage_acquire(root, 1, &g));
        pending[release[i]] = call[i];
        WARD_CHECK(ac_storage_release(&g) == (release[i] == CLOSE ? WARD_IO : WARD_INTERNAL));
        WARD_CHECK(!ac_storage_owned(&g) && !restored(root));
    }
    /* A previously detected trust failure takes precedence over a later
     * close error. The lock descriptors are all released in either case. */
    for (unsigned at = 1; at <= 3; ++at) {
        pending[STAT_FD] = 3;
        pending[CLOSE] = at;
        WARD_CHECK(ac_storage_acquire(root, 1, &g) == WARD_TRUST);
        WARD_CHECK(!restored(root));
    }
    return 0;
}

static int publication(int root)
{
    ac_storage_guard g;
    ac_storage_change c = {AC_STORAGE_A, {0}, {5, 1, 43}};
    ac_storage_value v;
    WARD_CHECK(!ac_storage_acquire(root, 1, &g));
    pending[SYNC] = 1;
    WARD_CHECK(ac_storage_stage(&g, &c) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_NOENT);
    pending[UNLINK] = 1;
    WARD_CHECK(ac_storage_discard(&g, &c) == WARD_UNCERTAIN);
    pending[SYNC] = 1;
    WARD_CHECK(ac_storage_discard(&g, &c) == WARD_UNCERTAIN);
    pending[SYNC] = 2;
    WARD_CHECK(ac_storage_discard(&g, &c) == WARD_UNCERTAIN);
    WARD_CHECK(!ac_storage_discard(&g, &c));
    WARD_CHECK(!ac_storage_stage(&g, &c));
    pending[MOVE] = 1;
    WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_PRIMARY) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_NOENT);
    pending[SYNC] = 1;
    WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_PRIMARY) == WARD_UNCERTAIN);
    WARD_CHECK(ac_storage_read(&g, AC_STORAGE_A, &v) == WARD_UNCERTAIN && !v.token);
    WARD_CHECK(!ac_storage_install(&g, &c, AC_STORAGE_PRIMARY));
    pending[SYNC] = 1;
    WARD_CHECK(ac_storage_install(&g, &c, AC_STORAGE_COPY) == WARD_UNCERTAIN);
    WARD_CHECK(!ac_storage_install(&g, &c, AC_STORAGE_COPY));
    WARD_CHECK(!ac_storage_read(&g, AC_STORAGE_A, &v) && v.token == 43 && v.operation == 5);
    WARD_CHECK(!ac_storage_release(&g) && !restored(root));
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    char name[] = "acct-storage-faults-XXXXXX";
    const char *child = "offline-fixture";
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    WARD_CHECK(mkdtemp(name));
    int root = open(name, flags);
    WARD_CHECK(root >= 0 && !mkdirat(root, child, 0700));
    int dir = openat(root, child, flags);
    WARD_CHECK(dir >= 0 && !guards(root) && !publication(root));
    const char *names[] = {".domain", ".mode", ".alpha", "alpha.dat", "alpha.copy"};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i)
        WARD_CHECK(!unlinkat(dir, names[i], 0));
    WARD_CHECK(!close(dir) && !unlinkat(root, child, AT_REMOVEDIR) && !close(root));
    WARD_CHECK(!rmdir(name));
    return 0;
}
