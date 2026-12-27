#include "home_stage.h"
#include "home_stage_fault.h"
#include "ward_test.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* One writer and one file. Its required barriers are unambiguous even on a
 * filesystem that enumerates directory entries in a different order. */
typedef enum {
    NORMAL,
    INTERRUPT,
    SHORT_WRITE,
    STALL,
    WRITE_ERROR,
    PARTIAL_FULL,
    CHILD_ERROR,
    STAGE_COLLISION,
    STAGE_DENIED,
    LATE_TARGET,
    BUSY_FILE,
    CLOSE_ERROR,
    MODE_ERROR,
    SYNC_ERROR,
    SHORT_COPY,
    OPEN_STREAM,
    READ_STREAM,
    CLOSE_STREAM,
    SKIP_CHILD,
    REPEAT_CHILD,
    EXTRA_CHILD,
    MISSING_FILE,
    WRONG_SIZE,
    OVER_LIMIT,
    WRONG_VERSION,
    WRONG_BYTES
} scenario;
enum { BARRIERS = 4, MODE_CALLS = 3, RETRIES = 8 };
typedef struct {
    scenario fault;
    size_t target, writes, syncs, modes, traversals;
    DIR *selected;
    struct dirent *repeat;
    int fired, writer;
    struct stat synced[BARRIERS], failed_mode, late;
} injection;
static injection io;
static const unsigned char note[] = {0x54, 0, 0xff, 0x0a, 0x1a, 0x00, 0x39};
static const int directory = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;

static int inject_error(int error)
{
    io.fired = 1;
    errno = error;
    return -1;
}

/* Only change the observed result. The underlying fixture is untouched. */
ward_err_t test_stage_read(ward_dir_t dir, ward_leaf_t name, size_t limit, ward_blob_t *out)
{
    if ((io.fault == MISSING_FILE || io.fault == BUSY_FILE) && io.traversals == io.target &&
        !io.fired) {
        *out = (ward_blob_t){0};
        io.fired = 1;
        return io.fault == BUSY_FILE ? WARD_BUSY : WARD_NOENT;
    }
    ward_err_t rc = ward_fs_read_file(dir, name, limit, out);
    if (rc || io.traversals != io.target || io.fired || !out->length)
        return rc;
    switch (io.fault) {
    case WRONG_SIZE:
        --out->length;
        break;
    case OVER_LIMIT:
        out->length = limit + 1;
        break;
    case WRONG_VERSION:
        out->info.st_mode ^= 0100;
        break;
    case WRONG_BYTES:
        ((unsigned char *)out->block.data)[0] ^= 1;
        break;
    default:
        return rc;
    }
    io.fired = 1;
    return rc;
}

/* The single branch fixture visits the root and sub in that order for
 * capture, source verification and staged verification. An injected EOF
 * must never turn a missing child into a successful partial verification. */
DIR *test_stage_opendir(int fd)
{
    ++io.traversals;
    if (io.traversals == io.target && io.fault == OPEN_STREAM) {
        (void)inject_error(EMFILE);
        return NULL;
    }
    DIR *stream = fdopendir(fd);
    if (io.traversals == io.target)
        io.selected = stream;
    return stream;
}

struct dirent *test_stage_readdir(DIR *stream)
{
    if (io.selected != stream)
        return readdir(stream);
    if (io.repeat) {
        struct dirent *again = io.repeat;
        io.repeat = NULL;
        return again;
    }
    if (io.fault == READ_STREAM) {
        (void)inject_error(EIO);
        return NULL;
    }
    struct dirent *item = readdir(stream);
    if (!item || io.fired || strcmp(item->d_name, "note"))
        return item;
    if (io.fault == SKIP_CHILD) {
        io.fired = 1;
        errno = 0;
        return NULL;
    }
    if (io.fault == REPEAT_CHILD) {
        io.fired = 1;
        io.repeat = item;
    }
    if (io.fault == EXTRA_CHILD) {
        static struct dirent extra;
        io.fired = 1;
        memcpy(extra.d_name, "vote", sizeof("vote"));
        return &extra;
    }
    return item;
}

int test_stage_closedir(DIR *stream)
{
    int selected = io.selected == stream;
    if (selected)
        io.selected = NULL;
    int rc = closedir(stream);
    return selected && io.fault == CLOSE_STREAM && !rc ? inject_error(EIO) : rc;
}

ssize_t test_stage_write(int fd, const void *data, size_t size)
{
    io.writer = fd;
    ++io.writes;
    if (io.fault == INTERRUPT && io.writes <= io.target)
        return inject_error(EINTR);
    if (!io.fired && size) {
        if (io.fault == STALL) {
            io.fired = 1;
            return 0;
        }
        if (io.fault == WRITE_ERROR)
            return inject_error(EIO);
        if (io.fault == SHORT_WRITE && size > 1) {
            io.fired = 1;
            return write(fd, data, 1);
        }
        if (io.fault == PARTIAL_FULL) {
            if (io.writes == 1)
                return write(fd, data, 1);
            return inject_error(ENOSPC);
        }
    }
    return write(fd, data, size);
}

int test_stage_sync(int fd)
{
    size_t index = io.syncs++;
    if (index < BARRIERS && fstat(fd, &io.synced[index]))
        return -1;
    if (io.fault == SHORT_COPY) {
        /* Simulate a shorter file immediately before its final stat. Stop
         * on a later barrier if the writer missed the length mismatch. */
        if (index || ftruncate(fd, (off_t)io.target))
            return inject_error(EIO);
        io.fired = 1;
    }
    if (io.fault == SYNC_ERROR && io.syncs == io.target)
        return inject_error(EIO);
    return fsync(fd);
}

int test_stage_mkdir(int fd, const char *name, mode_t mode)
{
    if (!io.fired && !strcmp(name, ".home-stage")) {
        if (io.fault == LATE_TARGET) {
            if (mkdirat(fd, name, mode) || mkdirat(fd, "home", 0700) ||
                fstatat(fd, "home", &io.late, AT_SYMLINK_NOFOLLOW))
                return -1;
            io.fired = 1;
            return 0;
        }
        if (io.fault == STAGE_DENIED)
            return inject_error(EACCES);
        if (io.fault == STAGE_COLLISION) {
            /* A second creator took the name after the negative lookup. */
            if (mkdirat(fd, name, mode))
                return -1;
            return inject_error(EEXIST);
        }
    }
    if (io.fault == CHILD_ERROR && !io.fired && !strcmp(name, "sub"))
        return inject_error(ENOSPC);
    return mkdirat(fd, name, mode);
}

int test_stage_mode(int fd, mode_t mode)
{
    ++io.modes;
    if (io.fault == MODE_ERROR && io.modes == io.target) {
        if (fstat(fd, &io.failed_mode))
            return -1;
        return inject_error(EPERM);
    }
    return fchmod(fd, mode);
}

int test_stage_close(int fd)
{
    /* Simulate a delayed output error. Never retry a real close or affect a
     * read descriptor, directory iterator or lock. */
    int inject = io.fault == CLOSE_ERROR && !io.fired && io.writes && io.writer == fd &&
                 (fcntl(fd, F_GETFL) & O_ACCMODE) == O_WRONLY;
    int rc = close(fd);
    return inject && !rc ? inject_error(EIO) : rc;
}

static int same(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static int absent(int dir, const char *name)
{
    struct stat st;
    return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

static int read_note(int dir, size_t bytes, struct stat *st)
{
    unsigned char data[sizeof(note)];
    int fd = openat(dir, "note", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    WARD_CHECK(fd >= 0 && !fstat(fd, st) && S_ISREG(st->st_mode));
    WARD_CHECK(st->st_uid == geteuid() && st->st_nlink == 1 && (st->st_mode & 07777) == 0600);
    WARD_CHECK(bytes <= sizeof(data) && st->st_size == (off_t)bytes);
    WARD_CHECK(read(fd, data, sizeof(data)) == (ssize_t)bytes && !memcmp(data, note, bytes));
    WARD_CHECK(!close(fd));
    return 0;
}

static int refuse_residue(int root, int dir, ac_home_stage_plan plan, const struct stat *stage)
{
    /* Even complete bytes left by a failed parent sync are not evidence.
     * Reacquire the guard and try both the original and a fresh operation. */
    ac_storage_guard guard;
    WARD_CHECK(!ac_storage_acquire(root, 1u << AC_STORAGE_A, &guard));
    io = (injection){0};
    for (unsigned i = 0; i < 2; ++i) {
        ac_home_stage_result retry = {0};
        WARD_CHECK(ac_home_stage_prepare(&guard, &plan, &retry) == WARD_BUSY);
        WARD_CHECK(retry.cause == AC_STAGE_RESIDUE);
        WARD_CHECK(retry.state == AC_STAGE_REVIEW && !retry.evidence && !retry.entries &&
                   !retry.bytes);
        WARD_CHECK(ac_home_stage_verify(&guard, &plan, &retry) != WARD_OK);
        WARD_CHECK(retry.cause == AC_STAGE_RESIDUE);
        ac_home_stage_drop(&retry);
        struct stat after;
        WARD_CHECK(!fstatat(dir, ".home-stage", &after, AT_SYMLINK_NOFOLLOW) &&
                   same(stage, &after) && absent(dir, "home") && !io.writes && !io.syncs &&
                   !io.modes);
        ++plan.operation.number;
    }
    WARD_CHECK(!ac_storage_release(&guard));
    return 0;
}

static int exercise(int root, int dir, int source, scenario fault, size_t target)
{
    const ac_home_stage_plan plan = {.operation = {7, 11},
                                     .subject = {{9, 8, 7}, 2, 3},
                                     .epoch = 4,
                                     .config = 5,
                                     .home_mode = 0700,
                                     .max_entries = AC_STAGE_ENTRIES,
                                     .max_bytes = AC_STAGE_BYTES};
    ac_storage_guard guard;
    WARD_CHECK(!ac_storage_acquire(root, 1u << AC_STORAGE_A, &guard));
    ac_home_stage_result result = {.cause = AC_STAGE_MISSING};
    io = (injection){.fault = fault, .target = target};
    ward_err_t rc = ac_home_stage_prepare(&guard, &plan, &result);
    WARD_CHECK(io.fired == (fault != NORMAL) && io.syncs <= BARRIERS);
    WARD_CHECK(result.cause == (fault == STAGE_COLLISION ? AC_STAGE_RESIDUE
                                : fault == LATE_TARGET   ? AC_STAGE_OCCUPIED
                                                         : AC_STAGE_UNCLASSIFIED));
    if (fault == LATE_TARGET) {
        struct stat present;
        WARD_CHECK(rc == WARD_BUSY && result.state == AC_STAGE_REVIEW);
        WARD_CHECK(!fstatat(dir, "home", &present, AT_SYMLINK_NOFOLLOW) &&
                   same(&io.late, &present) && !io.writes && !io.syncs);
        WARD_CHECK(!unlinkat(dir, "home", AT_REMOVEDIR));
    }
    if (fault == BUSY_FILE)
        WARD_CHECK(rc == WARD_BUSY);
    /* A missing descendant or a read error does not prove the skel root is missing. */
    if (fault == MISSING_FILE || (fault == EXTRA_CHILD && target == 2))
        WARD_CHECK(rc == WARD_NOENT);
    if (fault == STAGE_COLLISION)
        WARD_CHECK(rc == WARD_BUSY && !io.modes && !io.syncs);
    int ready =
        fault == NORMAL || (fault == INTERRUPT && target <= RETRIES) || fault == SHORT_WRITE;
    if (fault == STAGE_DENIED || fault == BUSY_FILE || (fault >= OPEN_STREAM && target <= 2)) {
        struct stat original;
        if (fault == STAGE_DENIED)
            WARD_CHECK(rc == WARD_PERM && result.state == AC_STAGE_REVIEW);
        else
            WARD_CHECK(rc != WARD_OK && result.state == AC_STAGE_NONE);
        WARD_CHECK(!result.evidence && !result.entries && !result.bytes && !io.syncs &&
                   !io.writes && !io.modes);
        WARD_CHECK(absent(dir, ".home-stage") && absent(dir, "home") &&
                   !read_note(source, sizeof(note), &original));
        WARD_CHECK(!ac_storage_release(&guard));
        return 0;
    }
    if (fault >= OPEN_STREAM)
        WARD_CHECK(io.syncs == BARRIERS);
    if (fault == INTERRUPT)
        WARD_CHECK(io.writes == target + (ready ? 1u : 0u));
    if (ready) {
        WARD_CHECK(!rc && result.state == AC_STAGE_READY && result.evidence);
        WARD_CHECK(result.entries == 2 && result.bytes == sizeof(note));
        WARD_CHECK(io.syncs == BARRIERS && io.writes >= (fault == NORMAL ? 1u : 2u));
    } else {
        WARD_CHECK(rc != WARD_OK && result.state == AC_STAGE_REVIEW && !result.evidence &&
                   !result.entries && !result.bytes);
        if (fault == SYNC_ERROR)
            WARD_CHECK(io.syncs == target);
        if (fault == SHORT_COPY)
            WARD_CHECK(rc == WARD_TRUST && io.syncs == 1);
    }

    /* Compare each observed sync descriptor with the intended object,
     * including the offline-fixture directory containing the new stage. */
    int stage = openat(dir, ".home-stage", directory);
    struct stat levels[BARRIERS], original;
    WARD_CHECK(stage >= 0 && !fstat(stage, &levels[2]) && !fstat(dir, &levels[3]));
    WARD_CHECK((levels[2].st_mode & 07777) == 0700 && levels[2].st_uid == geteuid());
    WARD_CHECK(!read_note(source, sizeof(note), &original) && absent(dir, "home"));
    int sub = -1;
    if (fault == CHILD_ERROR || fault == STAGE_COLLISION || fault == LATE_TARGET) {
        WARD_CHECK(absent(stage, "sub") && !io.writes);
    } else {
        sub = openat(stage, "sub", directory);
        WARD_CHECK(sub >= 0 && !fstat(sub, &levels[1]));
        size_t bytes = fault == PARTIAL_FULL ? 1 : sizeof(note);
        if (fault == SHORT_COPY)
            bytes = target;
        if (fault == STALL || fault == WRITE_ERROR || (fault == INTERRUPT && !ready))
            bytes = 0;
        WARD_CHECK(!read_note(sub, bytes, &levels[0]) && !same(&levels[0], &original));
        if (fault == MODE_ERROR)
            WARD_CHECK(target && target <= MODE_CALLS && io.modes == target &&
                       same(&io.failed_mode, &levels[target - 1]));
        if (ready || fault == SYNC_ERROR)
            for (size_t i = 0; i < io.syncs; ++i)
                WARD_CHECK(same(&io.synced[i], &levels[i]));
    }
    WARD_CHECK((ac_home_stage_verify(&guard, &plan, &result) == WARD_OK) == ready);
    ac_home_stage_drop(&result);
    WARD_CHECK(result.cause == AC_STAGE_UNCLASSIFIED);
    WARD_CHECK(!result.evidence && !ac_storage_revalidate(&guard, AC_STORAGE_A));
    WARD_CHECK(!ac_storage_release(&guard));
    if (!ready)
        WARD_CHECK(!refuse_residue(root, dir, plan, &levels[2]));

    /* Only the fixture owner removes the known synthetic objects. */
    WARD_CHECK(absent(dir, "home"));
    if (sub >= 0) {
        struct stat remaining;
        WARD_CHECK(!fstatat(sub, "note", &remaining, AT_SYMLINK_NOFOLLOW) &&
                   same(&remaining, &levels[0]) && remaining.st_size == levels[0].st_size);
        WARD_CHECK(!unlinkat(sub, "note", 0) && !close(sub) &&
                   !unlinkat(stage, "sub", AT_REMOVEDIR));
    }
    WARD_CHECK(!close(stage) && !unlinkat(dir, ".home-stage", AT_REMOVEDIR));
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    char name[] = "acct-home-stage-faults-XXXXXX";
    WARD_CHECK(mkdtemp(name));
    int root = open(name, directory);
    WARD_CHECK(root >= 0 && !mkdirat(root, "offline-fixture", 0700));
    int dir = openat(root, "offline-fixture", directory);
    WARD_CHECK(dir >= 0 && !mkdirat(dir, "skel", 0700));
    int skel = openat(dir, "skel", directory);
    WARD_CHECK(skel >= 0 && !mkdirat(skel, "sub", 0700));
    int source = openat(skel, "sub", directory);
    WARD_CHECK(source >= 0);
    int fd = openat(source, "note", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    WARD_CHECK(fd >= 0 && write(fd, note, sizeof(note)) == (ssize_t)sizeof(note) && !close(fd));

    const scenario cases[] = {NORMAL,      SHORT_WRITE, STALL,           WRITE_ERROR, PARTIAL_FULL,
                              CHILD_ERROR, CLOSE_ERROR, STAGE_COLLISION, STAGE_DENIED};
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i)
        WARD_CHECK(!exercise(root, dir, source, cases[i], 0));
    WARD_CHECK(!exercise(root, dir, source, LATE_TARGET, 0));
    WARD_CHECK(!exercise(root, dir, source, BUSY_FILE, 2));
    WARD_CHECK(!exercise(root, dir, source, SHORT_COPY, 0));
    WARD_CHECK(!exercise(root, dir, source, SHORT_COPY, 1));
    WARD_CHECK(!exercise(root, dir, source, SHORT_COPY, sizeof(note) - 1));
    WARD_CHECK(!exercise(root, dir, source, INTERRUPT, 1));
    WARD_CHECK(!exercise(root, dir, source, INTERRUPT, RETRIES));
    WARD_CHECK(!exercise(root, dir, source, INTERRUPT, RETRIES + 1));
    for (size_t i = 1; i <= MODE_CALLS; ++i)
        WARD_CHECK(!exercise(root, dir, source, MODE_ERROR, i));
    for (size_t i = 1; i <= BARRIERS; ++i)
        WARD_CHECK(!exercise(root, dir, source, SYNC_ERROR, i));

    const scenario scans[] = {OPEN_STREAM,  READ_STREAM,   CLOSE_STREAM, SKIP_CHILD,
                              REPEAT_CHILD, EXTRA_CHILD,   MISSING_FILE, WRONG_SIZE,
                              OVER_LIMIT,   WRONG_VERSION, WRONG_BYTES};
    for (size_t i = 0; i < sizeof(scans) / sizeof(*scans); ++i) {
        if (scans[i] <= CLOSE_STREAM || (scans[i] >= EXTRA_CHILD && scans[i] <= WRONG_VERSION))
            WARD_CHECK(!exercise(root, dir, source, scans[i], 2));
        WARD_CHECK(!exercise(root, dir, source, scans[i], 4));
        WARD_CHECK(!exercise(root, dir, source, scans[i], 6));
    }
    WARD_CHECK(!unlinkat(source, "note", 0) && !close(source));
    WARD_CHECK(!unlinkat(skel, "sub", AT_REMOVEDIR) && !close(skel));
    WARD_CHECK(!unlinkat(dir, "skel", AT_REMOVEDIR));
    WARD_CHECK(!unlinkat(dir, ".domain", 0) && !unlinkat(dir, ".mode", 0) &&
               !unlinkat(dir, ".alpha", 0) && !close(dir));
    WARD_CHECK(!unlinkat(root, "offline-fixture", AT_REMOVEDIR) && !close(root) && !rmdir(name));
    return 0;
}
