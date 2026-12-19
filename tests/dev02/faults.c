#include "fault.h"
#include "fixture.h"

#include <stdarg.h>

enum injection {
    NONE,
    INTERRUPT,
    READ_ERROR,
    EARLY_EOF,
    GROW,
    CLOSE_ERROR,
    READ_AND_CLOSE,
    OWNER_ERROR,
    MODE_ERROR,
    WRITE_ERROR,
    STALL,
    FILE_SYNC,
    DIR_SYNC,
    BEFORE_RENAME,
    AFTER_RENAME,
    CLEANUP_ERROR,
    SOURCE_FAILURE,
    SOURCE_STALL,
    SOURCE_OVER,
    NO_MEMORY,
    NO_VECTOR,
    DIR_FD,
    DIR_OPEN,
    DIR_READ,
    DIR_CLOSE,
    TARGET_CHANGE,
    SUBSTITUTE,
    ADD_LINK,
    DROP_TEMP,
    DIR_UNTRUSTED,
    OPEN_DENIED,
    VANISHED,
    LINK_SWAP,
    FILE_SWAP,
    INITIAL_STAT,
    FINAL_STAT,
    SEEK_ERROR,
    READ_MISSING,
    DIR_BEFORE,
    DIR_AFTER,
    DIR_CHANGED,
    META_CHANGED,
    SECONDARY_CLOSE,
    WIPE_ERROR
};

static enum injection fault;
static unsigned reads, writes, closes, syncs, renames, chunks, removals, stats, dir_closes;
static int directory;
static const char temporary[] = ".ward-00000000000000000000000000000000";

static void inject(enum injection next)
{
    fault = next;
    reads = writes = closes = syncs = renames = chunks = removals = stats = dir_closes = 0;
}

static int fail(int error)
{
    errno = error;
    return -1;
}

int fault_openat(int fd, const char *name, int flags, ...)
{
    if (fault == OPEN_DENIED) {
        return fail(EACCES);
    }
    if (fault == VANISHED || fault == LINK_SWAP) {
        return fail(fault == VANISHED ? ENOENT : ELOOP);
    }
    if ((flags & O_CREAT) != 0) {
        va_list args;
        va_start(args, flags);
        int mode = va_arg(args, int);
        va_end(args);
        int needed = O_WRONLY | O_EXCL | O_CLOEXEC | O_NOFOLLOW;
        if (mode != 0600 || (flags & needed) != needed) {
            return fail(EINVAL);
        }
        return openat(fd, name, flags, 0600);
    }
    return openat(fd, name, flags);
}

int fault_stat(int fd, struct stat *st)
{
    if (fd == directory) {
        return fstat(fd, st);
    }
    ++stats;
    if ((stats == 1 && (fault == INITIAL_STAT || fault == DIR_BEFORE)) ||
        (stats == 2 && (fault == FINAL_STAT || fault == DIR_AFTER))) {
        return fail(EIO);
    }
    if (fstat(fd, st) != 0) {
        return -1;
    }
    if (fault == FILE_SWAP || (fault == DIR_CHANGED && stats == 2)) {
        st->st_ino ^= 1u;
    }
    if ((fault == META_CHANGED && stats == 2) || (fault == DIR_UNTRUSTED && stats == 1)) {
        st->st_mode ^= 0002;
    }
    return 0;
}

off_t fault_seek(int fd, off_t offset, int whence)
{
    return fault == SEEK_ERROR ? fail(EIO) : lseek(fd, offset, whence);
}

ward_err_t fault_wipe(void *data, size_t size)
{
    return fault == WIPE_ERROR ? WARD_INTERNAL : ward_memzero(data, size);
}

ssize_t ward_entropy_chunk(void *dst, size_t size)
{
    ++chunks;
    if (fault == INTERRUPT && chunks == 1) {
        return fail(EINTR);
    }
    if (chunks == 2 && (fault == SOURCE_FAILURE || fault == WIPE_ERROR)) {
        return fail(EIO);
    }
    if (chunks == 2 && fault == SOURCE_STALL) {
        return 0;
    }
    if (fault == SOURCE_OVER) {
        return (ssize_t)size + 1;
    }
    size_t n = size > 19 ? 19 : size;
    memset(dst, size == 16 ? 0 : 0xa5, n);
    return (ssize_t)n;
}

ssize_t fault_read(int fd, void *data, size_t length)
{
    ++reads;
    if (fault == INTERRUPT && reads == 1) {
        return fail(EINTR);
    }
    if ((fault == READ_ERROR || fault == READ_AND_CLOSE) && reads == 2) {
        return fail(EIO);
    }
    if (fault == READ_MISSING) {
        return fail(ENOENT);
    }
    if (fault == EARLY_EOF && reads == 2) {
        return 0;
    }
    ssize_t n = read(fd, data, length > 2 ? 2 : length);
    if (fault == GROW && n == 0) {
        memset(data, 1, 1);
        return 1;
    }
    return n;
}

ssize_t fault_write(int fd, const void *data, size_t length)
{
    ++writes;
    struct stat live;
    if (fstat(fd, &live) != 0 || (live.st_mode & 0077) != 0 || live.st_uid != geteuid()) {
        return fail(EACCES);
    }
    if (fault == INTERRUPT && writes == 1) {
        return fail(EINTR);
    }
    if (writes == 2 &&
        (fault == WRITE_ERROR || fault == CLEANUP_ERROR || fault == SECONDARY_CLOSE)) {
        return fail(ENOSPC);
    }
    if (fault == STALL) {
        return 0;
    }
    return write(fd, data, length > 2 ? 2 : length);
}

int fault_close(int fd)
{
    ++closes;
    int rc = close(fd);
    if (fault == CLOSE_ERROR || fault == READ_AND_CLOSE || fault == SECONDARY_CLOSE) {
        return fail(EBADF);
    }
    return rc;
}

int fault_sync(int fd)
{
    ++syncs;
    if ((fault == FILE_SYNC && syncs == 1) || (fault == DIR_SYNC && syncs == 2)) {
        return fail(EIO);
    }
    if (fault == TARGET_CHANGE && fchmodat(directory, "current", 0400, 0) < 0) {
        return -1;
    }
    if (fault == ADD_LINK && linkat(directory, temporary, directory, "alias", 0) != 0) {
        return -1;
    }
    if (fault == DROP_TEMP && unlinkat(directory, temporary, 0) != 0) {
        return -1;
    }
    if (fault == SUBSTITUTE) {
        if (unlinkat(directory, temporary, 0) < 0 ||
            !seed_file((ward_dir_t){directory, geteuid()}, temporary, "foreign")) {
            return fail(EIO);
        }
    }
    return fsync(fd);
}

int fault_rename(int olddir, const char *oldname, int newdir, const char *newname)
{
    ++renames;
    if (fault == BEFORE_RENAME) {
        return fail(EIO);
    }
    int rc = renameat(olddir, oldname, newdir, newname);
    if (rc == 0 && fault == AFTER_RENAME) {
        return fail(EIO);
    }
    return rc;
}

int fault_unlink(int fd, const char *name, int flags)
{
    ++removals;
    return fault == CLEANUP_ERROR ? fail(EPERM) : unlinkat(fd, name, flags);
}

int fault_chown(int fd, uid_t uid, gid_t gid)
{
    return fault == OWNER_ERROR ? fail(EPERM) : fchown(fd, uid, gid);
}

int fault_chmod(int fd, mode_t mode)
{
    return fault == MODE_ERROR ? fail(EACCES) : fchmod(fd, mode);
}

void *fault_malloc(size_t length)
{
    return fault == NO_MEMORY ? NULL : malloc(length);
}

void *fault_realloc(void *data, size_t length)
{
    return fault == NO_VECTOR ? NULL : realloc(data, length);
}

int fault_dirfd(DIR *dir)
{
    return fault == DIR_FD ? fail(EBADF) : dirfd(dir);
}

DIR *fault_fdopendir(int fd)
{
    if (fault == DIR_OPEN) {
        errno = EMFILE;
        return NULL;
    }
    return fdopendir(fd);
}

struct dirent *fault_readdir(DIR *dir)
{
    struct dirent *entry = readdir(dir);
    if (entry == NULL && fault == DIR_READ) {
        errno = EIO;
    }
    return entry;
}

int fault_closedir(DIR *dir)
{
    ++dir_closes;
    int rc = closedir(dir);
    return fault == DIR_CLOSE ? fail(EIO) : rc;
}

static int entropy(void)
{
    unsigned char buf[60];
    inject(INTERRUPT);
    WARD_CHECK(ward_rand_bytes(buf, sizeof(buf)) == WARD_OK && chunks == 5);
    for (size_t i = 0; i < sizeof(buf); ++i) {
        WARD_CHECK(buf[i] == 0xa5);
    }
    const enum injection failures[] = {SOURCE_FAILURE, SOURCE_STALL, SOURCE_OVER, WIPE_ERROR};
    for (size_t i = 0; i < sizeof(failures) / sizeof(failures[0]); ++i) {
        memset(buf, 1, sizeof(buf));
        inject(failures[i]);
        WARD_CHECK(ward_rand_bytes(buf, sizeof(buf)) == WARD_ENTROPY);
        for (size_t j = 0; j < sizeof(buf); ++j) {
            WARD_CHECK(buf[j] == 0);
        }
    }
    return 0;
}

static int input(ward_dir_t dir)
{
    WARD_CHECK(seed_file(dir, "a.conf", "abcdef"));
    inject(INTERRUPT);
    WARD_CHECK(matches(dir, LEAF("a.conf"), "abcdef") && reads == 5 && closes == 1);
    const struct {
        enum injection fault;
        ward_err_t status;
    } cases[] = {{READ_ERROR, WARD_IO},       {EARLY_EOF, WARD_CONCURRENT_MOD},
                 {GROW, WARD_CONCURRENT_MOD}, {CLOSE_ERROR, WARD_IO},
                 {READ_AND_CLOSE, WARD_IO},   {NO_MEMORY, WARD_NOMEM},
                 {READ_MISSING, WARD_IO},     {INITIAL_STAT, WARD_IO},
                 {FINAL_STAT, WARD_IO},       {FILE_SWAP, WARD_CONCURRENT_MOD},
                 {SEEK_ERROR, WARD_IO}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        ward_blob_t b;
        memset(&b, 0xa5, sizeof(b));
        inject(cases[i].fault);
        WARD_CHECK(ward_fs_read_file(dir, LEAF("a.conf"), 6, &b) == cases[i].status);
        WARD_CHECK(closes == 1 && b.block.data == NULL && b.length == 0 && b.block.capacity == 0);
        if (fault == READ_AND_CLOSE) {
            WARD_CHECK(errno == EIO);
        }
    }
    ward_file_t file;
    inject(VANISHED);
    WARD_CHECK(ward_fs_open_file(dir, LEAF("a.conf"), 6, &file) == WARD_CONCURRENT_MOD &&
               file.fd == -1);
    inject(LINK_SWAP);
    WARD_CHECK(ward_fs_open_file(dir, LEAF("a.conf"), 6, &file) == WARD_TRUST && file.fd == -1);
    inject(OPEN_DENIED);
    ward_names_t names;
    WARD_CHECK(ward_fs_list_conf_d(dir, 1, 7, &names) == WARD_PERM && !names.names);
    inject(DIR_UNTRUSTED);
    WARD_CHECK(ward_fs_list_conf_d(dir, 1, 7, &names) == WARD_TRUST && !names.names);
    WARD_CHECK(closes == 1 && dir_closes == 0);
    inject(DIR_CHANGED);
    WARD_CHECK(ward_fs_list_conf_d(dir, 1, 7, &names) == WARD_CONCURRENT_MOD && !names.names);
    const enum injection errors[] = {NO_MEMORY, NO_VECTOR, DIR_OPEN,   DIR_FD,
                                     DIR_READ,  DIR_CLOSE, DIR_BEFORE, DIR_AFTER};
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
        inject(errors[i]);
        ward_names_t list;
        memset(&list, 0xa5, sizeof(list));
        ward_err_t expected = i < 2 ? WARD_NOMEM : WARD_IO;
        WARD_CHECK(ward_fs_list_conf_d(dir, 1, 7, &list) == expected);
        WARD_CHECK(!list.names && !list.bytes && !list.count);
        int direct_close = fault == DIR_OPEN || fault == DIR_BEFORE;
        WARD_CHECK(closes == (direct_close ? 1u : 0u));
        WARD_CHECK(dir_closes == (direct_close ? 0u : 1u));
    }
    WARD_CHECK(unlinkat(dir.fd, "a.conf", 0) == 0);
    return 0;
}

static int publication(ward_dir_t dir)
{
    ward_leaf_t target = LEAF("current");
    static const struct {
        enum injection fault;
        ward_err_t status;
        int cause;
    } cases[] = {{OWNER_ERROR, WARD_PERM, EPERM},
                 {FINAL_STAT, WARD_IO, EIO},
                 {META_CHANGED, WARD_TRUST, 0},
                 {MODE_ERROR, WARD_PERM, EACCES},
                 {WRITE_ERROR, WARD_NOSPC, ENOSPC},
                 {STALL, WARD_IO, EIO},
                 {FILE_SYNC, WARD_IO, EIO},
                 {CLOSE_ERROR, WARD_IO, EBADF},
                 {BEFORE_RENAME, WARD_IO, EIO},
                 {TARGET_CHANGE, WARD_CONCURRENT_MOD, 0},
                 {DIR_SYNC, WARD_UNCERTAIN, EIO},
                 {AFTER_RENAME, WARD_UNCERTAIN, EIO},
                 {INTERRUPT, WARD_OK, 0}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        WARD_CHECK(seed_file(dir, "current", "old"));
        struct stat old;
        WARD_CHECK(fstatat(dir.fd, "current", &old, AT_SYMLINK_NOFOLLOW) == 0);
        ward_publish_t opt = {&old, getegid(), 0644};
        ward_publish_result_t result;
        inject(cases[i].fault);
        WARD_CHECK(ward_fs_atomic_write(dir, target, "fresh", 5, opt, &result) == cases[i].status);
        WARD_CHECK(result.cause_errno == cases[i].cause && !result.cleanup_errno && closes == 1);
        int changed = cases[i].status == WARD_UNCERTAIN || cases[i].status == WARD_OK;
        WARD_CHECK(result.state == (changed ? (fault == INTERRUPT ? WARD_DURABLE : WARD_VERIFY)
                                            : WARD_UNPUBLISHED));
        WARD_CHECK(renames == (changed || fault == BEFORE_RENAME ? 1u : 0u));
        WARD_CHECK(removals == (changed ? 0u : 1u));
        if (fault == INTERRUPT) {
            WARD_CHECK(writes == 4 && syncs == 2);
        }
        inject(NONE);
        WARD_CHECK(matches(dir, target, changed ? "fresh" : "old"));
        WARD_CHECK(unlinkat(dir.fd, "current", 0) == 0);
    }
    return 0;
}

int main(void)
{
    char path[] = "faults-XXXXXX";
    WARD_CHECK(mkdtemp(path) != NULL);
    directory = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ward_dir_t dir = {directory, geteuid()};
    WARD_CHECK(directory >= 0 && fchmod(directory, 0700) == 0);
    WARD_CHECK(entropy() == 0 && input(dir) == 0 && publication(dir) == 0);
    ward_publish_t opt = {NULL, getegid(), 0600};
    ward_publish_result_t r;
    inject(OPEN_DENIED);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("new"), NULL, 0, opt, &r) == WARD_PERM);
    WARD_CHECK(!removals && !closes && r.cause_errno == EACCES);
    inject(NONE);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF(temporary), NULL, 0, opt, &r) == WARD_CONCURRENT_MOD);
    WARD_CHECK(chunks == 8 && !closes && !removals);
    inject(SECONDARY_CLOSE);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("new"), "data", 4, opt, &r) == WARD_NOSPC);
    WARD_CHECK(r.cause_errno == ENOSPC && r.cleanup_errno == EBADF && removals == 1 && closes == 1);
    WARD_CHECK(seed_file(dir, temporary, "keep"));
    inject(NONE);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("new"), "data", 4, opt, &r) == WARD_CONCURRENT_MOD);
    WARD_CHECK(chunks == 8 && !closes && !removals && matches(dir, LEAF(temporary), "keep"));
    WARD_CHECK(unlinkat(dir.fd, temporary, 0) == 0);
    inject(SOURCE_OVER);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("new"), "data", 4, opt, &r) == WARD_ENTROPY);
    WARD_CHECK(!closes && !removals && !renames);
    inject(DROP_TEMP);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("new"), "data", 4, opt, &r) == WARD_CONCURRENT_MOD);
    WARD_CHECK(!removals && !renames && r.state == WARD_UNPUBLISHED);
    inject(ADD_LINK);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("new"), "data", 4, opt, &r) == WARD_CONCURRENT_MOD);
    WARD_CHECK(!removals && !renames && r.cleanup_errno == EBUSY);
    WARD_CHECK(unlinkat(dir.fd, "alias", 0) == 0 && unlinkat(dir.fd, temporary, 0) == 0);
    inject(SUBSTITUTE);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("new"), "data", 4, opt, &r) == WARD_CONCURRENT_MOD);
    WARD_CHECK(!removals && r.cleanup_errno == EBUSY && !renames);
    WARD_CHECK(matches(dir, LEAF(temporary), "foreign") && unlinkat(dir.fd, temporary, 0) == 0);
    inject(CLEANUP_ERROR);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("new"), "data", 4, opt, &r) == WARD_NOSPC);
    WARD_CHECK(r.cause_errno == ENOSPC && r.cleanup_errno == EPERM && removals == 1);
    WARD_CHECK(unlinkat(dir.fd, temporary, 0) == 0);
    WARD_CHECK(close(dir.fd) == 0 && rmdir(path) == 0);
    return 0;
}
