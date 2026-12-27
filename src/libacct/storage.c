#include "storage.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char child[] = "offline-fixture";
static const char *const locks[] = {".domain", ".mode", ".alpha", ".beta"};
static const char *const files[][4] = {
    {"alpha.dat", "alpha.copy", ".alpha.stage", ".alpha.copy.stage"},
    {"beta.dat", "beta.copy", ".beta.stage", ".beta.copy.stage"}};
enum { LOCKS = 2 + AC_STORAGE_COUNT, RECORD_SIZE = 32, STAGE = 2 };
static pthread_mutex_t writer = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local ac_storage_guard *held, *attached;

static ward_err_t io_error(void)
{
    if (errno == ELOOP || errno == ENOTDIR)
        return WARD_TRUST;
    ward_err_t status = ward_err_from_errno(errno);
    return status == WARD_INTERNAL || status == WARD_OK ? WARD_IO : status;
}

static int private_dir(const struct stat *st)
{
    return S_ISDIR(st->st_mode) && (st->st_mode & 07777) == 0700 && st->st_uid == geteuid();
}

static int private_file(const struct stat *st)
{
    return S_ISREG(st->st_mode) && (st->st_mode & 07777) == 0600 && st->st_uid == geteuid() &&
           st->st_nlink == 1;
}

static int same_object(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static ward_err_t verify_root(const ac_storage_guard *g, dev_t *device)
{
    struct stat root, sub, named;
    if (g->dir.owner != geteuid() || !geteuid() || getuid() != geteuid() || getgid() != getegid())
        return WARD_PERM;
    if (fstat(g->parent, &root) || fstat(g->dir.fd, &sub) ||
        fstatat(g->parent, child, &named, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? WARD_TRUST : io_error();
    if (!private_dir(&root) || !private_dir(&sub) || root.st_dev != sub.st_dev ||
        !same_object(&sub, &named))
        return WARD_TRUST;
    *device = sub.st_dev;
    return WARD_OK;
}

static ward_err_t verify_lock(const ac_storage_guard *g, size_t i)
{
    struct stat actual, named;
    if (fstat(g->locks[i], &actual) || fstatat(g->dir.fd, locks[i], &named, AT_SYMLINK_NOFOLLOW))
        return WARD_TRUST;
    if (!private_file(&actual) || actual.st_dev != g->device || !same_object(&actual, &named) ||
        actual.st_size)
        return WARD_TRUST;
    return WARD_OK;
}

static ward_err_t acquire_lock(ac_storage_guard *g, size_t i)
{
    struct stat st;
    if (fstatat(g->dir.fd, locks[i], &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!private_file(&st) || st.st_dev != g->device || st.st_size)
            return WARD_TRUST;
    } else if (errno != ENOENT)
        return io_error();
    int fd =
        openat(g->dir.fd, locks[i], O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0)
        return io_error();
    g->locks[i] = fd;
    ward_err_t rc = verify_lock(g, i);
    if (rc)
        return rc;
    struct flock request = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (fcntl(fd, F_SETLK, &request) < 0)
        return errno == EACCES || errno == EAGAIN ? WARD_BUSY : io_error();
    return verify_lock(g, i);
}

static ward_err_t close_files(ac_storage_guard *g, ward_err_t rc)
{
    for (size_t i = LOCKS; i > 0; --i)
        if (g->locks[i - 1] >= 0 && close(g->locks[i - 1]) && !rc)
            rc = WARD_IO;
    if (g->dir.fd >= 0 && close(g->dir.fd) && !rc)
        rc = WARD_IO;
    if (g->parent >= 0 && close(g->parent) && !rc)
        rc = WARD_IO;
    return rc;
}

static ward_err_t unwind(ac_storage_guard *g, ward_err_t rc)
{
    rc = close_files(g, rc);
    int cancel = g->saved_cancel;
    sigset_t mask = g->saved_mask;
    held = NULL;
    *g = (ac_storage_guard){0};
    if (pthread_mutex_unlock(&writer) && !rc)
        rc = WARD_INTERNAL;
    if (pthread_sigmask(SIG_SETMASK, &mask, NULL) && !rc)
        rc = WARD_INTERNAL;
    if (pthread_setcancelstate(cancel, NULL) && !rc)
        rc = WARD_INTERNAL;
    return rc;
}

ward_err_t ac_storage_acquire(int fixture_fd, unsigned keys, ac_storage_guard *out)
{
    if (!out || fixture_fd < 0 || !keys || keys >= (1u << AC_STORAGE_COUNT))
        return WARD_INVALID;
    if (held)
        return WARD_BUSY;
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return WARD_PERM;
    sigset_t blocked;
    if (sigemptyset(&blocked) || sigaddset(&blocked, SIGINT) || sigaddset(&blocked, SIGTERM) ||
        sigaddset(&blocked, SIGHUP) || sigaddset(&blocked, SIGTSTP))
        return WARD_INTERNAL;
    ac_storage_guard g = {.dir = {-1, geteuid()}, .parent = -1, .pid = getpid(), .keys = keys};
    for (size_t i = 0; i < LOCKS; ++i)
        g.locks[i] = -1;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &g.saved_cancel))
        return WARD_INTERNAL;
    if (pthread_sigmask(SIG_BLOCK, &blocked, &g.saved_mask)) {
        (void)pthread_setcancelstate(g.saved_cancel, NULL);
        return WARD_INTERNAL;
    }
    int status = pthread_mutex_trylock(&writer);
    if (status) {
        int bad = pthread_sigmask(SIG_SETMASK, &g.saved_mask, NULL);
        if (pthread_setcancelstate(g.saved_cancel, NULL) || bad)
            return WARD_INTERNAL;
        return status == EBUSY ? WARD_BUSY : WARD_INTERNAL;
    }
    const int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    g.parent = openat(fixture_fd, ".", flags);
    if (g.parent < 0)
        return unwind(&g, io_error());
    g.dir.fd = openat(g.parent, child, flags);
    if (g.dir.fd < 0)
        return unwind(&g, io_error());
    ward_err_t rc = verify_root(&g, &g.device);
    for (size_t i = 0; i < LOCKS && !rc; ++i)
        if (i < 2 || (keys & (1u << (i - 2))))
            rc = acquire_lock(&g, i);
    if (rc)
        return unwind(&g, rc);
    *out = g;
    held = out;
    return WARD_OK;
}

int ac_storage_owned(const ac_storage_guard *g)
{
    return g && held == g && g->pid == getpid();
}

ward_err_t ac_storage_release(ac_storage_guard *g)
{
    if (!ac_storage_owned(g))
        return WARD_INVALID;
    if (attached)
        return WARD_BUSY;
    return unwind(g, WARD_OK);
}

static ward_err_t verify_selected(const ac_storage_guard *g)
{
    dev_t device = 0;
    ward_err_t rc = verify_root(g, &device);
    if (!rc && g->device != device)
        return WARD_TRUST;
    for (size_t i = 0; i < LOCKS && !rc; ++i)
        if (i < 2 || (g->keys & (1u << (i - 2))))
            rc = verify_lock(g, i);
    return rc;
}

ward_err_t ac_storage_revalidate(const ac_storage_guard *g, ac_storage_key key)
{
    if (!ac_storage_owned(g) || (unsigned)key >= AC_STORAGE_COUNT ||
        !(g->keys & (1u << (unsigned)key)))
        return WARD_INVALID;
    return verify_selected(g);
}

ward_err_t ac_storage_peer_revalidate(const ac_storage_guard *peer)
{
    if (!peer || peer != attached || peer->pid != getpid() || !ac_storage_owned(held))
        return WARD_INVALID;
    ward_err_t rc = verify_selected(held);
    return rc ? rc : verify_selected(peer);
}

/* POSIX record locks belong to the process. Even closing a second fd for
 * the same inode could release a primary lock. Reject all cross-root and
 * named lock aliases before opening the first auxiliary lock file. */
static int disjoint(const ac_storage_guard *primary, const ac_storage_guard *peer)
{
    struct stat a[2], b[2];
    if (fstat(primary->parent, &a[0]) || fstat(primary->dir.fd, &a[1]) ||
        fstat(peer->parent, &b[0]) || fstat(peer->dir.fd, &b[1]) || same_object(&b[0], &b[1]))
        return 0;
    for (size_t i = 0; i < 2; i++)
        for (size_t j = 0; j < 2; j++)
            if (same_object(&a[i], &b[j]))
                return 0;
    for (size_t i = 0; i < LOCKS; i++) {
        struct stat named;
        if (fstatat(peer->dir.fd, locks[i], &named, AT_SYMLINK_NOFOLLOW)) {
            if (errno != ENOENT)
                return 0;
            continue;
        }
        if (!private_file(&named) || named.st_dev != peer->device || named.st_size)
            return 0;
        for (size_t j = 0; j < LOCKS; j++) {
            struct stat original;
            if (fstat(primary->locks[j], &original) || same_object(&original, &named))
                return 0;
        }
    }
    return 1;
}

ward_err_t ac_storage_attach(const ac_storage_guard *primary, int parent, int child_fd,
                             ac_storage_guard *peer)
{
    if (!ac_storage_owned(primary) || !peer || peer == primary || parent < 0 || child_fd < 0)
        return WARD_INVALID;
    if (attached)
        return WARD_BUSY;
    if (ac_storage_revalidate(primary, AC_STORAGE_A) ||
        ac_storage_revalidate(primary, AC_STORAGE_B))
        return WARD_TRUST;
    const int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    ac_storage_guard g = {
        .dir = {-1, geteuid()}, .parent = -1, .keys = primary->keys, .pid = getpid()};
    for (size_t i = 0; i < LOCKS; i++)
        g.locks[i] = -1;
    g.parent = openat(parent, ".", flags);
    if (g.parent < 0)
        return io_error();
    g.dir.fd = openat(child_fd, ".", flags);
    if (g.dir.fd < 0)
        return close_files(&g, io_error());
    ward_err_t rc = verify_root(&g, &g.device);
    if (!rc && !disjoint(primary, &g))
        rc = WARD_TRUST;
    for (size_t i = 0; i < LOCKS && !rc; i++)
        rc = acquire_lock(&g, i);
    if (rc)
        return close_files(&g, rc);
    *peer = g;
    attached = peer;
    return WARD_OK;
}

ward_err_t ac_storage_detach(const ac_storage_guard *primary, ac_storage_guard *peer)
{
    if (!ac_storage_owned(primary) || !peer || attached != peer)
        return WARD_INVALID;
    ward_err_t rc = close_files(peer, WARD_OK);
    attached = NULL;
    *peer = (ac_storage_guard){0};
    return rc;
}

static int same(ac_storage_value a, ac_storage_value b)
{
    return a.operation == b.operation && a.generation == b.generation && a.token == b.token;
}

static int valid(ac_storage_value v)
{
    return v.operation && v.generation && v.token;
}

static ward_err_t validate(const ac_storage_guard *g, const ac_storage_change *c)
{
    if (!c || !valid(c->after) || (!same(c->before, (ac_storage_value){0}) && !valid(c->before)) ||
        c->before.operation == c->after.operation || c->before.generation >= c->after.generation)
        return WARD_INVALID;
    return ac_storage_revalidate(g, c->key);
}

static ward_err_t encode(unsigned char data[RECORD_SIZE], ac_storage_key key, ac_storage_value v)
{
    memcpy(data, "FIX1", 4);
    if (ward_store_le(data, RECORD_SIZE, 4, 4, (uint64_t)key) ||
        ward_store_le(data, RECORD_SIZE, 8, 8, v.operation) ||
        ward_store_le(data, RECORD_SIZE, 16, 8, v.generation) ||
        ward_store_le(data, RECORD_SIZE, 24, 8, v.token))
        return WARD_INTERNAL;
    return WARD_OK;
}

/* Absence is represented by a verified missing name and an all-zero value. */
static ward_err_t inspect(const ac_storage_guard *g, ac_storage_key key, size_t role,
                          ac_storage_value *out)
{
    *out = (ac_storage_value){0};
    const char *name = files[key][role];
    ward_blob_t blob;
    ward_err_t rc =
        ward_fs_read_file(g->dir, (ward_leaf_t){name, strlen(name)}, RECORD_SIZE, &blob);
    if (rc == WARD_NOENT)
        return WARD_OK;
    if (rc)
        return rc;
    uint64_t kind;
    ac_storage_value v;
    if (!private_file(&blob.info) || blob.info.st_dev != g->device)
        rc = WARD_TRUST;
    else if (blob.length != RECORD_SIZE || memcmp(blob.block.data, "FIX1", 4) ||
             ward_load_le(blob.block.data, blob.length, 4, 4, &kind) || kind != (uint64_t)key ||
             ward_load_le(blob.block.data, blob.length, 8, 8, &v.operation) ||
             ward_load_le(blob.block.data, blob.length, 16, 8, &v.generation) ||
             ward_load_le(blob.block.data, blob.length, 24, 8, &v.token) || !valid(v))
        rc = WARD_CORRUPT;
    if (ward_free_zero(&blob.block)) {
        volatile unsigned char *p = blob.block.data;
        for (size_t i = 0; i < blob.block.capacity; ++i)
            p[i] = 0;
        free(blob.block.data);
        return WARD_INTERNAL;
    }
    if (!rc)
        *out = v;
    return rc;
}

static ward_err_t pair(const ac_storage_guard *g, ac_storage_key key, ac_storage_value *out)
{
    ac_storage_value primary, backup;
    ward_err_t rc = inspect(g, key, AC_STORAGE_PRIMARY, &primary);
    if (!rc)
        rc = inspect(g, key, AC_STORAGE_COPY, &backup);
    if (rc)
        return rc;
    if (!same(primary, backup))
        return WARD_UNCERTAIN;
    *out = primary;
    return WARD_OK;
}

ward_err_t ac_storage_observe(const ac_storage_guard *g, ac_storage_key key,
                              ac_storage_evidence *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ac_storage_evidence){0};
    ac_storage_evidence result = {0};
    ward_err_t rc = ac_storage_revalidate(g, key);
    for (size_t i = 0; !rc && i < 2; ++i) {
        rc = inspect(g, key, i, &result.live[i]);
        if (!rc)
            rc = inspect(g, key, STAGE + i, &result.staged[i]);
    }
    if (!rc)
        *out = result;
    return rc;
}

ward_err_t ac_storage_read(const ac_storage_guard *g, ac_storage_key key, ac_storage_value *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ac_storage_value){0};
    ward_err_t rc = ac_storage_revalidate(g, key);
    if (!rc)
        rc = pair(g, key, out);
    return !rc && !out->generation ? WARD_NOENT : rc;
}

static ward_err_t preflight(const ac_storage_guard *g, const ac_storage_change *c,
                            ac_storage_value staged[2])
{
    ward_err_t rc = validate(g, c);
    ac_storage_value v;
    if (!rc)
        rc = pair(g, c->key, &v);
    if (!rc && !same(v, c->before))
        rc = WARD_CONCURRENT_MOD;
    for (size_t i = 0; !rc && i < 2; ++i) {
        rc = inspect(g, c->key, STAGE + i, &staged[i]);
        if (!rc && staged[i].generation && !same(staged[i], c->after))
            rc = WARD_CONCURRENT_MOD;
    }
    return rc;
}

ward_err_t ac_storage_stage(const ac_storage_guard *g, const ac_storage_change *c)
{
    ac_storage_value staged[2];
    ward_err_t rc = preflight(g, c, staged);
    if (rc)
        return rc;
    unsigned char bytes[RECORD_SIZE];
    rc = encode(bytes, c->key, c->after);
    for (size_t i = STAGE; !rc && i < 4; i++) {
        if (staged[i - STAGE].generation)
            continue;
        const char *name = files[c->key][i];
        ward_publish_result_t result = {0};
        ward_publish_t mode = {.mode = 0600, .group = getegid()};
        rc = ward_fs_atomic_write(g->dir, (ward_leaf_t){name, strlen(name)}, bytes, sizeof(bytes),
                                  mode, &result);
        if (result.state == WARD_VERIFY || result.cleanup_errno)
            rc = WARD_UNCERTAIN;
    }
    if (!rc && fsync(g->dir.fd))
        rc = WARD_UNCERTAIN;
    return rc;
}

ward_err_t ac_storage_discard(const ac_storage_guard *g, const ac_storage_change *c)
{
    ac_storage_value staged[2];
    ward_err_t rc = preflight(g, c, staged);
    if (rc)
        return rc;
    for (size_t i = STAGE; i < 4; i++) {
        if (!staged[i - STAGE].generation)
            continue;
        if (unlinkat(g->dir.fd, files[c->key][i], 0) || fsync(g->dir.fd))
            return WARD_UNCERTAIN;
    }
    return fsync(g->dir.fd) ? WARD_UNCERTAIN : WARD_OK;
}

ward_err_t ac_storage_install(const ac_storage_guard *g, const ac_storage_change *c,
                              ac_storage_role role)
{
    if (role != AC_STORAGE_PRIMARY && role != AC_STORAGE_COPY)
        return WARD_INVALID;
    ward_err_t rc = validate(g, c);
    if (rc)
        return rc;
    ac_storage_value live[2], staged[2];
    for (size_t i = 0; i < 2; ++i) {
        rc = inspect(g, c->key, i, &live[i]);
        if (!rc)
            rc = inspect(g, c->key, STAGE + i, &staged[i]);
        if (rc)
            return rc;
        if (same(live[i], c->after)) {
            if (staged[i].generation)
                return WARD_UNCERTAIN;
        } else if (!same(live[i], c->before) || !same(staged[i], c->after))
            return WARD_UNCERTAIN;
    }
    if (!same(live[0], c->after) && (role == AC_STORAGE_COPY || same(live[1], c->after)))
        return WARD_UNCERTAIN;
    if (!same(live[role], c->after) &&
        renameat(g->dir.fd, files[c->key][STAGE + role], g->dir.fd, files[c->key][role]))
        return WARD_UNCERTAIN;
    if (fsync(g->dir.fd))
        return WARD_UNCERTAIN;
    ac_storage_value actual;
    rc = inspect(g, c->key, role, &actual);
    return !rc && same(actual, c->after) ? WARD_OK : WARD_UNCERTAIN;
}
