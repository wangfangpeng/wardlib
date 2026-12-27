#include "home_stage.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { STAGE_NAME = 255 };
static const char source[] = "skel", stage[] = ".home-stage", destination[] = "home";
static const int dir_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;

typedef struct {
    size_t parent;
    char name[STAGE_NAME + 1];
    struct stat original, copy;
    ward_block_t data;
} entry;

struct ac_home_tree {
    ac_home_stage_plan plan;
    dev_t device;
    ino_t parent;
    size_t count, bytes;
    entry nodes[AC_STAGE_ENTRIES + 1]; /* index zero is the root */
};

typedef enum { CAPTURE, CHECK_SOURCE, CHECK_STAGE } phase;

static ward_err_t io_failure(void)
{
    ward_err_t rc = ward_err_from_errno(errno);
    return rc == WARD_INTERNAL || rc == WARD_OK ? WARD_IO : rc;
}

static ward_err_t finish(int fd, ward_err_t rc)
{
    if (close(fd) && !rc)
        return WARD_IO;
    return rc;
}

static int valid(const ac_home_stage_plan *p)
{
    return p && p->operation.domain && p->operation.number && p->subject.domain.root &&
           p->subject.domain.ns && p->subject.domain.id == p->operation.domain &&
           p->subject.account && p->subject.serial && p->epoch && p->epoch != UINT64_MAX &&
           p->config && p->home_mode <= 0777 && p->max_entries <= AC_STAGE_ENTRIES &&
           p->max_bytes <= AC_STAGE_BYTES;
}

static int same_plan(const ac_home_stage_plan *a, const ac_home_stage_plan *b)
{
    return a->operation.domain == b->operation.domain &&
           a->operation.number == b->operation.number &&
           a->subject.domain.root == b->subject.domain.root &&
           a->subject.domain.ns == b->subject.domain.ns &&
           a->subject.domain.id == b->subject.domain.id && a->subject.serial == b->subject.serial &&
           a->subject.account == b->subject.account && a->epoch == b->epoch &&
           a->config == b->config && a->home_mode == b->home_mode &&
           a->max_entries == b->max_entries && a->max_bytes == b->max_bytes;
}

void ac_home_stage_drop(ac_home_stage_result *r)
{
    if (!r)
        return;
    ac_home_tree *tree = r->evidence;
    if (tree) {
        for (size_t i = 1; i <= tree->count; ++i)
            (void)ward_free_zero(&tree->nodes[i].data);
        (void)ward_memzero(tree, sizeof(*tree));
        free(tree);
    }
    *r = (ac_home_stage_result){0};
}

static ward_err_t absent(int parent, const char *name, ac_home_stage_cause *cause,
                         ac_home_stage_cause found)
{
    struct stat st;
    if (!fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW)) {
        if (cause)
            *cause = found;
        return WARD_BUSY;
    }
    return errno == ENOENT ? WARD_OK : io_failure();
}

static ward_err_t boundary(const ac_storage_guard *g, const ac_home_tree *tree,
                           ac_home_stage_cause *cause)
{
    /* verify_root also checks real/effective IDs, non-root ownership of
     * the guard and parent, and their binding under the fixture. */
    ward_err_t rc = ac_storage_revalidate(g, AC_STORAGE_A);
    if (rc)
        return rc;
    struct stat parent;
    if (fstat(g->dir.fd, &parent))
        return io_failure();
    if (parent.st_dev != tree->device || parent.st_ino != tree->parent)
        return WARD_TRUST;
    return absent(g->dir.fd, destination, cause, AC_STAGE_OCCUPIED);
}

static int allowed(const ac_home_tree *tree, const struct stat *st)
{
    if (st->st_dev != tree->device || st->st_uid != geteuid() || (st->st_mode & 07022))
        return 0;
    if (S_ISDIR(st->st_mode))
        return (st->st_mode & 0700) == 0700;
    return S_ISREG(st->st_mode) && (st->st_mode & 0400) && st->st_nlink == 1 && st->st_size >= 0;
}

static ward_err_t still_named(int parent, const char *name, const struct stat *expected)
{
    struct stat st;
    if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW))
        return io_failure();
    return st.st_nlink == expected->st_nlink && ward_fs_same_version(&st, expected)
               ? WARD_OK
               : WARD_CONCURRENT_MOD;
}

static ward_err_t read_entry(ac_home_tree *tree, entry *node, int parent, const struct stat *before,
                             phase step)
{
    int capture = step == CAPTURE;
    size_t limit = capture ? tree->plan.max_bytes - tree->bytes : (size_t)node->original.st_size;
    ward_blob_t blob;
    ward_err_t rc = ward_fs_read_file((ward_dir_t){parent, geteuid()},
                                      (ward_leaf_t){node->name, strlen(node->name)}, limit, &blob);
    if (rc)
        return rc;
    if (!ward_fs_same_version(before, &blob.info) || blob.info.st_nlink != 1 ||
        (capture ? blob.length > limit : blob.length != limit) ||
        blob.length != (uintmax_t)before->st_size)
        rc = WARD_CONCURRENT_MOD;
    else if (capture) {
        node->data = blob.block;
        tree->bytes += blob.length;
        return WARD_OK;
    } else if (limit && memcmp(blob.block.data, node->data.data, limit))
        rc = WARD_CONCURRENT_MOD;
    ward_err_t wipe = ward_free_zero(&blob.block);
    return rc ? rc : wipe;
}

static ward_err_t inspect(ac_home_tree *tree, size_t idx, int parent, unsigned depth, phase step,
                          ac_home_stage_cause *root_cause);

/* Reopen every directory for a fresh traversal. Comparing names as well as
 * counts rejects both missing entries and same-size substitutions. */
static ward_err_t children(ac_home_tree *tree, size_t idx, int fd, unsigned depth, phase step)
{
    unsigned char seen[AC_STAGE_ENTRIES + 1] = {0};
    int copy = openat(fd, ".", dir_flags);
    if (copy < 0)
        return io_failure();
    DIR *dir = fdopendir(copy);
    if (!dir)
        return finish(copy, io_failure());
    ward_err_t rc = WARD_OK;
    for (;;) {
        errno = 0;
        struct dirent *item = readdir(dir);
        if (!item) {
            if (errno)
                rc = io_failure();
            break;
        }
        const char *name = item->d_name;
        if (!strcmp(name, ".") || !strcmp(name, ".."))
            continue;
        size_t length = strlen(name);
        if (!length || length > STAGE_NAME || depth == AC_STAGE_DEPTH) {
            rc = WARD_TOO_LARGE;
            break;
        }
        size_t i = 1;
        while (i <= tree->count &&
               (tree->nodes[i].parent != idx || strcmp(tree->nodes[i].name, name)))
            ++i;
        if (step == CAPTURE && i > tree->count) {
            if (tree->count == tree->plan.max_entries) {
                rc = WARD_TOO_LARGE;
                break;
            }
            ++tree->count;
            tree->nodes[i].parent = idx;
            memcpy(tree->nodes[i].name, name, length + 1);
        } else if (i > tree->count || seen[i]) {
            rc = WARD_CONCURRENT_MOD;
            break;
        }
        seen[i] = 1;
        rc = inspect(tree, i, fd, depth + 1, step, NULL);
        if (rc)
            break;
    }
    if (closedir(dir) && !rc)
        rc = WARD_IO;
    for (size_t i = 1; !rc && i <= tree->count; ++i)
        if (tree->nodes[i].parent == idx && !seen[i])
            rc = WARD_CONCURRENT_MOD;
    return rc;
}

static ward_err_t inspect(ac_home_tree *tree, size_t idx, int parent, unsigned depth, phase step,
                          ac_home_stage_cause *root_cause)
{
    entry *node = &tree->nodes[idx];
    const char *name = idx ? node->name : step == CHECK_STAGE ? stage : source;
    struct stat before;
    if (fstatat(parent, name, &before, AT_SYMLINK_NOFOLLOW)) {
        /* Only the initial root lookup receives a diagnostic destination.
         * A vanished descendant or a later recheck is not a missing template. */
        if (root_cause && errno == ENOENT)
            *root_cause = AC_STAGE_MISSING;
        return io_failure();
    }
    if (!allowed(tree, &before))
        return WARD_TRUST;
    if (step == CAPTURE) {
        if (!idx && !S_ISDIR(before.st_mode))
            return WARD_TRUST;
        for (size_t i = 0; i < idx; ++i)
            if (tree->nodes[i].original.st_ino == before.st_ino)
                return WARD_TRUST;
        node->original = before;
    } else if (!ward_fs_same_version(&before, step == CHECK_SOURCE ? &node->original : &node->copy))
        return WARD_CONCURRENT_MOD;
    ward_err_t rc;
    if (S_ISREG(before.st_mode)) {
        rc = read_entry(tree, node, parent, &before, step);
    } else {
        int fd = openat(parent, name, dir_flags);
        if (fd < 0)
            return io_failure();
        struct stat actual;
        if (fstat(fd, &actual) || !ward_fs_same_version(&actual, &before))
            rc = WARD_CONCURRENT_MOD;
        else
            rc = children(tree, idx, fd, depth, step);
        rc = finish(fd, rc);
    }
    return rc ? rc : still_named(parent, name, &before);
}

static ward_err_t write_all(int fd, const unsigned char *data, size_t size)
{
    unsigned interrupted = 0;
    while (size) {
        ssize_t n = write(fd, data, size);
        if (n < 0) {
            if (errno == EINTR && interrupted++ < 8)
                continue;
            return io_failure();
        }
        if (!n || (size_t)n > size)
            return WARD_IO;
        data += (size_t)n;
        size -= (size_t)n;
    }
    return WARD_OK;
}

static ward_err_t create_entry(const ac_storage_guard *g, ac_home_tree *tree, size_t idx,
                               int parent, ac_home_stage_cause *cause)
{
    ward_err_t rc = boundary(g, tree, cause);
    if (rc)
        return rc;
    entry *node = &tree->nodes[idx];
    const char *name = idx ? node->name : stage;
    int directory = S_ISDIR(node->original.st_mode);
    mode_t mode = idx ? node->original.st_mode & 0777 : 0700;
    int fd;
    if (directory) {
        /* The caller created the root exclusively to track partial work. */
        if (idx && mkdirat(parent, name, 0700))
            return io_failure();
        fd = openat(parent, name, dir_flags);
    } else {
        fd = openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    }
    if (fd < 0)
        return io_failure();
    struct stat initial;
    if (fstat(fd, &initial))
        rc = io_failure();
    else if (initial.st_dev != tree->device || initial.st_uid != geteuid() ||
             (directory ? !S_ISDIR(initial.st_mode)
                        : (!S_ISREG(initial.st_mode) || initial.st_nlink != 1)))
        rc = WARD_TRUST;
    else if (directory) {
        for (size_t i = idx + 1; !rc && i <= tree->count; ++i)
            if (tree->nodes[i].parent == idx)
                rc = create_entry(g, tree, i, fd, cause);
    } else
        rc = write_all(fd, node->data.data, (size_t)node->original.st_size);
    if (!rc && (fchmod(fd, mode) || fsync(fd) || fstat(fd, &node->copy)))
        rc = io_failure();
    if (!rc && (!allowed(tree, &node->copy) || (node->copy.st_mode & 07777) != mode ||
                node->copy.st_ino != initial.st_ino ||
                (!directory && node->copy.st_size != node->original.st_size)))
        rc = WARD_TRUST;
    rc = finish(fd, rc);
    return rc ? rc : still_named(parent, name, &node->copy);
}

static ward_err_t recheck(const ac_storage_guard *g, ac_home_tree *tree, ac_home_stage_cause *cause)
{
    ward_err_t rc = boundary(g, tree, cause);
    if (!rc)
        rc = inspect(tree, 0, g->dir.fd, 0, CHECK_SOURCE, NULL);
    if (!rc)
        rc = inspect(tree, 0, g->dir.fd, 0, CHECK_STAGE, NULL);
    return rc ? rc : boundary(g, tree, cause);
}

ward_err_t ac_home_stage_verify(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                const ac_home_stage_result *expected)
{
    if (!valid(plan) || !expected || expected->state != AC_STAGE_READY || !expected->evidence)
        return WARD_INVALID;
    ac_home_tree *tree = expected->evidence;
    if (tree->count != expected->entries || tree->bytes != expected->bytes ||
        !same_plan(plan, &tree->plan))
        return WARD_CONCURRENT_MOD;
    return recheck(g, tree, NULL);
}

ward_err_t ac_home_stage_prepare(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                 ac_home_stage_result *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ac_home_stage_result){0};
    if (!valid(plan))
        return WARD_INVALID;
    ward_err_t rc = ac_storage_revalidate(g, AC_STORAGE_A);
    if (rc)
        return rc;
    rc = absent(g->dir.fd, stage, &out->cause, AC_STAGE_RESIDUE);
    if (rc) {
        out->state = AC_STAGE_REVIEW;
        return rc;
    }
    struct stat parent;
    if (fstat(g->dir.fd, &parent))
        return io_failure();
    ac_home_tree *tree = calloc(1, sizeof(*tree));
    if (!tree)
        return WARD_NOMEM;
    tree->plan = *plan;
    tree->device = g->device;
    tree->parent = parent.st_ino;
    ac_home_stage_result candidate = {.evidence = tree};
    ac_home_stage_cause *cause = &out->cause;
    rc = boundary(g, tree, cause);
    if (!rc)
        rc = inspect(tree, 0, g->dir.fd, 0, CAPTURE, cause);
    if (!rc)
        rc = boundary(g, tree, cause);
    if (!rc) {
        out->state = AC_STAGE_REVIEW;
        if (!mkdirat(g->dir.fd, stage, 0700))
            rc = create_entry(g, tree, 0, g->dir.fd, cause);
        else if (errno == EEXIST) {
            out->cause = AC_STAGE_RESIDUE;
            rc = WARD_BUSY;
        } else
            rc = io_failure();
    }
    if (!rc && fsync(g->dir.fd))
        rc = io_failure();
    if (!rc)
        rc = recheck(g, tree, cause);
    if (rc) {
        ac_home_stage_drop(&candidate);
        return rc;
    }
    candidate.entries = tree->count;
    candidate.bytes = tree->bytes;
    candidate.state = AC_STAGE_READY;
    *out = candidate;
    return WARD_OK;
}
