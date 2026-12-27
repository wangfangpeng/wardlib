#include "home_tree.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char source[] = "skel", stage[] = ".home-stage", destination[] = "home";
static const int dir_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;

static const char *const parents[AC_PARENT_GROUP] = {"projects", "group"};

typedef enum { CAPTURE, CHECK_SOURCE, CHECK_STAGE, CHECK_FINAL } phase;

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
           p->max_bytes <= AC_STAGE_BYTES && (unsigned)p->location <= AC_PARENT_GROUP;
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
           a->max_entries == b->max_entries && a->max_bytes == b->max_bytes &&
           a->location == b->location;
}

void ac_home_stage_drop(ac_home_stage_result *r)
{
    if (!r)
        return;
    ac_home_tree *tree = r->evidence;
    if (tree) {
        if (tree->stage_fd >= 0)
            (void)close(tree->stage_fd);
        while (tree->held)
            (void)close(tree->chain[--tree->held].fd);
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

static int stage_parent(const ac_storage_guard *g, const ac_home_tree *tree)
{
    return tree->held ? tree->chain[tree->held - 1].fd : g->dir.fd;
}

/* Creating the private stage changes its parent's timestamps and link count.
 * Compare identity and access metadata instead. The monitor fixes mounts and
 * excludes other writers throughout, including between rechecks. */
static int same_parent(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_mode == b->st_mode &&
           a->st_uid == b->st_uid && a->st_gid == b->st_gid;
}

static ward_err_t reject_parent(ac_home_stage_result *out, size_t i, ac_home_stage_cause cause)
{
    out->cause = cause;
    out->parent_level = i + 1;
    return cause == AC_STAGE_PARENT_MISSING ? WARD_NOENT : WARD_TRUST;
}

static ward_err_t pin_parents(const ac_storage_guard *g, ac_home_tree *tree,
                              ac_home_stage_result *out)
{
    for (size_t i = 0; i < (size_t)tree->plan.location; ++i) {
        int parent = stage_parent(g, tree);
        struct stat named;
        if (fstatat(parent, parents[i], &named, AT_SYMLINK_NOFOLLOW))
            return errno == ENOENT ? reject_parent(out, i, AC_STAGE_PARENT_MISSING) : io_failure();
        if (S_ISLNK(named.st_mode))
            return reject_parent(out, i, AC_STAGE_PARENT_LINK);
        if (!S_ISDIR(named.st_mode))
            return reject_parent(out, i, AC_STAGE_PARENT_TYPE);
        if (named.st_dev != tree->device || named.st_uid != geteuid() ||
            (named.st_mode & 07722) != 0700)
            return reject_parent(out, i, AC_STAGE_PARENT_TRUST);
        component *c = &tree->chain[i];
        c->fd = openat(parent, parents[i], dir_flags);
        if (c->fd < 0)
            return io_failure();
        ++tree->held;
        if (fstat(c->fd, &c->pinned))
            return io_failure();
        if (!same_parent(&c->pinned, &named))
            return WARD_CONCURRENT_MOD;
    }
    return WARD_OK;
}

static ward_err_t verify_parents(const ac_storage_guard *g, const ac_home_tree *tree)
{
    /* verify_root also checks real/effective IDs, non-root ownership of
     * the guard and parent, and their binding under the fixture. */
    ward_err_t rc =
        tree->peer ? ac_storage_peer_revalidate(g) : ac_storage_revalidate(g, AC_STORAGE_A);
    if (rc)
        return rc;
    struct stat parent;
    if (fstat(g->dir.fd, &parent))
        return io_failure();
    if (parent.st_dev != tree->device || parent.st_ino != tree->root)
        return WARD_TRUST;
    int fd = g->dir.fd;
    for (size_t i = 0; i < tree->held; ++i) {
        const component *c = &tree->chain[i];
        struct stat named, actual;
        if (fstatat(fd, parents[i], &named, AT_SYMLINK_NOFOLLOW))
            return errno == ENOENT ? WARD_CONCURRENT_MOD : io_failure();
        if (fstat(c->fd, &actual))
            return io_failure();
        if (!same_parent(&c->pinned, &named) || !same_parent(&c->pinned, &actual))
            return WARD_CONCURRENT_MOD;
        fd = c->fd;
    }
    return WARD_OK;
}

static ward_err_t boundary(const ac_storage_guard *g, const ac_home_tree *tree,
                           ac_home_stage_cause *cause)
{
    ward_err_t rc = verify_parents(g, tree);
    return rc ? rc
              : absent(stage_parent(g, tree),
                       tree->peer ? ac_home_leaf_name(AC_LEAF_MOVED) : destination, cause,
                       AC_STAGE_OCCUPIED);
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
    const char *name = idx                   ? node->name
                       : step == CHECK_STAGE ? stage
                       : step == CHECK_FINAL ? destination
                       : tree->capture_root  ? tree->capture_root
                                             : source;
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
    } else if (!idx && step == CHECK_FINAL) {
        /* The move may change root ctime. Allow this only at the root.
         * Preserve the original mtime, identity and all other version checks.
         * The full current version must remain stable during traversal. */
        struct stat moved = node->copy;
#ifdef __APPLE__
        moved.st_ctimespec = before.st_ctimespec;
#else
        moved.st_ctim = before.st_ctim;
#endif
        if (moved.st_nlink != before.st_nlink || !ward_fs_same_version(&moved, &before))
            return WARD_CONCURRENT_MOD;
    } else if (!ward_fs_same_version(&before, step == CHECK_SOURCE ? &node->original : &node->copy))
        return WARD_CONCURRENT_MOD;
    if (!idx && (step == CHECK_STAGE || step == CHECK_FINAL)) {
        struct stat held;
        if (fstat(tree->stage_fd, &held) || !ward_fs_same_version(&held, &before))
            return WARD_CONCURRENT_MOD;
    }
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
    if (!rc && !idx) {
        tree->stage_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        if (tree->stage_fd < 0)
            rc = io_failure();
    }
    rc = finish(fd, rc);
    return rc ? rc : still_named(parent, name, &node->copy);
}

static ward_err_t recheck(const ac_storage_guard *g, ac_home_tree *tree, ac_home_stage_cause *cause)
{
    ward_err_t rc = boundary(g, tree, cause);
    if (!rc)
        rc = inspect(tree, 0, g->dir.fd, 0, CHECK_SOURCE, NULL);
    if (!rc)
        rc = inspect(tree, 0, stage_parent(g, tree), 0, CHECK_STAGE, NULL);
    return rc ? rc : boundary(g, tree, cause);
}

static ward_err_t check_plan(const ac_home_stage_plan *plan, const ac_home_stage_result *expected)
{
    if (!valid(plan) || !expected || expected->state != AC_STAGE_READY || !expected->evidence)
        return WARD_INVALID;
    ac_home_tree *tree = expected->evidence;
    if (tree->peer || tree->count != expected->entries || tree->bytes != expected->bytes ||
        !same_plan(plan, &tree->plan))
        return WARD_CONCURRENT_MOD;
    return WARD_OK;
}

ward_err_t ac_home_stage_verify(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                const ac_home_stage_result *expected)
{
    ward_err_t rc = check_plan(plan, expected);
    return rc ? rc : recheck(g, expected->evidence, NULL);
}

static ward_err_t after_move(const ac_storage_guard *g, ac_home_tree *tree, ac_tree_image image)
{
    ward_err_t rc = verify_parents(g, tree);
    if (rc)
        return rc;
    int fd = stage_parent(g, tree);
    rc = absent(fd, stage, NULL, AC_STAGE_UNCLASSIFIED);
    if (rc)
        return rc;
    if (image == AC_TREE_INSTALLED)
        rc = inspect(tree, 0, fd, 0, CHECK_FINAL, NULL);
    else if (image == AC_TREE_ABSENT && !tree->count)
        rc = absent(fd, destination, NULL, AC_STAGE_UNCLASSIFIED);
    else
        return WARD_INVALID;
    if (!rc)
        rc = verify_parents(g, tree);
    if (!rc)
        rc = absent(fd, stage, NULL, AC_STAGE_UNCLASSIFIED);
    if (!rc && image == AC_TREE_ABSENT)
        rc = absent(fd, destination, NULL, AC_STAGE_UNCLASSIFIED);
    return rc;
}

int ac_home_stage_bound(const ac_home_stage_result *expected, uint64_t parent, uint64_t inode)
{
    if (!expected || expected->state != AC_STAGE_READY || !expected->evidence)
        return 0;
    const ac_home_tree *tree = expected->evidence;
    ino_t last = tree->held ? tree->chain[tree->held - 1].pinned.st_ino : tree->root;
    return (uint64_t)last == parent && (uint64_t)tree->nodes[0].copy.st_ino == inode;
}

static ward_err_t check_occupant(const ac_storage_guard *g, const ac_home_tree *tree,
                                 uint64_t occupant)
{
    ward_err_t rc = verify_parents(g, tree);
    if (rc)
        return rc;
    int fd = stage_parent(g, tree);
    if (!occupant)
        return absent(fd, destination, NULL, AC_STAGE_UNCLASSIFIED);
    struct stat st;
    if (fstatat(fd, destination, &st, AT_SYMLINK_NOFOLLOW))
        return io_failure();
    if (st.st_dev != tree->device || (uint64_t)st.st_ino != occupant || st.st_ino == tree->root)
        return WARD_CONCURRENT_MOD;
    for (size_t i = 0; i < tree->held; ++i)
        if (st.st_ino == tree->chain[i].pinned.st_ino)
            return WARD_CONCURRENT_MOD;
    for (size_t i = 0; i <= tree->count; ++i)
        if (st.st_ino == tree->nodes[i].copy.st_ino)
            return WARD_CONCURRENT_MOD;
    return WARD_OK;
}

ward_err_t ac_home_stage_quarantined(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                     const ac_home_stage_result *expected, uint64_t parent,
                                     uint64_t inode, uint64_t occupant)
{
    ward_err_t rc = check_plan(plan, expected);
    if (rc)
        return rc;
    if (!ac_home_stage_bound(expected, parent, inode))
        return WARD_CONCURRENT_MOD;
    ac_home_tree *tree = expected->evidence;
    rc = check_occupant(g, tree, occupant);
    if (!rc)
        rc = inspect(tree, 0, stage_parent(g, tree), 0, CHECK_STAGE, NULL);
    return rc ? rc : check_occupant(g, tree, occupant);
}

ward_err_t ac_home_stage_verify_nodes(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                      const ac_home_stage_result *expected, uint64_t parent,
                                      uint64_t inode, ac_tree_image image)
{
    ward_err_t rc = check_plan(plan, expected);
    if (rc)
        return rc;
    ac_home_tree *tree = expected->evidence;
    if (!ac_home_stage_bound(expected, parent, inode))
        return WARD_CONCURRENT_MOD;
    return image == AC_TREE_STAGED ? recheck(g, tree, NULL) : after_move(g, tree, image);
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
    struct stat parent;
    if (fstat(g->dir.fd, &parent))
        return io_failure();
    ac_home_tree *tree = calloc(1, sizeof(*tree));
    if (!tree)
        return WARD_NOMEM;
    tree->stage_fd = -1;
    tree->plan = *plan;
    tree->device = g->device;
    tree->root = parent.st_ino;
    ac_home_stage_result candidate = {.evidence = tree};
    ac_home_stage_cause *cause = &out->cause;
    rc = pin_parents(g, tree, out);
    int fd = stage_parent(g, tree);
    if (!rc) {
        rc = absent(fd, stage, cause, AC_STAGE_RESIDUE);
        if (rc)
            out->state = AC_STAGE_REVIEW;
    }
    if (!rc)
        rc = boundary(g, tree, cause);
    if (!rc)
        rc = inspect(tree, 0, g->dir.fd, 0, CAPTURE, cause);
    if (!rc)
        rc = boundary(g, tree, cause);
    if (!rc) {
        out->state = AC_STAGE_REVIEW;
        if (!mkdirat(fd, stage, 0700))
            rc = create_entry(g, tree, 0, fd, cause);
        else if (errno == EEXIST) {
            out->cause = AC_STAGE_RESIDUE;
            rc = WARD_BUSY;
        } else
            rc = io_failure();
    }
    if (!rc && fsync(fd))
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

const char *ac_home_leaf_name(ac_home_leaf leaf)
{
    static const char *const names[] = {stage,
                                        destination,
                                        "moved",
                                        ".home-retired",
                                        ".home-recycle-0",
                                        ".home-recycle-1",
                                        ".home-recycle-2",
                                        ".home-recycle-3",
                                        ".home-recycle-4",
                                        ".home-recycle-5",
                                        ".home-recycle-6",
                                        ".home-recycle-7"};
    return (unsigned)leaf < sizeof(names) / sizeof(*names) ? names[leaf] : NULL;
}

static ward_err_t capture_tree(const ac_storage_guard *g, int peer, const ac_home_stage_plan *plan,
                               ac_home_leaf leaf, uint64_t expected_parent, uint64_t expected_inode,
                               ac_home_stage_result *out)
{
    if (!out || !valid(plan) || !ac_home_leaf_name(leaf))
        return WARD_INVALID;
    *out = (ac_home_stage_result){0};
    struct stat parent;
    if ((peer ? ac_storage_peer_revalidate(g) : ac_storage_revalidate(g, AC_STORAGE_A)) ||
        fstat(g->dir.fd, &parent))
        return WARD_TRUST;
    ac_home_tree *tree = calloc(1, sizeof(*tree));
    if (!tree)
        return WARD_NOMEM;
    tree->stage_fd = -1;
    tree->plan = *plan;
    tree->device = g->device;
    tree->root = parent.st_ino;
    tree->capture_root = ac_home_leaf_name(leaf);
    tree->peer = peer;
    out->evidence = tree;
    ward_err_t rc = pin_parents(g, tree, out);
    int fd = stage_parent(g, tree);
    struct stat candidate;
    if (!rc && (fstat(fd, &parent) || parent.st_ino != expected_parent ||
                fstatat(fd, tree->capture_root, &candidate, AT_SYMLINK_NOFOLLOW) ||
                !S_ISDIR(candidate.st_mode) || candidate.st_dev != tree->device ||
                candidate.st_ino != expected_inode ||
                (candidate.st_mode & 07777u) != (leaf != AC_LEAF_STAGE ? plan->home_mode : 0700u)))
        rc = WARD_CONCURRENT_MOD;
    if (!rc)
        rc = inspect(tree, 0, fd, 0, CAPTURE, NULL);
    if (!rc)
        rc = verify_parents(g, tree);
    if (!rc)
        rc = inspect(tree, 0, fd, 0, CHECK_SOURCE, NULL);
    if (rc) {
        ac_home_stage_drop(out);
        return rc;
    }
    for (size_t i = 0; i <= tree->count; i++)
        tree->nodes[i].copy = tree->nodes[i].original;
    out->entries = tree->count;
    out->bytes = tree->bytes;
    out->state = AC_STAGE_READY;
    return WARD_OK;
}

ward_err_t ac_home_tree_capture(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                ac_home_leaf leaf, uint64_t expected_parent,
                                uint64_t expected_inode, ac_home_stage_result *out)
{
    return capture_tree(g, 0, plan, leaf, expected_parent, expected_inode, out);
}

ward_err_t ac_home_tree_capture_peer(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                     int installed, uint64_t expected_parent,
                                     uint64_t expected_inode, ac_home_stage_result *out)
{
    if (!plan || plan->location != AC_PARENT_BASE)
        return WARD_INVALID;
    return capture_tree(g, 1, plan, installed ? AC_LEAF_MOVED : AC_LEAF_STAGE, expected_parent,
                        expected_inode, out);
}

/* The private capture supplies the names and bounded data. Never use a
 * name from a persistent manifest. The clone owns independent buffers and
 * pins its own newly-created root until both footprints have been saved. */
ward_err_t ac_home_peer_copy(const ac_storage_guard *g, const ac_home_stage_result *source_tree,
                             ac_home_stage_result *out)
{
    if (!out || !source_tree || !source_tree->evidence || out == source_tree)
        return WARD_INVALID;
    *out = (ac_home_stage_result){0};
    const ac_home_tree *src = source_tree->evidence;
    if (check_plan(&src->plan, source_tree) || src->plan.location != AC_PARENT_BASE ||
        src->count > AC_STAGE_ENTRIES || src->bytes > AC_STAGE_BYTES ||
        src->capture_root != destination)
        return WARD_INVALID;
    struct stat parent;
    if (ac_storage_peer_revalidate(g) || fstat(g->dir.fd, &parent))
        return WARD_TRUST;
    ac_home_tree *tree = calloc(1, sizeof(*tree));
    if (!tree)
        return WARD_NOMEM;
    out->evidence = tree;
    tree->peer = 1;
    tree->stage_fd = -1;
    tree->device = g->device;
    tree->root = parent.st_ino;
    tree->plan = src->plan;
    tree->bytes = src->bytes;
    tree->count = src->count;
    ward_err_t rc = WARD_OK;
    for (size_t i = 0; i <= tree->count; i++) {
        entry *e = &tree->nodes[i];
        *e = src->nodes[i];
        e->data = (ward_block_t){0};
        if (S_ISREG(e->original.st_mode) && e->original.st_size) {
            size_t length = (size_t)e->original.st_size;
            void *payload = malloc(length);
            if (!payload) {
                rc = WARD_NOMEM;
                break;
            }
            e->data = (ward_block_t){payload, length};
            memcpy(payload, src->nodes[i].data.data, length);
        }
    }
    int fd = g->dir.fd;
    if (!rc)
        rc = boundary(g, tree, NULL);
    if (!rc && mkdirat(fd, stage, 0700))
        rc = io_failure();
    if (!rc)
        rc = create_entry(g, tree, 0, fd, NULL);
    if (!rc && fsync(fd))
        rc = io_failure();
    if (!rc)
        rc = inspect(tree, 0, fd, 0, CHECK_STAGE, NULL);
    if (!rc)
        rc = boundary(g, tree, NULL);
    if (rc) {
        ac_home_stage_drop(out);
        return rc;
    }
    out->entries = tree->count;
    out->bytes = tree->bytes;
    out->state = AC_STAGE_READY;
    return WARD_OK;
}
