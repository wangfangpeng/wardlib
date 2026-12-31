#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "api_tree.h"
#include "api_disk.h"
#include "ward_common.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Reuse the admission and copy rules of home_stage.c. That module requires
 * the old domain lock and fixed leaf names. This bridge borrows the current
 * transaction's descriptors and never opens a second domain or a user path.
 * The monitor owns this private namespace exclusively while it is inspected.
 * The outer directory and mount topology remain pinned by the executor. */
enum { NAME_BYTES = 255, RETRIES = 8 };
static const int dir_flags = O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC;

typedef struct {
    struct stat info;
    size_t parent, offset;
    char name[NAME_BYTES + 1];
} node;

typedef struct {
    node nodes[AD_TREE_ENTRIES + 1];
    size_t count, bytes;
    unsigned char data[AD_TREE_BYTES];
} tree;

int ad_tree_mount(int parent, int child)
{
#if defined(__linux__) && defined(STATX_MNT_ID) && defined(AT_EMPTY_PATH)
    struct statx a = {0}, b = {0};
    return !statx(parent, "", AT_EMPTY_PATH, STATX_MNT_ID, &a) &&
           !statx(child, "", AT_EMPTY_PATH, STATX_MNT_ID, &b) &&
           (a.stx_mask & b.stx_mask & STATX_MNT_ID) && a.stx_mnt_id == b.stx_mnt_id;
#elif defined(__linux__)
    (void)parent;
    (void)child;
    return 0;
#else
    /* Non-Linux HOST fixtures are constrained to one monitored volume.
     * Every descriptor is also checked for device equality by the caller. */
    (void)parent;
    (void)child;
    return 1;
#endif
}

static int allowed(const struct stat *s, dev_t dev)
{
    if (s->st_dev != dev || !s->st_ino || !s->st_nlink || s->st_uid != geteuid() ||
        (s->st_mode & 07022))
        return 0;
    if (S_ISDIR(s->st_mode))
        return (s->st_mode & 0700) == 0700;
    return S_ISREG(s->st_mode) && (s->st_mode & 0400) && s->st_nlink == 1 && s->st_size >= 0;
}

#if defined(__APPLE__)
#define MTIME(s) ((s)->st_mtimespec)
#define CTIME(s) ((s)->st_ctimespec)
#else
#define MTIME(s) ((s)->st_mtim)
#define CTIME(s) ((s)->st_ctim)
#endif

static int same(const struct stat *a, const struct stat *b)
{
    return a->st_ino == b->st_ino && a->st_dev == b->st_dev && a->st_mode == b->st_mode &&
           a->st_uid == b->st_uid && a->st_gid == b->st_gid && a->st_size == b->st_size &&
           a->st_nlink == b->st_nlink && MTIME(a).tv_sec == MTIME(b).tv_sec &&
           MTIME(a).tv_nsec == MTIME(b).tv_nsec && CTIME(a).tv_sec == CTIME(b).tv_sec &&
           CTIME(a).tv_nsec == CTIME(b).tv_nsec;
}

static int transfer(int fd, unsigned char *data, size_t length, int writing)
{
    unsigned retries = 0;
    while (length) {
        ssize_t n = writing ? write(fd, data, length) : read(fd, data, length);
        if (n < 0 && errno == EINTR && retries++ < RETRIES)
            continue;
        if (n <= 0 || (size_t)n > length)
            return 0;
        data += (size_t)n;
        length -= (size_t)n;
    }
    return 1;
}

static int compare_name(const void *a, const void *b)
{
    return strcmp(((const node *)a)->name, ((const node *)b)->name);
}

/* Enumerate and sort siblings before descending so readdir order never
 * changes the canonical parent numbers, even for duplicate basenames. */
static int children(tree *t, int fd, size_t parent, unsigned depth)
{
    int copy = openat(fd, ".", dir_flags);
    if (copy < 0)
        return 0;
    DIR *dir = fdopendir(copy);
    if (!dir) {
        close(copy);
        return 0;
    }
    size_t first = t->count + 1;
    int ok = 1;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            ok = !errno;
            break;
        }
        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, ".."))
            continue;
        size_t n = strlen(name);
        if (!n || n > NAME_BYTES || depth >= AD_TREE_DEPTH || t->count >= AD_TREE_ENTRIES) {
            ok = 0;
            break;
        }
        node *item = &t->nodes[++t->count];
        item->parent = parent;
        memcpy(item->name, name, n + 1);
    }
    if (closedir(dir) || !ok)
        return 0;
    size_t last = t->count;
    if (last >= first)
        qsort(&t->nodes[first], last - first + 1, sizeof(node), compare_name);
    for (size_t i = first; i <= last; ++i) {
        node *item = &t->nodes[i];
        struct stat *s = &item->info;
        if ((i != first && !strcmp(t->nodes[i - 1].name, item->name)) ||
            fstatat(fd, item->name, s, AT_SYMLINK_NOFOLLOW) || !allowed(s, t->nodes[0].info.st_dev))
            return 0;
        for (size_t j = 0; j < i; ++j)
            if (s->st_ino == t->nodes[j].info.st_ino)
                return 0;
        int directory = S_ISDIR(s->st_mode);
        if (!directory && (uintmax_t)s->st_size > AD_TREE_BYTES - t->bytes)
            return 0;
        int child = openat(fd, item->name,
                           directory ? dir_flags : O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (child < 0)
            return 0;
        struct stat current;
        ok = ad_tree_mount(fd, child) && !fstat(child, &current) && same(s, &current);
        if (ok && directory) {
            ok = children(t, child, i, depth + 1);
        } else if (ok) {
            item->offset = t->bytes;
            t->bytes += (size_t)s->st_size;
            ok = transfer(child, t->data + item->offset, (size_t)s->st_size, 0);
        }
        ok = ok && !fstat(child, &current) && same(s, &current);
        if (close(child) || !ok || fstatat(fd, item->name, &current, AT_SYMLINK_NOFOLLOW) ||
            !same(s, &current))
            return 0;
    }
    return 1;
}

static tree *snapshot(int fd, unsigned root_mode)
{
    tree *t = calloc(1, sizeof(*t));
    if (!t)
        return NULL;
    struct stat *s = &t->nodes[0].info, after;
    if (fstat(fd, s) || !S_ISDIR(s->st_mode) || !allowed(s, s->st_dev) ||
        (s->st_mode & 07777) != root_mode || !children(t, fd, 0, 0) || fstat(fd, &after) ||
        !same(s, &after)) {
        (void)ward_memzero(t, sizeof(*t));
        free(t);
        return NULL;
    }
    return t;
}

static void drop(tree *t)
{
    if (t) {
        (void)ward_memzero(t, sizeof(*t));
        free(t);
    }
}

/* Same accidental-damage checksum as the rest of the work directory.
 * No authentication against a writer controlling the private namespace. */
static uint64_t append(uint64_t sum, uint64_t value)
{
    unsigned char pair[16];
    ad_pack(pair, sum);
    ad_pack(pair + 8, value);
    return ad_checksum(pair, sizeof(pair));
}

static ad_tree measure(const tree *t, int source)
{
    uint64_t logical = 0, objects = 0;
    for (size_t i = 0; i <= t->count; ++i) {
        const node *item = &t->nodes[i];
        const struct stat *s = &item->info;
        size_t name_size = strlen(item->name);
        logical = append(logical, item->parent);
        logical = append(logical, name_size);
        logical = append(logical, ad_checksum(item->name, name_size));
        /* The template/staging root is private. The final mode lives in the
         * decision record and is checked separately before traversal. */
        logical = append(logical, i ? (uint64_t)(s->st_mode & 0777) : 0700);
        logical = append(logical, (uint64_t)S_ISDIR(s->st_mode));
        if (S_ISREG(s->st_mode)) {
            logical = append(logical, (uint64_t)s->st_size);
            logical = append(logical, ad_checksum(t->data + item->offset, (size_t)s->st_size));
        }
        objects = append(objects, (uint64_t)s->st_dev);
        objects = append(objects, (uint64_t)s->st_ino);
        objects = append(objects, (uint64_t)s->st_gid);
        objects = append(objects, (uint64_t)s->st_nlink);
        objects = append(objects, (uint64_t)MTIME(s).tv_sec);
        objects = append(objects, (uint64_t)MTIME(s).tv_nsec);
        /* Renaming or applying the requested root mode may change ctime. */
        if (source || i) {
            objects = append(objects, (uint64_t)CTIME(s).tv_sec);
            objects = append(objects, (uint64_t)CTIME(s).tv_nsec);
        }
    }
    return (ad_tree){.count = t->count,
                     .bytes = t->bytes,
                     .contents = logical,
                     .source = source ? objects : 0,
                     .copy = source ? 0 : objects};
}

static int matches(const ad_tree *seal, const tree *t, int source)
{
    /* Zero extension is reserved for the previous empty-only decision. */
    if (!seal->count && !seal->bytes && !seal->contents && !seal->source && !seal->copy)
        return !t->count;
    ad_tree now = measure(t, source);
    return seal->count == now.count && seal->bytes == now.bytes && seal->contents == now.contents &&
           (source ? seal->source == now.source : seal->copy == now.copy);
}

int ad_tree_source(int fd, ad_tree *seal)
{
    tree *t = snapshot(fd, 0700);
    if (!t)
        return 0;
    *seal = measure(t, 1);
    drop(t);
    return 1;
}

int ad_tree_check(int fd, const ad_tree *seal, int source)
{
    tree *t = snapshot(fd, 0700);
    int ok = t && matches(seal, t, source);
    drop(t);
    return ok;
}

int ad_tree_installed(int fd, const ad_tree *seal, unsigned mode)
{
    tree *t = snapshot(fd, mode);
    int ok = t && matches(seal, t, 0);
    drop(t);
    return ok;
}

static int materialize(tree *t, int fd, size_t parent, ino_t *created)
{
    for (size_t i = 1; i <= t->count; ++i) {
        node *item = &t->nodes[i];
        if (item->parent != parent)
            continue;
        const struct stat *s = &item->info;
        int directory = S_ISDIR(s->st_mode);
        if (directory && mkdirat(fd, item->name, 0700))
            return 0;
        int child = directory ? openat(fd, item->name, dir_flags)
                              : openat(fd, item->name,
                                       O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (child < 0)
            return 0;
        struct stat before, after;
        int ok = !fstat(child, &before) && ad_tree_mount(fd, child) && before.st_dev == s->st_dev &&
                 before.st_uid == geteuid() && before.st_ino &&
                 (directory ? S_ISDIR(before.st_mode)
                            : (S_ISREG(before.st_mode) && before.st_nlink == 1));
        if (ok) {
            created[i] = before.st_ino;
            ok = directory ? materialize(t, child, i, created)
                           : transfer(child, t->data + item->offset, (size_t)s->st_size, 1);
        }
        ok = ok && !fchmod(child, s->st_mode & 0777) && !fsync(child) && !fstat(child, &after) &&
             after.st_ino == before.st_ino && allowed(&after, s->st_dev);
        if (close(child) || !ok || fstatat(fd, item->name, &before, AT_SYMLINK_NOFOLLOW) ||
            !same(&before, &after))
            return 0;
    }
    return 1;
}

int ad_tree_copy(int source, int stage, ad_tree *seal)
{
    tree *t = snapshot(source, 0700);
    ino_t created[AD_TREE_ENTRIES + 1] = {0};
    if (!t || !matches(seal, t, 1) || !materialize(t, stage, 0, created) || fsync(stage)) {
        drop(t);
        return 0;
    }
    tree *copy = snapshot(stage, 0700);
    int ok = copy && copy->count == t->count && copy->bytes == t->bytes;
    for (size_t i = 1; ok && i <= t->count; ++i)
        ok = copy->nodes[i].info.st_ino == created[i];
    if (ok) {
        ad_tree observed = measure(copy, 0);
        ok = observed.contents == seal->contents && !memcmp(copy->data, t->data, t->bytes);
        if (ok)
            seal->copy = observed.copy;
    }
    drop(copy);
    drop(t);
    return ok;
}
