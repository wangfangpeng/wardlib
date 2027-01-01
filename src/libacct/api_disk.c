#include "api_disk.h"
#include "api_groups.h"
#include "api_state.h"
#include "api_ranges.h"
#include "api_tree.h"
#include "ward_io.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

/* Only names from this closed inventory are used by the storage engine.
 * The private directory itself is the lock object. Every operation reopens
 * it at attach, so the caller's descriptor is never the lock owner. */
static const char *const names[AD_FILES] = {"passwd",  "shadow",   "group",
                                            "gshadow", "passwd-",  "shadow-",
                                            "group-",  "gshadow-", ".acct.state"};
static const char *const staged[AD_FILES] = {".acct.n0", ".acct.n1", ".acct.n2",
                                             ".acct.n3", ".acct.n4", ".acct.n5",
                                             ".acct.n6", ".acct.n7", ".acct.n8"};
static const char anchor[] = ".acct.root";
static const char decision[] = ".acct.decision";
static const char prepared[] = ".acct.prepared";
enum {
    META = AD_FILES - 1,
    MARKER_SIZE = 48,
    HOME_OFFSET = (5 + 2 * AD_FILES) * 8,
    V2_SIZE = HOME_OFFSET + AD_HOME_V2_BYTES + AD_CONFIG_BYTES + 8,
    LEGACY_SIZE = HOME_OFFSET + AD_HOME_LEGACY_BYTES + 8,
    CONFIG_OFFSET = HOME_OFFSET + AD_HOME_BYTES,
    DECISION_SIZE = CONFIG_OFFSET + AD_CONFIG_BYTES + 8
};
_Static_assert(AC_TABLES == 4, "review projection layout");

#ifdef ACCT_DISK_TEST
/* Linked only into a separate test executable. Never enabled in libacct. */
extern void ac_disk_interrupt(unsigned step);
#define INTERRUPT(n) ac_disk_interrupt(n)
#else
#define INTERRUPT(n) ((void)0)
#endif

/* The I/O fixture owns a separate disk object. The library and commands
 * bind these calls directly to the platform, without any runtime switch. */
#if defined(ACCT_DISK_TEST) && defined(ACCT_DISK_IO_TEST)
extern ssize_t ac_io_write(int fd, const void *data, size_t n);
extern int ac_io_fsync(int fd);
extern int ac_io_rename(int from, const char *src, int to, const char *dst);
#define disk_write ac_io_write
#define disk_fsync ac_io_fsync
#define disk_rename ac_io_rename
#else
#define disk_write write
#define disk_fsync fsync
#define disk_rename renameat
#endif

/* On EIO the replacement may already be visible. The caller must recover
 * using the original request instead of retrying under a fresh identity. */
static acct_rc publish_record(int dir, const char *src, const char *dst)
{
    if (!disk_rename(dir, src, dir, dst))
        return ACCT_OK;
    return errno == EIO ? ACCT_UNKNOWN : ACCT_IO;
}

static mode_t mode_for(size_t i)
{
    return (i == AC_PASSWD || i == AC_GROUP || i == AC_TABLES + AC_PASSWD ||
            i == AC_TABLES + AC_GROUP)
               ? 0644
               : 0600;
}

static int used(const ac_api_store *s, size_t i)
{
    return i == META || i % AC_TABLES != AC_GSHADOW || s->gshadow;
}

static int directory(int fd, struct stat *st)
{
    return !fstat(fd, st) && S_ISDIR(st->st_mode) && st->st_uid == geteuid() &&
           (st->st_mode & 07777) == 0700 && st->st_nlink && getuid() == geteuid() &&
           getgid() == getegid();
}

static int sync_fd(int fd)
{
    int rc;
    do {
        rc = disk_fsync(fd);
    } while (rc && errno == EINTR);
    return rc == 0;
}

static int lock_dir(int fd, int write)
{
    int rc;
    do {
        rc = flock(fd, (write ? LOCK_EX : LOCK_SH) | LOCK_NB);
    } while (rc && errno == EINTR);
    return rc;
}

/* 1 = expected single regular file, 0 = absent, -1 = wrong object or I/O. */
static int inspect(int dir, const char *name, mode_t mode, struct stat *st)
{
    if (fstatat(dir, name, st, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? 0 : -1;
    return S_ISREG(st->st_mode) && st->st_nlink == 1 && st->st_uid == geteuid() &&
                   (st->st_mode & 07777) == mode && st->st_size >= 0
               ? 1
               : -1;
}

static int same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mode == b->st_mode && a->st_nlink == b->st_nlink && a->st_uid == b->st_uid;
}

static int read_file(int dir, const char *name, mode_t mode, void *bytes, size_t cap, size_t *n)
{
    struct stat a, b;
    *n = 0;
    int found = inspect(dir, name, mode, &a);
    if (found != 1)
        return found;
    if ((uintmax_t)a.st_size > cap)
        return -1;
    int fd = openat(dir, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int ok = fstat(fd, &b) == 0 && same_file(&a, &b);
    while (ok && *n < (size_t)a.st_size) {
        ssize_t k = read(fd, (unsigned char *)bytes + *n, (size_t)a.st_size - *n);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            ok = 0;
        else
            *n += (size_t)k;
    }
    if (close(fd))
        ok = 0;
    return ok && inspect(dir, name, mode, &b) == 1 && same_file(&a, &b) ? 1 : -1;
}

static int create_file(int dir, const char *name, mode_t mode, const void *bytes, size_t length)
{
    int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return 0;
    const unsigned char *p = bytes;
    while (length) {
        ssize_t k = disk_write(fd, p, length);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        p += (size_t)k;
        length -= (size_t)k;
    }
    struct stat a, b;
    int ok = !length && !fchmod(fd, mode) && sync_fd(fd) && !fstat(fd, &a);
    if (close(fd))
        ok = 0;
    return ok && inspect(dir, name, mode, &b) == 1 && same_file(&a, &b);
}

static int empty(int dir)
{
    int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    DIR *d = fdopendir(fd);
    if (!d) {
        close(fd);
        return 0;
    }
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(d)))
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, ".."))
            break;
    int ok = !entry && !errno;
    return closedir(d) == 0 && ok;
}

static int marker(ac_api_store *s, int init)
{
    struct stat st;
    if (!directory(s->dir, &st))
        return 0;
    unsigned char data[MARKER_SIZE];
    const uint64_t magic = UINT64_C(0x31564c4452415750);
    if (init) {
        uint64_t id = 0;
        if (!empty(s->dir) || ward_rand_bytes(&id, sizeof(id)) || !id)
            return 0;
        ad_pack(data, magic);
        ad_pack(data + 8, (uint64_t)st.st_dev);
        ad_pack(data + 16, (uint64_t)st.st_ino);
        ad_pack(data + 24, id);
        ad_pack(data + 32, (uint64_t)s->gshadow);
        ad_pack(data + 40, ad_checksum(data, 40));
        if (!create_file(s->dir, anchor, 0600, data, sizeof(data)) || !sync_fd(s->dir))
            return 0;
    }
    size_t n;
    if (read_file(s->dir, anchor, 0600, data, sizeof(data), &n) != 1 || n != sizeof(data) ||
        ad_unpack(data) != magic || ad_unpack(data + 8) != (uint64_t)st.st_dev ||
        ad_unpack(data + 16) != (uint64_t)st.st_ino || !ad_unpack(data + 24) ||
        ad_unpack(data + 32) > 1 || ad_unpack(data + 40) != ad_checksum(data, 40))
        return 0;
    if (s->gshadow >= 0 && (uint64_t)s->gshadow != ad_unpack(data + 32))
        return 0;
    if (s->key.id && s->key.id != ad_unpack(data + 24))
        return 0;
    s->gshadow = (int)ad_unpack(data + 32);
    s->key =
        (ac_domain){ad_unpack(data + 16), ad_unpack(data + 8) | UINT64_C(1), ad_unpack(data + 24)};
    return 1;
}

acct_rc ad_attach(int fd, int initialize, int gshadow, ac_api_store **out)
{
    *out = NULL;
    if (fd < 0 || gshadow < (initialize ? 0 : -1) || gshadow > 1)
        return ACCT_INVALID;
    ac_api_store *s = calloc(1, sizeof(*s));
    if (!s)
        return ACCT_LIMIT;
    s->dir = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    s->gshadow = gshadow;
    acct_rc rc = ACCT_DENIED;
    if (s->dir >= 0 && !lock_dir(s->dir, initialize)) {
        if (marker(s, initialize)) {
            *out = s;
            return ACCT_OK;
        }
    } else if (s->dir >= 0)
        rc = errno == EWOULDBLOCK ? ACCT_BUSY : ACCT_IO;
    ac_api_store_close(&s);
    return rc;
}

acct_rc ad_leave(ac_api_store *s, acct_rc rc)
{
    (void)ward_memzero(s->wire, sizeof(s->wire));
    ac_image_clear(&s->active);
    (void)ward_memzero(&s->packed_groups, sizeof(s->packed_groups));
    s->physical_rows = 0;
    s->group_limit = 0;
    (void)ward_memzero(s->slots, sizeof(s->slots));
    (void)ward_memzero(&s->failures, sizeof(s->failures));
    (void)ward_memzero(&s->homes, sizeof(s->homes));
    if (flock(s->dir, LOCK_UN))
        return ACCT_UNKNOWN;
    return rc;
}

acct_rc ad_enter(ac_api_store *s, int write)
{
    if (lock_dir(s->dir, write))
        return errno == EWOULDBLOCK ? ACCT_BUSY : ACCT_IO;
    if (!marker(s, 0))
        return ad_leave(s, ACCT_DENIED);
    return ACCT_OK;
}

static int digest(ac_api_store *s, const char *name, mode_t mode, uint64_t *value)
{
    size_t n;
    int rc = read_file(s->dir, name, mode, s->wire, AD_WIRE, &n);
    if (rc == 1)
        *value = ad_checksum(s->wire, n);
    return rc;
}

static int stable(ac_api_store *s)
{
    ac_image_clear(&s->active);
    for (size_t i = 0; i < AC_TABLES; ++i) {
        ac_table *t = &s->active.tables[i];
        int rc = read_file(s->dir, names[i], mode_for(i), t->bytes, sizeof(t->bytes), &t->length);
        if (rc != used(s, i))
            return 0;
        uint64_t value = 0;
        size_t b = i + AC_TABLES;
        if (digest(s, names[b], mode_for(b), &value) != rc)
            return 0;
        if (rc && value != ad_checksum(t->bytes, t->length))
            return 0;
        s->before[i] = s->before[b] = value;
    }
    size_t n;
    if (read_file(s->dir, names[META], 0600, s->wire, AD_WIRE, &n) != 1 || !ad_decode(s, n))
        return 0;
    s->before[META] = ad_checksum(s->wire, n);
    return 1;
}

/* Verification borrows only the lock-local table buffers. They are never
 * encoded or published and ad_leave wipes them on every return path. */
static int check_pair(ac_api_store *s, int dir, const struct stat *parent, int users,
                      ac_issue *issue)
{
    size_t first = users ? AC_PASSWD : AC_GROUP;
    size_t count = (users || s->gshadow) ? 2u : 1u;
    struct stat proof[2], st;
    ac_span files[AC_TABLES];
    if (!users && !s->gshadow &&
        (!fstatat(dir, "gshadow", &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT))
        return 0;
    for (size_t k = 0; k < count; ++k) {
        size_t i = first + k;
        ac_table *t = &s->active.tables[i];
        if (inspect(dir, names[i], mode_for(i), proof + k) != 1 ||
            proof[k].st_dev != parent->st_dev ||
            read_file(dir, names[i], mode_for(i), t->bytes, sizeof(t->bytes), &t->length) != 1)
            return 0;
    }
    for (int i = 0; i < AC_TABLES; ++i)
        files[i] = ac_image_table(&s->active, (ac_kind)i);
    ac_scratch index;
    int split = !users && s->group_limit;
    *issue = ac_check_files(files, s->gshadow, split, &index);
    for (size_t k = 0; k < count; ++k) {
        size_t i = first + k, n;
        if (read_file(dir, names[i], mode_for(i), s->wire, AD_WIRE, &n) != 1 ||
            n != files[i].size || (n && memcmp(s->wire, files[i].data, n)) ||
            inspect(dir, names[i], mode_for(i), &st) != 1 || !same_file(proof + k, &st))
            return 0;
    }
    /* Preserve the original bytes through both reads. Then check width and
     * canonical joins under the committed layout, independent of login.defs. */
    if (split && !issue->error &&
        ad_groups_unpack(&s->active, s->group_limit, &s->packed_groups, NULL) != ACCT_OK)
        *issue = (ac_issue){AC_LIST, AC_GROUP, 0, 4};
    return !fstatat(s->dir, "candidate", &st, AT_SYMLINK_NOFOLLOW) && same_file(parent, &st);
}

acct_rc ad_candidate(const acct_view *v, int users, ac_issue *issue)
{
    if (!issue)
        return ACCT_INVALID;
    *issue = (ac_issue){0};
    acct_rc rc = ac_api_view_current(v);
    if (rc)
        return rc;
    uint64_t required = AC_API_BIT(users ? AC_API_SORT_USERS : AC_API_SORT_GROUPS);
    if (!v->image || v->who.role != ACCT_ADMIN || !(v->who.allowed & required) || v->scope.mask)
        return ACCT_DENIED;
    ac_api_store *s = v->domain->store;
    rc = ad_enter(s, 0);
    if (rc)
        return rc;
    rc = ad_load(s, 0);
    if (!rc && s->active.ids.version.epoch != v->summary.epoch)
        rc = ACCT_CONFLICT;
    ac_issue checked = {0};
    if (!rc) {
        struct stat parent, root;
        int dir = openat(s->dir, "candidate", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dir < 0 || !directory(dir, &parent) || fstat(s->dir, &root) ||
            root.st_dev != parent.st_dev || root.st_ino == parent.st_ino ||
            !check_pair(s, dir, &parent, users, &checked))
            rc = ACCT_DENIED;
        if (dir >= 0 && close(dir))
            rc = ACCT_IO;
    }
    rc = ad_leave(s, rc);
    if (!rc)
        rc = ac_api_view_epoch(v);
    if (!rc)
        *issue = checked;
    return rc;
}

/* A migration proof is scoped to a live, read-only view. Keep the original
 * descriptors open so unlink/recreate cannot recycle an inode mid-check.
 * Raw physical bytes and the canonical logical group row are distinct. */
struct ad_candidate_files {
    const acct_view *view;
    ac_domain domain;
    uint64_t epoch;
    struct stat root, nodes[AC_TABLES];
    ad_sources settings;
    ac_table raw[AC_TABLES], logical;
    int dir, fd[AC_TABLES];
    unsigned width;
};

void ad_candidate_drop(ad_candidate_files **proof)
{
    if (!proof || !*proof)
        return;
    ad_candidate_files *p = *proof;
    *proof = NULL;
    for (size_t i = 0; i < AC_TABLES; ++i)
        if (p->fd[i] >= 0)
            close(p->fd[i]);
    if (p->dir >= 0)
        close(p->dir);
    (void)ward_memzero(p, sizeof(*p));
    free(p);
}

static int candidate_same(const struct stat *a, const struct stat *b)
{
#if defined(__APPLE__)
    struct timespec am = a->st_mtimespec, bm = b->st_mtimespec;
    struct timespec ac = a->st_ctimespec, bc = b->st_ctimespec;
#else
    struct timespec am = a->st_mtim, bm = b->st_mtim;
    struct timespec ac = a->st_ctim, bc = b->st_ctim;
#endif
    return same_file(a, b) && a->st_gid == b->st_gid && am.tv_sec == bm.tv_sec &&
           am.tv_nsec == bm.tv_nsec && ac.tv_sec == bc.tv_sec && ac.tv_nsec == bc.tv_nsec;
}

/* Failed snapshots normally tell the caller only that recovery is needed.
 * A read-only checker may narrow that to a syntax error in one primary
 * table when its committed backup and every other input still agree.
 * Never recover, delete a stage, or expose a view of the alternate data. */
static int check_inventory(ac_api_store *s, struct stat files[AD_FILES], int repeat)
{
    struct stat root, st;
    const char *const transient[] = {decision, prepared, ".acct.defaults", ".acct.defaults-old",
                                     ".acct.home"};
    if (!directory(s->dir, &root) || !marker(s, 0))
        return 0;
    for (size_t i = 0; i < sizeof(transient) / sizeof(*transient); ++i)
        if (inspect(s->dir, transient[i], 0600, &st) != 0)
            return 0;
    for (size_t i = 0; i < AD_FILES; ++i) {
        if (inspect(s->dir, staged[i], mode_for(i), &st) ||
            inspect(s->dir, names[i], mode_for(i), &st) != used(s, i))
            return 0;
        if (!used(s, i))
            continue;
        if (st.st_dev != root.st_dev || (repeat && !candidate_same(&files[i], &st)))
            return 0;
        if (!repeat)
            files[i] = st;
    }
    return 1;
}

static ac_issue primary_syntax(ac_api_store *s, ac_kind target)
{
    size_t n;
    ac_issue none = {0};
    for (size_t i = 0; i < AC_TABLES; ++i) {
        if (!used(s, i))
            continue;
        ac_table *t = &s->active.tables[i];
        if (read_file(s->dir, names[i + AC_TABLES], mode_for(i), t->bytes, sizeof(t->bytes),
                      &t->length) != 1 ||
            read_file(s->dir, names[i], mode_for(i), s->wire, sizeof(t->bytes), &n) != 1)
            return none;
        int different = n != t->length || memcmp(t->bytes, s->wire, n);
        if (different != (i == (size_t)target))
            return none;
    }
    if (read_file(s->dir, names[META], 0600, s->wire, AD_WIRE, &n) != 1 || !ad_decode(s, n))
        return none;
    /* Decode has checked the backups against the on-disk generation and
     * consumed the packed group buffer. Reuse it only for the live file. */
    ac_table *table = &s->packed_groups;
    if (read_file(s->dir, names[target], mode_for(target), table->bytes, sizeof(table->bytes),
                  &n) != 1)
        return none;
    if (!n)
        return (ac_issue){AC_EMPTY, target, 0, 0};
    size_t line = 0;
    for (size_t pos = 0; pos < n;) {
        size_t end = pos;
        while (end < n && table->bytes[end] != '\n')
            ++end;
        ac_record row;
        ac_issue issue = ac_parse(target, (ac_span){table->bytes + pos, end - pos}, ++line, &row);
        if (issue.error)
            return issue;
        pos = end + 1;
    }
    return none;
}

ac_issue ad_primary_issue(acct_domain *domain, const acct_actor *actor, int users)
{
    ac_issue none = {0}, issue = {0};
    acct_actor first, last;
    if (ac_api_authorize(domain, actor, ACCT_ADMIN, &first) != ACCT_OK ||
        first.allowed != AC_API_COMMANDS)
        return none;
    ac_api_store *s = domain->store;
    if (ad_enter(s, 0) != ACCT_OK)
        return none;
    struct stat files[AD_FILES];
    ad_sources *cfg = malloc(sizeof(*cfg));
    ac_defaults defs;
    ac_def_issue bad;
    size_t lines[2] = {0};
    ac_kind primary = users ? AC_PASSWD : AC_GROUP;
    if (cfg && check_inventory(s, files, 0) && ad_sources_read(s->dir, cfg) == ACCT_OK &&
        !ac_defaults_parse((ac_span){cfg->login.text, cfg->login.size}, cfg->generation, &defs,
                           &bad) &&
        ac_host_ranges(&defs, lines))
        issue = primary_syntax(s, primary);

    /* Authorization may call a monitor. Do not run it under a file lock,
     * or release diagnostics on data that changed during the callback. */
    if (ad_leave(s, ACCT_OK) != ACCT_OK || !issue.error ||
        ac_api_authorize(domain, &first, ACCT_ADMIN, &last) != ACCT_OK ||
        ad_enter(s, 0) != ACCT_OK) {
        issue = none;
    } else {
        ac_issue current = primary_syntax(s, primary);
        if (current.error != issue.error || current.table != issue.table ||
            current.line != issue.line || current.field != issue.field ||
            !ad_sources_current(s->dir, cfg) || !check_inventory(s, files, 1))
            issue = none;
        if (ad_leave(s, ACCT_OK) != ACCT_OK)
            issue = none;
    }
    if (cfg) {
        (void)ward_memzero(cfg, sizeof(*cfg));
        free(cfg);
    }
    return issue;
}

/* Open an independent stream for every pass. Do not share an exhausted
 * readdir offset with a previous scan through the pinned directory. */
static int candidate_entries(const ac_api_store *s, const ad_candidate_files *p)
{
    int fd = openat(s->dir, "candidate", O_DIRECTORY | O_CLOEXEC | O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    struct stat st;
    DIR *dir = directory(fd, &st) && candidate_same(&p->root, &st) && ad_tree_mount(s->dir, fd)
                   ? fdopendir(fd)
                   : NULL;
    if (!dir) {
        close(fd);
        return 0;
    }
    unsigned expected = (1u << (s->gshadow ? AC_TABLES : AC_GSHADOW)) - 1u;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
            continue;
        size_t i = 0;
        while (i < AC_TABLES && strcmp(entry->d_name, names[i]))
            ++i;
        if (i == AC_TABLES || !(expected & (1u << i)))
            break;
        expected &= ~(1u << i);
    }
    int ok = !entry && !errno && !expected;
    return closedir(dir) == 0 && ok;
}

static int candidate_directory(const ac_api_store *s, const ad_candidate_files *p)
{
    struct stat root, named, held;
    return directory(s->dir, &root) && root.st_dev == p->root.st_dev &&
           root.st_ino != p->root.st_ino && directory(p->dir, &held) &&
           candidate_same(&p->root, &held) && ad_tree_mount(s->dir, p->dir) &&
           !fstatat(s->dir, "candidate", &named, AT_SYMLINK_NOFOLLOW) &&
           candidate_same(&p->root, &named);
}

static int candidate_file(const ad_candidate_files *p, size_t i)
{
    struct stat named, held;
    return inspect(p->dir, names[i], mode_for(i), &named) == 1 &&
           candidate_same(&p->nodes[i], &named) && !fstat(p->fd[i], &held) &&
           candidate_same(&p->nodes[i], &held) && ad_tree_mount(p->dir, p->fd[i]);
}

static int candidate_bytes(int fd, void *data, size_t size)
{
    unsigned char *p = data;
    while (size) {
        ssize_t n = read(fd, p, size);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 0;
        p += (size_t)n;
        size -= (size_t)n;
    }
    return 1;
}

static acct_rc candidate_open(ac_api_store *s, ad_candidate_files *p)
{
    p->dir = openat(s->dir, "candidate", O_DIRECTORY | O_CLOEXEC | O_RDONLY | O_NOFOLLOW);
    if (p->dir < 0 || !directory(p->dir, &p->root) || !candidate_directory(s, p) ||
        !candidate_entries(s, p))
        return ACCT_DENIED;
    acct_rc rc = ad_sources_read(s->dir, &p->settings);
    if (rc)
        return rc;
    p->domain = s->key;
    p->epoch = s->active.ids.version.epoch;
    p->width = s->group_limit;
    for (size_t i = 0; i < AC_TABLES; ++i) {
        if (!used(s, i))
            continue;
        if (inspect(p->dir, names[i], mode_for(i), &p->nodes[i]) != 1 ||
            p->nodes[i].st_dev != p->root.st_dev)
            return ACCT_DENIED;
        if ((uintmax_t)p->nodes[i].st_size > AC_TABLE_BYTES)
            return ACCT_LIMIT;
        p->fd[i] = openat(p->dir, names[i], O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (p->fd[i] < 0 || !candidate_file(p, i))
            return ACCT_DENIED;
    }
    for (size_t i = 0; i < AC_TABLES; ++i) {
        if (!used(s, i))
            continue;
        ac_table *t = &p->raw[i];
        t->length = (size_t)p->nodes[i].st_size;
        if (!candidate_bytes(p->fd[i], t->bytes, t->length))
            return ACCT_IO;
        if (!candidate_file(p, i))
            return ACCT_CONFLICT;
    }
    return ACCT_OK;
}

static acct_rc candidate_check(ac_api_store *s, const ad_candidate_files *p)
{
    if (p->domain.id != s->key.id || p->domain.root != s->key.root || p->domain.ns != s->key.ns ||
        p->epoch != s->active.ids.version.epoch || p->width != s->group_limit ||
        !candidate_directory(s, p) || !candidate_entries(s, p))
        return ACCT_CONFLICT;
    for (size_t i = 0; i < AC_TABLES; ++i) {
        if (!used(s, i))
            continue;
        if (!candidate_file(p, i))
            return ACCT_CONFLICT;
        int fd = openat(p->dir, names[i], O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            return ACCT_CONFLICT;
        struct stat st;
        size_t n = p->raw[i].length;
        int ok = !fstat(fd, &st) && candidate_same(&p->nodes[i], &st) &&
                 ad_tree_mount(p->dir, fd) && candidate_bytes(fd, s->wire, n) &&
                 !memcmp(s->wire, p->raw[i].bytes, n) && !fstat(fd, &st) &&
                 candidate_same(&p->nodes[i], &st);
        if (close(fd) || !ok)
            return ACCT_CONFLICT;
    }
    if (!ad_sources_current(s->dir, &p->settings) || !candidate_entries(s, p))
        return ACCT_CONFLICT;
    for (size_t i = 0; i < AC_TABLES; ++i)
        if (used(s, i) && !candidate_file(p, i))
            return ACCT_CONFLICT;
    return candidate_directory(s, p) ? ACCT_OK : ACCT_CONFLICT;
}

static acct_rc candidate_read(const acct_view *v, ad_candidate_files *first,
                              const ad_candidate_files *p)
{
    if (!v || !v->domain || !v->image)
        return ACCT_INVALID;
    if (v != p->view || v->who.role != ACCT_MIGRATE || v->who.allowed || v->scope.request ||
        v->scope.mask || v->scope.until ||
        memcmp(v->id.bytes, (unsigned char[16]){0}, sizeof(v->id.bytes)))
        return ACCT_DENIED;
    acct_rc rc = ac_api_view_current(v);
    if (rc)
        return rc;
    ac_api_store *s = v->domain->store;
    rc = ad_enter(s, 0);
    if (rc)
        return rc;
    rc = ad_load(s, 0);
    if (!rc && (s->active.ids.version.epoch != v->summary.epoch ||
                v->image->ids.version.epoch != v->summary.epoch || s->gshadow != v->image->gshadow))
        rc = ACCT_CONFLICT;
    if (!rc && first) {
        rc = candidate_open(s, first);
        if (!rc) {
            /* Decode the selected physical representation only in lock-local
             * scratch. The active identity and history never come from files
             * in candidate/, nor does a new login.defs choose a new width. */
            memcpy(s->active.tables, p->raw, sizeof(p->raw));
            rc = ad_groups_unpack(&s->active, p->width, &s->packed_groups, NULL);
        }
        if (!rc)
            rc = ac_api_validate(&s->active, p->epoch, NULL, NULL);
        if (!rc)
            first->logical = s->active.tables[AC_GROUP];
    }
    if (!rc)
        rc = candidate_check(s, p);
    return ad_leave(s, rc);
}

acct_rc ad_candidate_pin(const acct_view *v, ac_image *image, ad_candidate_files **proof)
{
    if (!proof)
        return ACCT_INVALID;
    *proof = NULL;
    if (!v || !v->image || !image || v->image == image)
        return ACCT_INVALID;
    ad_candidate_files *p = calloc(1, sizeof(*p));
    if (!p)
        return ACCT_LIMIT;
    p->dir = -1;
    for (size_t i = 0; i < AC_TABLES; ++i)
        p->fd[i] = -1;
    p->view = v;
    acct_rc rc = candidate_read(v, p, p);
    if (!rc && (v->image->gshadow != image->gshadow ||
                memcmp(&image->ids, &v->image->ids, sizeof(image->ids)) ||
                memcmp(image->history, v->image->history, sizeof(image->history))))
        rc = ACCT_CONFLICT;
    if (rc) {
        ad_candidate_drop(&p);
        return rc;
    }
    memcpy(image->tables, p->raw, sizeof(p->raw));
    image->tables[AC_GROUP] = p->logical;
    image->split = 0;
    *proof = p;
    return ACCT_OK;
}

acct_rc ad_candidate_current(const acct_view *v, const ad_candidate_files *proof)
{
    return proof ? candidate_read(v, NULL, proof) : ACCT_INVALID;
}

static int discard(int dir, const char *name, mode_t mode)
{
    struct stat info;
    int rc = inspect(dir, name, mode, &info);
    if (rc < 0 && mode != 0600)
        rc = inspect(dir, name, 0600, &info);
    return rc == 0 || (rc == 1 && !unlinkat(dir, name, 0));
}

/* Read a sealed V1/V2 decision using its original extent before extending the
 * in-memory representation. The old on-disk record remains replayable. */
#define DECISION_MAGIC UINT64_C(0x33584e54434341)
static int normalize_decision(unsigned char *d, size_t n)
{
    if (n != LEGACY_SIZE && n != V2_SIZE && n != DECISION_SIZE)
        return 0;
    if (ad_unpack(d + n - 8) != ad_checksum(d, n - 8))
        return 0;
    if (n == DECISION_SIZE)
        return ad_unpack(d) == DECISION_MAGIC;
    if (n == V2_SIZE) {
        if (ad_unpack(d) != UINT64_C(0x32584e54434341))
            return 0;
        unsigned char *old = d + HOME_OFFSET + AD_HOME_V2_BYTES;
        memmove(d + CONFIG_OFFSET, old, AD_CONFIG_BYTES);
        memset(old, 0, AD_HOME_BYTES - AD_HOME_V2_BYTES);
    } else {
        if (ad_unpack(d) != UINT64_C(0x31584e54434341))
            return 0;
        memset(d + n - 8, 0, DECISION_SIZE - n + 8);
    }
    ad_pack(d, DECISION_MAGIC);
    ad_pack(d + DECISION_SIZE - 8, ad_checksum(d, DECISION_SIZE - 8));
    return 1;
}

static int clear_stages(const ac_api_store *s)
{
    int dir = s->dir;
    unsigned char d[DECISION_SIZE];
    size_t n = 0;
    int valid = read_file(dir, prepared, 0600, d, sizeof(d), &n) == 1 && normalize_decision(d, n) &&
                ad_unpack(d + 8) == s->key.id && ad_unpack(d + 24) == s->active.ids.version.epoch;
    if (!ad_config_clear(dir, valid ? d + CONFIG_OFFSET : NULL) ||
        !ad_home_discard(dir, valid ? d + HOME_OFFSET : NULL) || !discard(dir, prepared, 0600))
        return 0;
    for (size_t i = 0; i < AD_FILES; ++i)
        if (!discard(dir, staged[i], mode_for(i)))
            return 0;
    return 1;
}

/* A published decision binds every old and new file. Validate the entire
 * write set before the first rename. An interrupted replay is itself replayable.
 * No allocation on disk takes place after the decision. */
static int finish(ac_api_store *s, const unsigned char *d)
{
    if (ad_unpack(d) != DECISION_MAGIC || ad_unpack(d + 8) != s->key.id || !ad_unpack(d + 16) ||
        ad_unpack(d + 24) >= ad_unpack(d + 32) ||
        ad_unpack(d + DECISION_SIZE - 8) != ad_checksum(d, DECISION_SIZE - 8))
        return 0;
    if (!ad_config_check(s->dir, d + CONFIG_OFFSET, AD_CHECK) ||
        !ad_home_confirm(s->dir, d + HOME_OFFSET, 0))
        return 0;
    int replace[AD_FILES] = {0};
    for (size_t i = 0; i < AD_FILES; ++i) {
        uint64_t old = ad_unpack(d + 40 + i * 16), next = ad_unpack(d + 48 + i * 16);
        uint64_t live = 0, pending = 0;
        int a = digest(s, names[i], mode_for(i), &live);
        int b = digest(s, staged[i], mode_for(i), &pending);
        if (!used(s, i)) {
            if (a || b || old || next)
                return 0;
            continue;
        }
        if (a != 1 || (live != old && live != next) || (b != 1 && !(b == 0 && live == next)) ||
            (b == 1 && pending != next))
            return 0;
        replace[i] = b;
    }
    INTERRUPT(30u);
    if (!ad_config_check(s->dir, d + CONFIG_OFFSET, AD_BACKUP))
        return 0;
    INTERRUPT(32u);
    if (!ad_config_check(s->dir, d + CONFIG_OFFSET, AD_INSTALL))
        return 0;
    INTERRUPT(31u);
    for (size_t i = 0; i < AD_FILES; ++i) {
        if (replace[i] && (disk_rename(s->dir, staged[i], s->dir, names[i]) || !sync_fd(s->dir)))
            return 0;
        INTERRUPT(10u + (unsigned)i);
    }
    if (!stable(s) || s->active.ids.version.epoch != ad_unpack(d + 32))
        return 0;
    int found = 0;
    for (size_t i = 0; i < AD_SLOTS; ++i) {
        ad_receipt *r = &s->slots[i];
        if (r->number == ad_unpack(d + 16) && r->phase == ACCT_NEW &&
            r->epoch == s->active.ids.version.epoch &&
            ad_config_bound(d + CONFIG_OFFSET, &r->scope, (unsigned)r->tables) &&
            ad_home_binding(d + HOME_OFFSET, &s->active, &r->scope) &&
            ad_homes_bound(s, r->number, d + HOME_OFFSET))
            found = 1;
    }
    INTERRUPT(19u);
    if (!found || !ad_home_confirm(s->dir, d + HOME_OFFSET, 1))
        return 0;
    INTERRUPT(20u);
    return found && !unlinkat(s->dir, decision, 0) && sync_fd(s->dir);
}

acct_rc ad_load(ac_api_store *s, int recover)
{
    unsigned char d[DECISION_SIZE];
    size_t n;
    int found = read_file(s->dir, decision, 0600, d, sizeof(d), &n);
    if (found < 0)
        return ACCT_RECOVERY;
    if (found)
        return recover && normalize_decision(d, n) && sync_fd(s->dir) && finish(s, d)
                   ? ACCT_OK
                   : ACCT_RECOVERY;
    if (!stable(s))
        return ACCT_RECOVERY;
    if (recover && !clear_stages(s))
        return ACCT_RECOVERY;
    return ACCT_OK;
}

acct_rc ad_bootstrap(ac_api_store *s)
{
    static const ac_span seed[AC_TABLES] = {
        {"root:x:0:0::/:/bin/sh\n", sizeof("root:x:0:0::/:/bin/sh\n") - 1},
        {"root:!:::::::\n", sizeof("root:!:::::::\n") - 1},
        {"root:x:0:\n", sizeof("root:x:0:\n") - 1},
        {"root:!::\n", sizeof("root:!::\n") - 1},
    };
    ac_span files[AC_TABLES];
    memcpy(files, seed, sizeof(files));
    if (!s->gshadow)
        files[AC_GSHADOW] = (ac_span){0};
    ac_scratch scratch;
    if (ac_image_import(&s->active, s->key, files, s->gshadow, 0, &scratch) != AC_ID_OK)
        return ACCT_FORMAT;
    for (size_t i = 0; i < META; ++i) {
        ac_span f = files[i % AC_TABLES];
        if (used(s, i) && !create_file(s->dir, names[i], mode_for(i), f.data, f.size))
            return ACCT_IO;
    }
    size_t n = ad_encode(s, &s->active);
    return n && create_file(s->dir, names[META], 0600, s->wire, n) && sync_fd(s->dir) && stable(s)
               ? ACCT_OK
               : ACCT_IO;
}

/* Reservation, cancellation and acknowledgment change one file only. */
acct_rc ad_save(ac_api_store *s)
{
    size_t n = ad_encode(s, &s->active);
    if (!n || !create_file(s->dir, staged[META], 0600, s->wire, n))
        return ACCT_IO;
    uint64_t old;
    if (digest(s, names[META], 0600, &old) != 1 || old != s->before[META])
        return ACCT_RECOVERY;
    INTERRUPT(40u);
    acct_rc publication = publish_record(s->dir, staged[META], names[META]);
    if (publication)
        return publication;
    INTERRUPT(41u);
    if (!sync_fd(s->dir))
        return ACCT_UNKNOWN;
    INTERRUPT(42u);
    return ACCT_OK;
}

/* Before a prepare record is durable this process is the only holder of
 * the provenance of its stages. If an ordinary I/O failure is reported
 * here, release only those stages we can still bind to this exact plan.
 * A killed process without a verifiable record must leave them alone. */
static acct_rc abandon(int dir, const unsigned char *decision_bytes, acct_rc cause)
{
    if (!ad_config_clear(dir, decision_bytes + CONFIG_OFFSET) ||
        !ad_home_discard(dir, decision_bytes + HOME_OFFSET))
        return ACCT_RECOVERY;
    return cause;
}

acct_rc ad_publish(ac_api_store *s, const ac_image *candidate, uint64_t number,
                   const ac_api_home *home, const ad_config *config)
{
    if (s->group_limit) {
        acct_rc rc = ad_groups_pack(&candidate->tables[AC_GROUP], s->group_limit, &s->packed_groups,
                                    &s->physical_rows);
        if (rc)
            return rc;
    }
    unsigned char d[DECISION_SIZE] = {0};
    ad_pack(d, DECISION_MAGIC);
    ad_pack(d + 8, s->key.id);
    ad_pack(d + 16, number);
    ad_pack(d + 24, s->active.ids.version.epoch);
    ad_pack(d + 32, candidate->ids.version.epoch);
    if (ad_unpack(d + 24) >= ad_unpack(d + 32))
        return ACCT_CONFLICT;
    for (size_t i = 0; i < AD_FILES; ++i) {
        if (!used(s, i))
            continue;
        const void *bytes;
        size_t len;
        if (i == META) {
            if (!ad_home_prepare(s->dir, home, d + HOME_OFFSET))
                return ACCT_CONFLICT;
            acct_rc projected = ad_homes_project(s, candidate, number, d + HOME_OFFSET);
            if (projected)
                return abandon(s->dir, d, projected);
            len = ad_encode(s, candidate);
            bytes = s->wire;
            if (!len)
                return abandon(s->dir, d, ACCT_LIMIT);
        } else {
            ac_span file = ac_image_table(candidate, (ac_kind)(i % AC_TABLES));
            if (s->group_limit && i % AC_TABLES == AC_GROUP)
                file = (ac_span){s->packed_groups.bytes, s->packed_groups.length};
            bytes = file.data;
            len = file.size;
        }
        ad_pack(d + 40 + 16 * i, s->before[i]);
        ad_pack(d + 48 + 16 * i, ad_checksum(bytes, len));
        if (i != META && config->next) {
            if (ad_unpack(d + 48 + 16 * i) != s->before[i])
                return ACCT_CONFLICT;
            continue;
        }
        if (!create_file(s->dir, staged[i], mode_for(i), bytes, len))
            return i == META ? abandon(s->dir, d, ACCT_IO) : ACCT_IO;
    }
    if (!ad_config_prepare(s->dir, config, d + CONFIG_OFFSET))
        return abandon(s->dir, d, ACCT_CONFLICT);
    INTERRUPT(50u);
    ad_pack(d + sizeof(d) - 8, ad_checksum(d, sizeof(d) - 8));
    if (!create_file(s->dir, prepared, 0600, d, sizeof(d)))
        return abandon(s->dir, d, ACCT_IO);
    if (!sync_fd(s->dir))
        return ACCT_IO;
    for (size_t i = 0; i < AD_FILES; ++i) {
        if (!used(s, i))
            continue;
        uint64_t value;
        if (digest(s, names[i], mode_for(i), &value) != 1 || value != s->before[i])
            return ACCT_RECOVERY;
        int present = digest(s, staged[i], mode_for(i), &value);
        if ((i != META && config->next) ? present != 0
                                        : (present != 1 || value != ad_unpack(d + 48 + 16 * i)))
            return ACCT_RECOVERY;
    }
    if (!ad_sources_current(s->dir, config->pinned) ||
        !ad_config_check(s->dir, d + CONFIG_OFFSET, AD_CHECK) ||
        !ad_home_prepared(s->dir, d + HOME_OFFSET))
        return ACCT_CONFLICT;
    INTERRUPT(1u);
    acct_rc publication = publish_record(s->dir, prepared, decision);
    if (publication)
        return publication;
    INTERRUPT(3u);
    if (!sync_fd(s->dir))
        return ACCT_UNKNOWN;
    INTERRUPT(2u);
    return finish(s, d) ? ACCT_OK : ACCT_UNKNOWN;
}
