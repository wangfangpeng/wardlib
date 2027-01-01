#include "api_disk.h"
#include "ward_common.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The private root is the one lock for these sources, the account index
 * and the receipt journal. No command-line path or prefix participates. */
static const char staging[] = ".acct.defaults";
static int source(int dir, const char *name, uint64_t device, ad_source *out)
{
    struct stat before, open_stat, after;
    if (fstatat(dir, name, &before, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT;
    if (!S_ISREG(before.st_mode) || before.st_uid != geteuid() ||
        (before.st_mode & 07777) != 0600 || before.st_nlink != 1 || before.st_size < 0 ||
        before.st_size > AC_LINE_BYTES || (uint64_t)before.st_dev != device || !before.st_ino)
        return 0;
    int fd = openat(dir, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    int ok = !fstat(fd, &open_stat) && before.st_dev == open_stat.st_dev &&
             before.st_ino == open_stat.st_ino && open_stat.st_mode == before.st_mode &&
             open_stat.st_uid == before.st_uid && open_stat.st_size == before.st_size &&
             open_stat.st_nlink == 1;
    size_t count = 0;
    while (ok && count < (size_t)before.st_size) {
        ssize_t n = read(fd, out->text + count, (size_t)before.st_size - count);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            ok = 0;
        else
            count += (size_t)n;
    }
    if (close(fd) || !ok || fstatat(dir, name, &after, AT_SYMLINK_NOFOLLOW) ||
        after.st_dev != before.st_dev || after.st_ino != before.st_ino ||
        after.st_uid != before.st_uid || after.st_mode != before.st_mode || after.st_nlink != 1 ||
        after.st_size != before.st_size)
        return 0;
    out->inode = (uint64_t)before.st_ino;
    out->size = count;
    return 1;
}

typedef enum { DIRECTORY_DEFAULT, DIRECTORY_ETC, DIRECTORY_SECURITY } directory_kind;
static int open_directory(int dir, directory_kind which, uint64_t device, uint64_t *inode)
{
    const char *name = which == DIRECTORY_DEFAULT ? "default"
                       : which == DIRECTORY_ETC   ? "etc"
                                                  : "security";
    int fd = openat(dir, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) || !st.st_nlink || !S_ISDIR(st.st_mode) || (st.st_mode & 07777) != 0700 ||
        st.st_uid != geteuid() || (uint64_t)st.st_dev != device || !st.st_ino ||
        (*inode && *inode != (uint64_t)st.st_ino)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    *inode = (uint64_t)st.st_ino;
    return fd;
}

static int open_parent(int dir, uint64_t device, uint64_t *inode)
{
    return open_directory(dir, DIRECTORY_DEFAULT, device, inode);
}

int ad_fail_source(int dir, ad_fail_file *out)
{
    memset(out, 0, sizeof(*out));
    struct stat st;
    if (fstat(dir, &st) || !S_ISDIR(st.st_mode) || !st.st_nlink || (st.st_mode & 07777) != 0700 ||
        st.st_uid != geteuid())
        return 0;
    if (!st.st_ino)
        return 0;
    out->device = (uint64_t)st.st_dev;
    out->root = (uint64_t)st.st_ino;
    int etc = open_directory(dir, DIRECTORY_ETC, out->device, &out->etc);
    if (etc < 0)
        return errno == ENOENT;
    int security = open_directory(etc, DIRECTORY_SECURITY, out->device, &out->security);
    int ok = (security < 0) ? errno == ENOENT
                            : source(security, "faillock.conf", out->device, &out->conf);
    if (security >= 0 && close(security))
        ok = 0;
    return close(etc) == 0 && ok;
}

/* A local drift detector, never a grant. During live publication sources
 * are additionally compared byte-for-byte against the pinned snapshots. */
static uint64_t stamp(const ad_sources *s, const ad_source *user)
{
    unsigned char bytes[64];
    ad_pack(bytes, s->device);
    ad_pack(bytes + 8, s->parent);
    ad_pack(bytes + 16, s->login.inode);
    ad_pack(bytes + 24, s->login.size);
    ad_pack(bytes + 32, ad_checksum(s->login.text, s->login.size));
    ad_pack(bytes + 40, user->inode);
    ad_pack(bytes + 48, user->size);
    ad_pack(bytes + 56, ad_checksum(user->text, user->size));
    uint64_t n = ad_checksum(bytes, sizeof(bytes));
    return n ? n : UINT64_MAX;
}

acct_rc ad_sources_read(int dir, ad_sources *out)
{
    memset(out, 0, sizeof(*out));
    struct stat root;
    if (fstat(dir, &root))
        return ACCT_IO;
    out->device = (uint64_t)root.st_dev;
    if (!source(dir, "login.defs", out->device, &out->login))
        return ACCT_DENIED;
    int parent = open_parent(dir, out->device, &out->parent);
    if (parent < 0) {
        if (errno != ENOENT)
            return ACCT_DENIED;
    } else {
        int ok = source(parent, "useradd", out->device, &out->user);
        if (close(parent) || !ok)
            return ACCT_DENIED;
    }
    out->generation = stamp(out, &out->user);
    return ACCT_OK;
}

int ad_sources_current(int dir, const ad_sources *pinned)
{
    if (!pinned)
        return 0;
    ad_sources *live = malloc(sizeof(*live));
    if (!live)
        return 0;
    int ok = ad_sources_read(dir, live) == ACCT_OK && !memcmp(live, pinned, sizeof(*live));
    (void)ward_memzero(live, sizeof(*live));
    free(live);
    return ok;
}

static int sync_file(int fd)
{
    int rc;
    do {
        rc = fsync(fd);
    } while (rc && errno == EINTR);
    return !rc;
}

static const char prior[] = ".acct.defaults-old";
enum { OLD_BACKUP = 40, NEW_BACKUP = 64 };

static void clear_file(ad_source *file)
{
    if (file)
        (void)ward_memzero(file, sizeof(*file));
    free(file);
}

static int backup(int dir, const ad_sources *sources, ad_source *file)
{
    uint64_t inode = sources->parent;
    int parent = open_parent(dir, sources->device, &inode);
    if (parent < 0)
        return 0;
    int ok = source(parent, "useradd-", sources->device, file);
    return !close(parent) && ok;
}

acct_rc ad_backup_pin(int dir, ad_config *config)
{
    config->previous = calloc(1, sizeof(*config->previous));
    if (!config->previous)
        return ACCT_LIMIT;
    if (!backup(dir, config->pinned, config->previous) ||
        (config->previous->inode && !config->pinned->user.inode))
        return ACCT_DENIED;
    return ACCT_OK;
}

static void record(unsigned char *data, const ad_source *file)
{
    ad_pack(data, file->inode);
    ad_pack(data + 8, file->size);
    ad_pack(data + 16, file->inode ? ad_checksum(file->text, file->size) : 0);
}

static int matches(const unsigned char *data, const ad_source *file)
{
    unsigned char expected[24];
    record(expected, file);
    return !memcmp(data, expected, sizeof(expected));
}

static int write_new(int dir, const char *name, const char *contents, size_t size, uint64_t device,
                     ad_source *written)
{
    int fd = openat(dir, name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return 0;
    struct stat handle, entry;
    int pinned = !fstat(fd, &handle);
    size_t pos = 0;
    while (pos < size) {
        ssize_t n = write(fd, contents + pos, size - pos);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        pos += (size_t)n;
    }
    int ok = pinned && pos == size && !fchmod(fd, 0600) && sync_file(fd);
    if (close(fd))
        ok = 0;
    if (ok && source(dir, name, device, written) && written->inode == (uint64_t)handle.st_ino &&
        written->size == size && !memcmp(written->text, contents, size))
        return 1;
    if (pinned && !fstatat(dir, name, &entry, AT_SYMLINK_NOFOLLOW) &&
        entry.st_dev == handle.st_dev && entry.st_ino == handle.st_ino && entry.st_nlink == 1)
        (void)unlinkat(dir, name, 0);
    return 0;
}

static int discard_file(int dir, const char *name, const unsigned char *data)
{
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT;
    if (!data || !ad_unpack(data) || fstat(dir, &st))
        return 0;
    ad_source *tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return 0;
    int ok = source(dir, name, (uint64_t)st.st_dev, tmp) && matches(data, tmp);
    clear_file(tmp);
    return ok && !unlinkat(dir, name, 0) && sync_file(dir);
}

int ad_config_clear(int dir, const unsigned char *data)
{
    return discard_file(dir, prior, data ? data + NEW_BACKUP : NULL) &&
           discard_file(dir, staging, data ? data + 16 : NULL);
}

/* Recheck this plan's negative lookup through the last pre-decision
 * validation. Recovery after publication never consults a live template. */
int ad_config_current(int dir, const ad_config *c)
{
    return c && ad_sources_current(dir, c->pinned) && (!c->single_tree || ad_secondary_absent(dir));
}

int ad_config_prepare(int dir, const ad_config *c, unsigned char *data)
{
    if (!ad_config_current(dir, c))
        return 0;
    if (!c->next)
        return 1;
    const ad_sources *s = c->pinned;
    if (!c->length || c->length > AC_LINE_BYTES || !s->parent || !c->previous)
        return 0;
    ad_source *tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return 0;
    int ok = backup(dir, s, tmp) && !memcmp(tmp, c->previous, sizeof(*tmp)) &&
             write_new(dir, staging, c->next, c->length, s->device, tmp);
    if (ok) {
        ad_pack(data, s->generation);
        ad_pack(data + 8, stamp(s, tmp));
        record(data + 16, tmp);
        record(data + OLD_BACKUP, c->previous);
        if (s->user.inode) {
            ok = write_new(dir, prior, s->user.text, s->user.size, s->device, tmp);
            if (ok)
                record(data + NEW_BACKUP, tmp);
            else
                (void)discard_file(dir, staging, data + 16);
        }
    }
    clear_file(tmp);
    return ok;
}

static int empty_record(const unsigned char *d)
{
    return !memcmp(d, (unsigned char[AD_CONFIG_BYTES]){0}, AD_CONFIG_BYTES);
}

int ad_config_bound(const unsigned char *d, const acct_scope *scope, unsigned tables)
{
    if (scope->mask == AC_API_DEFAULTS)
        return tables == AD_DEFAULTS && ad_unpack(d) && ad_unpack(d + 8) && ad_unpack(d + 16);
    return !(tables & AD_DEFAULTS) && empty_record(d);
}

/* Both renames are replayable. A backup may already be installed while
 * the old main file remains live. The inverse ordering is never valid. */
static int apply(int dir, const unsigned char *data, ad_install install, ad_sources *live,
                 ad_source *tmp, ad_source *old, ad_source *saved)
{
    if (!ad_unpack(data) || !ad_unpack(data + 8) || !ad_unpack(data + 16) ||
        !ad_unpack(data + 24) || ad_sources_read(dir, live) != ACCT_OK || !live->parent ||
        !source(dir, staging, live->device, tmp) || !backup(dir, live, old) ||
        !source(dir, prior, live->device, saved))
        return 0;
    if (tmp->inode) {
        if (live->generation != ad_unpack(data) || !matches(data + 16, tmp) ||
            stamp(live, tmp) != ad_unpack(data + 8) ||
            !!live->user.inode != !!ad_unpack(data + NEW_BACKUP))
            return 0;
    } else if (live->generation != ad_unpack(data + 8) || !matches(data + 16, &live->user))
        return 0;
    if (saved->inode) {
        if (!tmp->inode || !matches(data + OLD_BACKUP, old) || !matches(data + NEW_BACKUP, saved) ||
            saved->size != live->user.size || memcmp(saved->text, live->user.text, saved->size))
            return 0;
    } else if (!matches(data + NEW_BACKUP, old))
        return 0;
    if (install == AD_CHECK)
        return 1;
    if (install == AD_INSTALL && saved->inode)
        return 0;
    int parent = open_parent(dir, live->device, &live->parent);
    if (parent < 0)
        return 0;
    int ok = install == AD_BACKUP ? (!saved->inode || !renameat(dir, prior, parent, "useradd-"))
                                  : (!tmp->inode || !renameat(dir, staging, parent, "useradd"));
    ok = ok && sync_file(parent) && sync_file(dir);
    if (close(parent) || !ok)
        return 0;
    memset(old, 0, sizeof(*old));
    return ad_sources_read(dir, live) == ACCT_OK && backup(dir, live, old) &&
           matches(data + NEW_BACKUP, old) &&
           (install == AD_BACKUP ||
            (live->generation == ad_unpack(data + 8) && matches(data + 16, &live->user)));
}

int ad_config_check(int dir, const unsigned char *data, ad_install install)
{
    if (empty_record(data))
        return 1;
    ad_sources *live = malloc(sizeof(*live));
    ad_source *files = calloc(3, sizeof(*files));
    int ok = live && files && apply(dir, data, install, live, files, files + 1, files + 2);
    if (live)
        (void)ward_memzero(live, sizeof(*live));
    if (files)
        (void)ward_memzero(files, 3 * sizeof(*files));
    free(live);
    free(files);
    return ok;
}
