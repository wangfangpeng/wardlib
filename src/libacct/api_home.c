#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "api_home.h"
#include "api_disk.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Empty private workspace trees only. There is no chown, recursive removal,
 * template copying, mount traversal or caller-selected filesystem path. */
static const char stage[] = ".acct.home";
static int safe(ac_span s)
{
    if (!s.size || s.size > AC_ID_NAME_MAX || !ac_name_valid(s) || s.data[0] == '.')
        return 0;
    for (size_t i = 0; i < s.size; ++i) {
        unsigned char c = (unsigned char)s.data[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.'))
            return 0;
    }
    return 1;
}

static int absent(int dir, const char *name)
{
    struct stat st;
    return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT;
}

static int child(int dir, const char *name, uint64_t device, uint64_t *inode)
{
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) || (uint64_t)st.st_dev != device || !st.st_ino ||
        (*inode && *inode != (uint64_t)st.st_ino) || st.st_uid != geteuid() ||
        (st.st_mode & 07777) != 0700 || !st.st_nlink || !S_ISDIR(st.st_mode)) {
        close(fd);
        return -1;
    }
    *inode = (uint64_t)st.st_ino;
    return fd;
}

static int empty(int fd)
{
    int walk = openat(fd, ".", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (walk < 0)
        return 0;
    DIR *d = fdopendir(walk);
    if (!d) {
        close(walk);
        return 0;
    }
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(d)))
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, ".."))
            break;
    int ok = !entry && !errno;
    return closedir(d) == 0 && ok;
}

static int inspect(int dir, ac_api_home *h)
{
    struct stat root;
    if (fstat(dir, &root) || (uint64_t)root.st_dev != h->device)
        return 0;
    int home = child(dir, "home", h->device, &h->parent);
    if (home < 0)
        return 0;
    int ok = absent(home, h->name);
    if (close(home) || !ok)
        return 0;
    int etc = child(dir, "etc", h->device, &h->templates);
    if (etc < 0)
        return 0;
    int skel = child(etc, "skel", h->device, &h->skel);
    ok = close(etc) == 0;
    if (skel < 0)
        return 0;
    ok = ok && empty(skel);
    return close(skel) == 0 && ok;
}

static int targets(const ac_image *image, const ac_api_home *h)
{
    size_t length = strlen(h->name);
    int found = 0;
    for (size_t i = 0; i < image->ids.count; ++i) {
        const ac_subject *s = &image->ids.rows[i];
        ac_record row;
        if (ac_image_find(image, AC_PASSWD, (ac_span){s->name, s->size}, &row, NULL))
            return 0;
        ac_span path = row.fields[5];
        int matches = path.size == length + 6 && !memcmp(path.data, "/home/", 6) &&
                      !memcmp(path.data + 6, h->name, length);
        if (s->owner.account != h->account) {
            if (matches)
                return 0;
        } else {
            if (!matches || s->size != length || memcmp(s->name, h->name, length) ||
                s->uid < 1000 || s->uid > 60000)
                return 0;
            ++found;
        }
    }
    return found == 1;
}

acct_rc ac_api_home_plan(ac_api_store *s, const ac_image *before, const ac_image *after,
                         const acct_intent *intent, ac_api_home *out)
{
    *out = (ac_api_home){0};
    if (after->ids.count != before->ids.count + 1)
        return ACCT_DENIED;
    const ac_subject *user = &after->ids.rows[before->ids.count];
    ac_span name = {user->name, user->size};
    if (!safe(name) || user->owner.account <= before->ids.version.issued)
        return ACCT_DENIED;
    size_t created = 0;
    for (size_t i = 0; i < intent->count; ++i) {
        const ac_change *c = &intent->changes[i];
        if (c->kind == AC_USER_CREATE)
            ++created;
        else if (c->kind != AC_GROUP_CREATE && c->kind != AC_USER_COMMENT &&
                 c->kind != AC_USER_SHELL && c->kind != AC_USER_AGE && c->kind != AC_USER_HOME &&
                 c->kind != AC_USER_GROUPS && c->kind != AC_USER_APPEND_GROUPS)
            return ACCT_DENIED;
        if (c->name.size != name.size || !c->name.data ||
            memcmp(c->name.data, name.data, name.size))
            return ACCT_DENIED;
    }
    if (created != 1)
        return ACCT_DENIED;
    struct stat st;
    if (fstat(s->dir, &st))
        return ACCT_IO;
    ac_api_home h = {.device = (uint64_t)st.st_dev, .account = user->owner.account};
    memcpy(h.name, name.data, name.size);
    if (!targets(after, &h) || !inspect(s->dir, &h))
        return ACCT_DENIED;
    *out = h;
    return ACCT_OK;
}

static int decode(const unsigned char *p, ac_api_home *h)
{
    h->device = ad_unpack(p);
    h->parent = ad_unpack(p + 8);
    h->templates = ad_unpack(p + 16);
    h->skel = ad_unpack(p + 24);
    h->account = ad_unpack(p + 32);
    h->staged = ad_unpack(p + 40);
    memcpy(h->name, p + 48, sizeof(h->name));
    if (!h->account)
        return !memcmp(p, (unsigned char[AD_HOME_BYTES]){0}, AD_HOME_BYTES);
    if (!h->parent || !h->templates || !h->skel || !h->staged || h->name[AC_ID_NAME_MAX])
        return 0;
    return safe((ac_span){h->name, strlen(h->name)});
}

int ad_home_binding(const unsigned char *bytes, const ac_image *image, const acct_scope *scope)
{
    ac_api_home h;
    return decode(bytes, &h) && (!!h.account == !!(scope->mask & AC_API_HOME)) &&
           (!h.account || targets(image, &h));
}

int ad_home_prepare(int dir, const ac_api_home *home, unsigned char *bytes)
{
    if (!home || !home->account)
        return 1;
    ac_api_home h = *home;
    if (!inspect(dir, &h) || mkdirat(dir, stage, 0700))
        return 0;
    int fd = child(dir, stage, h.device, &h.staged);
    if (fd < 0)
        return 0;
    int ok = empty(fd) && !fsync(fd);
    if (close(fd) || !ok)
        return 0;
    ad_pack(bytes, h.device);
    ad_pack(bytes + 8, h.parent);
    ad_pack(bytes + 16, h.templates);
    ad_pack(bytes + 24, h.skel);
    ad_pack(bytes + 32, h.account);
    ad_pack(bytes + 40, h.staged);
    memcpy(bytes + 48, h.name, sizeof(h.name));
    return 1;
}

int ad_home_prepared(int dir, const unsigned char *bytes)
{
    ac_api_home h;
    if (!decode(bytes, &h))
        return 0;
    if (!h.account)
        return absent(dir, stage);
    return inspect(dir, &h) && !absent(dir, stage) && ad_home_confirm(dir, bytes, 0);
}

/* Before a decision, never retire a directory merely by its spelling.
 * Interrupted staging without a verifiable record requires maintenance. */
int ad_home_discard(int dir, const unsigned char *prepared)
{
    if (absent(dir, stage))
        return 1;
    ac_api_home h;
    if (!prepared || !decode(prepared, &h) || !h.account)
        return 0;
    int fd = child(dir, stage, h.device, &h.staged);
    if (fd < 0)
        return 0;
    int ok = empty(fd);
    return close(fd) == 0 && ok && unlinkat(dir, stage, AT_REMOVEDIR) == 0;
}

static int deliver_once(int dir, int parent, const char *name)
{
#if defined(__APPLE__)
    return renameatx_np(dir, stage, parent, name, RENAME_EXCL) == 0;
#elif defined(__linux__) && defined(RENAME_NOREPLACE)
    return renameat2(dir, stage, parent, name, RENAME_NOREPLACE) == 0;
#else
    (void)dir;
    (void)parent;
    (void)name;
    return 0;
#endif
}

int ad_home_confirm(int dir, const unsigned char *bytes, int deliver)
{
    ac_api_home h;
    if (!decode(bytes, &h))
        return 0;
    if (!h.account)
        return 1;
    int parent = child(dir, "home", h.device, &h.parent);
    if (parent < 0)
        return 0;
    int pending = !absent(dir, stage);
    int from = pending ? dir : parent;
    int fd = child(from, pending ? stage : h.name, h.device, &h.staged);
    int ok = fd >= 0 && empty(fd);
    if (fd >= 0 && close(fd))
        ok = 0;
    if (ok && pending) {
        ok = absent(parent, h.name);
        if (ok && deliver)
            ok = deliver_once(dir, parent, h.name);
    }
    if (ok && deliver) {
        ok = !fsync(parent) && !fsync(dir) && absent(dir, stage);
        int installed = child(parent, h.name, h.device, &h.staged);
        if (installed < 0 || close(installed))
            ok = 0;
    }
    return close(parent) == 0 && ok;
}
