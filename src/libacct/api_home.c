#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "api_home.h"
#include "api_disk.h"
#include "api_state.h"
#include "user_defaults.h"
#include "ward_common.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Only the fixed, private workspace layout. Never chown or recursively
 * remove a tree, resolve a caller-selected path or overwrite an occupant. */
_Static_assert(AD_HOME_LEGACY_BYTES == 6 * 8 + AC_ID_NAME_MAX + 1, "home record prefix");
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

static int same_folded(const char *a, const char *b, size_t n);

int ac_api_home_path(ac_span value, int skel)
{
    size_t n = skel ? 5u : 6u;
    return value.data && value.size > n && !memcmp(value.data, skel ? "/etc/" : "/home/", n) &&
           safe((ac_span){value.data + n, value.size - n}) &&
           /* This workspace-owned leaf is exclusively for policy files. */
           !(skel && value.size - n == sizeof("security") - 1 &&
             same_folded(value.data + n, "security", sizeof("security") - 1));
}

static int valid_mode(unsigned mode)
{
    return mode <= 0777 && (mode & 0722u) == 0700u;
}

/* Read settings only from the same view that supplied the account rows.
 * ac_api_config_pin and publication revalidate the underlying source files. */
static int select_template(const acct_view *v, ac_span selected, ac_api_home *h, int *secondary)
{
    const ad_sources *sources = v->sources;
    if (!sources)
        return 0;
    ac_defaults login;
    ac_span input = {sources->login.text, sources->login.size};
    if (ac_defaults_parse(input, sources->generation, &login, NULL))
        return 0;
    ac_span files[AC_TABLES];
    for (int i = 0; i < AC_TABLES; ++i)
        files[i] = ac_image_table(v->image, (ac_kind)i);
    ac_scratch index;
    ac_user_source source = {.file = {sources->user.text, sources->user.size},
                             .source = sources->generation,
                             .login = &login,
                             .index = &index,
                             .mail_default = AC_UD_MAIL_NO};
    ac_user_defaults user;
    int ok = !ac_index_files(files, v->image->gshadow, v->image->split, &index).error &&
             !ac_user_defaults_read(&source, &user, NULL);
    (void)ward_memzero(&index, sizeof(index));
    if (!ok || (user.lines[AC_UD_USRSKEL] && !ac_api_single_template(v, user.lines[AC_UD_USRSKEL])))
        return 0;
    if (secondary)
        *secondary = user.lines[AC_UD_USRSKEL] != 0;
    if (!selected.data && !selected.size)
        selected = user.values[AC_UD_SKEL];
    if (!ac_api_home_path(selected, 1))
        return 0;
    memcpy(h->template_name, selected.data + 5, selected.size - 5);
    h->mode = user.mode_line || user.mask_line ? user.home_mode : 0700;
    return valid_mode(h->mode);
}

static int absent(int dir, const char *name)
{
    struct stat st;
    return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT;
}

static int child_mode(int dir, const char *name, uint64_t device, uint64_t *inode,
                      unsigned installed, unsigned *observed, int *missing)
{
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (missing)
        *missing = fd < 0 && errno == ENOENT;
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) || (uint64_t)st.st_dev != device || !st.st_ino || !ad_tree_mount(dir, fd) ||
        (*inode && *inode != (uint64_t)st.st_ino) || st.st_uid != geteuid() ||
        ((st.st_mode & 07777) != 0700 && (st.st_mode & 07777) != installed) || !st.st_nlink ||
        !S_ISDIR(st.st_mode)) {
        close(fd);
        return -1;
    }
    *inode = (uint64_t)st.st_ino;
    if (observed)
        *observed = st.st_mode & 07777;
    return fd;
}

static int child(int dir, const char *name, uint64_t device, uint64_t *inode)
{
    return child_mode(dir, name, device, inode, 0700, NULL, NULL);
}

/* No caller-provided path enters this lookup. An inaccessible parent,
 * a link (including a dangling one), or even an empty leaf is not ENOENT. */
int ad_secondary_absent(int dir)
{
    struct stat root;
    if (fstat(dir, &root))
        return 0;
    uint64_t usr_id = 0, etc_id = 0;
    int missing = 0;
    int usr = child_mode(dir, "usr", (uint64_t)root.st_dev, &usr_id, 0700, NULL, &missing);
    if (usr < 0)
        return missing;
    int etc = child_mode(usr, "etc", (uint64_t)root.st_dev, &etc_id, 0700, NULL, &missing);
    int ok = missing;
    if (etc >= 0) {
        ok = absent(etc, "skel");
        if (close(etc))
            ok = 0;
    }
    return !close(usr) && ok;
}

int ac_api_single_template(const acct_view *v, size_t line)
{
    if (!v || !v->sources || !line || v->who.role != ACCT_ADMIN || !(v->who.allowed & AC_API_HOME))
        return 0;
    /* The display value alone cannot distinguish an empty assignment
     * from the literal default. Check the parser's original source line. */
    const ad_source *f = &v->sources->user;
    size_t at = 0;
    while (at < f->size) {
        size_t start = at;
        while (at < f->size && f->text[at] != '\n')
            ++at;
        if (!--line) {
            size_t length = at - start;
            if (length && f->text[at - 1] == '\r')
                --length;
            return length == sizeof(AD_SECONDARY_LINE) - 1 &&
                   !memcmp(f->text + start, AD_SECONDARY_LINE, length) &&
                   ad_secondary_absent(v->domain->store->dir);
        }
        ++at;
    }
    return 0;
}

/* Only an observed ENOENT from openat means missing. Rejected permissions,
 * links, mount changes and read errors cannot identify a missing path.
 * Never retry a path lookup just to classify the initial rejection. */
static int source(int dir, ac_api_home *h, int initial, ac_api_home_note *note)
{
    struct stat root;
    if (fstat(dir, &root) || (uint64_t)root.st_dev != h->device)
        return -1;
    int missing;
    int home = child_mode(dir, "home", h->device, &h->parent, 0700, NULL, &missing);
    if (home < 0) {
        if (note && missing)
            *note = AC_API_HOME_PARENT_MISSING;
        return -1;
    }
    struct stat target;
    int occupied = !fstatat(home, h->name, &target, AT_SYMLINK_NOFOLLOW);
    int free_slot = !occupied && errno == ENOENT;
    if (close(home))
        return -1;
    if (!free_slot) {
        if (note && occupied)
            *note = AC_API_HOME_OCCUPIED;
        return -1;
    }
    int etc = child_mode(dir, "etc", h->device, &h->templates, 0700, NULL, &missing);
    if (etc < 0) {
        if (note && missing)
            *note = AC_API_HOME_TEMPLATE_MISSING;
        return -1;
    }
    int skel = child_mode(etc, h->template_name, h->device, &h->skel, 0700, NULL, &missing);
    int ok = close(etc) == 0;
    if (skel < 0) {
        if (ok && note && missing)
            *note = AC_API_HOME_TEMPLATE_MISSING;
        return -1;
    }
    if (!ok || !(initial ? ad_tree_source(skel, &h->tree) : ad_tree_check(skel, &h->tree, 1))) {
        close(skel);
        return -1;
    }
    return skel;
}

static int same_folded(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x >= 'A' && x <= 'Z')
            x = (unsigned char)(x + 32);
        if (y >= 'A' && y <= 'Z')
            y = (unsigned char)(y + 32);
        if (x != y)
            return 0;
    }
    return 1;
}

int ad_home_exact(ac_span path, const char *leaf)
{
    size_t n = strlen(leaf);
    return path.size == 6 + n && !memcmp(path.data, "/home/", 6) && !memcmp(path.data + 6, leaf, n);
}

int ad_home_overlap(ac_span path, const char *leaf)
{
    size_t n = strlen(leaf);
    return path.size >= 6 + n && same_folded(path.data, "/home/", 6) &&
           same_folded(path.data + 6, leaf, n) && (path.size == 6 + n || path.data[6 + n] == '/');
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
        if (s->owner.account != h->account) {
            /* A second claim, including an ASCII case alias or nested
             * home, cannot safely share this projected private namespace. */
            if (ad_home_overlap(path, h->name))
                return 0;
        } else {
            if (h->action == AD_HOME_REMOVE || !ad_home_exact(path, h->name) ||
                (h->serial && h->serial != s->owner.serial) || s->uid < 1000 || s->uid > 60000)
                return 0;
            if (!h->mode && (s->size != length || memcmp(s->name, h->name, length)))
                return 0;
            ++found;
        }
    }
    return h->action == AD_HOME_REMOVE ? !found && h->account <= image->ids.version.issued
                                       : found == 1;
}

/* The persisted delivery format protects one parent only. These two longer
 * layouts remain unsupported even when all their parents are present. This
 * diagnostic uses only literal names; it never examines the requested leaf. */
static int parent_equal(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_uid == b->st_uid &&
           a->st_gid == b->st_gid && a->st_mode == b->st_mode && b->st_nlink;
}

static ac_api_home_note parent_failure(const acct_view *v, dev_t device, int parent, unsigned depth,
                                       unsigned last, int secondary)
{
    static const char *const parts[] = {"home", "projects", "group"};
    const char *key = parts[depth];
    struct stat first, current;
    int missing = fstatat(parent, key, &first, AT_SYMLINK_NOFOLLOW);
    if (missing && errno != ENOENT)
        return AC_API_HOME_GENERIC;
    if (missing || !S_ISDIR(first.st_mode) || first.st_dev != device || !first.st_ino ||
        !first.st_nlink || first.st_uid != geteuid() ||
        (depth == 0 ? (first.st_mode & 07777) != 0700 : !valid_mode(first.st_mode & 07777))) {
        /* Recheck the same failed observation, never substitute a new
         * reason if either the caller or the workspace changed. */
        if (ac_api_view_epoch(v) != ACCT_OK ||
            !ad_sources_current(v->domain->store->dir, v->sources) ||
            (secondary && !ad_secondary_absent(v->domain->store->dir)))
            return AC_API_HOME_GENERIC;
        if (missing)
            return absent(parent, key) ? AC_API_HOME_PARENT_MISSING : AC_API_HOME_GENERIC;
        return !fstatat(parent, key, &current, AT_SYMLINK_NOFOLLOW) &&
                       parent_equal(&first, &current)
                   ? AC_API_HOME_PARENT_UNAVAILABLE
                   : AC_API_HOME_GENERIC;
    }
    if (depth == last)
        return AC_API_HOME_GENERIC;
    int child_fd = openat(parent, key, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (child_fd < 0)
        return AC_API_HOME_GENERIC;
    ac_api_home_note result = AC_API_HOME_GENERIC;
    if (!fstat(child_fd, &current) && parent_equal(&first, &current) &&
        ad_tree_mount(parent, child_fd)) {
        result = parent_failure(v, device, child_fd, depth + 1, last, secondary);
        if (fstatat(parent, key, &current, AT_SYMLINK_NOFOLLOW) ||
            !parent_equal(&first, &current) || !ad_tree_mount(parent, child_fd))
            result = AC_API_HOME_GENERIC;
    }
    return close(child_fd) ? AC_API_HOME_GENERIC : result;
}

ac_api_home_note ac_api_home_parent_check(const acct_view *v, ac_span user, ac_span path,
                                          ac_span selected)
{
    static const char base[] = "/home/projects/";
    static const char deep[] = "/home/projects/group/";
    size_t prefix = sizeof(base) - 1;
    if (!v || !v->image || !v->sources || v->scope.mask || v->who.role != ACCT_ADMIN ||
        v->who.allowed != AC_API_COMMANDS || !user.data || !safe(user) || !path.data ||
        path.size <= prefix || memcmp(path.data, base, prefix))
        return AC_API_HOME_GENERIC;
    unsigned last = 1;
    if (path.size >= sizeof(deep) - 1 && !memcmp(path.data, deep, sizeof(deep) - 1)) {
        prefix = sizeof(deep) - 1;
        last = 2;
    }
    if (!safe((ac_span){path.data + prefix, path.size - prefix}))
        return AC_API_HOME_GENERIC;
    /* Never inspect an existing account's own directory as a shared parent. */
    for (size_t i = 0; i < v->image->ids.count; ++i) {
        const ac_subject *s = v->image->ids.rows + i;
        ac_span login = {s->name, s->size};
        ac_record record;
        if ((login.size == user.size && !memcmp(login.data, user.data, user.size)) ||
            ac_image_find(v->image, AC_PASSWD, login, &record, NULL))
            return AC_API_HOME_GENERIC;
        ac_span owned = record.fields[5];
        if (ad_home_overlap(owned, "projects") ||
            ((owned.size == 5 || owned.size == 6) && same_folded(owned.data, base, owned.size)))
            return AC_API_HOME_GENERIC;
    }
    ac_api_home h = {0};
    int secondary = 0;
    if (ac_api_view_epoch(v) != ACCT_OK || !ad_sources_current(v->domain->store->dir, v->sources) ||
        !select_template(v, selected, &h, &secondary))
        return AC_API_HOME_GENERIC;
    int root = v->domain->store->dir;
    struct stat st;
    if (fstat(root, &st))
        return AC_API_HOME_GENERIC;
    return parent_failure(v, st.st_dev, root, 0, last, secondary);
}

acct_rc ac_api_home_plan(ac_api_store *s, const acct_view *v, const ac_image *after,
                         const acct_intent *intent, ac_span selected, ac_api_home *out,
                         ac_api_home_note *note)
{
    *out = (ac_api_home){0};
    const ac_image *before = v->image;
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
    ac_api_home h = {.device = (uint64_t)st.st_dev,
                     .account = user->owner.account,
                     .serial = user->owner.serial,
                     .action = AD_HOME_CREATE,
                     .number = ad_unpack(v->id.bytes + 8)};
    ac_record row;
    if (ac_image_find(after, AC_PASSWD, name, &row, NULL) || !ac_api_home_path(row.fields[5], 0) ||
        !select_template(v, selected, &h, NULL))
        return ACCT_DENIED;
    memcpy(h.name, row.fields[5].data + 6, row.fields[5].size - 6);
    if (!targets(after, &h))
        return ACCT_DENIED;
    int skel = source(s->dir, &h, 1, note);
    if (skel < 0 || close(skel))
        return ACCT_DENIED;
    *out = h;
    return ACCT_OK;
}

int ad_home_fixed(const char *name)
{
    if (name[AC_ID_NAME_MAX])
        return 0;
    size_t length = strlen(name);
    for (size_t i = length + 1; i <= AC_ID_NAME_MAX; ++i)
        if (name[i])
            return 0;
    return safe((ac_span){name, length});
}

int ad_home_decode(const unsigned char *p, ac_api_home *h)
{
    *h = (ac_api_home){0};
    h->device = ad_unpack(p);
    h->parent = ad_unpack(p + 8);
    h->templates = ad_unpack(p + 16);
    h->skel = ad_unpack(p + 24);
    h->account = ad_unpack(p + 32);
    h->staged = ad_unpack(p + 40);
    memcpy(h->name, p + 48, sizeof(h->name));
    if (!h->account)
        return !memcmp(p, (unsigned char[AD_HOME_BYTES]){0}, AD_HOME_BYTES);
    if (!h->parent || !h->staged || h->parent == h->staged || !ad_home_fixed(h->name))
        return 0;
    const unsigned char *activity = p + AD_HOME_V2_BYTES;
    h->action = ad_unpack(activity);
    h->serial = ad_unpack(activity + 8);
    h->previous = ad_unpack(activity + 16);
    h->number = ad_unpack(activity + 24);
    if (h->action > AD_HOME_REMOVE ||
        (h->action &&
         (h->serial < h->account || h->number <= h->previous || h->number > INT64_MAX)) ||
        (!h->action && (h->serial || h->previous || h->number)))
        return 0;
    if (h->action == AD_HOME_MOVE || h->action == AD_HOME_REMOVE) {
        if (!h->previous || h->templates || h->skel)
            return 0;
    } else if (h->previous || !h->templates || !h->skel)
        return 0;
    const unsigned char *tail = p + AD_HOME_LEGACY_BYTES;
    /* A zero tail denotes a V1 empty-only decision. Keep the mode field
     * zero so a later account binding must also use the old name rule. */
    if (!memcmp(tail, (unsigned char[AD_HOME_BYTES - AD_HOME_LEGACY_BYTES]){0},
                AD_HOME_BYTES - AD_HOME_LEGACY_BYTES)) {
        memcpy(h->template_name, "skel", 4);
        return 1;
    }
    h->tree = (ad_tree){ad_unpack(tail), ad_unpack(tail + 8), ad_unpack(tail + 16),
                        ad_unpack(tail + 24), ad_unpack(tail + 32)};
    uint64_t mode = ad_unpack(tail + 40);
    memcpy(h->template_name, tail + 48, sizeof(h->template_name));
    if (h->tree.count > AD_TREE_ENTRIES || h->tree.bytes > AD_TREE_BYTES ||
        (!h->tree.count && h->tree.bytes) || mode > 0777 || !valid_mode((unsigned)mode) ||
        !ad_home_fixed(h->template_name))
        return 0;
    if ((h->action == AD_HOME_REMOVE && strcmp(h->name, h->template_name)) ||
        (h->action == AD_HOME_MOVE && !strcmp(h->name, h->template_name)))
        return 0;
    h->mode = (unsigned)mode;
    return 1;
}

int ad_home_binding(const unsigned char *bytes, const ac_image *image, const acct_scope *scope)
{
    ac_api_home h;
    if (!ad_home_decode(bytes, &h))
        return 0;
    uint64_t expected = h.action == AD_HOME_MOVE     ? AC_API_MOVE
                        : h.action == AD_HOME_REMOVE ? AC_API_REMOVE
                        : h.account                  ? AC_API_HOME
                                                     : 0;
    return (scope->mask & AC_API_DIRECTORIES) == expected && (!h.account || targets(image, &h));
}

static int make_stage(int dir, ac_api_home *prepared)
{
    ac_api_home h = *prepared;
    int skel = source(dir, &h, 0, NULL);
    if (skel < 0)
        return 0;
    if (mkdirat(dir, stage, 0700)) {
        close(skel);
        return 0;
    }
    int fd = child(dir, stage, h.device, &h.staged);
    int ok = fd >= 0 && ad_tree_copy(skel, fd, &h.tree);
    if (fd >= 0 && close(fd))
        ok = 0;
    if (close(skel) || !ok)
        return 0;
    *prepared = h;
    return 1;
}

int ad_home_prepare(int dir, const ac_api_home *home, unsigned char *bytes)
{
    if (!home || !home->account)
        return 1;
    ac_api_home h = *home;
    if (h.action == AD_HOME_CREATE) {
        if (!make_stage(dir, &h))
            return 0;
    } else if (!ad_managed_layout(dir, &h, 1, 0))
        return 0;
    ad_pack(bytes, h.device);
    ad_pack(bytes + 8, h.parent);
    ad_pack(bytes + 16, h.templates);
    ad_pack(bytes + 24, h.skel);
    ad_pack(bytes + 32, h.account);
    ad_pack(bytes + 40, h.staged);
    memcpy(bytes + 48, h.name, sizeof(h.name));
    unsigned char *tail = bytes + AD_HOME_LEGACY_BYTES;
    ad_pack(tail, h.tree.count);
    ad_pack(tail + 8, h.tree.bytes);
    ad_pack(tail + 16, h.tree.contents);
    ad_pack(tail + 24, h.tree.source);
    ad_pack(tail + 32, h.tree.copy);
    ad_pack(tail + 40, h.mode);
    memcpy(tail + 48, h.template_name, sizeof(h.template_name));
    unsigned char *activity = bytes + AD_HOME_V2_BYTES;
    ad_pack(activity, h.action);
    ad_pack(activity + 8, h.serial);
    ad_pack(activity + 16, h.previous);
    ad_pack(activity + 24, h.number);
    return 1;
}

int ad_home_prepared(int dir, const unsigned char *bytes)
{
    ac_api_home h;
    if (!ad_home_decode(bytes, &h))
        return 0;
    if (!h.account)
        return absent(dir, stage);
    if (h.action == AD_HOME_MOVE || h.action == AD_HOME_REMOVE)
        return ad_managed_layout(dir, &h, 1, 0);
    int skel = source(dir, &h, 0, NULL);
    return skel >= 0 && !close(skel) && !absent(dir, stage) && ad_home_confirm(dir, bytes, 0);
}

static int deliver_once(int dir, const char *from, int parent, const char *name)
{
#if defined(__APPLE__)
    return renameatx_np(dir, from, parent, name, RENAME_EXCL) == 0;
#elif defined(__linux__) && defined(RENAME_NOREPLACE)
    return renameat2(dir, from, parent, name, RENAME_NOREPLACE) == 0;
#else
    (void)dir;
    (void)from;
    (void)parent;
    (void)name;
    return 0;
#endif
}

enum verification { PRIVATE, INSTALLED, FINALIZE, SEALED };

static int verified(int parent, const char *name, ac_api_home *h, enum verification state)
{
    unsigned requested = state == PRIVATE || !h->mode ? 0700 : h->mode;
    unsigned observed = 0;
    int fd = child_mode(parent, name, h->device, &h->staged, requested, &observed, NULL);
    if (fd < 0)
        return 0;
    int ok =
        (state != SEALED || observed == requested) && ad_tree_installed(fd, &h->tree, observed);
    /* Only the proven installed root may leave 0700. Both the immediately
     * renamed and the already-chmod'ed states can be replayed. */
    if (ok && state == FINALIZE)
        ok = (observed == requested || !fchmod(fd, (mode_t)requested)) && !fsync(fd) &&
             ad_tree_installed(fd, &h->tree, requested);
    struct stat current;
    return close(fd) == 0 && ok && !fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) &&
           S_ISDIR(current.st_mode) && (uint64_t)current.st_dev == h->device &&
           (current.st_mode & 07777) == (state == FINALIZE ? requested : observed) &&
           (uint64_t)current.st_ino == h->staged;
}

static int retired_name(char *to, size_t size, uint64_t number)
{
    int n = snprintf(to, size, ".acct.retired.%016" PRIx64, number);
    return n > 0 && (size_t)n < size;
}

int ad_home_matches(int dir, const ad_home_claim *r)
{
    if (!r || !r->parent || !r->root || !r->number || !ad_home_fixed(r->leaf) || r->mode > 0777 ||
        !valid_mode((unsigned)r->mode))
        return 0;
    ac_api_home h = {.device = r->device,
                     .parent = r->parent,
                     .staged = r->root,
                     .tree = r->tree,
                     .mode = (unsigned)r->mode};
    if (r->action == AD_HOME_REMOVE) {
        char name[48];
        return retired_name(name, sizeof(name), r->number) && verified(dir, name, &h, SEALED);
    }
    if (r->action != AD_HOME_CREATE && r->action != AD_HOME_MOVE)
        return 0;
    int parent = child(dir, "home", h.device, &h.parent);
    if (parent < 0)
        return 0;
    int ok = verified(parent, r->leaf, &h, SEALED);
    return close(parent) == 0 && ok;
}

/* Move the single, recorded object as a unit. Before publication it must
 * still be at the source. After publication either endpoint is possible,
 * never both. Neither a missing source nor a matching name proves success. */
int ad_managed_layout(int dir, const ac_api_home *record, int before, int deliver)
{
    if (!record || (record->action != AD_HOME_REMOVE && record->action != AD_HOME_MOVE) ||
        !record->parent || !record->staged || !record->number || !record->previous ||
        !ad_home_fixed(record->name) || !ad_home_fixed(record->template_name) ||
        !valid_mode(record->mode) || !absent(dir, stage))
        return 0;
    ac_api_home h = *record;
    int retiring = h.action == AD_HOME_REMOVE;
    const char *from = h.template_name;
    const char *to = h.name;
    char retired[48];
    if (retiring) {
        if (!retired_name(retired, sizeof(retired), h.number))
            return 0;
        to = retired;
    }
    int parent = child(dir, "home", h.device, &h.parent);
    if (parent < 0)
        return 0;
    int destination = retiring ? dir : parent;
    int same_leaf = !retiring && !strcmp(from, to);
    int at_source = !absent(parent, from);
    int ok;
    if (same_leaf) {
        ok = before && !deliver && at_source && verified(parent, from, &h, SEALED);
    } else if (at_source) {
        ok = absent(destination, to) && verified(parent, from, &h, SEALED);
        if (ok && deliver)
            ok = deliver_once(parent, from, destination, to);
    } else {
        ok = !before && verified(destination, to, &h, SEALED);
    }
    if (ok && deliver)
        ok = !fsync(parent) && (!retiring || !fsync(dir)) && absent(parent, from) &&
             verified(destination, to, &h, SEALED);
    return close(parent) == 0 && ok;
}

/* A complete PREPARED record proves an OLD stage. Quarantine a nonempty
 * copy for separate review. A failed or unrecorded copy is never swept. */
int ad_home_discard(int dir, const unsigned char *prepared)
{
    int missing = absent(dir, stage);
    ac_api_home h;
    if (!prepared || !ad_home_decode(prepared, &h) || !h.account || h.action == AD_HOME_MOVE ||
        h.action == AD_HOME_REMOVE)
        return missing;
    if (!missing && !verified(dir, stage, &h, PRIVATE))
        return 0;
    if (!h.tree.count)
        return missing || (!unlinkat(dir, stage, AT_REMOVEDIR) && !fsync(dir));
    char retired[48];
    int length = snprintf(retired, sizeof(retired), ".acct.old.%016" PRIx64, h.staged);
    if (length <= 0 || (size_t)length >= sizeof(retired))
        return 0;
    if (!missing && !deliver_once(dir, stage, dir, retired))
        return 0;
    return !fsync(dir) && absent(dir, stage) && verified(dir, retired, &h, PRIVATE);
}

int ad_home_confirm(int dir, const unsigned char *bytes, int deliver)
{
    ac_api_home h;
    if (!ad_home_decode(bytes, &h))
        return 0;
    if (!h.account)
        return 1;
    if (h.action == AD_HOME_MOVE || h.action == AD_HOME_REMOVE)
        return ad_managed_layout(dir, &h, 0, deliver);
    int parent = child(dir, "home", h.device, &h.parent);
    if (parent < 0)
        return 0;
    int pending = !absent(dir, stage);
    int from = pending ? dir : parent;
    int ok = verified(from, pending ? stage : h.name, &h, pending ? PRIVATE : INSTALLED);
    if (ok && pending) {
        ok = absent(parent, h.name);
        if (ok && deliver)
            ok = deliver_once(dir, stage, parent, h.name);
    }
    if (ok && deliver) {
        ok = !fsync(parent) && !fsync(dir) && absent(dir, stage) &&
             verified(parent, h.name, &h, FINALIZE);
    }
    return close(parent) == 0 && ok;
}
