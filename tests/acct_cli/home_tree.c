/* Private workspace only. Each fixture is owned and removed by isolated.py.
 * Interruptions are process exits on the same mount and boot, not power cuts. */
#include "api_disk.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define SPAN(s) ((ac_span){s, sizeof(s) - 1})
#define NAME SPAN("sample")
#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)

static const char binary[] = "one\0two\n";
static unsigned stop;
static int secondary = -1;
void ac_disk_interrupt(unsigned point);
void ac_disk_interrupt(unsigned point)
{
    if (point == 50 && secondary >= 0 && mkdirat(secondary, "usr/etc/skel", 0700))
        _exit(9);
    if (stop == point)
        _exit((int)point);
}

static int write_item(int dir, const char *leaf, mode_t mode, const char *data, size_t size)
{
    int fd = openat(dir, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    WARD_CHECK(fd >= 0 && !fchmod(fd, mode));
    WARD_CHECK(write(fd, data, size) == (ssize_t)size && !close(fd));
    return 0;
}

static int check_item(int dir, const char *leaf, mode_t mode, const char *data, size_t size)
{
    int fd = openat(dir, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    char buf[32];
    struct stat info;
    WARD_CHECK(fd >= 0 && !fstat(fd, &info) && S_ISREG(info.st_mode) && info.st_uid == geteuid() &&
               (info.st_mode & 07777) == mode && info.st_nlink == 1);
    WARD_CHECK(size < sizeof(buf) && read(fd, buf, sizeof(buf)) == (ssize_t)size &&
               !memcmp(buf, data, size) && !close(fd));
    return 0;
}

static int contents(int dir, int write_mode)
{
    int (*check)(int, const char *, mode_t, const char *, size_t) =
        write_mode ? write_item : check_item;
    /* Same child modes as h02, additional empty and binary files. */
    if (write_mode)
        WARD_CHECK(!mkdirat(dir, "sub", 0700) && !fchmodat(dir, "sub", 0750, 0));
    struct stat info;
    WARD_CHECK(!fstatat(dir, "sub", &info, AT_SYMLINK_NOFOLLOW) && S_ISDIR(info.st_mode) &&
               (info.st_mode & 07777) == 0750 && info.st_uid == geteuid());
    WARD_CHECK(!check(dir, "sub/file", 0755, "example", 7));
    WARD_CHECK(!check(dir, "sub/.note", 0400, "", 0));
    WARD_CHECK(!check(dir, ".note", 0640, binary, sizeof(binary) - 1));
    WARD_CHECK(!check(dir, "file", 0600, "top", 3));
    return 0;
}

static int setup(int gs, int nonempty)
{
    char path[] = "home-tree.XXXXXX";
    if (!mkdtemp(path))
        return -1;
    int dir = open(path, DIR_FLAGS);
    if (dir < 0 || ac_api_store_init(dir, gs) != ACCT_OK || mkdirat(dir, "home", 0700) ||
        mkdirat(dir, "etc", 0700) || mkdirat(dir, "etc/skel", 0700))
        return -1;
    if (nonempty) {
        int skel = openat(dir, "etc/skel", DIR_FLAGS);
        if (skel < 0 || contents(skel, 1) || close(skel))
            return -1;
    }
    return dir;
}

static int limits(void)
{
    int dir = setup(0, 0);
    WARD_CHECK(dir >= 0);
    int src = openat(dir, "etc/skel", DIR_FLAGS);
    int stage = openat(dir, "home", DIR_FLAGS);
    WARD_CHECK(src >= 0 && stage >= 0);
    ad_tree seal;
    WARD_CHECK(ad_tree_source(src, &seal) && !seal.count && !seal.bytes);
    for (unsigned i = 1; i <= 65; ++i) {
        char leaf[24];
        WARD_CHECK(snprintf(leaf, sizeof(leaf), "leaf-%u", i) > 0);
        WARD_CHECK(!write_item(src, leaf, 0600, "", 0));
        if (i >= 63)
            WARD_CHECK(ad_tree_source(src, &seal) == (i <= 64));
    }
    WARD_CHECK(!unlinkat(src, "leaf-65", 0));
    int fd = openat(src, "leaf-64", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0);
    for (int bytes = AD_TREE_BYTES - 1; bytes <= AD_TREE_BYTES + 1; ++bytes) {
        WARD_CHECK(!ftruncate(fd, bytes));
        WARD_CHECK(ad_tree_source(src, &seal) == (bytes <= AD_TREE_BYTES));
        if (bytes == AD_TREE_BYTES) {
            WARD_CHECK(seal.bytes == AD_TREE_BYTES && seal.count == AD_TREE_ENTRIES);
            WARD_CHECK(ad_tree_copy(src, stage, &seal) && ad_tree_check(stage, &seal, 0));
        }
    }
    WARD_CHECK(!close(fd) && !close(src) && !close(stage) && !close(dir));
    dir = setup(1, 0);
    WARD_CHECK(dir >= 0);
    src = openat(dir, "etc/skel", DIR_FLAGS);
    WARD_CHECK(src >= 0);
    int parent = dup(src);
    WARD_CHECK(parent >= 0);
    for (unsigned depth = 1; depth <= 9; ++depth) {
        WARD_CHECK(!mkdirat(parent, "item", 0700));
        int next = openat(parent, "item", DIR_FLAGS);
        WARD_CHECK(next >= 0 && !close(parent));
        parent = next;
        if (depth >= 7)
            WARD_CHECK(ad_tree_source(src, &seal) == (depth <= 8));
    }
    WARD_CHECK(!close(parent) && !close(src) && !close(dir));
    return 0;
}

static int refused(void)
{
    int dir = setup(1, 0);
    WARD_CHECK(dir >= 0);
    int src = openat(dir, "etc/skel", DIR_FLAGS);
    WARD_CHECK(src >= 0);
    ad_tree s;
    WARD_CHECK(!write_item(src, "f", 0600, "original", 8));
    WARD_CHECK(!symlinkat("f", src, "alias") && !ad_tree_source(src, &s) &&
               !unlinkat(src, "alias", 0));
    WARD_CHECK(!linkat(src, "f", src, "alias", 0) && !ad_tree_source(src, &s) &&
               !unlinkat(src, "alias", 0));
    WARD_CHECK(!mkfifoat(src, "fifo", 0600) && !ad_tree_source(src, &s) &&
               !unlinkat(src, "fifo", 0));
    WARD_CHECK(!mkdirat(src, "bad", 0700));
    WARD_CHECK(!fchmodat(src, "bad", 0770, 0) && !ad_tree_source(src, &s));
    WARD_CHECK(!fchmodat(src, "bad", 0500, 0) && !ad_tree_source(src, &s));
    WARD_CHECK(!fchmodat(src, "bad", 0700, 0));
    /* macOS can silently clear setuid on private mounts. Use sticky as
     * the observable special mode bit in the cross-platform case. */
    static const mode_t bad[] = {0200, 0620, 0602, 01600};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        WARD_CHECK(!fchmodat(src, "f", bad[i], 0) && !ad_tree_source(src, &s));
    WARD_CHECK(!fchmodat(src, "f", 0600, 0) && ad_tree_source(src, &s));
    WARD_CHECK(!renameat(src, "f", dir, "saved") && !write_item(src, "f", 0600, "original", 8));
    WARD_CHECK(!ad_tree_check(src, &s, 1));
    WARD_CHECK(!close(src) && !close(dir));
    return 0;
}

/* The disk reader zero-extends old decisions. They prove at most an empty
 * directory; injected contents are not authorized by the zero extension. */
static int legacy(void)
{
    int dir = setup(0, 0);
    WARD_CHECK(dir >= 0 && !mkdirat(dir, ".acct.home", 0700));
    struct stat root, parent, etc, skel, stage;
    WARD_CHECK(!fstat(dir, &root) && !fstatat(dir, "home", &parent, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(!fstatat(dir, "etc", &etc, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(!fstatat(dir, "etc/skel", &skel, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(!fstatat(dir, ".acct.home", &stage, AT_SYMLINK_NOFOLLOW));
    unsigned char bytes[AD_HOME_BYTES] = {0};
    ad_pack(bytes, (uint64_t)root.st_dev);
    ad_pack(bytes + 8, (uint64_t)parent.st_ino);
    ad_pack(bytes + 16, (uint64_t)etc.st_ino);
    ad_pack(bytes + 24, (uint64_t)skel.st_ino);
    ad_pack(bytes + 32, 2);
    ad_pack(bytes + 40, (uint64_t)stage.st_ino);
    memcpy(bytes + 48, "sample", 6);
    WARD_CHECK(ad_home_prepared(dir, bytes));
    WARD_CHECK(!write_item(dir, ".acct.home/held", 0600, "held", 4));
    WARD_CHECK(!ad_home_confirm(dir, bytes, 0) && !ad_home_discard(dir, bytes));
    WARD_CHECK(!check_item(dir, ".acct.home/held", 0600, "held", 4));
    WARD_CHECK(!unlinkat(dir, ".acct.home/held", 0));
    WARD_CHECK(ad_home_confirm(dir, bytes, 1) && ad_home_confirm(dir, bytes, 1));
    WARD_CHECK(!fstatat(dir, "home/sample", &parent, AT_SYMLINK_NOFOLLOW) &&
               parent.st_ino == stage.st_ino);
    return close(dir);
}

static acct_rc current(void *ctx, acct_actor *out)
{
    *out = *(const acct_actor *)ctx;
    return ACCT_OK;
}

static acct_actor actor(acct_role role)
{
    return (acct_actor){.role = role,
                        .grant = 1,
                        .session = 2,
                        .service = 3,
                        .now = 30,
                        .expires = 180,
                        .allowed = role == ACCT_ADMIN ? AC_API_COMMANDS : 0};
}

static int apply(acct_domain *d, acct_actor *a, acct_id id, int replace, int custom)
{
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_query q = {.id = id};
    acct_summary summary;
    const ac_change edits[] = {{.kind = AC_GROUP_CREATE, .name = NAME, .id = 1001},
                               {.kind = AC_USER_CREATE, .name = NAME, .id = 1001, .primary = 1001},
                               {.kind = AC_USER_HOME,
                                .name = NAME,
                                .value = custom ? SPAN("/home/other") : SPAN("/home/sample")}};
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK && acct_status(v, &summary) == ACCT_OK);
    acct_intent in = {q.id, summary.epoch, edits, 3};
    if (custom == 2)
        WARD_CHECK(ac_api_prepare_home(d, a, v, &in, SPAN("/etc/skel-2"), &p) == ACCT_OK);
    else
        WARD_CHECK(acct_prepare(d, a, v, &in, &p) == ACCT_OK);
    acct_view_drop(&v);
    if (replace >= 0) {
        WARD_CHECK(!renameat(replace, "etc/skel/.note", replace, "original"));
        WARD_CHECK(!write_item(replace, "etc/skel/.note", 0640, binary, sizeof(binary) - 1));
    }
    acct_result result;
    acct_rc rc = acct_apply(d, a, &p, &result);
    if (replace >= 0)
        WARD_CHECK(rc == ACCT_CONFLICT && !result.epoch);
    else
        WARD_CHECK(rc == ACCT_OK && result.phase == ACCT_NEW && result.epoch == 4);
    return 0;
}

static int interrupt(const acct_config *cfg, acct_id id, unsigned point, int recover, int custom)
{
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        stop = point;
        acct_actor *a = cfg->context;
        *a = actor(recover ? ACCT_MAINTAIN : ACCT_ADMIN);
        acct_domain *d = NULL;
        acct_result result;
        if (acct_open(cfg, &d) != ACCT_OK)
            _exit(1);
        if (recover)
            (void)acct_recover(d, a, &result);
        else
            (void)apply(d, a, id, -1, custom);
        _exit(63);
    }
    int result;
    while (waitpid(child, &result, 0) < 0)
        WARD_CHECK(errno == EINTR);
    WARD_CHECK(WIFEXITED(result) && WEXITSTATUS(result) == (int)point);
    return 0;
}

enum fault {
    CLEAN,
    CHANGED,
    REPLACED,
    FOREIGN,
    ALIAS,
    LOST,
    QUARANTINED,
    COLLISION,
    HANDOFF,
    CHANGED_PARENT,
    EXTRA
};

static int mutate(int fd, unsigned point, enum fault fault, const char *retired)
{
    const char *name = point == 20 ? "home/sample" : ".acct.home";
    int tree = openat(fd, name, DIR_FLAGS);
    WARD_CHECK(tree >= 0);
    switch (fault) {
    case CHANGED: {
        int item = openat(tree, ".note", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        WARD_CHECK(item >= 0 && write(item, "X", 1) == 1 && !close(item));
        break;
    }
    case REPLACED:
        WARD_CHECK(!renameat(tree, ".note", fd, "saved") &&
                   !write_item(tree, ".note", 0640, binary, sizeof(binary) - 1));
        break;
    case FOREIGN:
        WARD_CHECK(!mkdirat(fd, "home/sample", 0700) &&
                   !write_item(fd, "home/sample/held", 0600, "held", 4));
        break;
    case ALIAS:
        WARD_CHECK(!unlinkat(tree, ".note", 0) && !symlinkat("file", tree, ".note"));
        break;
    case CHANGED_PARENT:
        WARD_CHECK(!renameat(fd, "home", fd, "held") && !mkdirat(fd, "home", 0700));
        break;
    case EXTRA:
        WARD_CHECK(!write_item(tree, "extra", 0600, "extra", 5));
        break;
    case LOST:
        WARD_CHECK(!renameat(fd, name, fd, "held"));
        break;
    case QUARANTINED:
        WARD_CHECK(!renameat(fd, name, fd, retired));
        break;
    case COLLISION:
        WARD_CHECK(!mkdirat(fd, retired, 0700));
        break;
    case CLEAN:
    case HANDOFF:
        break;
    }
    return close(tree);
}

static int run(unsigned point, enum fault fault, int gs)
{
    int fd = setup(gs, 1);
    WARD_CHECK(fd >= 0);
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = {.fd = fd,
                       .gshadow = gs,
                       .context = &a,
                       .current = current,
                       .retention = 120,
                       .recipients = 1};
    acct_scope scope = {.request = 17,
                        .until = 100,
                        .mask = AC_API_HOME | AC_API_BIT(AC_GROUP_CREATE) |
                                AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_USER_HOME)};
    acct_domain *d = NULL;
    acct_id id;
    acct_result r;
    acct_summary s;
    struct stat staged, st;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &id) == ACCT_OK);
    if (!point) {
        WARD_CHECK(!apply(d, &a, id, fd, 0));
        WARD_CHECK(acct_workspace_status(fd, &s) == ACCT_OK && s.accounts == 1);
        WARD_CHECK(fstatat(fd, ".acct.home", &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT);
        WARD_CHECK(acct_cancel_op(d, &a, &id, &r) == ACCT_OK && r.phase == ACCT_OLD);
        acct_close(&d);
        return close(fd);
    }
    acct_close(&d);
    WARD_CHECK(!interrupt(&cfg, id, point, 0, 0));
    int published = point != 1 && point != 50;
    WARD_CHECK(acct_workspace_status(fd, &s) == (published ? ACCT_RECOVERY : ACCT_OK));
    WARD_CHECK(
        !fstatat(fd, point == 20 ? "home/sample" : ".acct.home", &staged, AT_SYMLINK_NOFOLLOW));
    char retired[48];
    WARD_CHECK(
        snprintf(retired, sizeof(retired), ".acct.old.%016" PRIx64, (uint64_t)staged.st_ino) > 0);
    WARD_CHECK(!mutate(fd, point, fault, retired));
    if (published) {
        /* Once committed, no operation can recopy an edited template. */
        WARD_CHECK(!renameat(fd, "etc/skel", fd, "original") && !mkdirat(fd, "etc/skel", 0700));
        WARD_CHECK(!write_item(fd, "etc/skel/other", 0600, "later", 5));
    }
    if (fault == HANDOFF)
        WARD_CHECK(!interrupt(&cfg, id, 20, 1, 0));
    int blocked = point == 50 || (fault != CLEAN && fault != QUARANTINED && fault != HANDOFF);
    for (int pass = 0; pass < 2; ++pass) {
        a = actor(ACCT_MAINTAIN);
        WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
        acct_rc rc = acct_recover(d, &a, &r);
        if (blocked) {
            WARD_CHECK(rc == ACCT_RECOVERY && !r.epoch);
            WARD_CHECK(!fstatat(fd, published ? ".acct.decision" : ".acct.home", &st,
                                AT_SYMLINK_NOFOLLOW));
            WARD_CHECK(acct_workspace_status(fd, &s) == (published ? ACCT_RECOVERY : ACCT_OK));
            if (fault == FOREIGN)
                WARD_CHECK(!check_item(fd, "home/sample/held", 0600, "held", 4));
        } else {
            WARD_CHECK(rc == ACCT_OK && r.epoch == (published ? 4u : 1u));
            WARD_CHECK(acct_workspace_status(fd, &s) == ACCT_OK &&
                       s.accounts == (published ? 2u : 1u));
            int image = openat(fd, published ? "home/sample" : retired, DIR_FLAGS);
            WARD_CHECK(image >= 0 && !fstat(image, &st) && st.st_ino == staged.st_ino &&
                       st.st_uid == geteuid() && (st.st_mode & 07777) == 0700 &&
                       !contents(image, 0) && !close(image));
            WARD_CHECK(fstatat(fd, ".acct.home", &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT);
            a = actor(ACCT_ADMIN);
            WARD_CHECK(acct_lookup(d, &a, &id, &r) == ACCT_OK &&
                       r.phase == (published ? ACCT_NEW : ACCT_RESERVED));
        }
        acct_close(&d);
    }
    if (!blocked && !published) {
        /* A validated OLD copy does not pin the staging slot forever. */
        a = actor(ACCT_ADMIN);
        WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && !apply(d, &a, id, -1, 0));
        WARD_CHECK(!fstatat(fd, "home/sample", &st, AT_SYMLINK_NOFOLLOW) &&
                   st.st_ino != staged.st_ino);
        WARD_CHECK(!fstatat(fd, retired, &st, AT_SYMLINK_NOFOLLOW) && st.st_ino == staged.st_ino);
        acct_close(&d);
    }
    return close(fd);
}

/* Begin from a real published decision. For intermediate delivery states,
 * move the exact pinned stage within the fixture before invoking recovery. */
enum position { STAGED, RENAMED, CHMODDED, FOREIGN_MODE, OPEN_STAGE, MASK_ONLY, AFTER_SYNC };
static int projected(enum position where)
{
    int fd = setup(0, 1);
    WARD_CHECK(fd >= 0 && !renameat(fd, "etc/skel", fd, "etc/skel-2"));
    WARD_CHECK(!mkdirat(fd, "default", 0700));
    const char *user =
        where == MASK_ONLY ? "LOG_INIT=no\nSKEL=/etc/other\n" : "LOG_INIT=no\nSKEL=/etc/skel-2\n";
    const char *login = where == MASK_ONLY ? "UMASK 022\n" : "UMASK 077\nHOME_MODE 0750\n";
    WARD_CHECK(!write_item(fd, "login.defs", 0600, login, strlen(login)));
    WARD_CHECK(!write_item(fd, "default/useradd", 0600, user, strlen(user)));
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = {
        .fd = fd, .context = &a, .current = current, .retention = 120, .recipients = 1};
    acct_domain *d = NULL;
    acct_scope scope = {.request = 9,
                        .until = 100,
                        .mask = AC_API_HOME | AC_API_BIT(AC_GROUP_CREATE) |
                                AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_USER_HOME)};
    acct_id id;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &id) == ACCT_OK);
    acct_close(&d);
    WARD_CHECK(!interrupt(&cfg, id, where == AFTER_SYNC ? 20u : 2u, 0, where == MASK_ONLY ? 2 : 1));
    struct stat before, after;
    const char *target = "home/other";
    const char *stage = ".acct.home";
    WARD_CHECK(!fstatat(fd, where == AFTER_SYNC ? target : stage, &before, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK((before.st_mode & 07777) == (where == AFTER_SYNC ? 0750 : 0700));
    if (where == RENAMED || where == CHMODDED || where == FOREIGN_MODE)
        WARD_CHECK(!renameat(fd, stage, fd, target));
    if (where == CHMODDED || where == FOREIGN_MODE)
        WARD_CHECK(!fchmodat(fd, target, where == FOREIGN_MODE ? 0710 : 0750, 0));
    if (where == OPEN_STAGE)
        WARD_CHECK(!fchmodat(fd, stage, 0750, 0));
    /* No live source, configuration edit, or new default can authorize a
     * different mode once the decision has been published. */
    WARD_CHECK(!renameat(fd, "etc/skel-2", fd, "held-template") &&
               !renameat(fd, "login.defs", fd, "held-login") &&
               !write_item(fd, "login.defs", 0600, "UMASK 077\n", 10));
    for (int repeat = 0; repeat < 2; ++repeat) {
        a = actor(ACCT_MAINTAIN);
        acct_result r;
        WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
        if (where == FOREIGN_MODE || where == OPEN_STAGE) {
            WARD_CHECK(acct_recover(d, &a, &r) == ACCT_RECOVERY && !r.epoch);
            WARD_CHECK(
                !fstatat(fd, where == OPEN_STAGE ? stage : target, &after, AT_SYMLINK_NOFOLLOW) &&
                before.st_ino == after.st_ino &&
                (after.st_mode & 07777) == (where == OPEN_STAGE ? 0750 : 0710));
        } else {
            WARD_CHECK(acct_recover(d, &a, &r) == ACCT_OK && r.epoch == 4);
            a = actor(ACCT_ADMIN);
            WARD_CHECK(acct_lookup(d, &a, &id, &r) == ACCT_OK && r.phase == ACCT_NEW);
            int image = openat(fd, target, DIR_FLAGS);
            WARD_CHECK(image >= 0 && !fstat(image, &after) && before.st_ino == after.st_ino &&
                       (after.st_mode & 07777) == (where == MASK_ONLY ? 0755 : 0750) &&
                       !contents(image, 0) && !close(image));
        }
        acct_close(&d);
    }
    return close(fd);
}

/* A metadata-only home reference needs no physical directory. It must still
 * prevent a later creation in a location already claimed by that account. */
static int conflict(ac_span existing)
{
    int fd = setup(1, 1);
    WARD_CHECK(fd >= 0);
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = {.fd = fd,
                       .gshadow = 1,
                       .context = &a,
                       .current = current,
                       .retention = 120,
                       .recipients = 1};
    acct_scope scope = {.request = 1,
                        .until = 100,
                        .mask = AC_API_BIT(AC_GROUP_CREATE) | AC_API_BIT(AC_USER_CREATE) |
                                AC_API_BIT(AC_USER_HOME)};
    acct_domain *d = NULL;
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_query q = {0};
    acct_result result;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK);
    ac_change edits[] = {
        {.kind = AC_GROUP_CREATE, .name = SPAN("prior"), .id = 1010},
        {.kind = AC_USER_CREATE, .name = SPAN("prior"), .id = 1010, .primary = 1010},
        {.kind = AC_USER_HOME, .name = SPAN("prior"), .value = existing}};
    acct_intent in = {q.id, 1, edits, 3};
    WARD_CHECK(ac_api_prepare_home(d, &a, v, &in, SPAN("/etc/skel"), &p) == ACCT_INVALID && !p);
    WARD_CHECK(acct_prepare(d, &a, v, &in, &p) == ACCT_OK);
    acct_view_drop(&v);
    WARD_CHECK(acct_apply(d, &a, &p, &result) == ACCT_OK && result.phase == ACCT_NEW);
    ++scope.request;
    scope.mask |= AC_API_HOME;
    WARD_CHECK(acct_issue_op(d, &a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK);
    edits[0].name = edits[1].name = edits[2].name = NAME;
    edits[0].id = edits[1].id = edits[1].primary = 1011;
    edits[2].value = SPAN("/home/other");
    in = (acct_intent){q.id, result.epoch, edits, 3};
    WARD_CHECK(ac_api_prepare_home(d, &a, v, &in, SPAN("/etc/../home"), &p) == ACCT_INVALID && !p);
    WARD_CHECK(acct_prepare(d, &a, v, &in, &p) == ACCT_DENIED && !p);
    edits[2].value = SPAN("/home/distinct");
    WARD_CHECK(acct_prepare(d, &a, v, &in, &p) == ACCT_OK && p);
    acct_view_drop(&v);
    acct_plan_drop(&p);
    WARD_CHECK(acct_cancel_op(d, &a, &q.id, &result) == ACCT_OK && result.phase == ACCT_OLD);
    struct stat st;
    WARD_CHECK(fstatat(fd, "home/other", &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT);
    acct_close(&d);
    return close(fd);
}

/* Missing at planning is not evidence of absence at the decision. */
enum second_source { EMPTY, CUSTOM, PRESENT, LATE, AFTER_STAGE, ABSENT };
static int second_template(enum second_source kind)
{
    int fd = setup(0, 1);
    WARD_CHECK(fd >= 0 && !mkdirat(fd, "default", 0700) && !mkdirat(fd, "usr", 0700) &&
               !mkdirat(fd, "usr/etc", 0700));
    if (kind == PRESENT)
        WARD_CHECK(!mkdirat(fd, "usr/etc/skel", 0700));
    const char *user = kind == EMPTY    ? "LOG_INIT=no\nUSRSKEL=\n"
                       : kind == CUSTOM ? "LOG_INIT=no\nUSRSKEL=/usr/etc/alt\n"
                                        : "LOG_INIT=no\nUSRSKEL=/usr/etc/skel\n";
    WARD_CHECK(!write_item(fd, "default/useradd", 0600, user, strlen(user)));
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = {
        .fd = fd, .context = &a, .current = current, .retention = 120, .recipients = 1};
    acct_domain *d = NULL;
    acct_scope scope = {.request = 9,
                        .until = 100,
                        .mask = AC_API_HOME | AC_API_BIT(AC_GROUP_CREATE) |
                                AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_USER_HOME)};
    acct_query q = {0};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_result result;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK);
    const ac_change edits[] = {{.kind = AC_GROUP_CREATE, .name = NAME, .id = 1001},
                               {.kind = AC_USER_CREATE, .name = NAME, .id = 1001, .primary = 1001},
                               {.kind = AC_USER_HOME, .name = NAME, .value = SPAN("/home/sample")}};
    acct_intent in = {q.id, 1, edits, 3};
    int deny = kind == EMPTY || kind == CUSTOM || kind == PRESENT;
    acct_rc expected = deny ? ACCT_DENIED : ACCT_OK;
    WARD_CHECK(acct_prepare(d, &a, v, &in, &p) == expected && !!p == !deny);
    acct_plan_drop(&p);
    WARD_CHECK(ac_api_prepare_home(d, &a, v, &in, SPAN("/etc/skel"), &p) == expected &&
               !!p == !deny);
    acct_view_drop(&v);
    if (!deny) {
        if (kind == LATE)
            WARD_CHECK(!mkdirat(fd, "usr/etc/skel", 0700));
        if (kind == AFTER_STAGE)
            secondary = fd;
        acct_rc rc = acct_apply(d, &a, &p, &result);
        secondary = -1;
        if (kind == ABSENT) {
            WARD_CHECK(rc == ACCT_OK && result.phase == ACCT_NEW);
            int dir = openat(fd, "home/sample", DIR_FLAGS);
            WARD_CHECK(dir >= 0 && !contents(dir, 0) && !close(dir));
            acct_close(&d);
            return close(fd);
        }
        WARD_CHECK(rc == ACCT_CONFLICT && !result.epoch);
        a = actor(ACCT_MAINTAIN);
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_OK && result.epoch == 1);
        a = actor(ACCT_ADMIN);
        int dir = openat(fd, "usr/etc/skel", DIR_FLAGS);
        WARD_CHECK(dir >= 0 && !close(dir));
    }
    WARD_CHECK(acct_cancel_op(d, &a, &q.id, &result) == ACCT_OK && result.phase == ACCT_OLD);
    struct stat st;
    acct_summary summary;
    WARD_CHECK(fstatat(fd, "home/sample", &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT);
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK && summary.epoch == 1 &&
               summary.accounts == 1 && summary.group_rows == 1);
    acct_close(&d);
    return close(fd);
}

/* A note is tied to one preparation. A stale note must not survive a
 * failed authorization, a different failure, or a later successful plan. */
static int notes(int ordinary)
{
    int fd = setup(1, 1);
    WARD_CHECK(fd >= 0);
    acct_scope scope = {.request = 1,
                        .until = 100,
                        .mask = AC_API_HOME | AC_API_BIT(AC_GROUP_CREATE) |
                                AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_USER_HOME)};
    acct_actor a = actor(ACCT_ADMIN);
    if (!ordinary)
        a.allowed = scope.mask;
    acct_actor monitor = a;
    acct_config cfg = {.fd = fd,
                       .gshadow = 1,
                       .context = &monitor,
                       .current = current,
                       .retention = 120,
                       .recipients = 1};
    acct_domain *d = NULL;
    acct_query q = {0};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_result result;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK);
    const ac_change edits[] = {{.kind = AC_GROUP_CREATE, .name = NAME, .id = 1001},
                               {.kind = AC_USER_CREATE, .name = NAME, .id = 1001, .primary = 1001},
                               {.kind = AC_USER_HOME, .name = NAME, .value = SPAN("/home/sample")}};
    acct_intent in = {q.id, 1, edits, 3};
    ac_api_home_note note = AC_API_HOME_OCCUPIED;
    ac_span selected = SPAN("/etc/skel");
    WARD_CHECK(ac_api_prepare_home_note(d, &a, v, &in, selected, NULL, &note) == ACCT_INVALID &&
               note == AC_API_HOME_GENERIC);
    WARD_CHECK(!renameat(fd, "home", fd, "held"));
    WARD_CHECK(ac_api_prepare_home_note(d, &a, v, &in, selected, &p, &note) == ACCT_DENIED && !p &&
               note == (ordinary ? AC_API_HOME_PARENT_MISSING : AC_API_HOME_GENERIC));
    ++monitor.grant;
    WARD_CHECK(ac_api_prepare_home_note(d, &a, v, &in, selected, &p, &note) == ACCT_DENIED && !p &&
               note == AC_API_HOME_GENERIC);
    monitor = a;
    WARD_CHECK(!renameat(fd, "held", fd, "home"));
    WARD_CHECK(!renameat(fd, "etc/skel", fd, "held"));
    WARD_CHECK(ac_api_prepare_home_note(d, &a, v, &in, selected, &p, &note) == ACCT_DENIED && !p &&
               note == (ordinary ? AC_API_HOME_TEMPLATE_MISSING : AC_API_HOME_GENERIC));
    ++in.epoch;
    WARD_CHECK(ac_api_prepare_home_note(d, &a, v, &in, selected, &p, &note) == ACCT_CONFLICT &&
               !p && note == AC_API_HOME_GENERIC);
    --in.epoch;
    WARD_CHECK(!mkdirat(fd, "home/sample", 0700));
    WARD_CHECK(ac_api_prepare_home_note(d, &a, v, &in, selected, &p, &note) == ACCT_DENIED && !p &&
               note == (ordinary ? AC_API_HOME_OCCUPIED : AC_API_HOME_GENERIC));
    WARD_CHECK(!unlinkat(fd, "home/sample", AT_REMOVEDIR));
    WARD_CHECK(!renameat(fd, "held", fd, "etc/skel"));
    WARD_CHECK(ac_api_prepare_home_note(d, &a, v, &in, selected, &p, &note) == ACCT_OK && p &&
               note == AC_API_HOME_GENERIC);
    acct_plan_drop(&p);
    acct_view_drop(&v);
    WARD_CHECK(acct_cancel_op(d, &a, &q.id, &result) == ACCT_OK && result.phase == ACCT_OLD);
    acct_close(&d);
    return close(fd);
}

/* AH-05 is only a refinement of a rejected command. A final callback
 * must not turn a now-stale observation into a directory diagnostic. */
enum parent_cut {
    PARENT_STATIC,
    PARENT_REVOKED,
    PARENT_REPLACED,
    PARENT_PERMISSIONS,
    PARENT_APPEARED,
    PARENT_SECONDARY,
    PARENT_CONFIG,
    PARENT_STALE,
    PARENT_LIMITED
};
typedef struct {
    acct_actor who;
    int fd, calls, changed;
    enum parent_cut cut;
} parent_monitor;

static acct_rc parent_current(void *ctx, acct_actor *out)
{
    parent_monitor *m = ctx;
    *out = m->who;
    if (!m->calls || --m->calls)
        return ACCT_OK;
    int fd = m->fd;
    int rc = 0;
    switch (m->cut) {
    case PARENT_REVOKED:
        ++out->grant;
        break;
    case PARENT_REPLACED:
        rc = renameat(fd, "home/projects", fd, "held") || mkdirat(fd, "home/projects", 0700);
        break;
    case PARENT_PERMISSIONS:
        rc = fchmodat(fd, "home/projects", 0750, 0);
        break;
    case PARENT_APPEARED:
        rc = write_item(fd, "home/projects/group", 0600, "", 0);
        break;
    case PARENT_SECONDARY:
        rc = mkdirat(fd, "usr/etc/skel", 0700);
        break;
    case PARENT_CONFIG:
        rc = write_item(fd, "login.defs", 0600, "UMASK 027\n", 10);
        break;
    default:
        break;
    }
    m->changed = !rc;
    return rc ? ACCT_IO : ACCT_OK;
}

static int parent_note(enum parent_cut cut)
{
    static const char defaults[] = "LOG_INIT=no\nUSRSKEL=/usr/etc/skel\n";
    int fd = setup(0, 1);
    WARD_CHECK(fd >= 0 && !mkdirat(fd, "default", 0700) && !mkdirat(fd, "usr", 0700) &&
               !mkdirat(fd, "usr/etc", 0700) && !mkdirat(fd, "home/projects", 0700));
    WARD_CHECK(!write_item(fd, "default/useradd", 0600, defaults, sizeof(defaults) - 1));
    acct_actor a = actor(ACCT_ADMIN);
    if (cut == PARENT_LIMITED)
        a.allowed = AC_API_LEGACY;
    parent_monitor m = {.who = a, .fd = fd, .cut = cut};
    acct_config cfg = {
        .fd = fd, .context = &m, .current = parent_current, .retention = 120, .recipients = 1};
    acct_domain *d = NULL;
    acct_view *v = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK &&
               acct_snapshot(d, &a, &(acct_query){0}, &v) == ACCT_OK);
    if (cut == PARENT_STALE) {
        acct_id id;
        acct_scope scope = {.request = 53,
                            .until = 100,
                            .mask = AC_API_HOME | AC_API_BIT(AC_GROUP_CREATE) |
                                    AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_USER_HOME)};
        WARD_CHECK(acct_issue_op(d, &a, &scope, &id) == ACCT_OK && !apply(d, &a, id, -1, 0));
    }
    m.calls = 2;
    ac_api_home_note expected =
        cut == PARENT_STATIC ? AC_API_HOME_PARENT_MISSING : AC_API_HOME_GENERIC;
    WARD_CHECK(ac_api_home_parent_check(v, SPAN("fresh"), SPAN("/home/projects/group/fresh"),
                                        (ac_span){0}) == expected);
    WARD_CHECK(m.changed == (cut != PARENT_STALE && cut != PARENT_LIMITED));
    acct_view_drop(&v);
    acct_close(&d);
    acct_summary summary;
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK &&
               summary.epoch == (cut == PARENT_STALE ? 4 : 1));
    return close(fd);
}

int main(void)
{
    for (enum parent_cut c = PARENT_STATIC; c <= PARENT_LIMITED; ++c)
        WARD_CHECK(!parent_note(c));
    WARD_CHECK(!notes(0) && !notes(1));
    for (enum second_source k = EMPTY; k <= ABSENT; ++k)
        WARD_CHECK(!second_template(k));
    WARD_CHECK(!limits() && !refused() && !legacy());
    for (enum position pos = STAGED; pos <= AFTER_SYNC; ++pos)
        WARD_CHECK(!projected(pos));
    WARD_CHECK(!conflict(SPAN("/home/other")));
    WARD_CHECK(!conflict(SPAN("/home/Other")));
    WARD_CHECK(!conflict(SPAN("/home/other/inside")));
    static const unsigned points[] = {0, 1, 2, 3, 10, 18, 19, 20, 50};
    for (int gs = 0; gs <= 1; ++gs)
        for (size_t i = 0; i < sizeof(points) / sizeof(*points); ++i)
            WARD_CHECK(!run(points[i], CLEAN, gs));
    WARD_CHECK(!run(1, QUARANTINED, 1));
    WARD_CHECK(!run(1, COLLISION, 1));
    WARD_CHECK(!run(1, CHANGED, 1));
    WARD_CHECK(!run(2, HANDOFF, 1));
    WARD_CHECK(!run(2, CHANGED_PARENT, 1));
    WARD_CHECK(!run(2, FOREIGN, 1));
    WARD_CHECK(!run(2, LOST, 1));
    WARD_CHECK(!run(2, CHANGED, 1));
    WARD_CHECK(!run(2, REPLACED, 1));
    WARD_CHECK(!run(2, EXTRA, 1));
    WARD_CHECK(!run(2, ALIAS, 1));
    WARD_CHECK(!run(20, REPLACED, 1));
    WARD_CHECK(!run(20, CHANGED, 1));
    return 0;
}
