/* Private synthetic roots only. The test hook is compiled into the local
 * disk object, never into a workspace executable or library. */
#include "api_state.h"
#include "api_disk.h"
#include "ward_test.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEXT(s) ((ac_span){(s), sizeof(s) - 1})
#define OLD "# retain\r\nLOG_INIT=no\nVENDOR=42\nHOME=/one\n"
#define NEXT "# retain\r\nLOG_INIT=no\nVENDOR=42\nHOME=/two\n"
#define BACK "HOME=/zero\n"
#define USER "default/useradd"
#define SAVE "default/useradd-"
#define NINE                                                                                       \
    "GROUP=0\nGROUPS=\nHOME=/home\nEXPIRE=\nINACTIVE=-1\nSKEL=/etc/skel\n"                         \
    "CREATE_MAIL_SPOOL=no\nLOG_INIT=no\nSHELL="
#define ORIGINAL NINE "/bin/sh\n"
#define AMENDED NINE "/bin/false\n"
#define NORMALIZED AMENDED "USRSKEL=/usr/etc/skel\n"

static unsigned interrupt;
static int block_prepare = -1;
static int add_tree = -1;
void ac_disk_interrupt(unsigned step);
void ac_disk_interrupt(unsigned step)
{
    if (step == 50 && block_prepare >= 0 && mkdirat(block_prepare, ".acct.prepared", 0700))
        _exit(8);
    if (step == 50 && add_tree >= 0 && mkdirat(add_tree, "usr/etc/skel", 0700))
        _exit(9);
    if (step == interrupt)
        _exit(64 + (int)step);
}

static acct_rc sample(void *ctx, acct_actor *out)
{
    *out = *(acct_actor *)ctx;
    return ACCT_OK;
}
static acct_actor actor(acct_role role)
{
    return (acct_actor){.grant = 18,
                        .session = 5,
                        .service = 11,
                        .role = role,
                        .expires = 200,
                        .now = 7,
                        .allowed = role == ACCT_ADMIN ? AC_API_DEFAULTS : 0,
                        .recipient = role == ACCT_DELIVER ? 1u : 0u};
}

static int put(int fd, const char *name, const char *s)
{
    int f = openat(fd, name, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    size_t n = strlen(s);
    WARD_CHECK(f >= 0 && !fchmod(f, 0600) && write(f, s, n) == (ssize_t)n && !close(f));
    return 0;
}

static int expect(int fd, const char *name, const char *s)
{
    char text[256];
    int f = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (!s) {
        WARD_CHECK(f < 0 && errno == ENOENT);
    } else {
        WARD_CHECK(f >= 0 && !fstat(f, &st) && (st.st_mode & 07777) == 0600 && st.st_nlink == 1 &&
                   read(f, text, sizeof(text)) == (ssize_t)strlen(s) &&
                   !memcmp(text, s, strlen(s)) && !close(f));
    }
    return 0;
}

static acct_config setup(int gs, acct_actor *a)
{
    char name[] = "defaults.XXXXXX";
    int fd = mkdtemp(name) ? open(name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (fd < 0 || ac_api_store_init(fd, gs) != ACCT_OK || mkdirat(fd, "default", 0700))
        fd = -1;
    return (acct_config){
        .fd = fd, .gshadow = gs, .context = a, .current = sample, .retention = 2, .recipients = 1};
}

static int child(const acct_config *cfg, acct_query query, unsigned step, int recover)
{
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        interrupt = step;
        acct_domain *d = NULL;
        acct_result result;
        acct_actor *a = cfg->context;
        *a = actor(recover ? ACCT_MAINTAIN : ACCT_ADMIN);
        if (acct_open(cfg, &d) != ACCT_OK)
            _exit(3);
        if (recover)
            (void)acct_recover(d, a, &result);
        else {
            acct_view *v = NULL;
            acct_plan *p = NULL;
            if (acct_snapshot(d, a, &query, &v) != ACCT_OK ||
                ac_api_defaults_plan(v, TEXT(NEXT), &p) != ACCT_OK)
                _exit(4);
            acct_view_drop(&v);
            (void)acct_apply(d, a, &p, &result);
        }
        _exit(5);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        WARD_CHECK(errno == EINTR);
    WARD_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 64 + (int)step);
    return 0;
}

/* A V2 decision carried the same defaults record, immediately after the
 * shorter home area. Converting the frame must not discard that record. */
static int v2_frame(int fd, int prepared)
{
    enum {
        PREFIX = (5 + 2 * AD_FILES) * 8,
        PREVIOUS_SIZE = PREFIX + AD_HOME_V2_BYTES + AD_CONFIG_BYTES + 8,
        CURRENT = PREFIX + AD_HOME_BYTES + AD_CONFIG_BYTES + 8
    };
    unsigned char data[CURRENT];
    int f =
        openat(fd, prepared ? ".acct.prepared" : ".acct.decision", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(f >= 0 && read(f, data, sizeof(data)) == (ssize_t)sizeof(data));
    memmove(data + PREFIX + AD_HOME_V2_BYTES, data + PREFIX + AD_HOME_BYTES, AD_CONFIG_BYTES);
    ad_pack(data, UINT64_C(0x32584e54434341));
    ad_pack(data + PREVIOUS_SIZE - 8, ad_checksum(data, PREVIOUS_SIZE - 8));
    WARD_CHECK(pwrite(f, data, PREVIOUS_SIZE, 0) == PREVIOUS_SIZE && !ftruncate(f, PREVIOUS_SIZE) &&
               !fsync(f) && !close(f));
    return 0;
}

static int restart(int gs, unsigned step, const char *damage)
{
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = setup(gs, &a);
    int fd = cfg.fd;
    struct stat before, after;
    WARD_CHECK(fd >= 0 && !put(fd, USER, OLD) && !put(fd, SAVE, BACK) &&
               !fstatat(fd, "passwd", &before, AT_SYMLINK_NOFOLLOW));
    acct_domain *d = NULL;
    acct_scope scope = {10, 100, AC_API_DEFAULTS};
    acct_query q = {0};
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &q.id) == ACCT_OK);
    acct_close(&d);
    WARD_CHECK(!child(&cfg, q, step, 0));
    if (gs && !damage && step != 50)
        WARD_CHECK(!v2_frame(fd, step == 1));
    int committed = step != 1 && step != 50;
    acct_summary summary;
    WARD_CHECK(acct_workspace_status(fd, &summary) == (committed ? ACCT_RECOVERY : ACCT_OK));
    if (step == 32)
        WARD_CHECK(!expect(fd, SAVE, OLD) && !expect(fd, USER, OLD));
    if (step == 3 && !damage)
        WARD_CHECK(!child(&cfg, q, 32, 1) && !child(&cfg, q, 31, 1));
    if (damage) {
        int f = openat(fd, damage, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);
        WARD_CHECK(f >= 0 && write(f, "!", 1) == 1 && !close(f));
    }
    a = actor(ACCT_MAINTAIN);
    acct_result result;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    if (damage || step == 50) {
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_RECOVERY);
        if (step == 50)
            WARD_CHECK(!expect(fd, USER, OLD) && !expect(fd, SAVE, BACK) &&
                       !expect(fd, ".acct.defaults", NEXT) &&
                       !expect(fd, ".acct.defaults-old", OLD));
        if (step == 2)
            WARD_CHECK(!expect(fd, USER, OLD) && !expect(fd, SAVE, BACK));
        acct_close(&d);
        return close(fd);
    }
    for (int i = 0; i < 2; ++i) {
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_OK &&
                   result.epoch == (committed ? 2u : 1u));
        WARD_CHECK(!expect(fd, USER, committed ? NEXT : OLD) &&
                   !expect(fd, SAVE, committed ? OLD : BACK));
        WARD_CHECK(!expect(fd, ".acct.defaults", NULL) && !expect(fd, ".acct.defaults-old", NULL));
        WARD_CHECK(!fstatat(fd, "passwd", &after, AT_SYMLINK_NOFOLLOW) &&
                   before.st_ino == after.st_ino);
    }
    a = actor(ACCT_ADMIN);
    WARD_CHECK(acct_lookup(d, &a, &q.id, &result) == ACCT_OK &&
               result.phase == (committed ? ACCT_NEW : ACCT_RESERVED));
    a = actor(ACCT_DELIVER);
    acct_event event;
    if (committed) {
        WARD_CHECK(acct_notify_next(d, &a, &event) == ACCT_OK &&
                   event.changed_tables == AD_DEFAULTS && event.changes == 1 &&
                   event.id.epoch == 2 && acct_notify_ack(d, &a, &event.id) == ACCT_OK);
    }
    WARD_CHECK(acct_notify_next(d, &a, &event) == ACCT_NOT_FOUND);
    acct_close(&d);
    return close(fd);
}

static int plans(int gs, int change)
{
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = setup(gs, &a);
    int fd = cfg.fd;
    WARD_CHECK(fd >= 0 && !put(fd, USER, OLD));
    acct_domain *d = NULL;
    acct_query q = {0};
    acct_scope scope = {1, 100, AC_API_DEFAULTS | AC_API_BIT(AC_GROUP_CREATE)};
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    WARD_CHECK(acct_issue_op(d, &a, &scope, &q.id) == ACCT_INVALID);
    scope.mask = AC_API_DEFAULTS;
    WARD_CHECK(acct_issue_op(d, &a, &scope, &q.id) == ACCT_OK);
    acct_view *v = NULL;
    acct_plan *p = NULL;
    ac_api_settings s;
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK && ac_api_settings_read(v, &s) == ACCT_OK &&
               s.has_user && !s.has_login && s.user.size == sizeof(OLD) - 1 && s.generation);
    WARD_CHECK(ac_api_defaults_plan(v, TEXT(OLD "LOG_INIT=yes\n"), &p) != ACCT_OK && !p);
    WARD_CHECK(ac_api_defaults_plan(v, TEXT("HOME=/two\n"), &p) == ACCT_DENIED && !p);
    WARD_CHECK(ac_api_defaults_plan(v, TEXT(OLD "VENDOR_KEY=on\n"), &p) == ACCT_DENIED && !p);
    WARD_CHECK(ac_api_defaults_plan(v, TEXT(OLD "USRSKEL=/other\n"), &p) == ACCT_DENIED && !p);
    WARD_CHECK(ac_api_defaults_plan(v, TEXT(NEXT "USRSKEL=\n"), &p) == ACCT_DENIED && !p);
    WARD_CHECK(ac_api_defaults_plan(v, TEXT(OLD "EXPIRE=2031-02-29\n"), &p) != ACCT_OK && !p);
    if (change == 4) {
        WARD_CHECK(!symlinkat("useradd", fd, SAVE));
        WARD_CHECK(ac_api_defaults_plan(v, TEXT(NEXT), &p) == ACCT_DENIED && !p);
        WARD_CHECK(!unlinkat(fd, SAVE, 0));
    }
    WARD_CHECK(ac_api_defaults_plan(v, change ? TEXT(NEXT) : TEXT(OLD), &p) == ACCT_OK);
    if (change == 1)
        WARD_CHECK(!put(fd, "login.defs", "UMASK 027\n"));
    if (change == 2)
        WARD_CHECK(!renameat(fd, USER, fd, "original") && !put(fd, USER, OLD));
    if (change == 3)
        WARD_CHECK(!put(fd, SAVE, BACK));
    if (change == 1 || change == 2)
        WARD_CHECK(ac_api_settings_read(v, &s) == ACCT_CONFLICT);
    acct_view_drop(&v);
    acct_result r;
    if (change == 5)
        block_prepare = fd;
    acct_rc rc = acct_apply(d, &a, &p, &r);
    block_prepare = -1;
    if (change == 4)
        WARD_CHECK(rc == ACCT_OK && r.phase == ACCT_NEW && r.epoch == 2);
    else if (change == 5) {
        WARD_CHECK(rc == ACCT_IO && !expect(fd, ".acct.defaults", NULL) &&
                   !expect(fd, ".acct.defaults-old", NULL));
        WARD_CHECK(!unlinkat(fd, ".acct.prepared", AT_REMOVEDIR));
    } else if (change)
        WARD_CHECK(rc == ACCT_CONFLICT);
    else
        WARD_CHECK(rc == ACCT_OK && r.phase == ACCT_OLD && r.epoch == 1);
    WARD_CHECK(!expect(fd, USER, change == 4 ? NEXT : OLD) && !expect(fd, SAVE,
                                                                      change == 3   ? BACK
                                                                      : change == 4 ? OLD
                                                                                    : NULL));
    acct_close(&d);
    return close(fd);
}

/* Only the CLI normalizes; neither caller can supply a tenth assignment. */
enum edit { EXACT, NORMALIZE, SAME_RAW, SAME_CLI, BEFORE_APPLY, AFTER_STAGING };
static int complete(int gs, enum edit mode)
{
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = setup(gs, &a);
    int fd = cfg.fd;
    WARD_CHECK(fd >= 0 && !put(fd, USER, ORIGINAL) && !mkdirat(fd, "usr", 0700) &&
               !mkdirat(fd, "usr/etc", 0700));
    acct_domain *d = NULL;
    acct_query q = {0};
    acct_scope scope = {1, 100, AC_API_DEFAULTS};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK);
    WARD_CHECK(ac_api_defaults_plan(v, TEXT(NORMALIZED), &p) == ACCT_DENIED && !p);
    WARD_CHECK(ac_api_cli_defaults_plan(v, TEXT(NORMALIZED), &p) == ACCT_DENIED && !p);
    if (mode == SAME_RAW)
        WARD_CHECK(ac_api_defaults_plan(v, TEXT(ORIGINAL), &p) == ACCT_OK);
    else if (mode == SAME_CLI)
        WARD_CHECK(ac_api_cli_defaults_plan(v, TEXT(ORIGINAL), &p) == ACCT_OK);
    else if (mode == EXACT)
        WARD_CHECK(ac_api_defaults_plan(v, TEXT(AMENDED), &p) == ACCT_OK);
    else
        WARD_CHECK(ac_api_cli_defaults_plan(v, TEXT(AMENDED), &p) == ACCT_OK);
    acct_view_drop(&v);
    if (mode == BEFORE_APPLY)
        WARD_CHECK(!mkdirat(fd, "usr/etc/skel", 0700));
    if (mode == AFTER_STAGING)
        add_tree = fd;
    acct_result result;
    acct_rc rc = acct_apply(d, &a, &p, &result);
    add_tree = -1;
    if (mode == SAME_RAW) {
        WARD_CHECK(rc == ACCT_OK && result.phase == ACCT_OLD && result.epoch == 1);
        WARD_CHECK(!expect(fd, USER, ORIGINAL) && !expect(fd, SAVE, NULL));
    } else if (mode == SAME_CLI) {
        WARD_CHECK(rc == ACCT_OK && result.phase == ACCT_NEW && result.epoch == 2);
        WARD_CHECK(!expect(fd, USER, ORIGINAL "USRSKEL=/usr/etc/skel\n") &&
                   !expect(fd, SAVE, ORIGINAL));
    } else if (mode == EXACT || mode == NORMALIZE) {
        WARD_CHECK(rc == ACCT_OK && result.phase == ACCT_NEW && result.epoch == 2);
        WARD_CHECK(!expect(fd, USER, mode == EXACT ? AMENDED : NORMALIZED) &&
                   !expect(fd, SAVE, ORIGINAL));
    } else {
        WARD_CHECK(rc == ACCT_CONFLICT && !result.epoch);
        a = actor(ACCT_MAINTAIN);
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_OK && result.epoch == 1);
        a = actor(ACCT_ADMIN);
        WARD_CHECK(acct_cancel_op(d, &a, &q.id, &result) == ACCT_OK && result.phase == ACCT_OLD);
        WARD_CHECK(!expect(fd, USER, ORIGINAL) && !expect(fd, SAVE, NULL));
        WARD_CHECK(!expect(fd, ".acct.defaults", NULL) && !expect(fd, ".acct.defaults-old", NULL));
        struct stat st;
        WARD_CHECK(!fstatat(fd, "usr/etc/skel", &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
    }
    acct_close(&d);
    return close(fd);
}

int main(void)
{
    static const unsigned cuts[] = {50, 1, 3, 2, 30, 32, 31, 18, 19, 20};
    for (int gs = 0; gs <= 1; ++gs) {
        for (enum edit mode = EXACT; mode <= AFTER_STAGING; ++mode)
            WARD_CHECK(!complete(gs, mode));
        for (int i = 0; i <= 5; ++i)
            WARD_CHECK(!plans(gs, i));
        for (size_t i = 0; i < sizeof(cuts) / sizeof(cuts[0]); ++i)
            WARD_CHECK(!restart(gs, cuts[i], NULL));
        WARD_CHECK(!restart(gs, 2, ".acct.defaults"));
        WARD_CHECK(!restart(gs, 2, ".acct.defaults-old"));
        WARD_CHECK(!restart(gs, 32, SAVE));
        WARD_CHECK(!restart(gs, 31, USER));
    }
    return 0;
}
