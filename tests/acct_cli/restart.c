/* Each child stops in a separately compiled disk object. No stop mechanism
 * is present in a shipped library or command. The parent never writes a log
 * on behalf of the interrupted process. */
#include "api_disk.h"
#include "ward_test.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned stop_at;
void ac_disk_interrupt(unsigned step);
void ac_disk_interrupt(unsigned step)
{
    if (step == stop_at)
        _exit(64 + (int)step);
}

static acct_rc sample(void *context, acct_actor *out)
{
    *out = *(const acct_actor *)context;
    return ACCT_OK;
}

static acct_actor actor(acct_role role)
{
    return (acct_actor){.role = role,
                        .grant = 42,
                        .session = 11,
                        .service = 2,
                        .now = 10,
                        .expires = 100,
                        .allowed = role == ACCT_ADMIN ? AC_API_COMMANDS : 0,
                        .recipient = role == ACCT_DELIVER ? 1u : 0u};
}

static int run(const acct_config *cfg, acct_id id, unsigned point, int replay, int home)
{
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        stop_at = point;
        acct_domain *d = NULL;
        acct_actor *a = cfg->context;
        *a = actor(replay ? ACCT_MAINTAIN : ACCT_ADMIN);
        acct_result result;
        if (acct_open(cfg, &d) != ACCT_OK)
            _exit(3);
        if (replay) {
            (void)acct_recover(d, a, &result);
        } else {
            acct_view *v = NULL;
            acct_query q = {.id = id};
            acct_summary summary;
            if (acct_snapshot(d, a, &q, &v) != ACCT_OK || acct_status(v, &summary) != ACCT_OK)
                _exit(4);
            ac_change edits[] = {
                {.kind = AC_GROUP_CREATE, .name = {"orchard", 7}, .id = 1234},
                {.kind = AC_USER_CREATE, .name = {"orchard", 7}, .id = 1340, .primary = 1234},
                {.kind = AC_USER_HOME, .name = {"orchard", 7}, .value = {"/home/orchard", 13}}};
            acct_intent intent = {
                .id = id, .epoch = summary.epoch, .changes = edits, .count = home ? 3u : 1u};
            acct_plan *plan = NULL;
            if (acct_prepare(d, a, v, &intent, &plan) != ACCT_OK)
                _exit(5);
            acct_view_drop(&v);
            (void)acct_apply(d, a, &plan, &result);
        }
        _exit(6);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        WARD_CHECK(errno == EINTR);
    WARD_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 64 + (int)point);
    return 0;
}

/* Reframe a test-only decision with the original V1 size, magic and
 * checksum. Keep V1's short home record and an unchanged metadata payload. */
static int legacy(int fd, int prepared)
{
    const char *name = prepared ? ".acct.prepared" : ".acct.decision";
    unsigned char data[(5 + 2 * AD_FILES) * 8 + AD_HOME_LEGACY_BYTES + 8];
    int f = openat(fd, name, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(f >= 0 && read(f, data, sizeof(data)) == (ssize_t)sizeof(data));
    ad_pack(data, UINT64_C(0x31584e54434341));
    ad_pack(data + sizeof(data) - 8, ad_checksum(data, sizeof(data) - 8));
    WARD_CHECK(pwrite(f, data, sizeof(data), 0) == (ssize_t)sizeof(data) &&
               !ftruncate(f, (off_t)sizeof(data)) && !fsync(f) && !close(f));
    return 0;
}

static int read_group(int dir, const char *file, int changed)
{
    int fd = openat(dir, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    char data[128] = {0};
    WARD_CHECK(fd >= 0 && read(fd, data, sizeof(data) - 1) > 0 && close(fd) == 0);
    WARD_CHECK(!strcmp(data, changed ? "root:x:0:\norchard:x:1234:\n" : "root:x:0:\n"));
    return 0;
}

static int test(unsigned point, int gs, int damage)
{
    char path[] = "interrupted.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, gs) == ACCT_OK);
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = {
        .fd = fd, .gshadow = gs, .context = &a, .current = sample, .retention = 2, .recipients = 1};
    acct_scope scope = {.request = 101, .until = 90, .mask = AC_API_BIT(AC_GROUP_CREATE)};
    acct_domain *d = NULL;
    acct_id id = {0}, again = {0};
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    WARD_CHECK(acct_issue_op(d, &a, &scope, &id) == ACCT_OK);
    acct_close(&d);
    WARD_CHECK(!run(&cfg, id, point, 0, 0));
    if (point == 3 && gs && !damage)
        WARD_CHECK(!legacy(fd, 0));
    int changed = point != 1;
    acct_summary summary;
    WARD_CHECK(acct_workspace_status(fd, &summary) == (changed ? ACCT_RECOVERY : ACCT_OK));
    if (damage) {
        int bad = openat(fd, damage == 1 ? ".acct.decision" : ".acct.n8",
                         O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_APPEND);
        WARD_CHECK(bad >= 0 && write(bad, "?", 1) == 1 && !close(bad));
    } else if (point == 3) {
        WARD_CHECK(!run(&cfg, id, 12, 1, 0));
        WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_RECOVERY);
    }
    a = actor(ACCT_MAINTAIN);
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    acct_result r;
    if (damage) {
        WARD_CHECK(acct_recover(d, &a, &r) == ACCT_RECOVERY);
        WARD_CHECK(!read_group(fd, "group", 0) && !read_group(fd, "group-", 0));
        acct_close(&d);
        return close(fd);
    }
    for (int n = 0; n < 2; ++n) {
        WARD_CHECK(acct_recover(d, &a, &r) == ACCT_OK && r.epoch == (changed ? 2u : 1u));
        WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK && summary.group_rows == r.epoch);
        WARD_CHECK(!read_group(fd, "group", changed) && !read_group(fd, "group-", changed));
    }
    a = actor(ACCT_ADMIN);
    a.now = 85;
    ++a.session;
    WARD_CHECK(acct_lookup(d, &a, &id, &r) == ACCT_UNKNOWN);
    --a.session;
    WARD_CHECK(acct_issue_op(d, &a, &scope, &again) == ACCT_OK && !memcmp(&again, &id, sizeof(id)));
    WARD_CHECK(acct_lookup(d, &a, &id, &r) == ACCT_OK &&
               r.phase == (changed ? ACCT_NEW : ACCT_RESERVED));
    WARD_CHECK(acct_cancel_op(d, &a, &id, &r) == ACCT_OK &&
               r.phase == (changed ? ACCT_NEW : ACCT_OLD));
    if (changed) {
        /* A later persisted sample must prevent an older process clock
         * from reviving an expired receipt still held for delivery. */
        acct_scope late = {.request = 202, .until = 99, .mask = AC_API_BIT(AC_GROUP_CREATE)};
        a.now = 94;
        WARD_CHECK(acct_issue_op(d, &a, &late, &again) == ACCT_OK);
        acct_close(&d);
        a.now = 87;
        WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
        WARD_CHECK(acct_lookup(d, &a, &id, &r) == ACCT_UNKNOWN);
    }
    a = actor(ACCT_DELIVER);
    a.now = 95;
    acct_event event;
    if (changed) {
        WARD_CHECK(acct_notify_next(d, &a, &event) == ACCT_OK && event.id.epoch == 2 &&
                   !memcmp(&event.id.id, &id, sizeof(id)));
        WARD_CHECK(acct_notify_ack(d, &a, &event.id) == ACCT_OK);
    }
    WARD_CHECK(acct_notify_next(d, &a, &event) == ACCT_NOT_FOUND);
    acct_close(&d);
    WARD_CHECK(flock(fd, LOCK_EX | LOCK_NB) == 0);
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_BUSY);
    WARD_CHECK(flock(fd, LOCK_UN) == 0);
    WARD_CHECK(!linkat(fd, "passwd", fd, "extra", 0));
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_RECOVERY);
    WARD_CHECK(!unlinkat(fd, "extra", 0));
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK);
    WARD_CHECK(!fchmodat(fd, "shadow", 0644, 0));
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_RECOVERY);
    WARD_CHECK(!fchmodat(fd, "shadow", 0600, 0));
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK);
    WARD_CHECK(!unlinkat(fd, "group-", 0));
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_RECOVERY);
    return close(fd);
}

static int home_delivery(unsigned step, int gs, int collision)
{
    char path[] = "delivery.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, gs) == ACCT_OK);
    WARD_CHECK(!mkdirat(fd, "home", 0700) && !mkdirat(fd, "etc", 0700) &&
               !mkdirat(fd, "etc/skel", 0700));
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = {
        .fd = fd, .gshadow = gs, .context = &a, .current = sample, .retention = 2, .recipients = 1};
    acct_scope scope = {101, 90,
                        AC_API_HOME | AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_USER_HOME) |
                            AC_API_BIT(AC_GROUP_CREATE)};
    acct_domain *d = NULL;
    acct_id id = {0};
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &id) == ACCT_OK);
    acct_close(&d);
    WARD_CHECK(!run(&cfg, id, step, 0, 1));
    if ((step == 1 || step == 3 || step == 20) && gs)
        WARD_CHECK(!legacy(fd, step == 1));
    struct stat staged, installed;
    const char *target = "home/orchard";
    WARD_CHECK(!fstatat(fd, step == 20 ? target : ".acct.home", &staged, AT_SYMLINK_NOFOLLOW));
    a = actor(ACCT_MAINTAIN);
    acct_result result;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    if (collision) {
        WARD_CHECK(!mkdirat(fd, target, 0700));
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_RECOVERY);
        WARD_CHECK(!fstatat(fd, target, &installed, AT_SYMLINK_NOFOLLOW) &&
                   installed.st_ino != staged.st_ino);
        /* Remove only the empty collision created by the test, then replay. */
        WARD_CHECK(!unlinkat(fd, target, AT_REMOVEDIR));
    }
    for (int i = 0; i < 2; ++i) {
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_OK &&
                   result.epoch == (step == 1 ? 1u : 4u));
        WARD_CHECK(fstatat(fd, ".acct.home", &installed, AT_SYMLINK_NOFOLLOW) && errno == ENOENT);
        int found = fstatat(fd, target, &installed, AT_SYMLINK_NOFOLLOW) == 0;
        WARD_CHECK(found == (step != 1));
        if (found)
            WARD_CHECK(S_ISDIR(installed.st_mode) && (installed.st_mode & 07777) == 0700 &&
                       installed.st_ino == staged.st_ino && installed.st_dev == staged.st_dev);
    }
    a = actor(ACCT_ADMIN);
    WARD_CHECK(acct_lookup(d, &a, &id, &result) == ACCT_OK &&
               result.phase == (step == 1 ? ACCT_RESERVED : ACCT_NEW));
    acct_close(&d);
    return close(fd);
}

int main(void)
{
    for (int gs = 0; gs <= 1; ++gs) {
        for (unsigned step = 1; step <= 20; ++step)
            if (step <= 3 || (step >= 10 && step <= 18) || step == 20)
                WARD_CHECK(!test(step, gs, 0));
        WARD_CHECK(!test(2, gs, 1));
        WARD_CHECK(!test(2, gs, 2));
        const unsigned home_steps[] = {1, 2, 3, 10, 18, 19, 20};
        for (size_t i = 0; i < sizeof(home_steps) / sizeof(home_steps[0]); ++i)
            WARD_CHECK(!home_delivery(home_steps[i], gs, 0));
        WARD_CHECK(!home_delivery(19, gs, 1));
    }
    return 0;
}
