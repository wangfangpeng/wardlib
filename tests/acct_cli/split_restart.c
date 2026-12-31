/* Exercise real publication cuts, never inject a serialized decision. */
#include "api_disk.h"
#include "ward_test.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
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

static int policy(int dir, char width)
{
    char line[] = "MAX_MEMBERS_PER_GROUP 1\n";
    line[sizeof(line) - 3] = width;
    int fd = openat(dir, "login.defs", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    WARD_CHECK(fd >= 0 && write(fd, line, sizeof(line) - 1) == (ssize_t)(sizeof(line) - 1) &&
               !fsync(fd) && !close(fd));
    return 0;
}

static int same(int dir, const char *name, const char *expected)
{
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    char data[256];
    size_t n = strlen(expected);
    WARD_CHECK(fd >= 0 && read(fd, data, sizeof(data)) == (ssize_t)n &&
               !memcmp(data, expected, n) && !close(fd));
    return 0;
}

#define S(a) {a, sizeof(a) - 1}
static int apply(const acct_config *cfg, acct_id id)
{
    acct_actor *actor = cfg->context;
    acct_domain *d = NULL;
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    acct_query query = {.id = id};
    const ac_change changes[] = {
        {.kind = AC_GROUP_CREATE, .name = S("team"), .id = 3100},
        {.kind = AC_USER_CREATE, .name = S("first"), .id = 3101, .primary = 3100},
        {.kind = AC_USER_CREATE, .name = S("second"), .id = 3102, .primary = 3100},
        {.kind = AC_GROUP_MEMBERS, .name = S("team"), .value = S("first,second")}};
    acct_intent intent = {.id = id, .epoch = 1, .changes = changes, .count = 4};
    acct_result result;
    WARD_CHECK(acct_open(cfg, &d) == ACCT_OK && acct_snapshot(d, actor, &query, &view) == ACCT_OK);
    WARD_CHECK(acct_prepare(d, actor, view, &intent, &plan) == ACCT_OK);
    acct_view_drop(&view);
    (void)acct_apply(d, actor, &plan, &result);
    acct_close(&d);
    return 1;
}

static int run(int gs, unsigned cut, int damage)
{
    char path[] = "split.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_RDONLY);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, gs) == ACCT_OK && !policy(fd, '1'));
    acct_actor admin = {.role = ACCT_ADMIN,
                        .now = 10,
                        .expires = 100,
                        .grant = 42,
                        .session = 11,
                        .service = 2,
                        .allowed = AC_API_COMMANDS};
    acct_actor a = admin;
    acct_config cfg = {
        .fd = fd, .gshadow = gs, .context = &a, .current = sample, .retention = 2, .recipients = 1};
    acct_scope scope = {.request = 22,
                        .until = 80,
                        .mask = AC_API_BIT(AC_GROUP_CREATE) | AC_API_BIT(AC_USER_CREATE) |
                                AC_API_BIT(AC_GROUP_MEMBERS)};
    acct_domain *d = NULL;
    acct_id id = {0};
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_issue_op(d, &a, &scope, &id) == ACCT_OK);
    acct_close(&d);
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        stop_at = cut;
        _exit(apply(&cfg, id));
    }
    int status;
    WARD_CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
               WEXITSTATUS(status) == 64 + (int)cut);
    /* A subsequent configuration edit must not reinterpret the pending table. */
    WARD_CHECK(!policy(fd, gs ? '2' : '0'));
    if (damage) {
        int f = openat(fd, ".acct.n2", O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_APPEND);
        WARD_CHECK(f >= 0 && write(f, "?", 1) == 1 && !close(f));
    }
    a.role = ACCT_MAINTAIN;
    a.allowed = 0;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    acct_result result;
    if (damage) {
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_RECOVERY);
        WARD_CHECK(!same(fd, "group", "root:x:0:\n") && !same(fd, "group-", "root:x:0:\n"));
        acct_close(&d);
        return close(fd);
    }
    int changed = cut != 1;
    const char *table =
        changed ? "root:x:0:\nteam:x:3100:first\nteam:x:3100:second\n" : "root:x:0:\n";
    acct_summary info;
    for (int n = 0; n < 2; ++n) {
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_OK);
        WARD_CHECK(acct_workspace_status(fd, &info) == ACCT_OK);
        WARD_CHECK(info.group_rows == (changed ? 3u : 1u) && info.accounts == (changed ? 3u : 1u));
        WARD_CHECK(!same(fd, "group", table) && !same(fd, "group-", table));
    }
    a = admin;
    WARD_CHECK(acct_lookup(d, &a, &id, &result) == ACCT_OK &&
               result.phase == (changed ? ACCT_NEW : ACCT_RESERVED));
    acct_query q = {0};
    acct_view *v = NULL;
    acct_summary copy;
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK && acct_status(v, &copy) == ACCT_OK &&
               copy.group_rows == info.group_rows && copy.epoch == info.epoch);
    acct_view_drop(&v);
    acct_close(&d);
    return close(fd);
}

int main(void)
{
    const unsigned cuts[] = {1, 3, 2, 11, 12, 13, 16, 17, 18, 19, 20};
    for (int gs = 0; gs <= 1; ++gs) {
        for (size_t i = 0; i < sizeof(cuts) / sizeof(*cuts); ++i)
            WARD_CHECK(!run(gs, cuts[i], 0));
        WARD_CHECK(!run(gs, 2, 1));
    }
    return 0;
}
