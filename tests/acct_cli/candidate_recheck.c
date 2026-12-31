#include "api_disk.h"
#include "api_state.h"
#include "ward_test.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    acct_actor who;
    int dir, root;
    size_t count, trigger;
    int action;
    acct_domain *d;
    acct_view *v;
    acct_rc nested;
} observer;

enum { NORMAL, REVOKE, REPLACE, RECONFIGURE, REENTER, EXPIRE };

static int copy_table(int root, int dir, const char *name, const char *dest, mode_t mode)
{
    int flags = O_CLOEXEC | O_NOFOLLOW;
    int in = openat(root, name, flags | O_RDONLY);
    WARD_CHECK(in >= 0);
    char buffer[512];
    ssize_t n = read(in, buffer, sizeof(buffer));
    WARD_CHECK(n > 0 && n < (ssize_t)sizeof(buffer) && !close(in));
    int out = openat(dir, dest, flags | O_WRONLY | O_CREAT | O_EXCL, mode);
    WARD_CHECK(out >= 0 && !fchmod(out, mode) && write(out, buffer, (size_t)n) == n &&
               !fsync(out) && !close(out));
    return 0;
}

static acct_rc sample(void *context, acct_actor *who)
{
    observer *o = context;
    *who = o->who;
    if (++o->count != o->trigger)
        return ACCT_OK;
    if (o->action == REVOKE)
        ++who->grant;
    else if (o->action == EXPIRE)
        who->now = who->expires;
    else if (o->action == REPLACE) {
        /* Byte-identical, but no longer the pinned candidate. */
        if (copy_table(o->dir, o->dir, "group", "next", 0644) ||
            renameat(o->dir, "next", o->dir, "group"))
            return ACCT_IO;
    } else if (o->action == RECONFIGURE) {
        int fd = openat(o->root, "login.defs", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW,
                        0600);
        if (fd < 0 || close(fd))
            return ACCT_IO;
    } else if (o->action == REENTER) {
        acct_inventory other;
        o->nested = ac_api_preflight_candidate(o->d, who, o->v, &other);
    }
    return ACCT_OK;
}

static int run(int gs)
{
    char path[] = "recheck.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open(path, flags);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, gs) == ACCT_OK && !mkdirat(fd, "candidate", 0700));
    observer o = {.root = fd,
                  .dir = openat(fd, "candidate", flags),
                  .who = {.role = ACCT_MIGRATE,
                          .service = 2,
                          .session = 3,
                          .grant = 4,
                          .now = 7,
                          .expires = 100}};
    WARD_CHECK(o.dir >= 0);
    const char *tables[] = {"passwd", "shadow", "group", "gshadow"};
    for (int i = 0; i < (gs ? 4 : 3); i++)
        WARD_CHECK(!copy_table(fd, o.dir, tables[i], tables[i], i % 2 ? 0600 : 0644));
    acct_config cfg = {.fd = fd,
                       .gshadow = gs,
                       .context = &o,
                       .current = sample,
                       .retention = 30,
                       .recipients = 1,
                       .supported_schemes = 1u << AC_SCHEME_SHA512};
    WARD_CHECK(acct_open(&cfg, &o.d) == ACCT_OK &&
               acct_snapshot(o.d, &o.who, &(acct_query){0}, &o.v) == ACCT_OK);
    acct_inventory result = {0}, zero = {0};
    o.count = 0;
    WARD_CHECK(ac_api_preflight_candidate(o.d, &o.who, o.v, &result) == ACCT_OK &&
               result.epoch == 1 && result.history_rows == 1 && !result.blocked);
    size_t checks = o.count;
    WARD_CHECK(checks >= 3);
    for (int action = REVOKE; action <= EXPIRE; ++action) {
        o.count = 0;
        o.trigger = checks;
        o.action = action;
        result = (acct_inventory){.blocked = 7, .epoch = 8, .history_entries = 2};
        acct_rc rc = ac_api_preflight_candidate(o.d, &o.who, o.v, &result);
        if (action == REENTER)
            WARD_CHECK(rc == ACCT_OK && result.epoch == 1 && o.nested == ACCT_BUSY);
        else
            WARD_CHECK(
                rc == (action == REPLACE || action == RECONFIGURE ? ACCT_CONFLICT : ACCT_DENIED) &&
                o.count == o.trigger && !memcmp(&result, &zero, sizeof(zero)));
    }
    acct_view_drop(&o.v);
    acct_close(&o.d);
    acct_summary snapshot;
    WARD_CHECK(acct_workspace_status(fd, &snapshot) == ACCT_OK && snapshot.epoch == 1 &&
               snapshot.accounts == 1 && snapshot.group_rows == 1);
    WARD_CHECK(!close(o.dir) && !close(fd));
    return 0;
}

int main(void)
{
    WARD_CHECK(!run(0) && !run(1));
    return 0;
}
