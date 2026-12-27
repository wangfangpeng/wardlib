#ifndef WARD_ACCT_ARCHIVE_FIXTURE_H
#define WARD_ACCT_ARCHIVE_FIXTURE_H
#include "archive.h"
#include "domain_internal.h"
#include "dispatch.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
#define BIT(k) (UINT32_C(1) << (k))

static const ac_span seed[AC_TABLES] = {S("root:x:0:0:::\na:x:1:10:::\nb:x:2:10:::"),
                                        S("root:!:::::::\na:!:::::::\nb:!:::::::"),
                                        S("root:x:0:\nusers:x:10:a"), S("users:!:a:a\nroot:!::")};

static acct_rc current(void *ctx, acct_execution *who)
{
    *who = *(const acct_execution *)ctx;
    return ACCT_OK;
}

static int check_users(acct_domain *d, uint64_t epoch, uint32_t gid)
{
    acct_view *v = NULL;
    acct_summary status;
    uint32_t uid, primary;
    WARD_CHECK(!acct_snapshot(d, NULL, &v) && !acct_status(v, &status));
    WARD_CHECK(status.epoch == epoch && status.accounts == 3 && status.group_rows == 2);
    WARD_CHECK(!acct_find(v, S("a"), &uid, &primary) && uid == 1 && primary == gid);
    WARD_CHECK(!acct_find(v, S("b"), &uid, &primary) && uid == 2 && primary == gid);
    acct_view_drop(&v);
    return 0;
}

/* Inspect both tables and the unchanged administrator, then cancel our
 * separate reservation. The original receipt must remain independently usable. */
static inline int check_group(acct_domain *d, int committed)
{
    acct_id id;
    acct_view *view = NULL;
    ac_scratch index;
    const ac_span name = committed ? S("team") : S("users");
    WARD_CHECK(!acct_issue_op(d, 3, ACCT_GROUPS, 500, &id));
    WARD_CHECK(!acct_snapshot(d, &id, &view) && !acct_write_index(view, 1, &index));
    for (int k = AC_GROUP; k <= AC_GSHADOW; ++k) {
        WARD_CHECK(index.used[k] == 2);
        const ac_ref *row = &index.rows[k][k == AC_GROUP ? 1 : 0];
        WARD_CHECK(row->name.size == name.size && !memcmp(row->name.data, name.data, name.size));
        WARD_CHECK(row->member_bits == (committed ? 6u : 2u));
        WARD_CHECK(k == AC_GROUP ? row->id == (committed ? 20u : 10u) : row->admin_bits == 2);
    }
    acct_view_drop(&view);
    ac_tx_result result;
    WARD_CHECK(!acct_cancel_op(d, id, &result) && result.outcome == AC_TX_OLD);
    return 0;
}

static int isolated(int (*run)(int root))
{
    char name[] = "acct-archive-dispatch-XXXXXX";
    WARD_CHECK(mkdtemp(name));
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int root = open(name, flags);
    WARD_CHECK(root >= 0 && !mkdirat(root, "offline-fixture", 0700));
    WARD_CHECK(!run(root));
    int child = openat(root, "offline-fixture", flags);
    WARD_CHECK(child >= 0);
    const char *const fixed[] = {".domain",          ".mode",      ".alpha",          ".beta",
                                 ".archive-journal", ".archive-0", ".archive-0.copy", ".archive-1",
                                 ".archive-1.copy"};
    for (size_t i = 0; i < sizeof(fixed) / sizeof(*fixed); ++i)
        WARD_CHECK(!unlinkat(child, fixed[i], 0) || errno == ENOENT);
    WARD_CHECK(!close(child) && !unlinkat(root, "offline-fixture", AT_REMOVEDIR));
    WARD_CHECK(!close(root) && !rmdir(name));
    return 0;
}

#endif
