/* Only the independently linked disk test object calls these substitutes.
 * Every success path uses the actual file operations in a fresh workspace. */
#include "api_disk.h"
#include "ward_test.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if !defined(ACCT_DISK_TEST) || !defined(ACCT_DISK_IO_TEST)
#error "private disk object required"
#endif

typedef enum { WRITE_DATA, SYNC_FILE, SYNC_DIR, REPLACE, REPLACED } point;
typedef enum { APPLY, ISSUE, ACK } operation;
enum { SHORT_WRITE = -1, NO_PROGRESS = -2, PARTIAL_FULL = -3 };
typedef struct {
    point site;
    unsigned ordinal;
    int error;
    acct_rc expected;
    int visible;
} failure;

static failure fault;
static unsigned seen, fired;
static int partial;
void ac_disk_interrupt(unsigned step);
ssize_t ac_io_write(int fd, const void *data, size_t n);
int ac_io_fsync(int fd);
int ac_io_rename(int from, const char *src, int to, const char *dst);

void ac_disk_interrupt(unsigned step)
{
    (void)step;
}

static void arm(failure target)
{
    fault = target;
    seen = fired = 0;
    partial = 0;
}

static int hit(point site)
{
    if (!fault.ordinal || site != fault.site || ++seen != fault.ordinal)
        return 0;
    ++fired;
    return 1;
}

ssize_t ac_io_write(int fd, const void *data, size_t n)
{
    if (partial) {
        partial = 0;
        errno = ENOSPC;
        return -1;
    }
    if (!hit(WRITE_DATA))
        return write(fd, data, n);
    if (fault.error == NO_PROGRESS)
        return 0;
    if (fault.error == SHORT_WRITE || fault.error == PARTIAL_FULL) {
        partial = fault.error == PARTIAL_FULL;
        return write(fd, data, n / 2);
    }
    errno = fault.error;
    return -1;
}

int ac_io_fsync(int fd)
{
    struct stat st;
    if (fstat(fd, &st))
        return -1;
    if (!hit(S_ISDIR(st.st_mode) ? SYNC_DIR : SYNC_FILE))
        return fsync(fd);
    errno = fault.error;
    return -1;
}

int ac_io_rename(int from, const char *src, int to, const char *dst)
{
    if (hit(REPLACE)) {
        errno = fault.error;
        return -1;
    }
    int rc = renameat(from, src, to, dst);
    if (!rc && hit(REPLACED)) {
        errno = fault.error;
        return -1;
    }
    return rc;
}

static int disarm(acct_rc rc)
{
    WARD_CHECK(fired == 1 && !partial && rc == fault.expected);
    arm((failure){0});
    return 0;
}

static acct_rc current(void *context, acct_actor *out)
{
    *out = *(const acct_actor *)context;
    return ACCT_OK;
}

static acct_actor actor(acct_role role)
{
    return (acct_actor){.role = role,
                        .grant = 4,
                        .session = 1,
                        .service = 2,
                        .now = 10,
                        .expires = 100,
                        .allowed = role == ACCT_ADMIN ? AC_API_COMMANDS : 0,
                        .recipient = role == ACCT_DELIVER ? 1u : 0u};
}

static int contents(int dir, const char *name, const char *expected)
{
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    char bytes[128];
    WARD_CHECK(fd >= 0);
    ssize_t n = read(fd, bytes, sizeof(bytes));
    WARD_CHECK(!close(fd) && n >= 0 && (size_t)n == strlen(expected) &&
               !memcmp(bytes, expected, (size_t)n));
    return 0;
}

static int projection(int dir, int gs, int changed)
{
    const char *group = changed ? "root:x:0:\npear:x:3210:\n" : "root:x:0:\n";
    const char *secure = changed ? "root:!::\npear:!::\n" : "root:!::\n";
    WARD_CHECK(!contents(dir, "group", group) && !contents(dir, "group-", group));
    if (gs)
        WARD_CHECK(!contents(dir, "gshadow", secure) && !contents(dir, "gshadow-", secure));
    WARD_CHECK(!contents(dir, "passwd", "root:x:0:0::/:/bin/sh\n") &&
               !contents(dir, "passwd-", "root:x:0:0::/:/bin/sh\n") &&
               !contents(dir, "shadow", "root:!:::::::\n") &&
               !contents(dir, "shadow-", "root:!:::::::\n"));
    return 0;
}

static int apply(acct_domain *d, const acct_actor *a, acct_id id, const failure *inject)
{
    acct_view *v = NULL;
    acct_plan *plan = NULL;
    acct_result r;
    ac_change edit = {.kind = AC_GROUP_CREATE, .name = {"pear", 4}, .id = 3210};
    acct_intent intent = {.id = id, .epoch = 1, .changes = &edit, .count = 1};
    WARD_CHECK(acct_snapshot(d, a, &(acct_query){.id = id}, &v) == ACCT_OK);
    WARD_CHECK(acct_prepare(d, a, v, &intent, &plan) == ACCT_OK);
    acct_view_drop(&v);
    if (inject)
        arm(*inject);
    acct_rc rc = acct_apply(d, a, &plan, &r);
    WARD_CHECK(!plan && (inject ? !disarm(rc) : rc == ACCT_OK));
    if (rc)
        WARD_CHECK(r.phase == ACCT_PHASE_NONE && !r.epoch &&
                   !memcmp(&r.id, &(acct_id){0}, sizeof(id)));
    else
        WARD_CHECK(r.phase == ACCT_NEW && r.epoch == 2 && !memcmp(&r.id, &id, sizeof(id)));
    return 0;
}

static int run(int gs, operation action, failure target)
{
    char path[] = "disk.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, gs) == ACCT_OK);
    acct_actor a = actor(ACCT_ADMIN);
    acct_config cfg = {.fd = fd,
                       .gshadow = gs,
                       .context = &a,
                       .current = current,
                       .retention = 10,
                       .recipients = 1};
    acct_scope scope = {.request = 28, .until = 90, .mask = AC_API_BIT(AC_GROUP_CREATE)};
    acct_domain *d = NULL;
    acct_id id = {0}, again = {0};
    acct_event first = {0};
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    if (action == ISSUE) {
        struct stat before, after;
        WARD_CHECK(!fstatat(fd, ".acct.state", &before, AT_SYMLINK_NOFOLLOW));
        arm(target);
        WARD_CHECK(!disarm(acct_issue_op(d, &a, &scope, &id)));
        WARD_CHECK(!fstatat(fd, ".acct.state", &after, AT_SYMLINK_NOFOLLOW));
        WARD_CHECK((before.st_ino != after.st_ino) == target.visible);
        if (target.expected != ACCT_OK)
            WARD_CHECK(!memcmp(&id, &(acct_id){0}, sizeof(id)));
    } else {
        WARD_CHECK(acct_issue_op(d, &a, &scope, &id) == ACCT_OK);
        WARD_CHECK(!apply(d, &a, id, action == APPLY ? &target : NULL));
        if (action == ACK) {
            a = actor(ACCT_DELIVER);
            WARD_CHECK(acct_notify_next(d, &a, &first) == ACCT_OK);
            arm(target);
            WARD_CHECK(!disarm(acct_notify_ack(d, &a, &first.id)));
        }
    }
    acct_close(&d);

    int changed = action == ACK || (action == APPLY && target.visible);
    uint64_t epoch = changed ? 2u : 1u;
    acct_result result;
    /* No new request is issued to determine the result. A failed reservation
     * can be repeated with its exact original scope under the same actor. */
    for (int pass = 0; pass < 2; ++pass) {
        a = actor(ACCT_MAINTAIN);
        WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
        WARD_CHECK(acct_recover(d, &a, &result) == ACCT_OK && result.epoch == epoch);
        WARD_CHECK(!projection(fd, gs, changed));
        acct_summary summary;
        WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK && summary.epoch == epoch &&
                   summary.group_rows == epoch && summary.accounts == 1);
        a = actor(ACCT_ADMIN);
        WARD_CHECK(acct_issue_op(d, &a, &scope, &again) == ACCT_OK);
        if (action == ISSUE && target.expected != ACCT_OK && !pass)
            id = again;
        WARD_CHECK(!memcmp(&id, &again, sizeof(id)) && ad_unpack(id.bytes + 8) == 1);
        WARD_CHECK(acct_lookup(d, &a, &id, &result) == ACCT_OK && result.epoch == epoch &&
                   result.phase == (changed ? ACCT_NEW : ACCT_RESERVED));
        a = actor(ACCT_DELIVER);
        acct_event event;
        int outstanding = changed && (action != ACK || !target.visible);
        WARD_CHECK(acct_notify_next(d, &a, &event) == (outstanding ? ACCT_OK : ACCT_NOT_FOUND));
        if (outstanding)
            WARD_CHECK(!memcmp(&id, &event.id.id, sizeof(id)) && event.id.epoch == epoch &&
                       event.id.recipient == 1);
        if (!pass)
            acct_close(&d);
        else {
            if (outstanding)
                WARD_CHECK(acct_notify_ack(d, &a, &event.id) == ACCT_OK);
            if (action == ACK)
                WARD_CHECK(acct_notify_ack(d, &a, &first.id) == ACCT_OK);
            WARD_CHECK(acct_notify_next(d, &a, &event) == ACCT_NOT_FOUND);
            a = actor(ACCT_ADMIN);
            WARD_CHECK(acct_cancel_op(d, &a, &id, &result) == ACCT_OK &&
                       result.phase == (changed ? ACCT_NEW : ACCT_OLD));
            acct_close(&d);
        }
    }
    WARD_CHECK(!close(fd));
    return 0;
}

static int scenarios(int gs)
{
    /* Seven or nine stages including metadata, then one prepare record.
     * Directory syncs cover prepare, decision, each stage, and log removal. */
    unsigned stages = gs ? 9u : 7u;
    const failure publish[] = {{WRITE_DATA, 1, SHORT_WRITE, ACCT_OK, 1},
                               {WRITE_DATA, stages, EINTR, ACCT_OK, 1},
                               {WRITE_DATA, 1, NO_PROGRESS, ACCT_IO, 0},
                               {WRITE_DATA, 2, PARTIAL_FULL, ACCT_IO, 0},
                               {WRITE_DATA, stages, ENOSPC, ACCT_IO, 0},
                               {WRITE_DATA, stages + 1, EIO, ACCT_IO, 0},
                               {SYNC_FILE, 1, EINTR, ACCT_OK, 1},
                               {SYNC_FILE, stages, EIO, ACCT_IO, 0},
                               {SYNC_FILE, stages + 1, ENOSPC, ACCT_IO, 0},
                               {SYNC_DIR, 1, EIO, ACCT_IO, 0},
                               {REPLACE, 1, EROFS, ACCT_IO, 0},
                               {REPLACE, 1, EIO, ACCT_UNKNOWN, 0},
                               {REPLACED, 1, EIO, ACCT_UNKNOWN, 1},
                               {SYNC_DIR, 2, EINTR, ACCT_OK, 1},
                               {SYNC_DIR, 2, EIO, ACCT_UNKNOWN, 1},
                               {REPLACE, 2, EROFS, ACCT_UNKNOWN, 1},
                               {REPLACED, 4, EIO, ACCT_UNKNOWN, 1},
                               {SYNC_DIR, 5, EIO, ACCT_UNKNOWN, 1},
                               {REPLACE, stages + 1, EIO, ACCT_UNKNOWN, 1},
                               {SYNC_DIR, stages + 2, EIO, ACCT_UNKNOWN, 1},
                               {SYNC_DIR, stages + 3, EIO, ACCT_UNKNOWN, 1}};
    const failure metadata[] = {
        {WRITE_DATA, 1, SHORT_WRITE, ACCT_OK, 1}, {WRITE_DATA, 1, PARTIAL_FULL, ACCT_IO, 0},
        {SYNC_FILE, 1, EIO, ACCT_IO, 0},          {REPLACE, 1, EROFS, ACCT_IO, 0},
        {REPLACE, 1, EIO, ACCT_UNKNOWN, 0},       {REPLACED, 1, EIO, ACCT_UNKNOWN, 1},
        {SYNC_DIR, 1, EIO, ACCT_UNKNOWN, 1},      {SYNC_DIR, 1, EINTR, ACCT_OK, 1}};
    size_t np = sizeof(publish) / sizeof(*publish), nm = sizeof(metadata) / sizeof(*metadata);
    for (size_t i = 0; i < np; ++i)
        WARD_CHECK(!run(gs, APPLY, publish[i]));
    for (size_t i = 0; i < nm; ++i) {
        WARD_CHECK(!run(gs, ISSUE, metadata[i]));
        WARD_CHECK(!run(gs, ACK, metadata[i]));
    }
    printf("PASS disk I/O gshadow=%d publish=%zu issue=%zu ack=%zu\n", gs, np, nm, nm);
    return 0;
}

int main(void)
{
    WARD_CHECK(!scenarios(0));
    WARD_CHECK(!scenarios(1));
    return 0;
}
