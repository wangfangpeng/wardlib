#include "archive_fixture.h"
#include "archive_fault.h"
#include "archive_ledger_fixture.h"
#include "archive_failcmd_fixture.h"

/* Only the fault build of archive.c calls this shim. The journal itself
 * uses real writes and its ordinary barriers before the process stops. */
static int armed;
static ac_tx_step stop;
static unsigned skip_replacements;

typedef enum {
    NONE,
    NO_MEMORY,
    NO_BUFFER,
    SYNC_FILE,
    SYNC_DIR,
    READ_ERROR,
    READ_TRUNCATED,
    READ_CHANGED,
    READ_DEVICE,
    READ_OWNER,
    READ_LINK,
    READ_MODE,
    STAGE_STAT,
    WRITE_ERROR,
    CLEANUP_ERROR,
    UNCERTAIN,
    BEFORE_DECISION,
    AFTER_DECISION,
    READ_INODE,
    LOG_STAT,
    SLOT_STAT,
    LOG_READ,
    LOG_CHANGED,
    OWNER_LOCK,
    GROUP_LOCK,
    CLOSE_ERROR
} fault;
static fault inject;

static int take(fault f)
{
    if (inject != f)
        return 0;
    inject = NONE;
    return 1;
}

/* The induced errors are confined to archive.c. Never change the real
 * owner or device, and always release a descriptor before reporting EIO. */
int archive_close_file(int fd)
{
    int rc = close(fd);
    if (!rc && take(CLOSE_ERROR)) {
        errno = EIO;
        return -1;
    }
    return rc;
}

int archive_stat(int fd, const char *path, struct stat *out, int flags)
{
    if ((!strcmp(path, AC_ARCHIVE_NAME) && take(LOG_STAT)) ||
        (!strcmp(path, ".archive-0") && take(SLOT_STAT)) ||
        (!strcmp(path, ".archive-0.copy") && take(STAGE_STAT))) {
        errno = EIO;
        return -1;
    }
    return fstatat(fd, path, out, flags);
}

ac_tx_rc archive_load(ac_checkpoint_file file, unsigned char *bytes, size_t size)
{
    if (take(LOG_READ))
        return AC_TX_RESTRICT;
    ac_tx_rc rc = ac_checkpoint_load(file, bytes, size);
    if (!rc && size && take(LOG_CHANGED))
        bytes[0] ^= 1;
    return rc;
}

ward_err_t archive_validate(const ac_storage_guard *guard, ac_storage_key key)
{
    if (take(key == AC_STORAGE_A ? OWNER_LOCK : GROUP_LOCK))
        return WARD_TRUST;
    return ac_storage_revalidate(guard, key);
}

int archive_sync(int fd)
{
    struct stat st;
    if (fstat(fd, &st))
        return -1;
    if (take(S_ISDIR(st.st_mode) ? SYNC_DIR : SYNC_FILE)) {
        errno = EIO;
        return -1;
    }
    return fsync(fd);
}

void *archive_malloc(size_t size)
{
    return take(NO_BUFFER) ? NULL : malloc(size);
}

void *archive_calloc(size_t n, size_t size)
{
    return take(NO_MEMORY) ? NULL : calloc(n, size);
}

ward_err_t archive_read(ward_dir_t dir, ward_leaf_t leaf, size_t limit, ward_blob_t *out)
{
    if (take(READ_ERROR))
        return WARD_IO;
    ward_err_t rc = ward_fs_read_file(dir, leaf, limit, out);
    if (!rc && out->length) {
        if (take(READ_DEVICE))
            out->info.st_dev = out->info.st_dev == 0 ? 1 : 0;
        if (take(READ_OWNER))
            out->info.st_uid = 0;
        if (take(READ_LINK))
            out->info.st_nlink = 2;
        if (take(READ_MODE))
            out->info.st_mode |= 0044;
        if (take(READ_INODE))
            ++out->info.st_ino;
        if (take(READ_TRUNCATED))
            --out->length;
        if (take(READ_CHANGED))
            ((unsigned char *)out->block.data)[0] ^= 1;
    }
    return rc;
}

ward_err_t archive_publish(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t size,
                           ward_publish_t options, ward_publish_result_t *result)
{
    if (take(WRITE_ERROR))
        return WARD_IO;
    ward_err_t rc = ward_fs_atomic_write(dir, leaf, data, size, options, result);
    if (!rc && take(CLEANUP_ERROR))
        result->cleanup_errno = EIO;
    if (!rc && take(UNCERTAIN))
        result->state = WARD_VERIFY;
    return rc;
}
ac_tx_rc archive_checkpoint_stop(ac_checkpoint_file file, const unsigned char *frame, size_t size,
                                 uint64_t sequence, ac_tx_step step)
{
    if (step == AC_TX_PUBLISH && take(BEFORE_DECISION))
        return AC_TX_RESTRICT;
    ac_tx_rc rc = ac_checkpoint_save(file, frame, size, sequence, step);
    if (!rc && step == AC_TX_PUBLISH && take(AFTER_DECISION))
        return AC_TX_RESTRICT;
    if (!rc && armed && stop == step) {
        if (step == AC_TX_REPLACE && skip_replacements) {
            --skip_replacements;
            return rc;
        }
        _exit(73);
    }
    return rc;
}

static int interrupt_at(int root, const acct_config *cfg, const acct_id *id, ac_tx_step step)
{
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        stop = step;
        armed = 1;
        acct_domain *d = NULL;
        if (acct_archive_open(cfg, root, NULL, &d) || !id)
            _exit(1);
        const ac_change change[] = {
            {.kind = AC_GROUP_ID, .name = S("users"), .id = 20},
            {.kind = AC_GROUP_APPEND_MEMBERS, .name = S("users"), .value = S("b")},
            {.kind = AC_GROUP_NAME, .name = S("users"), .value = S("team")}};
        acct_view *v = NULL;
        acct_plan *plan = NULL;
        if (acct_snapshot(d, id, &v) || acct_prepare(d, v, change, 3, &plan))
            _exit(2);
        acct_view_drop(&v);
        ac_tx_result result;
        (void)acct_apply(d, &plan, &result);
        _exit(3); /* The requested transition was not reached. */
    }
    int status;
    WARD_CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 73);
    return 0;
}

static int committed;
static ac_tx_step recovery_step;

static int interrupted_twice(int root)
{
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {.key = {9, 8, 7},
                             .context = &actor,
                             .current = current,
                             .gshadow = 1,
                             .retention = 100,
                             .recipients = 1};
    acct_domain *d = NULL;
    acct_id id;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_GROUPS, 500, &id) && !acct_archive_close(&d));
    /* A real process exit preserves a successful write to the page cache.
     * A visible PUBLISH has to be synchronized on reopen before advancing. */
    WARD_CHECK(!interrupt_at(root, &cfg, &id, committed ? AC_TX_PUBLISH : AC_TX_BUSY_PAGE));
    WARD_CHECK(!interrupt_at(root, &cfg, NULL, recovery_step));
    for (unsigned pass = 0; pass < 2; ++pass) {
        ++actor.now;
        WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
        ac_tx_result receipt;
        WARD_CHECK(!acct_lookup(d, id, &receipt) && receipt.id.number == id.number.number);
        WARD_CHECK(receipt.outcome == (committed ? AC_TX_NEW : AC_TX_OLD) &&
                   receipt.epoch == (committed ? 2u : 1u) &&
                   receipt.pending == (uint64_t)committed);
        WARD_CHECK(!check_users(d, receipt.epoch, committed ? 20 : 10));
        acct_audit_record audit;
        if (committed) {
            WARD_CHECK(!acct_audit_lookup(d, id, &audit) && audit.epoch == 2 &&
                       audit.changes == 3 && audit.operation == id.number.number);
        } else {
            WARD_CHECK(acct_audit_lookup(d, id, &audit) == ACCT_NOT_FOUND && !audit.kind);
        }
        if (!pass)
            WARD_CHECK(!check_group(d, committed));
        WARD_CHECK(!acct_archive_close(&d));
    }
    return 0;
}

/* The fixture knows exactly which requests it will issue. The child returns
 * no data to its parent. Look for one decision covering the second request,
 * including the owner ledger, redacted audit, receipt and pending event. */
static int abandoned;
static int ledger_interrupted(int root)
{
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {.key = {9, 8, 7},
                             .context = &actor,
                             .current = current,
                             .gshadow = 1,
                             .retention = 100,
                             .recipients = 1};
    acct_domain *d = NULL;
    acct_id initial;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    WARD_CHECK(
        !fixture_ledger(d, S("a"), &actor, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &initial));
    WARD_CHECK(initial.number.number == 1 && initial.scope == ACCT_FAILURES);
    WARD_CHECK(!acct_archive_close(&d));
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        if (acct_archive_open(&cfg, root, NULL, &d))
            _exit(1);
        stop = abandoned ? AC_TX_RESERVE : (committed ? AC_TX_PUBLISH : AC_TX_BUSY_PAGE);
        armed = 1;
        acct_id lost;
        (void)fixture_ledger(d, S("a"), &actor, 2, 11, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL,
                             &lost);
        _exit(2);
    }
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 73);
    WARD_CHECK(!interrupt_at(root, &cfg, NULL, recovery_step));

    const acct_id second = {cfg.key, {cfg.key.id, 2}, 2, ACCT_FAILURES};
    for (unsigned pass = 0; pass < 2; ++pass) {
        WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
        ac_tx_result receipt;
        WARD_CHECK(!acct_lookup(d, second, &receipt));
        WARD_CHECK(receipt.outcome == (committed ? AC_TX_NEW : AC_TX_OLD) &&
                   receipt.pending == (uint64_t)committed &&
                   receipt.epoch == (committed ? 3u : 2u));
        WARD_CHECK(!check_users(d, receipt.epoch, 10));
        acct_audit_record audit;
        acct_id out;
        ac_fail_view view;
        WARD_CHECK(!fixture_ledger(d, S("a"), &actor, 0, 20, 0, AC_EXEC_ADMIN_QUERY,
                                   AC_FAIL_NEUTRAL, &view, &out));
        WARD_CHECK(view.count == (unsigned)committed && view.revision == (committed ? 2u : 1u));
        if (committed) {
            WARD_CHECK(!acct_audit_lookup(d, second, &audit) && audit.kind == ACCT_AUDIT_FAILURE &&
                       audit.epoch == 3 && audit.operation == 2 && audit.changes == 1);
            WARD_CHECK(fixture_ledger(d, S("a"), &actor, 2, 11, 1, AC_EXEC_LOCAL_FINAL,
                                      AC_FAIL_WRONG, NULL, &out) == AC_LEDGER_REPEATED);
            WARD_CHECK(out.scope == ACCT_FAILURES && out.number.number == 2 && out.request == 2);
        } else {
            WARD_CHECK(acct_audit_lookup(d, second, &audit) == ACCT_NOT_FOUND && !audit.kind);
        }
        WARD_CHECK(!acct_archive_close(&d));
    }
    /* A rolled-back candidate must not consume its finalization ticket. */
    if (!committed) {
        WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
        acct_id retried;
        WARD_CHECK(!fixture_ledger(d, S("a"), &actor, 3, 11, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG,
                                   NULL, &retried));
        WARD_CHECK(retried.number.number == 3 && !acct_archive_close(&d));
        WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
        ac_fail_view view;
        acct_id out;
        WARD_CHECK(!fixture_ledger(d, S("a"), &actor, 0, 20, 0, AC_EXEC_ADMIN_QUERY,
                                   AC_FAIL_NEUTRAL, &view, &out));
        WARD_CHECK(view.count == 1 && view.revision == 2 && !acct_archive_close(&d));
    }
    return 0;
}

/* The caller actually receives the ambiguous result here. No inference
 * about effect may be made from the I/O status on either side of publish. */
static int ledger_uncertain(int root)
{
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {.key = {9, 8, 7},
                             .context = &actor,
                             .current = current,
                             .gshadow = 1,
                             .retention = 100,
                             .recipients = 1};
    acct_domain *d = NULL;
    acct_id initial, id = {0};
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    WARD_CHECK(
        !fixture_ledger(d, S("a"), &actor, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &initial));
    inject = abandoned ? WRITE_ERROR : (committed ? AFTER_DECISION : BEFORE_DECISION);
    WARD_CHECK(fixture_ledger(d, S("a"), &actor, 2, 11, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL,
                              &id) == AC_LEDGER_RECOVERY);
    WARD_CHECK(inject == NONE && id.scope == ACCT_FAILURES && id.request == 2 &&
               id.number.number == 2);
    acct_view *snapshot = NULL;
    WARD_CHECK(acct_snapshot(d, NULL, &snapshot) == ACCT_RECOVERY && !snapshot);
    WARD_CHECK(!acct_archive_close(&d) && !acct_archive_open(&cfg, root, NULL, &d));
    ac_tx_result receipt;
    WARD_CHECK(!acct_lookup(d, id, &receipt) &&
               receipt.outcome == (committed ? AC_TX_NEW : AC_TX_OLD));
    ac_fail_view counts;
    acct_id out;
    WARD_CHECK(!fixture_ledger(d, S("a"), &actor, 0, 20, 0, AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL,
                               &counts, &out));
    WARD_CHECK(counts.count == (unsigned)committed && !acct_archive_close(&d));
    return 0;
}

/* FL02 runs through the same dispatcher as FL01. After ambiguity the caller
 * keeps the actual issued ID, resolves that decision before acting, then
 * verifies an old clear receipt cannot erase a newer failure. */
static int clear_interrupted(int root)
{
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {.key = {9, 8, 7},
                             .context = &actor,
                             .current = current,
                             .gshadow = 1,
                             .retention = 100,
                             .recipients = 1};
    acct_domain *d = NULL;
    acct_id id;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    WARD_CHECK(
        !fixture_ledger(d, S("a"), &actor, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(!fixture_ledger(d, S("a"), &actor, 2, 11, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG,
                               NULL, &id));
    ac_dispatch_result out = {0};
    WARD_CHECK(!fixture_failcmd(d, S("a"), &actor, 0, 20, 0, 0, &out));
    WARD_CHECK(out.failure.count == 1 && out.failure.revision == 2 && !out.id.request);
    inject = committed ? AFTER_DECISION : BEFORE_DECISION;
    WARD_CHECK(fixture_failcmd(d, S("a"), &actor, 3, 21, 2, 1, &out) == ACCT_RECOVERY);
    id = out.id;
    WARD_CHECK(inject == NONE && id.request == 3 && id.scope == ACCT_FAILURES &&
               id.number.number == 3 && !out.failure.count && !out.failure.revision);
    WARD_CHECK(!acct_archive_close(&d) && !acct_archive_open(&cfg, root, NULL, &d));
    ac_tx_result receipt;
    WARD_CHECK(!acct_lookup(d, id, &receipt) &&
               receipt.outcome == (committed ? AC_TX_NEW : AC_TX_OLD) &&
               receipt.pending == (uint64_t)committed);
    WARD_CHECK(!fixture_failcmd(d, S("a"), &actor, 0, 22, 0, 0, &out));
    WARD_CHECK(out.failure.count == (committed ? 0u : 1u));
    if (!committed) {
        acct_audit_record audit;
        WARD_CHECK(acct_audit_lookup(d, id, &audit) == ACCT_NOT_FOUND && !audit.kind);
        WARD_CHECK(!fixture_failcmd(d, S("a"), &actor, 4, 21, 2, 1, &out));
        id = out.id;
        WARD_CHECK(id.number.number == 4 && id.request == 4);
    }
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(d, id, &audit) && audit.kind == ACCT_AUDIT_FAILURE &&
               audit.epoch == 4 && audit.changes == 1);
    acct_id later;
    WARD_CHECK(!fixture_ledger(d, S("a"), &actor, 5, 23, 3, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG,
                               NULL, &later));
    WARD_CHECK(!acct_archive_close(&d));
    /* A separate process must resolve the original operation and still see
     * the failure which happened after the clear. Start with no live handles. */
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        if (acct_archive_open(&cfg, root, NULL, &d) || acct_lookup(d, id, &receipt) ||
            receipt.outcome != AC_TX_NEW || receipt.epoch != 4 ||
            fixture_failcmd(d, S("a"), &actor, 0, 25, 0, 0, &out) || out.failure.count != 1 ||
            out.failure.revision != 4 || acct_archive_close(&d))
            _exit(1);
        _exit(0);
    }
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
    WARD_CHECK(!fixture_failcmd(d, S("a"), &actor, 6, 21, 2, 1, &out));
    WARD_CHECK(out.id.number.number == id.number.number && out.id.request == id.request &&
               !out.failure.revision);
    WARD_CHECK(!fixture_failcmd(d, S("a"), &actor, 0, 24, 0, 0, &out));
    WARD_CHECK(out.failure.revision == 4 && out.failure.count == 1 && !check_users(d, 5, 10));
    WARD_CHECK(!acct_archive_close(&d));
    return 0;
}

static fault scenario;
static int io_failure(int root)
{
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {.key = {9, 8, 7},
                             .context = &actor,
                             .current = current,
                             .gshadow = 1,
                             .retention = 100,
                             .recipients = 1};
    acct_domain *d = NULL;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    if (scenario == NO_MEMORY) {
        WARD_CHECK(!acct_archive_close(&d));
        WARD_CHECK(acct_archive_open(&cfg, root, NULL, NULL) == ACCT_INVALID);
        WARD_CHECK(acct_archive_open(&cfg, -1, NULL, &d) == ACCT_INVALID && !d);
        WARD_CHECK(acct_archive_open(NULL, root, NULL, &d) == ACCT_INVALID && !d);
        actor.role = ACCT_INSPECT;
        WARD_CHECK(acct_archive_open(&cfg, root, NULL, &d) == ACCT_DENIED && !d);
        actor.role = ACCT_ADMIN;
        const fault errors[] = {NO_MEMORY,      SYNC_FILE,    SYNC_DIR,   READ_ERROR,
                                READ_TRUNCATED, READ_CHANGED, READ_INODE, LOG_STAT,
                                LOG_READ,       OWNER_LOCK,   GROUP_LOCK};
        for (size_t i = 0; i < sizeof(errors) / sizeof(*errors); ++i) {
            inject = errors[i];
            WARD_CHECK(acct_archive_open(&cfg, root, NULL, &d) ==
                       (errors[i] == NO_MEMORY ? ACCT_LIMIT : ACCT_RECOVERY));
            WARD_CHECK(!d && inject == NONE);
        }
        WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d) && !check_users(d, 1, 10));
        inject = CLOSE_ERROR;
        WARD_CHECK(acct_archive_close(&d) == ACCT_IO && !d && inject == NONE);
        return 0;
    }
    acct_id id;
    acct_view *v = NULL;
    acct_plan *plan = NULL;
    const ac_change change = {.kind = AC_GROUP_ID, .name = S("users"), .id = 20};
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_GROUPS, 500, &id) && !acct_snapshot(d, &id, &v));
    WARD_CHECK(!acct_prepare(d, v, &change, 1, &plan));
    acct_view_drop(&v);
    ac_tx_result receipt;
    inject = scenario;
    WARD_CHECK(acct_apply(d, &plan, &receipt) == ACCT_RECOVERY && !plan && inject == NONE);
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_RECOVERY && !v);
    WARD_CHECK(acct_recover(d) == ACCT_RECOVERY);
    WARD_CHECK(!acct_archive_close(&d));
    WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
    WARD_CHECK(!acct_lookup(d, id, &receipt));
    int published = scenario == SYNC_FILE || scenario == SYNC_DIR || scenario == AFTER_DECISION;
    if (published)
        WARD_CHECK(receipt.outcome == AC_TX_NEW && receipt.epoch == 2 && receipt.pending == 1);
    else if (scenario == BEFORE_DECISION)
        WARD_CHECK(receipt.outcome == AC_TX_OLD && receipt.epoch == 1 && !receipt.pending);
    else {
        WARD_CHECK(receipt.outcome == AC_TX_RESERVED);
        WARD_CHECK(!acct_cancel_op(d, id, &receipt) && receipt.outcome == AC_TX_OLD);
    }
    WARD_CHECK(!check_users(d, published ? 2 : 1, published ? 20 : 10));
    WARD_CHECK(!acct_archive_close(&d));
    return 0;
}

static void *wrong_thread(void *context)
{
    acct_domain *d = context;
    acct_view *v = NULL;
    int denied = acct_snapshot(d, NULL, &v) == ACCT_RECOVERY && !v &&
                 acct_archive_close(&d) == ACCT_DENIED && d == context;
    return denied ? NULL : context;
}

static int storage_checks(int root)
{
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {
        .key = {9, 8, 7}, .context = &actor, .current = current, .gshadow = 1, .retention = 100};
    acct_domain *d = NULL;
    WARD_CHECK(!acct_open(&cfg, seed, &d));
    WARD_CHECK(acct_archive_close(&d) == ACCT_INVALID && d);
    acct_close(&d);
    WARD_CHECK(acct_archive_open(&cfg, root, NULL, &d) == ACCT_RECOVERY && !d);
    const fault init[] = {LOG_STAT, SLOT_STAT, NO_BUFFER, WRITE_ERROR};
    for (size_t i = 0; i < sizeof(init) / sizeof(*init); ++i) {
        inject = init[i];
        WARD_CHECK(acct_archive_open(&cfg, root, seed, &d) == ACCT_RECOVERY && !d &&
                   inject == NONE);
    }
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    pthread_t thread;
    void *ret;
    WARD_CHECK(!pthread_create(&thread, NULL, wrong_thread, d));
    WARD_CHECK(!pthread_join(thread, &ret) && !ret && !check_users(d, 1, 10));
    int fd = openat(root, "offline-fixture", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(fd >= 0);
    const fault faults[] = {LOG_CHANGED, LOG_READ, OWNER_LOCK, GROUP_LOCK};
    for (size_t i = 0; i < sizeof(faults) / sizeof(*faults); ++i) {
        acct_view *v = NULL;
        inject = faults[i];
        WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_RECOVERY && !v && inject == NONE);
        WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_RECOVERY && !v);
        WARD_CHECK(!acct_archive_close(&d) && !acct_archive_open(&cfg, root, NULL, &d));
    }
    /* A legal-looking replacement must not inherit the open handle's pins. */
    WARD_CHECK(!renameat(fd, ".archive-1", fd, "displaced"));
    int file = openat(fd, ".archive-1", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    WARD_CHECK(file >= 0 && !close(file));
    acct_view *v = NULL;
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_RECOVERY && !v);
    WARD_CHECK(!acct_archive_close(&d) && !renameat(fd, "displaced", fd, ".archive-1"));
    WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
    WARD_CHECK(!linkat(fd, ".archive-1", fd, "extra", 0));
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_RECOVERY && !v);
    WARD_CHECK(!acct_archive_close(&d));
    WARD_CHECK(acct_archive_open(&cfg, root, NULL, &d) == ACCT_RECOVERY && !d);
    WARD_CHECK(!unlinkat(fd, "extra", 0));
    WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d) && !check_users(d, 1, 10));
    WARD_CHECK(!acct_archive_close(&d));
    WARD_CHECK(!linkat(fd, AC_ARCHIVE_NAME, fd, "extra", 0));
    WARD_CHECK(acct_archive_open(&cfg, root, NULL, &d) == ACCT_RECOVERY && !d);
    WARD_CHECK(!unlinkat(fd, "extra", 0));
    file = openat(fd, AC_ARCHIVE_NAME, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(file >= 0 && !ftruncate(file, 1) && !close(file));
    WARD_CHECK(acct_archive_open(&cfg, root, NULL, &d) == ACCT_RECOVERY && !d);
    WARD_CHECK(!close(fd));
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    WARD_CHECK(!isolated(storage_checks));
    for (scenario = NO_MEMORY; scenario <= AFTER_DECISION; ++scenario)
        WARD_CHECK(!isolated(io_failure));
    static const ac_tx_step common[] = {AC_TX_RECEIPT,     AC_TX_RETIRE,        AC_TX_STABLE_PAGE,
                                        AC_TX_CLEAN_STAGE, AC_TX_CLEAN_PREPARE, AC_TX_CLEAN_DIR};
    static const ac_tx_step forward[] = {AC_TX_SYNC, AC_TX_REPLACE, AC_TX_EPOCH,
                                         AC_TX_CLEAN_MARKER};
    /* A private reservation cannot be resumed by a caller. Stop again
     * after recovery has published its cancellation, then check old state. */
    abandoned = 1;
    recovery_step = AC_TX_RECEIPT;
    WARD_CHECK(!isolated(ledger_interrupted));
    WARD_CHECK(!isolated(ledger_uncertain));
    abandoned = 0;
    for (committed = 0; committed <= 1; ++committed) {
        WARD_CHECK(!isolated(clear_interrupted));
        WARD_CHECK(!isolated(ledger_uncertain));
        for (size_t i = 0; i < sizeof(common) / sizeof(*common); ++i) {
            recovery_step = common[i];
            WARD_CHECK(!isolated(interrupted_twice));
            WARD_CHECK(!isolated(ledger_interrupted));
        }
        if (committed)
            for (size_t i = 0; i < sizeof(forward) / sizeof(*forward); ++i) {
                recovery_step = forward[i];
                WARD_CHECK(!isolated(interrupted_twice));
                WARD_CHECK(!isolated(ledger_interrupted));
            }
    }
    /* At these points the ledger participant has already changed but
     * the published domain epoch still names the preceding snapshot. */
    committed = 1;
    recovery_step = AC_TX_REPLACE;
    for (skip_replacements = 1; skip_replacements <= 3; ++skip_replacements)
        WARD_CHECK(!isolated(ledger_interrupted));
    return 0;
}
