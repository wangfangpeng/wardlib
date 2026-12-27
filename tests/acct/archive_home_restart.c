#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "archive_home_fixture.h"
#include "archive_delivery_fault.h"
#include "domain_state.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* The first child edits the account. A different process then deals with
 * the home, on a fresh handle. Exit at a confirmed journal write, or just
 * before DONE after the independent installation receipt was written. */
enum halt { ACCOUNT, IN_FLIGHT, BEFORE_RECEIPT, BEFORE_DONE, AFTER_DONE };
static enum halt point;
static ac_tx_step phase;
static unsigned saves;
static ac_tx_rc (*backend)(acct_domain *, ac_tx_step, const ac_tx_state *);

enum injected { NORMAL, LATE, DROPPED, FOREIGN, INTERRUPTED, PERMITTED, UNAVAILABLE };
static enum injected fault;
static int failure;
static unsigned installations, publications;

int archive_delivery_rename(int src, const char *old, int dst, const char *target, unsigned flags)
{
    ++installations;
    if (src != dst || strcmp(old, ".home-stage") || strcmp(target, "home") || !flags)
        _exit(76);
    if (fault == FOREIGN && mkdirat(dst, target, 0700))
        _exit(77);
    if (fault == INTERRUPTED || fault == UNAVAILABLE || fault == PERMITTED) {
        errno = failure;
        return -1;
    }
#if defined(__APPLE__)
    return renameatx_np(src, old, dst, target, flags);
#elif defined(__linux__)
    return renameat2(src, old, dst, target, flags);
#else
    errno = ENOTSUP;
    return -1;
#endif
}

/* Only archive_delivery.c uses this redirection. The tree was moved,
 * but the worker never wrote the independent outcome. */
ward_err_t archive_delivery_write(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t length,
                                  ward_publish_t options, ward_publish_result_t *result)
{
    const char name[] = ".archive-home-result";
    if (point == BEFORE_RECEIPT && leaf.length == sizeof(name) - 1 &&
        !memcmp(leaf.data, name, sizeof(name) - 1))
        _exit(71);
    ++publications;
    if (fault == DROPPED)
        return WARD_IO;
    ward_err_t rc = ward_fs_atomic_write(dir, leaf, data, length, options, result);
    return (!rc && fault == LATE) ? WARD_UNCERTAIN : rc;
}

static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    if (point != ACCOUNT && step == AC_TX_RESYNC && ++saves == 2 && point == BEFORE_DONE)
        _exit(71);
    ac_tx_rc rc = backend(d, step, next);
    if (!rc && ((point == ACCOUNT && step == phase) ||
                (point != ACCOUNT && step == AC_TX_RESYNC &&
                 ((point == IN_FLIGHT && saves == 1) || (point == AFTER_DONE && saves == 2)))))
        _exit(71);
    return rc;
}

static int stop_at(int root, enum halt when, acct_id id)
{
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        home_case f;
        if (home_open(&f, root, when == ACCOUNT))
            _exit(1);
        point = when;
        saves = 0;
        backend = f.d->save;
        if (!backend)
            _exit(2);
        f.d->save = checkpoint;
        if (when == ACCOUNT) {
            ac_archive_home_result out;
            (void)home_create(&f, 1, &out);
        } else {
            ac_home_report out;
            (void)home_step(&f, id, &out);
        }
        _exit(3);
    }
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 71);
    return 0;
}

/* Verify the entry and content object independently of the workflow result.
 * The fixture is exclusively held. No path comes from command input. */
typedef struct {
    struct stat tree, item;
} witnesses;

static int location(const home_case *f, int installed, witnesses *w)
{
    const char *name = installed ? "home" : ".home-stage";
    const char *other = installed ? ".home-stage" : "home";
    struct stat st;
    WARD_CHECK(fstatat(f->dir, other, &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
    int fd = openat(f->dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(fd >= 0 && !fstat(fd, &w->tree));
    WARD_CHECK(!fstatat(fd, "item", &w->item, AT_SYMLINK_NOFOLLOW) && S_ISREG(w->item.st_mode));
    WARD_CHECK(!close(fd));
    return 0;
}

static int check_result(home_case *f, acct_id id, ac_tx_outcome expected)
{
    ac_tx_result tx;
    WARD_CHECK(!acct_lookup(f->d, id, &tx) && tx.outcome == expected);
    acct_view *v = NULL;
    WARD_CHECK(!acct_snapshot(f->d, NULL, &v));
    uint32_t uid = 0, gid = 0;
    acct_rc rc = acct_find(v, S("c"), &uid, &gid);
    acct_view_drop(&v);
    acct_audit_record audit;
    if (expected == AC_TX_NEW) {
        WARD_CHECK(!rc && uid == 100 && gid == 10 && tx.epoch == 2);
        WARD_CHECK(!acct_audit_lookup(f->d, id, &audit) && audit.operation == id.number.number &&
                   audit.epoch == tx.epoch);
    } else {
        WARD_CHECK(rc == ACCT_NOT_FOUND && tx.epoch == 1);
        WARD_CHECK(acct_audit_lookup(f->d, id, &audit) == ACCT_NOT_FOUND && !audit.kind);
    }
    return 0;
}

static enum halt delivery;
static int recovered(int root)
{
    WARD_CHECK(!stop_at(root, ACCOUNT, (acct_id){0}));
    home_case f;
    WARD_CHECK(!home_open(&f, root, 0));
    const acct_id id = {f.cfg.key, {f.cfg.key.id, 1}, 1, ACCT_ACCOUNTS};
    ac_home_notice notice;
    witnesses before;
    WARD_CHECK(!location(&f, 0, &before));
    if (phase == AC_TX_BUSY_PAGE) {
        WARD_CHECK(!check_result(&f, id, AC_TX_OLD));
        WARD_CHECK(home_inspect(&f, id, &notice) == AC_HOME_UNKNOWN &&
                   notice.account == AC_TX_EMPTY && notice.exit_code == AC_HOME_NO_EXIT);
        WARD_CHECK(!home_close(&f));
        WARD_CHECK(!home_open(&f, root, 0));
        WARD_CHECK(!check_result(&f, id, AC_TX_OLD) && !location(&f, 0, &before));
        WARD_CHECK(!home_close(&f));
        return 0;
    }
    WARD_CHECK(!check_result(&f, id, AC_TX_NEW));
    WARD_CHECK(!home_inspect(&f, id, &notice) && notice.account == AC_TX_NEW &&
               notice.progress == AC_HOME_WAITING && notice.restricted);
    WARD_CHECK(!home_close(&f));
    WARD_CHECK(!stop_at(root, delivery, id));
    for (unsigned pass = 0; pass < 2; ++pass) {
        WARD_CHECK(!home_open(&f, root, 0));
        WARD_CHECK(!check_result(&f, id, AC_TX_NEW));
        witnesses after;
        WARD_CHECK(!location(&f, delivery != IN_FLIGHT, &after));
        WARD_CHECK(
            before.tree.st_dev == after.tree.st_dev && before.tree.st_ino == after.tree.st_ino &&
            before.item.st_dev == after.item.st_dev && before.item.st_ino == after.item.st_ino);
        WARD_CHECK(!home_inspect(&f, id, &notice) && notice.account == AC_TX_NEW &&
                   notice.restricted && notice.exit_code == AC_HOME_NO_EXIT);
        ac_home_report out;
        if (delivery == IN_FLIGHT || delivery == BEFORE_RECEIPT) {
            struct stat missing;
            WARD_CHECK(fstatat(f.dir, ".archive-home-result", &missing, AT_SYMLINK_NOFOLLOW) ==
                           -1 &&
                       errno == ENOENT);
            WARD_CHECK(notice.progress == AC_HOME_UNRESOLVED);
            WARD_CHECK(home_step(&f, id, &out) == AC_HOME_UNKNOWN && out.action == AC_HOME_NONE);
        } else {
            WARD_CHECK(notice.progress ==
                       (delivery == BEFORE_DONE && !pass ? AC_HOME_WAITING : AC_HOME_COMPLETE));
            WARD_CHECK(!home_step(&f, id, &out) && out.action == AC_HOME_NONE && out.restricted &&
                       !out.pending);
            WARD_CHECK(!home_inspect(&f, id, &notice) && notice.progress == AC_HOME_COMPLETE &&
                       notice.restricted && notice.exit_code == AC_HOME_NO_EXIT);
        }
        WARD_CHECK(!home_close(&f));
    }
    return 0;
}

/* A failed system call can be retried only with a durable NO_EFFECT
 * for this attempt. Lost replies and ambiguous failures need distinct
 * handling, even when the name of the tree is already as expected. */
static int retry_io(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(&f, 1, &out));
    const acct_id id = out.edit.id;
    ac_home_report report;
    ac_home_notice n;
    point = ACCOUNT;
    installations = publications = 0;
    enum injected first = fault;
    int retry = first == PERMITTED || first == UNAVAILABLE;
    int installed = first == LATE || first == DROPPED;
    ac_home_rc rc = home_step(&f, id, &report);
    WARD_CHECK(rc == (retry || first == FOREIGN ? AC_HOME_REVIEW : AC_HOME_UNKNOWN));
    WARD_CHECK(installations == 1 && publications == (first == INTERRUPTED ? 0u : 1u));
    WARD_CHECK(!home_close(&f));
    fault = NORMAL;
    for (unsigned pass = 0; pass < 2; ++pass) {
        WARD_CHECK(!home_open(&f, root, 0));
        WARD_CHECK(!check_result(&f, id, AC_TX_NEW));
        WARD_CHECK(!home_inspect(&f, id, &n) && n.restricted && n.account == AC_TX_NEW);
        if (first == FOREIGN) {
            WARD_CHECK(n.progress == AC_HOME_COMPENSATE && n.exit_code == AC_HOME_EXIT_DIRECTORY);
            WARD_CHECK(home_step(&f, id, &report) == AC_HOME_REVIEW);
        } else {
            witnesses seen;
            WARD_CHECK(!location(&f, installed || (pass && retry), &seen));
            WARD_CHECK(n.exit_code == AC_HOME_NO_EXIT);
            if (retry || first == LATE) {
                WARD_CHECK(n.progress == (pass ? AC_HOME_COMPLETE : AC_HOME_WAITING));
                WARD_CHECK(!home_step(&f, id, &report) && !report.pending && report.restricted);
                WARD_CHECK(report.attempt == (retry ? 2u : 1u));
            } else {
                WARD_CHECK(n.progress == AC_HOME_UNRESOLVED);
                WARD_CHECK(home_step(&f, id, &report) == AC_HOME_UNKNOWN && !report.action);
            }
        }
        WARD_CHECK(installations == (retry ? 2u : 1u));
        WARD_CHECK(publications == (first == INTERRUPTED ? 0u : retry ? 2u : 1u));
        WARD_CHECK(!home_close(&f));
    }
    return 0;
}

static int failed_io(void)
{
    const int clean[] = {EPERM, EACCES, ENOTSUP, ENOSYS};
    for (size_t i = 0; i < sizeof(clean) / sizeof(*clean); ++i) {
        fault = i < 2 ? PERMITTED : UNAVAILABLE;
        failure = clean[i];
        WARD_CHECK(!home_suite(retry_io));
    }
    const enum injected bad[] = {LATE, DROPPED, FOREIGN, INTERRUPTED};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        failure = EIO;
        fault = bad[i];
        WARD_CHECK(!home_suite(retry_io));
    }
    return 0;
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    WARD_CHECK(!failed_io());
    phase = AC_TX_BUSY_PAGE;
    WARD_CHECK(!home_suite(recovered));
    const ac_tx_step committed[] = {AC_TX_PUBLISH, AC_TX_REPLACE, AC_TX_EPOCH, AC_TX_RECEIPT};
    for (size_t i = 0; i < sizeof(committed) / sizeof(*committed); ++i) {
        phase = committed[i];
        for (delivery = IN_FLIGHT; delivery <= AFTER_DONE; ++delivery)
            WARD_CHECK(!home_suite(recovered));
    }
    return 0;
}
