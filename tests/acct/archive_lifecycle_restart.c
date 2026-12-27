#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "archive_lifecycle.h"
#include "archive_delivery_fault.h"
#include "archive_release_fixture.h"

/* A real, previously released tree is transferred after a second account
 * decision. Competing workers must use the current task and its own proof. */
static int removing;
static ac_tx_step stop;
enum cut { AFTER_INTENT, BEFORE_PROOF, BEFORE_DONE, AFTER_DONE };
static enum cut resync;
static unsigned saves;
static int transfer_only;

int archive_delivery_rename(int src, const char *old, int dst, const char *target, unsigned flags)
{
#if defined(__APPLE__)
    return renameatx_np(src, old, dst, target, flags);
#elif defined(__linux__)
    return renameat2(src, old, dst, target, flags);
#else
    (void)src;
    (void)old;
    (void)dst;
    (void)target;
    (void)flags;
    errno = ENOTSUP;
    return -1;
#endif
}

ward_err_t archive_delivery_write(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t length,
                                  ward_publish_t options, ward_publish_result_t *result)
{
    if (transfer_only && resync == BEFORE_PROOF) {
        const char expected[] = ".archive-home-1-result";
        _exit(leaf.length == sizeof(expected) - 1 &&
                      !memcmp(leaf.data, expected, sizeof(expected) - 1)
                  ? 79
                  : 80);
    }
    return ward_fs_atomic_write(dir, leaf, data, length, options, result);
}
static ac_tx_rc (*backend)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    if (stop == AC_TX_RESYNC && step == stop && ++saves == 2 && resync == BEFORE_DONE)
        _exit(79);
    ac_tx_rc rc = backend(d, step, next);
    if (!rc && step == stop &&
        (step != AC_TX_RESYNC || (saves == 1 && resync == AFTER_INTENT) ||
         (saves == 2 && resync == AFTER_DONE)))
        _exit(79);
    return rc;
}

static int call(home_case *f, ac_archive_lifecycle_result *out)
{
    const ac_span move[] = {S("usermod"), S("-d"), S("/home/moved"), S("-m"), S("c")};
    const ac_span drop[] = {S("userdel"), S("-r"), S("c")};
    ac_id_snapshot owner;
    WARD_CHECK(!ac_id_read(&f->d->current->ids, S("c"), &owner));
    ac_archive_lifecycle_setup setup = {.owner = owner.target.owner,
                                        .epoch = f->d->tx.epoch,
                                        .config = owner.version.config,
                                        .ticket = 88,
                                        .previous = 77,
                                        .uid = owner.target.uid,
                                        .from = S("/home/c")};
    if (!removing)
        setup.to = S("/home/moved");
    WARD_CHECK(!ac_defaults_parse(f->setup.login, f->setup.login_source, &f->creation.login, NULL));
    WARD_CHECK(!ac_archive_lifecycle(&f->profile, &setup, removing ? drop : move,
                                     removing ? 3u : 5u, 210, 500, out));
    return 0;
}

static int child_action(int root, acct_id id)
{
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        home_case f;
        if (home_open(&f, root, 0))
            _exit(1);
        backend = f.d->save;
        f.d->save = checkpoint;
        if (stop == AC_TX_RESYNC) {
            ac_home_report report;
            transfer_only = 1;
            f.setup.ticket = 88;
            (void)home_step(&f, id, &report);
        } else {
            ac_archive_lifecycle_result out;
            (void)call(&f, &out);
        }
        _exit(2);
    }
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 79);
    return 0;
}

static int held_at(home_case *f, const char *location, const struct stat *before)
{
    int source = openat(f->dir, location, DIR_FLAGS);
    struct stat after;
    WARD_CHECK(source >= 0 && !fstat(source, &after) && after.st_dev == before->st_dev &&
               after.st_ino == before->st_ino && after.st_mode == before->st_mode);
    int item = openat(source, "item", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    char data[5];
    WARD_CHECK(item >= 0 && read(item, data, sizeof(data)) == 4 && !memcmp(data, "data", 4));
    WARD_CHECK(!close(item) && !close(source));
    return 0;
}

static int account(home_case *f, int committed)
{
    ac_record after;
    ac_id_result status = ac_image_find(f->d->current, AC_PASSWD, S("c"), &after, NULL);
    if (removing && committed) {
        WARD_CHECK(status == AC_ID_MISSING &&
                   ac_image_find(f->d->current, AC_SHADOW, S("c"), &after, NULL) == AC_ID_MISSING);
    } else {
        const char *expected = committed ? "/home/moved" : "/home/c";
        WARD_CHECK(!status && after.fields[5].size == strlen(expected) &&
                   !memcmp(after.fields[5].data, expected, strlen(expected)));
    }
    return 0;
}

static ac_tx_step boundary;
static enum cut delivery_stop;
static int recovered(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result created;
    WARD_CHECK(!home_create(&f, 101, &created));
    const acct_id original = created.edit.id;
    ac_home_report report;
    ac_archive_release_result release;
    WARD_CHECK(!home_step(&f, original, &report) && !report.pending);
    WARD_CHECK(!home_release(&f, original, 102, &release) && !release.repeated);
    struct stat source;
    WARD_CHECK(!fstatat(f.dir, "home", &source, AT_SYMLINK_NOFOLLOW));
    const acct_id id = {f.cfg.key, {f.cfg.key.id, 3}, 210, ACCT_ACCOUNTS};
    const char *other = removing ? ".home-retired" : "moved";
    WARD_CHECK(!home_close(&f));
    stop = boundary;
    resync = AFTER_INTENT;
    WARD_CHECK(!child_action(root, id));
    WARD_CHECK(!home_open(&f, root, 0));
    int committed = boundary != AC_TX_BUSY_PAGE;
    ac_tx_result status;
    WARD_CHECK(!acct_lookup(f.d, id, &status) &&
               status.outcome == (committed ? AC_TX_NEW : AC_TX_OLD));
    WARD_CHECK(!account(&f, committed) && !held_at(&f, "home", &source));
    WARD_CHECK(!home_release(&f, original, 102, &release) && release.repeated &&
               release.id.number.number == 2 && acct_held(f.d) == committed);
    WARD_CHECK(!home_close(&f));
    if (!committed) {
        WARD_CHECK(!home_open(&f, root, 0) && !account(&f, 0) && !acct_held(f.d));
        WARD_CHECK(!held_at(&f, "home", &source) && !home_close(&f));
        return 0;
    }
    /* In-flight save only, or later receipt published, before/after DONE. */
    stop = AC_TX_RESYNC;
    resync = delivery_stop;
    WARD_CHECK(!child_action(root, id));
    int installed = delivery_stop != AFTER_INTENT;
    int proven = delivery_stop == BEFORE_DONE || delivery_stop == AFTER_DONE;
    for (int pass = 0; pass < 2; ++pass) {
        WARD_CHECK(!home_open(&f, root, 0) && !account(&f, 1) && acct_held(f.d));
        struct stat ignored;
        WARD_CHECK(fstatat(f.dir, installed ? "home" : other, &ignored, AT_SYMLINK_NOFOLLOW) ==
                       -1 &&
                   errno == ENOENT);
        WARD_CHECK(!held_at(&f, installed ? other : "home", &source));
        ac_home_notice notice;
        WARD_CHECK(!home_inspect(&f, original, &notice) && notice.progress == AC_HOME_RELEASED);
        WARD_CHECK(home_step(&f, original, &report) == AC_HOME_DENIED && !report.action);
        WARD_CHECK(!home_release(&f, original, 102, &release) && release.repeated &&
                   acct_held(f.d));
        f.setup.ticket = 88;
        WARD_CHECK(!home_inspect(&f, id, &notice) && notice.account == AC_TX_NEW &&
                   notice.restricted);
        if (!proven) {
            WARD_CHECK(fstatat(f.dir, ".archive-home-1-result", &ignored, AT_SYMLINK_NOFOLLOW) ==
                           -1 &&
                       errno == ENOENT);
            WARD_CHECK(notice.progress == AC_HOME_UNRESOLVED);
            WARD_CHECK(home_step(&f, id, &report) == AC_HOME_UNKNOWN && !report.action);
            WARD_CHECK(home_release(&f, id, 211, &release) != ACCT_OK && !release.id.number.number);
        } else {
            WARD_CHECK(!home_step(&f, id, &report) && !report.action && !report.pending &&
                       report.restricted);
            WARD_CHECK(!home_inspect(&f, id, &notice) && notice.progress == AC_HOME_COMPLETE);
        }
        WARD_CHECK(!home_close(&f));
    }
    if (proven) {
        WARD_CHECK(!home_open(&f, root, 0));
        f.setup.ticket = 88;
        WARD_CHECK(!home_release(&f, id, 211, &release) && !release.repeated && !acct_held(f.d));
        WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0) && !acct_held(f.d));
        WARD_CHECK(!home_release(&f, original, 102, &release) && release.repeated &&
                   release.receipt.epoch == 3);
        f.setup.ticket = 88;
        WARD_CHECK(!home_release(&f, id, 211, &release) && release.repeated &&
                   release.receipt.epoch == 5);
        WARD_CHECK(!account(&f, 1) && !held_at(&f, other, &source));
    } else if (installed) {
        WARD_CHECK(!home_open(&f, root, 0) && acct_held(f.d));
        f.setup.ticket = 88;
        WARD_CHECK(home_step(&f, id, &report) == AC_HOME_UNKNOWN && !report.action);
        WARD_CHECK(!held_at(&f, other, &source));
    }
    if (installed) {
        int tree = openat(f.dir, other, DIR_FLAGS);
        WARD_CHECK(tree >= 0 && !unlinkat(tree, "item", 0) && !close(tree) &&
                   !unlinkat(f.dir, other, AT_REMOVEDIR));
        WARD_CHECK(!home_close(&f));
    }
    return 0;
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    for (removing = 0; removing <= 1; ++removing) {
        boundary = AC_TX_BUSY_PAGE;
        WARD_CHECK(!home_suite(recovered));
        const ac_tx_step cuts[] = {AC_TX_PUBLISH, AC_TX_REPLACE, AC_TX_EPOCH, AC_TX_RECEIPT};
        for (size_t i = 0; i < sizeof(cuts) / sizeof(*cuts); ++i) {
            boundary = cuts[i];
            for (delivery_stop = AFTER_INTENT; delivery_stop <= AFTER_DONE; ++delivery_stop)
                WARD_CHECK(!home_suite(recovered));
        }
    }
    return 0;
}
