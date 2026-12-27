#include "archive_compensate.h"
#include "archive_compensate_fault.h"
#include "archive_lifecycle.h"
#include "archive_retire.h"
#include "archive_release_fixture.h"

enum cut { CREATE, PRIOR, STARTED, REMOVED, SYNCED, COMMITTED, IO_ERROR };
static ac_tx_step first;
static int before_begin;
static enum cut second;
static unsigned saves;
static ac_tx_rc (*backend)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *state)
{
    if (before_begin && second == CREATE && step == AC_TX_BEGIN)
        _exit(74);
    if (second != CREATE && step == AC_TX_RESYNC) {
        ++saves;
        if ((saves == 1 && second == PRIOR) || (saves == 2 && second == SYNCED))
            _exit(74);
    }
    ac_tx_rc rc = backend(d, step, state);
    if (!rc && ((second == CREATE && step == first) ||
                (step == AC_TX_RESYNC &&
                 ((second == STARTED && saves == 1) || (second == COMMITTED && saves == 2)))))
        _exit(74);
    return rc;
}

int archive_compensate_unlink(int dir, const char *name, int flags)
{
    if (strcmp(name, ".home-stage") || flags != AT_REMOVEDIR)
        _exit(75);
    if (second == IO_ERROR) {
        errno = EIO;
        return -1;
    }
    int rc = unlinkat(dir, name, flags);
    if (!rc && second == REMOVED)
        _exit(74);
    return rc;
}

static acct_rc compensate(home_case *f, acct_id id, ac_archive_compensate_result *out)
{
    ac_archive_home_access a = home_access(f, id, AC_HOME_COMPENSATE_OLD);
    return acct_archive_home_compensate(f->d, id, &a, out);
}

static int halt(int root, acct_id id, enum cut when)
{
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        home_case f;
        if (home_open(&f, root, 0))
            _exit(1);
        second = when;
        backend = f.d->save;
        f.d->save = checkpoint;
        if (when == CREATE) {
            ac_archive_home_result out;
            (void)home_create(&f, id.request, &out);
        } else {
            ac_archive_compensate_result out;
            acct_rc rc = compensate(&f, id, &out);
            if (when == IO_ERROR && rc == ACCT_RECOVERY && !out.complete)
                _exit(74);
        }
        _exit(2);
    }
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 74);
    return 0;
}

static int tree(home_case *f, const char *name, int present, ino_t *inode)
{
    struct stat st;
    if (!present) {
        WARD_CHECK(fstatat(f->dir, name, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT);
        return 0;
    }
    WARD_CHECK(!fstatat(f->dir, name, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
    if (*inode)
        WARD_CHECK(st.st_ino == *inode);
    *inode = st.st_ino;
    return 0;
}

static int check_old(home_case *f, acct_id id)
{
    ac_tx_result tx;
    acct_audit_record audit;
    ac_id_snapshot missing;
    WARD_CHECK(!acct_lookup(f->d, id, &tx) && tx.outcome == AC_TX_OLD && tx.epoch == 1);
    WARD_CHECK(acct_audit_lookup(f->d, id, &audit) == ACCT_NOT_FOUND && !audit.kind);
    WARD_CHECK(ac_id_read(&f->d->current->ids, S("c"), &missing) == AC_ID_MISSING);
    WARD_CHECK(f->d->tx.epoch == 1 && f->d->tx.issued == 1 && !acct_held(f->d));
    return 0;
}

static int reopen(home_case *f, int root, uint64_t ticket)
{
    WARD_CHECK(!home_close(f) && !home_open(f, root, 0));
    f->setup.ticket = ticket;
    return 0;
}

static int complete(home_case *f, int root, acct_id id, uint64_t ticket)
{
    WARD_CHECK(!reopen(f, root, ticket) && acct_held(f->d));
    ac_home_notice n;
    ac_home_report report;
    ac_archive_release_result released;
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_WAITING);
    WARD_CHECK(!home_step(f, id, &report) && !report.pending && report.restricted);
    WARD_CHECK(!home_release(f, id, id.request + 1, &released) && !released.repeated &&
               !acct_held(f->d));
    return reopen(f, root, ticket);
}

/* Physical evidence 0 belongs to the compensated operation. Evidence
 * 1, 2 and 3 follow, but the retire bit for logical release 2 is 4. */
static int chain(home_case *f, int root, acct_id old)
{
    int skel = openat(f->dir, "skel", DIR_FLAGS);
    WARD_CHECK(skel >= 0);
    int item = openat(skel, "item", O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_CREAT | O_EXCL, 0600);
    WARD_CHECK(item >= 0 && write(item, "later", 5) == 5 && !fsync(item) && !close(item) &&
               !fsync(skel) && !close(skel));
    ac_archive_home_result add;
    f->setup.ticket = 88;
    WARD_CHECK(!home_create(f, 200, &add));
    ino_t fresh = 0;
    WARD_CHECK(!tree(f, ".home-stage", 1, &fresh));
    f->setup.ticket = 77;
    ac_archive_compensate_result recall;
    WARD_CHECK(!compensate(f, old, &recall) && recall.complete && recall.repeated &&
               acct_held(f->d));
    WARD_CHECK(!tree(f, ".home-stage", 1, &fresh));
    WARD_CHECK(!complete(f, root, add.edit.id, 88) && !tree(f, "home", 1, &fresh));
    const ac_span mv[] = {S("usermod"), S("-d"), S("/home/moved"), S("-m"), S("c")};
    const ac_span rm[] = {S("userdel"), S("-r"), S("c")};
    for (unsigned i = 0; i < 2; i++) {
        ac_id_snapshot owner;
        WARD_CHECK(!ac_id_read(&f->d->current->ids, S("c"), &owner));
        WARD_CHECK(
            !ac_defaults_parse(f->setup.login, f->setup.login_source, &f->creation.login, NULL));
        ac_archive_lifecycle_setup setup = {.owner = owner.target.owner,
                                            .epoch = f->d->tx.epoch,
                                            .config = owner.version.config,
                                            .ticket = 99 + i,
                                            .previous = f->d->released.ticket,
                                            .uid = owner.target.uid,
                                            .from = i ? S("/home/moved") : S("/home/c")};
        if (!i)
            setup.to = S("/home/moved");
        ac_archive_lifecycle_result out;
        WARD_CHECK(!ac_archive_lifecycle(&f->profile, &setup, i ? rm : mv, i ? 3u : 5u,
                                         300 + 10 * i, 500, &out));
        WARD_CHECK(!complete(f, root, out.edit.id, setup.ticket));
        WARD_CHECK(!tree(f, i ? ".home-retired" : "moved", 1, &fresh));
    }
    ac_release_record record = f->d->released;
    ac_archive_home_access a = home_access(f, record.original, AC_HOME_RETIRE);
    ac_archive_retire_result retired;
    WARD_CHECK(!acct_archive_home_retire(f->d, record.original, record.id, &a, &retired) &&
               retired.complete && retired.removed == 2 && !retired.repeated);
    WARD_CHECK(!reopen(f, root, 77) && acct_releases(f->d) == 3 && f->d->retire_mask == 4);
    struct stat st;
    WARD_CHECK(!fstatat(f->dir, ac_sidecar(3, AC_SIDECAR_RETIRE), &st, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(fstatat(f->dir, ac_sidecar(2, AC_SIDECAR_RETIRE), &st, AT_SYMLINK_NOFOLLOW) < 0 &&
               errno == ENOENT);
    WARD_CHECK(!compensate(f, old, &recall) && recall.complete && recall.repeated);
    WARD_CHECK(!tree(f, ".home-retired", 0, NULL) && f->d->tx.epoch == 7 && f->d->tx.issued == 7);
    return 0;
}

static enum cut when;
static int run(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    int skel = openat(f.dir, "skel", DIR_FLAGS);
    WARD_CHECK(skel >= 0 && !unlinkat(skel, "item", 0) && !fsync(skel) && !close(skel));
    acct_id id = {f.cfg.key, {f.cfg.key.id, 1}, 101, ACCT_ACCOUNTS};
    WARD_CHECK(!home_close(&f) && !halt(root, id, CREATE));
    ino_t inode = 0;
    if (before_begin) {
        for (unsigned pass = 0; pass < 2; pass++) {
            WARD_CHECK(!home_open(&f, root, 0) && !f.d->old_count);
            WARD_CHECK(!tree(&f, ".home-stage", 1, &inode) && !tree(&f, "home", 0, NULL));
            struct stat st;
            for (unsigned i = 0; i < 2; i++)
                WARD_CHECK(!fstatat(f.dir, ac_sidecar(0, i), &st, AT_SYMLINK_NOFOLLOW));
            ac_archive_compensate_result out;
            WARD_CHECK(compensate(&f, id, &out) != ACCT_OK && !out.complete && !out.repeated);
            WARD_CHECK(!tree(&f, ".home-stage", 1, &inode) && !home_close(&f));
        }
        return 0;
    }
    WARD_CHECK(!home_open(&f, root, 0) && !check_old(&f, id));
    WARD_CHECK(!tree(&f, ".home-stage", 1, &inode) && !tree(&f, "home", 0, NULL));
    WARD_CHECK(!home_close(&f) && !halt(root, id, when));
    int certain = when == PRIOR || when == COMMITTED;
    int present = when == PRIOR || when == STARTED || when == IO_ERROR;
    for (unsigned pass = 0; pass < 2; pass++) {
        WARD_CHECK(!home_open(&f, root, 0) && !check_old(&f, id) && !tree(&f, "home", 0, NULL));
        WARD_CHECK(!tree(&f, ".home-stage", present, &inode));
        ac_archive_compensate_result out;
        acct_rc rc = compensate(&f, id, &out);
        if (certain) {
            WARD_CHECK(!rc && out.complete && out.repeated == (pass || when == COMMITTED));
            present = 0;
        } else {
            WARD_CHECK(rc == ACCT_RECOVERY && !out.complete && !out.repeated);
            ac_archive_home_result blocked;
            f.setup.ticket = 88;
            WARD_CHECK(home_create(&f, 200, &blocked) != ACCT_OK && !blocked.edit.id.number.number);
        }
        WARD_CHECK(!check_old(&f, id) && !tree(&f, ".home-stage", present, &inode));
        WARD_CHECK(!home_close(&f));
    }
    if (certain)
        WARD_CHECK(!home_open(&f, root, 0) && !chain(&f, root, id) && !home_close(&f));
    return 0;
}
int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    const ac_tx_step initial[] = {AC_TX_BEGIN, AC_TX_BUSY_PAGE};
    for (size_t i = 0; i < sizeof(initial) / sizeof(initial[0]); ++i) {
        first = initial[i];
        for (when = PRIOR; when <= IO_ERROR; when++)
            WARD_CHECK(!home_suite(run));
    }
    before_begin = 1;
    WARD_CHECK(!home_suite(run));
    return 0;
}
