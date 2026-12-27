#include "archive_compensate.h"
#include "archive_release_fixture.h"
#include "archive_lifecycle.h"
#include "archive_codec.h"

static int rejected(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result add;
    WARD_CHECK(!home_create(&f, 11, &add));
    acct_id id = add.edit.id;
    ac_archive_home_access a = home_access(&f, id, AC_HOME_COMPENSATE_OLD);
    ac_archive_compensate_result out;
    WARD_CHECK(acct_archive_home_compensate(f.d, id, &a, &out) == ACCT_CONFLICT);
    ac_home_report report;
    ac_home_notice n;
    WARD_CHECK(!home_step(&f, id, &report) && !home_inspect(&f, id, &n) &&
               n.progress == AC_HOME_COMPLETE);
    return home_close(&f);
}

static int empty_template(home_case *f, int root)
{
    WARD_CHECK(!home_open(f, root, 1));
    int skel = openat(f->dir, "skel", DIR_FLAGS);
    WARD_CHECK(skel >= 0 && !unlinkat(skel, "item", 0) && !fsync(skel) && !close(skel));
    return 0;
}

static ac_tx_rc (*save)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_rc stop(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = save(d, step, next);
    if (!rc && step == AC_TX_BEGIN)
        _exit(72);
    return rc;
}

static int abandoned(home_case *f, int root, uint64_t ticket, uint64_t request, int missing)
{
    WARD_CHECK(!acct_archive_close(&f->d));
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        if (acct_archive_open(&f->cfg, root, NULL, &f->d))
            _exit(1);
        f->profile.domain = f->d;
        f->setup.ticket = ticket;
        save = f->d->save;
        f->d->save = stop;
        ac_archive_home_result result;
        (void)home_create(f, request, &result);
        _exit(2);
    }
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 72);
    if (missing)
        WARD_CHECK(!renameat(f->dir, ac_sidecar(0, AC_SIDECAR_COPY), f->dir, "lost"));
    WARD_CHECK(!acct_archive_open(&f->cfg, root, NULL, &f->d));
    f->profile.domain = f->d;
    f->setup.ticket = ticket;
    const ac_old_record *r = ac_old_ticket(f->d, ticket);
    WARD_CHECK(r && r->phase == AC_OLD_QUEUED && r->original.request == request);
    ac_tx_result tx;
    WARD_CHECK(!acct_lookup(f->d, r->original, &tx) && tx.outcome == AC_TX_OLD && !tx.pending &&
               tx.epoch == r->epoch && !acct_held(f->d));
    return 0;
}

static acct_rc compensate(home_case *f, const ac_old_record *r, ac_archive_compensate_result *out)
{
    ac_archive_home_access a = home_access(f, r->original, AC_HOME_COMPENSATE_OLD);
    return acct_archive_home_compensate(f->d, r->original, &a, out);
}

static int old_proof(acct_domain *d)
{
    unsigned char frame[AC_ARCHIVE_FRAME];
    WARD_CHECK(ac_archive_pack(d, &d->tx, 0, 40, frame));
    ac_old_record *record = &d->old[1], saved = *record;
    for (unsigned i = 0; i < 20; i++) {
        *record = saved;
        switch (i) {
        case 0:
            record->original.number.number = 0;
            break;
        case 1:
            record->original.request = 0;
            break;
        case 2:
            record->original.scope = ACCT_GROUPS;
            break;
        case 3:
            record->owner.account++;
            break;
        case 4:
            record->actor++;
            break;
        case 5:
            record->epoch++;
            break;
        case 6:
            record->ticket = d->old[0].ticket;
            break;
        case 7:
            record->config = 0;
            break;
        case 8:
            record->parent = record->inode;
            break;
        case 9:
            record->inode = 0;
            break;
        case 10:
            record->location = AC_PARENT_COUNT;
            break;
        case 11:
            record->entries = 1;
            break;
        case 12:
            record->clock++;
            break;
        case 13:
            record->phase = AC_OLD_TEMP;
            break;
        case 14:
            record->phase = AC_OLD_QUEUED;
            break;
        case 15:
            record->phase = AC_OLD_MUTATING;
            break;
        case 16:
            record->original.number.number = d->tx.issued + 1;
            break;
        case 17:
            record->original.request = d->tx.last_request + 1;
            break;
        case 18:
            record->original = d->old[0].original;
            break;
        default:
            record->clock = 0;
            break;
        }
        WARD_CHECK(!ac_archive_pack(d, &d->tx, 0, 40, frame));
    }
    *record = saved;
    WARD_CHECK(ac_archive_pack(d, &d->tx, 0, 40, frame));
    return 0;
}

static int capacity(int root)
{
    home_case f;
    WARD_CHECK(!empty_template(&f, root));
    for (size_t i = 0; i < AC_OLD_LIMIT; i++) {
        WARD_CHECK(!abandoned(&f, root, 77 + i, 101 + i, 0));
        const ac_old_record *r = &f.d->old[i];
        WARD_CHECK(f.d->old_count == i + 1 && r->owner.account == f.d->old[0].owner.account &&
                   r->owner.serial == f.d->old[0].owner.serial && ac_seal_next(f.d) == i + 1);
        ac_archive_compensate_result result;
        if (i) {
            WARD_CHECK(compensate(&f, &f.d->old[0], &result) == ACCT_CONFLICT);
            f.setup.ticket = 77;
            WARD_CHECK(!compensate(&f, &f.d->old[0], &result) && result.repeated);
            f.setup.ticket = r->ticket;
        }
        WARD_CHECK(!compensate(&f, r, &result) && result.complete && !result.repeated);
    }
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!old_proof(f.d));
    f.setup.ticket = 200;
    ac_archive_home_result blocked;
    WARD_CHECK(home_create(&f, 201, &blocked) == ACCT_LIMIT && !blocked.edit.id.number.number &&
               f.d->tx.issued == AC_OLD_LIMIT);
    struct stat st;
    WARD_CHECK(fstatat(f.dir, ".home-stage", &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT);
    return home_close(&f);
}

static int recycled(int root)
{
    home_case f;
    WARD_CHECK(!empty_template(&f, root) && !abandoned(&f, root, 77, 101, 0));
    ac_old_record old = f.d->old[0];
    f.who.now = 60;
    acct_id id;
    WARD_CHECK(!acct_issue_op(f.d, 201, ACCT_GROUPS, 500, &id) &&
               f.d->tx.slots[0].result.id.number == id.number.number);
    ac_tx_result terminal;
    WARD_CHECK(acct_lookup(f.d, old.original, &terminal) == ACCT_UNKNOWN);
    WARD_CHECK(!acct_archive_close(&f.d) && !acct_archive_open(&f.cfg, root, NULL, &f.d));
    f.profile.domain = f.d;
    /* A provisional identity may be allocated by an ordinary -M creation.
     * Cleaning the old empty stage never removes or rebinds that account. */
    const ac_span plain[] = {S("useradd"), S("-M"), S("c")};
    ac_archive_home_result add;
    WARD_CHECK(!ac_archive_useradd(&f.profile, &f.setup, plain, 3, 301, 500, &add));
    ac_id_snapshot subject;
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("c"), &subject) &&
               subject.target.owner.serial == old.owner.serial &&
               subject.target.owner.account == old.owner.account);
    ac_archive_compensate_result out;
    WARD_CHECK(!compensate(&f, &old, &out) && out.complete && !out.repeated);
    WARD_CHECK(!acct_archive_close(&f.d) && !acct_archive_open(&f.cfg, root, NULL, &f.d));
    WARD_CHECK(!compensate(&f, &old, &out) && out.repeated && f.d->tx.epoch == 2);
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("c"), &subject) &&
               subject.target.owner.account == old.owner.account);
    return home_close(&f);
}

static unsigned calls, cut;
static acct_rc refresh(void *ctx, acct_execution *who)
{
    *who = ((home_case *)ctx)->who;
    if (++calls == cut)
        who->session++;
    return ACCT_OK;
}

static int evidence(int root)
{
    home_case f;
    WARD_CHECK(!empty_template(&f, root) && !abandoned(&f, root, 77, 101, 1));
    const ac_old_record *r = &f.d->old[0];
    ac_archive_compensate_result result;
    WARD_CHECK(compensate(&f, r, &result) == ACCT_CONFLICT && !result.complete);
    WARD_CHECK(!renameat(f.dir, "lost", f.dir, ac_sidecar(0, AC_SIDECAR_COPY)));
    for (unsigned i = AC_SIDECAR_RESULT; i < AC_SIDECARS; i++) {
        const char *name = ac_sidecar(0, i);
        int fd = openat(f.dir, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        WARD_CHECK(fd >= 0 && !close(fd));
        WARD_CHECK(compensate(&f, r, &result) == ACCT_CONFLICT && !result.complete);
        WARD_CHECK(!unlinkat(f.dir, name, 0));
    }
    WARD_CHECK(!mkdirat(f.dir, "home", 0700));
    WARD_CHECK(compensate(&f, r, &result) == ACCT_CONFLICT && !result.complete);
    WARD_CHECK(!unlinkat(f.dir, "home", AT_REMOVEDIR));
    calls = 0;
    cut = 4;
    f.d->cfg.current = refresh;
    result = (ac_archive_compensate_result){1, 1};
    WARD_CHECK(compensate(&f, r, &result) == ACCT_DENIED && !result.complete && !result.repeated &&
               r->phase == AC_OLD_DONE);
    f.d->cfg.current = home_monitor;
    WARD_CHECK(!compensate(&f, r, &result) && result.complete && result.repeated);
    return home_close(&f);
}

static int nonempty(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !abandoned(&f, root, 77, 101, 0));
    ac_archive_compensate_result result;
    WARD_CHECK(compensate(&f, &f.d->old[0], &result) == ACCT_UNSUPPORTED && !result.complete);
    int stage = openat(f.dir, ".home-stage", DIR_FLAGS);
    struct stat st;
    WARD_CHECK(stage >= 0 && !fstatat(stage, "item", &st, AT_SYMLINK_NOFOLLOW) && st.st_size == 4 &&
               !close(stage));
    return home_close(&f);
}

static int authority(int root)
{
    home_case f;
    WARD_CHECK(!empty_template(&f, root) && !abandoned(&f, root, 77, 101, 0));
    const ac_old_record *r = &f.d->old[0];
    ac_archive_home_access good = home_access(&f, r->original, AC_HOME_COMPENSATE_OLD);
    ac_archive_compensate_result out;
    WARD_CHECK(acct_archive_home_compensate(NULL, r->original, &good, &out) == ACCT_INVALID);
    WARD_CHECK(acct_archive_home_compensate(f.d, r->original, NULL, &out) == ACCT_INVALID);
    WARD_CHECK(acct_archive_home_compensate(f.d, r->original, &good, NULL) == ACCT_INVALID);
    for (unsigned i = 0; i < 13; i++) {
        out = (ac_archive_compensate_result){1, 1};
        ac_archive_home_access a = good;
        acct_id id = r->original;
        switch (i) {
        case 0:
            a.ticket = 0;
            break;
        case 1:
            a.use = AC_HOME_FINISH;
            break;
        case 2:
            a.use = AC_HOME_RETIRE;
            break;
        case 3:
            a.id.request++;
            break;
        case 4:
            a.ticket++;
            break;
        case 5:
            id.number.number = 0;
            break;
        case 6:
            id.number.number++;
            a.id = id;
            break;
        case 7:
            id.scope = ACCT_GROUPS;
            a.id = id;
            break;
        case 8:
            a.grant++;
            break;
        case 9:
            a.service++;
            break;
        case 10:
            a.session++;
            break;
        case 11:
            a.expires = f.who.now;
            break;
        default:
            a.boot++;
            break;
        }
        WARD_CHECK(acct_archive_home_compensate(f.d, id, &a, &out) != ACCT_OK && !out.complete &&
                   !out.repeated && r->phase == AC_OLD_QUEUED);
    }
    f.d->cfg.current = refresh;
    calls = 0;
    cut = 2;
    WARD_CHECK(compensate(&f, r, &out) == ACCT_DENIED && r->phase == AC_OLD_QUEUED);
    calls = 0;
    cut = 3;
    WARD_CHECK(compensate(&f, r, &out) == ACCT_RECOVERY && r->phase == AC_OLD_MUTATING);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(compensate(&f, &f.d->old[0], &out) == ACCT_RECOVERY && !out.complete);
    struct stat st;
    WARD_CHECK(!fstatat(f.dir, ".home-stage", &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
    return home_close(&f);
}

static int replaced(int root)
{
    home_case f;
    WARD_CHECK(!empty_template(&f, root) && !abandoned(&f, root, 77, 101, 0));
    WARD_CHECK(!renameat(f.dir, ".home-stage", f.dir, "saved") &&
               !mkdirat(f.dir, ".home-stage", 0700));
    ac_archive_compensate_result out;
    WARD_CHECK(compensate(&f, &f.d->old[0], &out) == ACCT_CONFLICT && !out.complete);
    WARD_CHECK(!unlinkat(f.dir, ".home-stage", AT_REMOVEDIR) &&
               !renameat(f.dir, "saved", f.dir, ".home-stage"));
    int stage = openat(f.dir, ".home-stage", DIR_FLAGS);
    WARD_CHECK(stage >= 0);
    int item = openat(stage, "item", O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_CREAT | O_EXCL, 0600);
    WARD_CHECK(item >= 0 && !close(item) && !close(stage));
    WARD_CHECK(compensate(&f, &f.d->old[0], &out) == ACCT_CONFLICT && !out.complete);
    return home_close(&f);
}

static int delivered(home_case *f, acct_id id)
{
    ac_home_report report;
    ac_archive_release_result result;
    WARD_CHECK(!home_step(f, id, &report) && !report.pending);
    WARD_CHECK(!home_release(f, id, id.request + 1, &result) && !result.repeated);
    return 0;
}

/* A prior released pair precedes OLD. Neither logical release numbers
 * nor receipt lookup may depend on physical sidecar numbering. */
static int prior(int root)
{
    home_case f;
    WARD_CHECK(!empty_template(&f, root));
    ac_archive_home_result add;
    WARD_CHECK(!home_create(&f, 11, &add) && !delivered(&f, add.edit.id));
    WARD_CHECK(!ac_defaults_parse(f.setup.login, f.setup.login_source, &f.creation.login, NULL));
    ac_id_snapshot s;
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("c"), &s));
    ac_archive_lifecycle_setup setup = {.owner = s.target.owner,
                                        .epoch = f.d->tx.epoch,
                                        .config = s.version.config,
                                        .ticket = 88,
                                        .previous = 77,
                                        .uid = s.target.uid,
                                        .from = S("/home/c")};
    const ac_span args[] = {S("userdel"), S("-r"), S("c")};
    f.setup.ticket = 88;
    ac_archive_lifecycle_result drop;
    WARD_CHECK(!ac_archive_lifecycle(&f.profile, &setup, args, 3, 21, 500, &drop) &&
               !delivered(&f, drop.edit.id));
    WARD_CHECK(!abandoned(&f, root, 99, 31, 0));
    ac_archive_compensate_result out;
    WARD_CHECK(!compensate(&f, &f.d->old[0], &out) && out.complete && !out.repeated);
    WARD_CHECK(home_create(&f, 41, &add) == ACCT_CONFLICT && !add.edit.id.number.number);
    f.setup.ticket = 111;
    WARD_CHECK(!home_create(&f, 41, &add));
    unsigned char frame[AC_ARCHIVE_FRAME];
    f.d->old[0].phase = AC_OLD_QUEUED;
    WARD_CHECK(!ac_archive_pack(f.d, &f.d->tx, add.edit.id.number.number, 50, frame));
    f.d->old[0].phase = AC_OLD_DONE;
    WARD_CHECK(!delivered(&f, add.edit.id));
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    f.setup.ticket = 99;
    WARD_CHECK(!compensate(&f, &f.d->old[0], &out) && out.repeated);
    WARD_CHECK(acct_releases(f.d) == 3 && ac_seal_next(f.d) == 4 && f.d->tx.issued == 7);
    ac_archive_seal latest;
    WARD_CHECK(ac_seal_previous(f.d, &latest) && latest.index == 3 && latest.generation == 2);
    ac_seal_drop(&latest);
    WARD_CHECK(!unlinkat(f.dir, ".home-retired", AT_REMOVEDIR));
    return home_close(&f);
}
int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    WARD_CHECK(!home_suite(rejected));
    WARD_CHECK(!home_suite(capacity));
    WARD_CHECK(!home_suite(recycled));
    WARD_CHECK(!home_suite(evidence));
    WARD_CHECK(!home_suite(nonempty));
    WARD_CHECK(!home_suite(authority));
    WARD_CHECK(!home_suite(replaced));
    WARD_CHECK(!home_suite(prior));
    return 0;
}
