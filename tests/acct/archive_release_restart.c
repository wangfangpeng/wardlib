#include "archive_release_fixture.h"
#include "archive_ledger_fixture.h"

/* Distinct processes create and install, authorize a later release,
 * consume notifications and finally verify an unrelated new edit. */
enum { CREATE_REQUEST = 101, RELEASE_REQUEST = 7001, NEXT_REQUEST = 7002, EDIT_REQUEST = 7100 };
static ac_tx_step phase;
static unsigned skip;
static int ready[2], resume[2];
static ac_tx_rc (*backend)(acct_domain *, ac_tx_step, const ac_tx_state *);

static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = backend(d, step, next);
    if (!rc && step == phase) {
        if (!skip) {
            char mark;
            if (write(ready[1], "R", 1) != 1 || read(resume[0], &mark, 1) != 1 || mark != 'X')
                _exit(4);
            _exit(73);
        }
        --skip;
    }
    return rc;
}

static int stop_at(int root, const acct_config *cfg, acct_id original)
{
    WARD_CHECK(!pipe(ready) && !pipe(resume));
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        home_case f;
        if (close(ready[0]) || close(resume[1]) || home_open(&f, root, 0))
            _exit(1);
        backend = f.d->save;
        if (!backend)
            _exit(2);
        f.d->save = checkpoint;
        ac_archive_release_result out;
        (void)home_release(&f, original, RELEASE_REQUEST, &out);
        _exit(3);
    }
    char mark;
    WARD_CHECK(!close(ready[1]) && !close(resume[0]));
    WARD_CHECK(read(ready[0], &mark, 1) == 1 && mark == 'R');
    acct_domain *second = NULL;
    acct_rc rc = acct_archive_open(cfg, root, NULL, &second);
    WARD_CHECK(write(resume[1], "X", 1) == 1 && !close(ready[0]) && !close(resume[1]));
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 73);
    WARD_CHECK(rc == ACCT_BUSY && !second);
    return 0;
}

static int events(home_case *f, uint64_t first, uint64_t last)
{
    acct_execution admin = f->who;
    f->who.role = ACCT_DELIVER;
    f->who.recipient = 1;
    acct_event event;
    for (uint64_t i = first; i <= last; ++i) {
        WARD_CHECK(!acct_notify_next(f->d, &event) && event.operation == i &&
                   (event.changed_tables & ACCT_HOME_BIT));
        if (i == 1) {
            unsigned tables = (1u << AC_PASSWD) | (1u << AC_SHADOW);
            WARD_CHECK((event.changed_tables & tables) == tables && event.changes >= 1);
        } else
            WARD_CHECK(event.changed_tables == ACCT_HOME_BIT && event.changes == 1);
        WARD_CHECK(event.epoch == (i == 1 ? 2u : 3u));
        WARD_CHECK(!acct_notify_ack(f->d, &event));
    }
    WARD_CHECK(acct_notify_next(f->d, &event) == ACCT_UNKNOWN && !event.operation);
    f->who = admin;
    return 0;
}

static ac_image before;
static int unchanged(const ac_image *after)
{
    for (int i = 0; i < AC_TABLES; ++i) {
        ac_span a = ac_image_table(&before, (ac_kind)i);
        ac_span b = ac_image_table(after, (ac_kind)i);
        WARD_CHECK(a.size == b.size && a.size > 0 && !memcmp(a.data, b.data, a.size));
    }
    ac_id_snapshot a, b;
    WARD_CHECK(!ac_id_read(&before.ids, S("c"), &a) && !ac_id_read(&after->ids, S("c"), &b));
    WARD_CHECK(a.version.epoch == b.version.epoch && a.version.config == b.version.config &&
               a.version.issued == b.version.issued && a.target.uid == b.target.uid &&
               a.target.owner.account == b.target.owner.account &&
               a.target.owner.serial == b.target.owner.serial &&
               a.target.credential == b.target.credential && a.target.runtime == b.target.runtime &&
               a.target.disabled == b.target.disabled && a.target.marked == b.target.marked);
    return 0;
}

static int check_home(home_case *f, acct_id original, int released, const struct stat *source)
{
    WARD_CHECK(acct_held(f->d) == !released && !unchanged(f->d->current));
    ac_home_notice n;
    WARD_CHECK(!home_inspect(f, original, &n) && n.restricted == !released &&
               n.progress == (released ? AC_HOME_RELEASED : AC_HOME_COMPLETE) &&
               n.exit_code == AC_HOME_NO_EXIT && n.account == AC_TX_NEW);
    WARD_CHECK(n.operation.number == 1 && n.operation.domain == original.key.id);
    if (released) {
        WARD_CHECK(n.related.domain == original.key.id && n.related.number == f->d->tx.issued);
        WARD_CHECK(n.related_request == (n.related.number == 2 ? RELEASE_REQUEST : NEXT_REQUEST) &&
                   n.related_scope == ACCT_HOME_RELEASE);
        acct_id other = {original.key, n.related, n.related_request, n.related_scope};
        WARD_CHECK(!home_inspect(f, other, &n) && !n.restricted && n.progress == AC_HOME_RELEASED &&
                   n.operation.number == other.number.number && n.related.number == 1 &&
                   n.related.domain == original.key.id && n.related_request == CREATE_REQUEST &&
                   n.related_scope == original.scope);
    } else {
        WARD_CHECK(!n.related.domain && !n.related.number && !n.related_request &&
                   !n.related_scope);
    }
    ac_tx_result receipt;
    WARD_CHECK(!acct_lookup(f->d, original, &receipt) && receipt.epoch == 2 &&
               receipt.outcome == AC_TX_NEW);
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(f->d, original, &audit) && audit.kind == ACCT_AUDIT_EDIT &&
               audit.epoch == 2 && audit.operation == 1);
    struct stat after;
    WARD_CHECK(!fstatat(f->dir, "home", &after, AT_SYMLINK_NOFOLLOW) &&
               after.st_dev == source->st_dev && after.st_ino == source->st_ino &&
               after.st_mode == source->st_mode);
    return 0;
}

static int another_edit(home_case *f)
{
    const ac_change group = {.kind = AC_GROUP_CREATE, .name = S("staff"), .id = 1000};
    acct_id id;
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    ac_tx_result tx;
    WARD_CHECK(!acct_issue_op(f->d, EDIT_REQUEST, ACCT_GROUPS, 500, &id));
    WARD_CHECK(!acct_snapshot(f->d, &id, &view) && !acct_prepare(f->d, view, &group, 1, &plan));
    acct_view_drop(&view);
    WARD_CHECK(!acct_apply(f->d, &plan, &tx) && tx.epoch == 4 && tx.outcome == AC_TX_NEW);
    return 0;
}

static int interrupted(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result creation;
    WARD_CHECK(!home_create(&f, CREATE_REQUEST, &creation));
    const acct_id original = creation.edit.id;
    ac_home_report installed;
    WARD_CHECK(!home_step(&f, original, &installed) && installed.restricted && !installed.pending);
    before = *f.d->current;
    struct stat source;
    WARD_CHECK(!fstatat(f.dir, "home", &source, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(!home_close(&f) && !stop_at(root, &f.cfg, original));
    const int committed = phase >= AC_TX_PUBLISH;
    const acct_id interrupted_id = {
        original.key, {original.number.domain, 2}, RELEASE_REQUEST, ACCT_HOME_RELEASE};
    const uint64_t number = committed ? 2 : 3;
    const uint64_t request = committed ? RELEASE_REQUEST : NEXT_REQUEST;
    ac_tx_result tx;
    acct_audit_record audit;
    WARD_CHECK(!home_open(&f, root, 0));
    WARD_CHECK(!check_home(&f, original, committed, &source));
    WARD_CHECK(f.d->tx.epoch == (committed ? 3u : 2u));
    WARD_CHECK(!acct_lookup(f.d, interrupted_id, &tx) &&
               tx.outcome == (committed ? AC_TX_NEW : AC_TX_OLD));
    if (!committed) {
        WARD_CHECK(acct_audit_lookup(f.d, interrupted_id, &audit) == ACCT_NOT_FOUND && !audit.kind);
        acct_id unrelated;
        WARD_CHECK(acct_issue_op(f.d, NEXT_REQUEST, ACCT_GROUPS, 500, &unrelated) == ACCT_BUSY);
        WARD_CHECK(!events(&f, 1, 1));
        WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
        WARD_CHECK(!check_home(&f, original, 0, &source));
    }
    ac_archive_release_result out;
    WARD_CHECK(!home_release(&f, original, request, &out) && out.repeated == committed &&
               out.id.number.number == number && out.id.request == request &&
               out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 3 &&
               f.d->tx.issued == number);
    WARD_CHECK(!acct_audit_lookup(f.d, out.id, &audit) && audit.epoch == 3 &&
               audit.operation == number && audit.kind == ACCT_AUDIT_HOME_RELEASE);
    WARD_CHECK(!check_home(&f, original, 1, &source));
    WARD_CHECK(!events(&f, committed ? 1u : number, number));
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!check_home(&f, original, 1, &source));
    WARD_CHECK(!home_release(&f, original, request, &out) && out.repeated &&
               f.d->tx.issued == number);
    WARD_CHECK(!events(&f, 1, 0));
    WARD_CHECK(!another_edit(&f) && !home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!acct_held(f.d) && f.d->tx.epoch == 4);
    WARD_CHECK(!acct_lookup(f.d, out.id, &tx) && tx.outcome == AC_TX_NEW && !tx.pending);
    WARD_CHECK(!acct_lookup(f.d, original, &tx) && tx.outcome == AC_TX_NEW && !tx.pending);
    WARD_CHECK(!home_close(&f));
    return 0;
}

/* Neither release nor its replay can reset a different account's
 * failure state. Once released, the new subject can be initialized
 * independently. The domain epoch and identity version can diverge. */
static int with_ledger(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    acct_id id;
    WARD_CHECK(
        !fixture_ledger(f.d, S("b"), &f.who, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(!fixture_ledger(f.d, S("b"), &f.who, 2, 12, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG,
                               NULL, &id));
    ac_archive_home_result edit;
    WARD_CHECK(!home_create(&f, 3, &edit));
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    ac_home_report report;
    WARD_CHECK(!home_step(&f, edit.edit.id, &report) && report.restricted && !report.pending);
    WARD_CHECK(fixture_ledger(f.d, S("c"), &f.who, 4, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL,
                              &id) != AC_LEDGER_OK &&
               !id.number.number && f.d->tx.issued == 3);
    before = *f.d->current;
    ac_archive_release_result release;
    WARD_CHECK(!home_release(&f, edit.edit.id, 4, &release) && !release.repeated);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!unchanged(f.d->current) && f.d->tx.epoch == 5);
    WARD_CHECK(!home_release(&f, edit.edit.id, 4, &release) && release.repeated &&
               f.d->tx.issued == 4);
    WARD_CHECK(
        !fixture_ledger(f.d, S("c"), &f.who, 5, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    ac_fail_view view;
    WARD_CHECK(!fixture_ledger(f.d, S("b"), &f.who, 0, 16, 0, AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL,
                               &view, &id));
    WARD_CHECK(view.count == 1 && view.revision == 2);
    WARD_CHECK(!fixture_ledger(f.d, S("c"), &f.who, 0, 17, 0, AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL,
                               &view, &id));
    WARD_CHECK(!view.count && view.revision == 1);
    ac_tx_result receipt;
    WARD_CHECK(!acct_lookup(f.d, release.id, &receipt) && receipt.outcome == AC_TX_NEW &&
               receipt.epoch == 5);
    WARD_CHECK(!home_close(&f));
    return 0;
}

/* Request and operation numbers record reservation order. They do not
 * order decisions. A newly prepared plan can use an older reservation. */
static int interleaved(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    acct_id early;
    WARD_CHECK(!acct_issue_op(f.d, 12, ACCT_GROUPS, 500, &early) && early.number.number == 1);
    ac_archive_home_result create;
    WARD_CHECK(!home_create(&f, CREATE_REQUEST, &create) && create.edit.id.number.number == 2);
    ac_home_report report;
    WARD_CHECK(!home_step(&f, create.edit.id, &report) && !report.pending && report.restricted);
    ac_archive_release_result release;
    WARD_CHECK(!home_release(&f, create.edit.id, RELEASE_REQUEST, &release) &&
               release.id.number.number == 3);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    const ac_change group = {.kind = AC_GROUP_CREATE, .name = S("staff"), .id = 1000};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    WARD_CHECK(!acct_snapshot(f.d, &early, &v) && !acct_prepare(f.d, v, &group, 1, &p));
    acct_view_drop(&v);
    ac_tx_result receipt;
    WARD_CHECK(!acct_apply(f.d, &p, &receipt) && receipt.outcome == AC_TX_NEW &&
               receipt.epoch == 4);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!acct_lookup(f.d, early, &receipt) && receipt.outcome == AC_TX_NEW &&
               receipt.epoch == 4);
    WARD_CHECK(!home_release(&f, create.edit.id, RELEASE_REQUEST, &release) && release.repeated &&
               release.receipt.epoch == 3 && release.id.number.number == 3 && f.d->tx.issued == 3);
    WARD_CHECK(!home_close(&f));
    return 0;
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    WARD_CHECK(!home_suite(with_ledger));
    WARD_CHECK(!home_suite(interleaved));
    const ac_tx_step steps[] = {AC_TX_RESERVE, AC_TX_BEGIN, AC_TX_BUSY_PAGE, AC_TX_PUBLISH,
                                AC_TX_REPLACE, AC_TX_EPOCH, AC_TX_RECEIPT};
    for (size_t i = 0; i < sizeof(steps) / sizeof(*steps); ++i) {
        phase = steps[i];
        unsigned count = phase == AC_TX_REPLACE ? 3u : 1u;
        for (skip = 0; skip < count; ++skip)
            WARD_CHECK(!home_suite(interrupted));
    }
    return 0;
}
