#include "archive_home_fixture.h"
#include "archive_codec.h"
#include "archive_seal.h"
#include <stdio.h>

static int basic(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    const ac_change group = {.kind = AC_GROUP_CREATE, .name = S("staff"), .id = 1000};
    acct_id id;
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    WARD_CHECK(!acct_issue_op(f.d, 1, ACCT_GROUPS, 500, &id));
    WARD_CHECK(!acct_snapshot(f.d, &id, &view) && !acct_prepare(f.d, view, &group, 1, &plan));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(&f, 2, &out));
    ac_tx_result result;
    WARD_CHECK(acct_apply(f.d, &plan, &result) == ACCT_BUSY && !plan);
    WARD_CHECK(!acct_cancel_op(f.d, id, &result) && result.outcome == AC_TX_OLD);
    acct_view_drop(&view);
    id = out.edit.id;
    ac_home_notice notice;
    WARD_CHECK(!home_inspect(&f, id, &notice) && notice.progress == AC_HOME_WAITING);
    WARD_CHECK(home_create(&f, 3, &out) == ACCT_BUSY);
    acct_id other;
    WARD_CHECK(acct_issue_op(f.d, 3, ACCT_GROUPS, 500, &other) == ACCT_BUSY);
    f.who.role = ACCT_DELIVER;
    f.who.recipient = 1;
    acct_event event;
    WARD_CHECK(!acct_notify_next(f.d, &event) && event.operation == id.number.number &&
               (event.changed_tables & ACCT_HOME_BIT) && !acct_notify_ack(f.d, &event));
    f.who.role = ACCT_ADMIN;
    f.who.now = 60;
    WARD_CHECK(acct_lookup(f.d, id, &result) == ACCT_UNKNOWN);
    ac_home_report report;
    WARD_CHECK(!home_step(&f, id, &report) && !report.pending && report.restricted);
    WARD_CHECK(!home_close(&f));
    WARD_CHECK(!acct_archive_open(&f.cfg, root, NULL, &f.d));
    WARD_CHECK(!home_inspect(&f, id, &notice) && notice.restricted &&
               notice.progress == AC_HOME_COMPLETE && notice.exit_code == AC_HOME_NO_EXIT);
    WARD_CHECK(acct_issue_op(f.d, 3, ACCT_ACCOUNTS, 500, &other) == ACCT_BUSY);
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

static int invalid(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result out;
    const ac_span args[] = {S("useradd"), S("-M"), S("c")};
    WARD_CHECK(ac_archive_useradd(NULL, NULL, NULL, 0, 0, 0, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_archive_useradd(NULL, NULL, NULL, 0, 0, 0, &out) == ACCT_INVALID);
    ac_dispatch_result ordinary;
    WARD_CHECK(ac_dispatch_run(&f.profile, args, 3, 1, 500, &ordinary) == ACCT_UNSUPPORTED);
    WARD_CHECK(ac_dispatch_run(&f.profile, (ac_span[]){S("useradd"), S("--help")}, 2, 0, 0,
                               &ordinary) == ACCT_OK &&
               ordinary.kind == AC_CMD_HELP);
    ac_archive_home_setup saved = f.setup;
    f.setup.login = S("CREATE_HOME no\nCREATE_HOME yes\n");
    WARD_CHECK(ac_archive_useradd(&f.profile, &f.setup, args, 3, 1, 500, &out) == ACCT_FORMAT &&
               out.issue.origin == AC_HOME_LOGIN_FILE && ac_home_duplicate_key(&out.issue));
    f.setup = saved;
    ac_span user = f.creation.file;
    f.creation.file = S("HOME=/home\nHOME=/other\n");
    WARD_CHECK(ac_archive_useradd(&f.profile, &f.setup, args, 3, 1, 500, &out) == ACCT_FORMAT &&
               out.issue.origin == AC_HOME_USER_FILE && ac_home_duplicate_key(&out.issue));
    f.creation.file = user;
    f.creation.grant++;
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_DENIED);
    f.creation.grant--;
    f.setup.login = S("HOME_MODE 0500\n");
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_UNSUPPORTED);
    f.setup.login = S("HOME_MODE 0777\n");
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_UNSUPPORTED);
    f.setup = saved;
    f.setup.ticket = 0;
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_DENIED);
    f.setup = saved;
    f.setup.home = S("/home/b");
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_DENIED);
    f.setup = saved;
    f.setup.skel = S("/other");
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_DENIED);
    f.setup = saved;
    f.setup.parent = AC_PARENT_PROJECTS;
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_UNSUPPORTED);
    f.setup = saved;
    f.setup.max_entries = AC_STAGE_ENTRIES + 1;
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_UNSUPPORTED);
    f.setup = saved;
    f.setup.max_bytes = AC_STAGE_BYTES + 1;
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_UNSUPPORTED);
    WARD_CHECK(!f.d->tx.issued);
    f.setup = saved;
    f.setup.max_bytes = 3;
    WARD_CHECK(home_create(&f, 1, &out) == ACCT_LIMIT && out.edit.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int access_checks(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result result;
    WARD_CHECK(!home_create(&f, 1, &result));
    acct_id id = result.edit.id;
    ac_home_report r;
    ac_home_notice n;
    WARD_CHECK(acct_archive_home_inspect(NULL, id, NULL, NULL) == AC_HOME_INVALID);
    WARD_CHECK(acct_archive_home_step(NULL, id, NULL, NULL) == AC_HOME_INVALID);
    WARD_CHECK(acct_archive_home_inspect(f.d, id, NULL, &n) == AC_HOME_INVALID);
    WARD_CHECK(acct_archive_home_step(f.d, id, NULL, &r) == AC_HOME_INVALID);
    WARD_CHECK(home_step(&f, (acct_id){0}, &r) == AC_HOME_INVALID);
    WARD_CHECK(home_inspect(&f, (acct_id){0}, &n) == AC_HOME_INVALID);
    for (size_t i = 0; i < 19; i++) {
        ac_archive_home_access a = home_access(&f, id, AC_HOME_FINISH);
        switch (i) {
        case 0:
            a.grant++;
            break;
        case 1:
            a.service++;
            break;
        case 2:
            a.session++;
            break;
        case 3:
            a.boot++;
            break;
        case 4:
            a.issued = 0;
            break;
        case 5:
            a.issued = f.who.now + 1;
            break;
        case 6:
            a.expires = f.who.now;
            break;
        case 7:
            a.expires++;
            break;
        case 8:
            a.id.key.root++;
            break;
        case 9:
            a.id.key.ns++;
            break;
        case 10:
            a.id.key.id++;
            break;
        case 11:
            a.id.number.domain++;
            break;
        case 12:
            a.id.number.number++;
            break;
        case 13:
            a.id.request++;
            break;
        case 14:
            a.id.scope = ACCT_GROUPS;
            break;
        case 15:
            a.use = AC_HOME_INSPECT;
            break;
        case 16:
            a.ticket = 0;
            break;
        case 17:
            a.ticket++;
            break;
        default:
            a.id.number.number += 50;
            break;
        }
        acct_id op = i == 18 ? a.id : id;
        ac_home_rc rc = acct_archive_home_step(f.d, op, &a, &r);
        WARD_CHECK(rc == (i >= 16 ? AC_HOME_UNKNOWN : AC_HOME_DENIED) && r.action == AC_HOME_NONE &&
                   r.account == AC_TX_EMPTY);
        if (i != 15)
            a.use = AC_HOME_INSPECT;
        else
            a.use = AC_HOME_FINISH;
        WARD_CHECK(acct_archive_home_inspect(f.d, op, &a, &n) == AC_HOME_UNKNOWN &&
                   n.account == AC_TX_EMPTY && n.exit_code == AC_HOME_NO_EXIT);
    }
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_WAITING);
    f.who.role = ACCT_INSPECT;
    WARD_CHECK(home_step(&f, id, &r) == AC_HOME_DENIED);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int occupied(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result result;
    WARD_CHECK(!home_create(&f, 1, &result));
    acct_id id = result.edit.id;
    WARD_CHECK(!mkdirat(f.dir, "home", 0700));
    struct stat st, before;
    WARD_CHECK(!fstatat(f.dir, "home", &before, AT_SYMLINK_NOFOLLOW));
    ac_home_notice n;
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_UNRESOLVED &&
               n.exit_code == AC_HOME_NO_EXIT);
    ac_home_report r;
    WARD_CHECK(home_step(&f, id, &r) == AC_HOME_REVIEW && r.action == AC_HOME_NONE &&
               r.attempt == 1 && r.pending && r.restricted);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_COMPENSATE && n.exit_code == 12 &&
               n.restricted && n.size && strstr(n.diagnostic, "7/1"));
    WARD_CHECK(home_step(&f, id, &r) == AC_HOME_REVIEW && r.attempt == 1);
    WARD_CHECK(!fstatat(f.dir, "home", &st, AT_SYMLINK_NOFOLLOW) && st.st_ino == before.st_ino);
    WARD_CHECK(!unlinkat(f.dir, "home", AT_REMOVEDIR));
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_UNRESOLVED &&
               n.exit_code == AC_HOME_NO_EXIT && !n.size && n.restricted);
    WARD_CHECK(home_step(&f, id, &r) == AC_HOME_UNKNOWN && !r.action);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static ac_tx_rc (*backend)(acct_domain *, ac_tx_step, const ac_tx_state *);
enum rejection { ADVANCE, EXPIRE, REVOKE, TEMPLATE };
static enum rejection change;
static ac_tx_rc interrupt(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    home_case *f = d->cfg.context;
    ac_tx_rc rc = backend(d, step, next);
    if (!rc && step == AC_TX_BUSY_PAGE) {
        f->who.now = change == EXPIRE ? 500 : 17;
        if (change == REVOKE)
            ++f->who.grant;
        if (change == TEMPLATE) {
            int dir = openat(f->dir, "skel", DIR_FLAGS);
            if (dir < 0 || fchmodat(dir, "item", 0400, 0) || close(dir))
                return AC_TX_MAINTENANCE;
        }
    }
    if (!rc && step == AC_TX_PUBLISH) {
        f->who.now = 10;
        return AC_TX_RESTRICT;
    }
    return rc;
}

/* Change authorization, the clock, or the pinned template at the last
 * pre-decision checkpoint, after all participant images were written. */
static int publication(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    backend = f.d->save;
    f.d->save = interrupt;
    ac_archive_home_result out;
    WARD_CHECK(home_create(&f, 1, &out) != ACCT_OK);
    WARD_CHECK(!home_close(&f));
    f.who.now = 10;
    f.who.grant = 1;
    if (change == ADVANCE)
        WARD_CHECK(acct_archive_open(&f.cfg, root, NULL, &f.d) == ACCT_RECOVERY && !f.d);
    f.who.now = 17;
    WARD_CHECK(!acct_archive_open(&f.cfg, root, NULL, &f.d));
    ac_tx_result tx;
    WARD_CHECK(!acct_lookup(f.d, out.edit.id, &tx) &&
               tx.outcome == (change == ADVANCE ? AC_TX_NEW : AC_TX_OLD));
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

static int parent(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    f.setup.home = S("/home/projects/group/c");
    f.setup.parent = AC_PARENT_GROUP;
    const ac_span args[] = {S("useradd"), S("-m"), S("-d"), f.setup.home, S("c")};
    ac_archive_home_result out;
    WARD_CHECK(ac_archive_useradd(&f.profile, &f.setup, args, 5, 1, 500, &out) == ACCT_CONFLICT &&
               out.exit_code == 12 && out.cause == AC_STAGE_PARENT_MISSING &&
               out.parent_level == 1);
    WARD_CHECK(!mkdirat(f.dir, "projects", 0700));
    int projects = openat(f.dir, "projects", DIR_FLAGS);
    WARD_CHECK(projects >= 0 && !mkdirat(projects, "group", 0700));
    WARD_CHECK(!ac_archive_useradd(&f.profile, &f.setup, args, 5, 2, 500, &out));
    WARD_CHECK(!renameat(projects, "group", projects, "prior") &&
               !mkdirat(projects, "group", 0700));
    ac_home_report report;
    WARD_CHECK(home_step(&f, out.edit.id, &report) == AC_HOME_UNKNOWN);
    WARD_CHECK(!unlinkat(projects, "group", AT_REMOVEDIR) &&
               !renameat(projects, "prior", projects, "group"));
    WARD_CHECK(!home_step(&f, out.edit.id, &report));
    int group = openat(projects, "group", DIR_FLAGS);
    WARD_CHECK(group >= 0 && !renameat(group, "home", f.dir, "home") && !close(group));
    WARD_CHECK(!unlinkat(projects, "group", AT_REMOVEDIR) && !close(projects));
    WARD_CHECK(!unlinkat(f.dir, "projects", AT_REMOVEDIR));
    WARD_CHECK(!home_close(&f));
    return 0;
}

/* Independent fault records use byte offsets in the HOST v1 format.
 * Corrupt both replicas to exercise binding, not just byte comparison. */
static int replace(int fd, const unsigned char *bytes, size_t n)
{
    WARD_CHECK(pwrite(fd, bytes, n, 0) == (ssize_t)n && !ftruncate(fd, (off_t)n));
    return 0;
}

static int seal_damage(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(&f, 1, &out));
    acct_id id = out.edit.id;
    int primary = openat(f.dir, ".archive-home-seal", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    int copy = openat(f.dir, ".archive-home-seal.copy", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(primary >= 0 && copy >= 0);
    unsigned char data[2048], bad[2048];
    ssize_t length = pread(primary, data, sizeof(data), 0);
    WARD_CHECK(length > 32 * 8 && (size_t)length < sizeof(data));
    size_t size = (size_t)length;
    ac_archive_seal seal;
    WARD_CHECK(ac_seal_read(f.d, 0, f.d->current, &seal));
    WARD_CHECK(seal.job.entries == 1 && seal.stage.epoch == 1);
    ac_seal_drop(&seal);
    for (size_t i = 0; i < 32; i++) {
        memcpy(bad, data, size);
        uint64_t value = (i == 17 || i == 18 || i == 27 || i == 28) ? 0 : UINT64_MAX;
        WARD_CHECK(!ward_store_le(bad, size, i * 8, 8, value));
        WARD_CHECK(!replace(primary, bad, size) && !replace(copy, bad, size));
        WARD_CHECK(!ac_seal_read(f.d, 0, f.d->current, &seal));
    }
    const size_t offsets[] = {256, 257, 263, 264};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(*offsets); i++) {
        memcpy(bad, data, size);
        bad[offsets[i]] = 'X';
        WARD_CHECK(!replace(primary, bad, size) && !replace(copy, bad, size));
        WARD_CHECK(!ac_seal_read(f.d, 0, f.d->current, &seal));
    }
    WARD_CHECK(!replace(primary, data, 9) && !replace(copy, data, 9));
    WARD_CHECK(!ac_seal_read(f.d, 0, f.d->current, &seal));
    WARD_CHECK(!replace(primary, data, size) && !replace(copy, data, size - 1));
    WARD_CHECK(!ac_seal_read(f.d, 0, f.d->current, &seal));
    memcpy(bad, data, size);
    bad[size - 1] ^= 1;
    WARD_CHECK(!replace(copy, bad, size));
    ac_home_notice n;
    WARD_CHECK(home_inspect(&f, id, &n) == AC_HOME_UNKNOWN && !n.account);
    WARD_CHECK(!replace(primary, bad, size));
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_UNRESOLVED && n.restricted);
    ac_home_report r;
    WARD_CHECK(home_step(&f, id, &r) == AC_HOME_UNKNOWN && !r.action);
    memcpy(bad, data, size);
    WARD_CHECK(!ward_store_le(bad, size, 20 * 8, 8, 0500));
    WARD_CHECK(!replace(primary, bad, size) && !replace(copy, bad, size));
    WARD_CHECK(!ac_seal_read(f.d, 0, f.d->current, &seal));
    memcpy(bad, data, size);
    WARD_CHECK(!ward_store_le(bad, size, 8, 8, size - 64));
    WARD_CHECK(!replace(primary, bad, size - 64) && !replace(copy, bad, size - 64));
    WARD_CHECK(!ac_seal_read(f.d, 0, f.d->current, &seal));
    WARD_CHECK(!replace(primary, data, size) && !replace(copy, data, size));
    WARD_CHECK(!close(primary) && !close(copy));
    int tree = openat(f.dir, ".home-stage", DIR_FLAGS);
    WARD_CHECK(tree >= 0);
    int item = openat(tree, "item", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(item >= 0 && write(item, "xxxx", 4) == 4 && !close(item) && !close(tree));
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_UNRESOLVED && n.restricted);
    WARD_CHECK(home_step(&f, id, &r) == AC_HOME_UNKNOWN && !r.action);
    WARD_CHECK(!unlinkat(f.dir, ".archive-home-seal.copy", 0));
    WARD_CHECK(!home_close(&f));
    WARD_CHECK(acct_archive_open(&f.cfg, root, NULL, &f.d) == ACCT_RECOVERY && !f.d);
    return 0;
}

static int receipt_damage(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(&f, 1, &out));
    acct_id id = out.edit.id;
    ac_home_report r;
    WARD_CHECK(!home_step(&f, id, &r));
    int fd = openat(f.dir, ".archive-home-result", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    unsigned char bytes[176], bad[176];
    WARD_CHECK(fd >= 0 && pread(fd, bytes, sizeof(bytes), 0) == (ssize_t)sizeof(bytes));
    ac_home_notice n;
    for (size_t i = 0; i < 11; i++) {
        memcpy(bad, bytes, sizeof(bytes));
        bad[i * 8] ^= 1;
        bad[88 + i * 8] ^= 1;
        WARD_CHECK(!replace(fd, bad, sizeof(bad)));
        WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_UNRESOLVED && n.restricted &&
                   n.exit_code == AC_HOME_NO_EXIT && !n.size);
        WARD_CHECK(home_step(&f, id, &r) == AC_HOME_UNKNOWN && !r.action);
    }
    WARD_CHECK(!replace(fd, bytes, 10));
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_UNRESOLVED);
    WARD_CHECK(!replace(fd, bytes, sizeof(bytes)) && !close(fd));
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_COMPLETE);
    WARD_CHECK(!unlinkat(f.dir, ".archive-home-result", 0));
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_UNRESOLVED && n.restricted);
    WARD_CHECK(home_step(&f, id, &r) == AC_HOME_UNKNOWN && !r.action);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int journal_damage(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(&f, 1, &out));
    operation saved = f.d->ops[0];
    unsigned char frame[AC_ARCHIVE_FRAME];
    for (size_t i = 0; i < 5; ++i) {
        operation *op = &f.d->ops[0];
        *op = saved;
        switch (i) {
        case 0:
            op->ticket = 0;
            break;
        case 1:
            op->completion = 1;
            break;
        case 2:
            op->event.changed_tables &= ~(1u << AC_PASSWD);
            break;
        case 3:
            op->event.changed_tables &= ~(1u << AC_SHADOW);
            break;
        default:
            op->attempt = 1;
            op->completion = 2;
            break;
        }
        WARD_CHECK(!ac_archive_pack(f.d, &f.d->tx, 1, 32, frame));
    }
    f.d->ops[0] = saved;
    WARD_CHECK(ac_archive_pack(f.d, &f.d->tx, 1, 32, frame));
    WARD_CHECK(!home_close(&f));
    return 0;
}

static unsigned revoke_at, samples;
static acct_rc monitor(void *ctx, acct_execution *out)
{
    *out = ((home_case *)ctx)->who;
    if (++samples == revoke_at)
        out->grant++;
    return ACCT_OK;
}

static int revoked(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(&f, 1, &out));
    acct_id id = out.edit.id;
    f.d->cfg.current = monitor;
    ac_home_report report;
    for (revoke_at = 2; revoke_at <= 6; ++revoke_at) {
        samples = 0;
        WARD_CHECK(home_step(&f, id, &report) == AC_HOME_DENIED && !report.action &&
                   !f.d->ops[0].attempt);
    }
    revoke_at = 7;
    samples = 0;
    WARD_CHECK(home_step(&f, id, &report) == AC_HOME_UNKNOWN && !report.action &&
               f.d->ops[0].attempt == 1);
    f.d->cfg.current = home_monitor;
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(home_step(&f, id, &report) == AC_HOME_UNKNOWN && !report.action &&
               f.d->ops[0].attempt == 1);
    WARD_CHECK(!home_close(&f));
    return 0;
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    WARD_CHECK(!home_suite(basic));
    WARD_CHECK(!home_suite(seal_damage));
    WARD_CHECK(!home_suite(receipt_damage));
    WARD_CHECK(!home_suite(journal_damage));
    WARD_CHECK(!home_suite(revoked));
    WARD_CHECK(!home_suite(invalid));
    WARD_CHECK(!home_suite(access_checks));
    WARD_CHECK(!home_suite(occupied));
    WARD_CHECK(!home_suite(parent));
    for (change = ADVANCE; change <= TEMPLATE; change++)
        WARD_CHECK(!home_suite(publication));
    return 0;
}
