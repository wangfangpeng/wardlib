#include "archive_release_fixture.h"
#include "archive_codec.h"

static int basic(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(&f, 101, &out));
    acct_id id = out.edit.id;
    ac_archive_release_result receipt;
    WARD_CHECK(home_release(&f, id, 303, &receipt) == ACCT_CONFLICT && !receipt.id.number.number);
    ac_home_report r;
    WARD_CHECK(!home_step(&f, id, &r) && !r.pending && r.restricted);
    WARD_CHECK(!home_release(&f, id, 303, &receipt) && !receipt.repeated);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!home_release(&f, id, 303, &receipt) && receipt.repeated);
    ac_home_notice n;
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_RELEASED && !n.restricted &&
               n.related_request == 303 && n.related_scope == ACCT_HOME_RELEASE);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int confirm(home_case *f, acct_id id, uint64_t number)
{
    acct_execution admin = f->who;
    f->who.role = ACCT_DELIVER;
    f->who.recipient = 1;
    acct_event e;
    if (number)
        WARD_CHECK(!acct_notify_next(f->d, &e) && e.operation == number &&
                   (e.changed_tables & ACCT_HOME_BIT) && !acct_notify_ack(f->d, &e));
    WARD_CHECK(acct_notify_next(f->d, &e) == ACCT_UNKNOWN && !e.operation);
    f->who = admin;
    ac_home_notice n;
    WARD_CHECK(!home_inspect(f, id, &n) && n.restricted == acct_held(f->d));
    return 0;
}

static int completed(home_case *f, int root, acct_id *id)
{
    WARD_CHECK(!home_open(f, root, 1));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(f, 101, &out));
    *id = out.edit.id;
    ac_home_report r;
    WARD_CHECK(!home_step(f, *id, &r) && r.restricted && !r.pending && acct_held(f->d));
    WARD_CHECK(!confirm(f, *id, id->number.number));
    return 0;
}

static int wrong_authority(int root)
{
    home_case f;
    acct_id id;
    WARD_CHECK(!completed(&f, root, &id));
    ac_archive_release_result out;
    ac_archive_home_access good = home_access(&f, id, AC_HOME_RELEASE);
    WARD_CHECK(acct_archive_home_release(NULL, id, &good, 201, 500, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_archive_home_release(NULL, id, &good, 201, 500, &out) == ACCT_INVALID);
    WARD_CHECK(acct_archive_home_release(f.d, id, NULL, 201, 500, &out) == ACCT_INVALID);
    WARD_CHECK(home_release(&f, id, 0, &out) == ACCT_INVALID);
    WARD_CHECK(acct_archive_home_release(f.d, id, &good, 201, 0, &out) == ACCT_INVALID);
    WARD_CHECK(home_release(&f, (acct_id){0}, 201, &out) == ACCT_INVALID);
    WARD_CHECK(acct_archive_home_release(f.d, id, &good, 201, 10, &out) == ACCT_DENIED);
    WARD_CHECK(acct_archive_home_release(f.d, id, &good, 201, 1001, &out) == ACCT_DENIED);
    WARD_CHECK(home_release(&f, id, 101, &out) == ACCT_CONFLICT);
    acct_id invalid;
    acct_view *view = NULL;
    WARD_CHECK(acct_issue_op(f.d, 201, ACCT_HOME_RELEASE, 500, &invalid) == ACCT_INVALID);
    invalid = id;
    invalid.scope = ACCT_HOME_RELEASE;
    WARD_CHECK(acct_snapshot(f.d, &invalid, &view) == ACCT_DENIED && !view);
    WARD_CHECK(home_release(&f, invalid, 201, &out) == ACCT_CONFLICT);
    invalid = id;
    invalid.number.number++;
    WARD_CHECK(home_release(&f, invalid, 201, &out) == ACCT_CONFLICT);
    for (size_t i = 0; i < 8; i++) {
        ac_archive_home_access a = good;
        switch (i) {
        case 0:
            a.grant++;
            break;
        case 1:
            a.use = AC_HOME_FINISH;
            break;
        case 2:
            a.use = AC_HOME_INSPECT;
            break;
        case 3:
            a.ticket = 0;
            break;
        case 4:
            a.expires = 50;
            break;
        case 5:
            a.id.request++;
            break;
        case 6:
            a.service++;
            break;
        default:
            a.session++;
            break;
        }
        WARD_CHECK(acct_archive_home_release(f.d, id, &a, 202, 500, &out) == ACCT_DENIED &&
                   !out.id.number.number && !out.repeated && !out.receipt.outcome);
    }
    WARD_CHECK(f.d->tx.issued == 1 && acct_held(f.d) && !confirm(&f, id, 0));
    WARD_CHECK(!home_release(&f, id, 202, &out) && !out.repeated);
    acct_id released = out.id;
    ac_home_report r;
    WARD_CHECK(home_step(&f, id, &r) == AC_HOME_DENIED && !r.action);
    WARD_CHECK(home_release(&f, id, 203, &out) == ACCT_CONFLICT && !out.id.number.number);
    WARD_CHECK(home_release(&f, released, 202, &out) == ACCT_CONFLICT);
    ++f.setup.ticket;
    WARD_CHECK(home_release(&f, id, 202, &out) == ACCT_CONFLICT);
    ac_home_notice n;
    WARD_CHECK(home_inspect(&f, id, &n) == AC_HOME_UNKNOWN && !n.account);
    --f.setup.ticket;
    for (size_t i = 0; i < 3; i++) {
        acct_execution saved = f.who;
        if (!i)
            ++f.who.session;
        else if (i == 1)
            ++f.who.grant;
        else
            ++f.who.service;
        WARD_CHECK(home_release(&f, id, 202, &out) == ACCT_DENIED && !out.id.number.number);
        f.who = saved;
    }
    WARD_CHECK(!home_release(&f, id, 202, &out) && out.repeated && out.receipt.pending);
    WARD_CHECK(!confirm(&f, id, released.number.number));
    WARD_CHECK(!home_release(&f, id, 202, &out) && out.repeated && !out.receipt.pending);
    WARD_CHECK(f.d->tx.issued == 2 && !acct_held(f.d));
    WARD_CHECK(!home_close(&f));
    return 0;
}

/* At expiry only the original is free. A release must not reuse that
 * slot until after its decision, even with all notifications consumed. */
static int slots(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1));
    acct_id pins[AC_TX_SLOTS - 1];
    for (size_t i = 0; i < AC_TX_SLOTS - 1; i++)
        WARD_CHECK(!acct_issue_op(f.d, i + 1, ACCT_GROUPS, 500, &pins[i]));
    const ac_span args[] = {S("useradd"), S("-U"), S("-m"), S("c")};
    ac_archive_home_result out;
    WARD_CHECK(!ac_archive_useradd(&f.profile, &f.setup, args, 4, 101, 500, &out));
    acct_id id = out.edit.id;
    WARD_CHECK(id.scope == ACCT_MIXED && id.number.number == AC_TX_SLOTS);
    ac_home_report r;
    WARD_CHECK(!home_step(&f, id, &r) && !r.pending && !confirm(&f, id, id.number.number));
    f.who.now = 60;
    ac_archive_release_result result;
    WARD_CHECK(home_release(&f, id, 303, &result) == ACCT_LIMIT && !result.id.number.number &&
               acct_held(f.d) && f.d->tx.issued == AC_TX_SLOTS);
    WARD_CHECK(!confirm(&f, id, 0));
    ac_tx_result receipt;
    WARD_CHECK(!acct_cancel_op(f.d, pins[0], &receipt) && receipt.outcome == AC_TX_OLD);
    f.who.now = 90;
    WARD_CHECK(!home_release(&f, id, 303, &result) && !result.repeated);
    acct_id other = result.id;
    WARD_CHECK(other.number.number == AC_TX_SLOTS + 1 && !acct_held(f.d));
    WARD_CHECK(!confirm(&f, id, other.number.number));
    f.who.now = 150;
    for (size_t i = 0; i < 2; i++) {
        acct_id extra;
        WARD_CHECK(!acct_issue_op(f.d, 400 + i, ACCT_GROUPS, 500, &extra));
    }
    WARD_CHECK(acct_lookup(f.d, id, &receipt) == ACCT_UNKNOWN);
    WARD_CHECK(acct_lookup(f.d, other, &receipt) == ACCT_UNKNOWN);
    WARD_CHECK(!unlinkat(f.dir, ".archive-home-seal", 0) &&
               !unlinkat(f.dir, ".archive-home-seal.copy", 0) &&
               !unlinkat(f.dir, ".archive-home-result", 0));
    WARD_CHECK(!home_close(&f));
    WARD_CHECK(!acct_archive_open(&f.cfg, root, NULL, &f.d));
    f.profile.domain = f.d;
    ac_home_notice n;
    WARD_CHECK(!home_inspect(&f, id, &n) && n.related.number == other.number.number &&
               n.related_request == 303 && n.related_scope == ACCT_HOME_RELEASE &&
               n.progress == AC_HOME_RELEASED && !n.restricted);
    WARD_CHECK(!home_inspect(&f, other, &n) && n.related.number == id.number.number &&
               n.related_request == 101 && n.related_scope == ACCT_MIXED && !n.restricted);
    WARD_CHECK(!home_release(&f, id, 303, &result) && result.repeated && !result.receipt.pending &&
               result.id.number.number == other.number.number);
    WARD_CHECK(home_create(&f, 600, &out) == ACCT_LIMIT && !out.edit.id.number.number);
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

enum stop { AFTER_RESERVE, DENY, EXPIRE, FAIL, ROLE, REAL, EFFECTIVE, ROLLBACK, DAMAGE, PROOF };
static acct_rc offline(void *ctx, acct_execution *out)
{
    (void)ctx;
    (void)out;
    return ACCT_IO;
}
static enum stop inject;
static ac_tx_rc (*backend)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = backend(d, step, next);
    if (rc)
        return rc;
    home_case *f = d->cfg.context;
    if (step == AC_TX_RESERVE && inject == AFTER_RESERVE)
        f->who.grant++;
    if (step == AC_TX_BUSY_PAGE) {
        if (inject == DENY)
            f->who.service++;
        if (inject == EXPIRE)
            f->who.now = 500;
        if (inject == FAIL)
            d->cfg.current = offline;
        if (inject == ROLE)
            f->who.role = ACCT_INSPECT;
        if (inject == REAL)
            ++f->who.real_uid;
        if (inject == EFFECTIVE)
            ++f->who.effective_uid;
        if (inject == ROLLBACK)
            --f->who.now;
        if (inject == DAMAGE && fchmodat(f->dir, "home", 0755, 0))
            return AC_TX_MAINTENANCE;
        if (inject == PROOF && unlinkat(f->dir, ".archive-home-result", 0))
            return AC_TX_MAINTENANCE;
    }
    return AC_TX_OK;
}

static int interrupted(int root)
{
    home_case f;
    acct_id id;
    WARD_CHECK(!completed(&f, root, &id));
    backend = f.d->save;
    f.d->save = checkpoint;
    ac_archive_release_result out;
    WARD_CHECK(home_release(&f, id, 303, &out) != ACCT_OK && out.id.number.number == 2 &&
               !out.repeated && out.receipt.outcome != AC_TX_NEW);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    ac_tx_result tx;
    WARD_CHECK(acct_held(f.d) && !acct_lookup(f.d, out.id, &tx) && tx.outcome == AC_TX_OLD);
    WARD_CHECK(!confirm(&f, id, 0));
    acct_audit_record audit;
    WARD_CHECK(acct_audit_lookup(f.d, out.id, &audit) == ACCT_NOT_FOUND);
    if (inject == DAMAGE || inject == PROOF)
        WARD_CHECK(home_release(&f, id, 304, &out) == ACCT_CONFLICT && !out.id.number.number);
    else
        WARD_CHECK(!home_release(&f, id, 304, &out) && out.receipt.outcome == AC_TX_NEW);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int history_damage(int root)
{
    home_case f;
    acct_id id;
    WARD_CHECK(!completed(&f, root, &id));
    ac_archive_release_result result;
    WARD_CHECK(!home_release(&f, id, 303, &result));
    acct_domain *d = f.d;
    unsigned char frame[AC_ARCHIVE_FRAME];
    ac_release_record saved = d->released;
    for (unsigned test = 0; test < 18; test++) {
        ac_release_record *h = &d->released;
        *h = saved;
        switch (test) {
        case 0:
            h->original.number = h->id.number;
            break;
        case 1:
            h->original.request = h->id.request;
            break;
        case 2:
            h->original.scope = ACCT_GROUPS;
            break;
        case 3:
            h->owner.serial = 0;
            break;
        case 4:
            h->owner.account = 0;
            break;
        case 5:
            h->ticket = 0;
            break;
        case 6:
            h->completion = 0;
            break;
        case 7:
            h->epoch = 2;
            break;
        case 8:
            h->epoch = 4;
            break;
        case 9:
            h->actor++;
            break;
        case 10:
            h->service++;
            break;
        case 11:
            h->session++;
            break;
        case 12:
            h->id.request++;
            break;
        case 13:
            h->id.number.number++;
            break;
        case 14:
            h->original.request++;
            break;
        case 15:
            h->original.scope = ACCT_MIXED;
            break;
        case 16:
            h->completion++;
            break;
        default:
            *h = (ac_release_record){0};
            break;
        }
        WARD_CHECK(!ac_archive_pack(d, &d->tx, 2, 32, frame));
    }
    d->released = saved;
    WARD_CHECK(!ac_archive_pack(d, &d->tx, 1, 32, frame));
    WARD_CHECK(ac_archive_pack(d, &d->tx, 2, 32, frame));
    unsigned char tail[AC_RELEASE_BYTES] = {0}, copy[AC_RELEASE_BYTES];
    size_t n = 0;
    WARD_CHECK(ac_archive_release_image(d, 3, tail, NULL, &n) && n == sizeof(tail));
    memcpy(copy, tail, sizeof(tail));
    for (size_t i = 0; i < sizeof(copy); i += 8) {
        copy[i] ^= 1;
        n = sizeof(tail);
        WARD_CHECK(!ac_archive_release_image(d, 3, tail, copy, &n));
        tail[i] ^= 1;
        n = sizeof(tail);
        WARD_CHECK(!ac_archive_release_image(d, 3, tail, copy, &n));
        tail[i] ^= 1;
        copy[i] ^= 1;
    }
    n = sizeof(tail) - 1;
    WARD_CHECK(!ac_archive_release_image(d, 3, tail, copy, &n));
    n = sizeof(tail);
    WARD_CHECK(ac_archive_release_image(d, 3, tail, copy, &n) && !n);
    WARD_CHECK(!acct_archive_close(&f.d));
    const char *const files[] = {".archive-1", ".archive-1.copy"};
    int fd[2];
    for (size_t i = 0; i < 2; i++) {
        fd[i] = openat(f.dir, files[i], O_RDWR | O_NOFOLLOW | O_CLOEXEC);
        WARD_CHECK(fd[i] >= 0 && lseek(fd[i], -1, SEEK_END) > 0);
        unsigned char last = (unsigned char)(tail[sizeof(tail) - 1] ^ 1u);
        WARD_CHECK(write(fd[i], &last, 1) == 1);
    }
    WARD_CHECK(acct_archive_open(&f.cfg, root, NULL, &f.d) == ACCT_RECOVERY && !f.d);
    for (size_t i = 0; i < 2; i++) {
        off_t size = lseek(fd[i], -(off_t)sizeof(tail), SEEK_END);
        WARD_CHECK(size > 0 && !ftruncate(fd[i], size) && !close(fd[i]));
    }
    WARD_CHECK(acct_archive_open(&f.cfg, root, NULL, &f.d) == ACCT_RECOVERY && !f.d);
    WARD_CHECK(!close(f.dir));
    return 0;
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    WARD_CHECK(!home_suite(basic));
    WARD_CHECK(!home_suite(wrong_authority));
    WARD_CHECK(!home_suite(slots));
    WARD_CHECK(!home_suite(history_damage));
    for (inject = AFTER_RESERVE; inject <= PROOF; inject++)
        WARD_CHECK(!home_suite(interrupted));
    return 0;
}
