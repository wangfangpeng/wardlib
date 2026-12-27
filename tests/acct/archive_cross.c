#include "archive_cross.h"
#include "archive_codec.h"
#include "archive_lifecycle.h"
#include "archive_retire.h"
#include "archive_lifecycle_fixture.h"
#include "archive_peer_fixture.h"

static int prepare(home_case *f, peer_case *p, int root, ac_archive_lifecycle_setup *setup)
{
    WARD_CHECK(!open_outer(f, root, 1) && !payload(f->dir, "home", 1));
    WARD_CHECK(!peer_create(p, root, f->setup.ticket));
    ac_id_snapshot selected;
    struct stat st;
    WARD_CHECK(!ac_id_read(&f->d->current->ids, S("outer"), &selected) &&
               !fstatat(f->dir, "home", &st, AT_SYMLINK_NOFOLLOW));
    *setup = (ac_archive_lifecycle_setup){.owner = selected.target.owner,
                                          .config = selected.version.config,
                                          .uid = selected.target.uid,
                                          .epoch = f->d->tx.epoch,
                                          .ticket = f->setup.ticket,
                                          .from = S("/home/outer"),
                                          .to = span("/work/view/next-home"),
                                          .source_inode = st.st_ino,
                                          .cross_volume = 1};
    return 0;
}

static acct_rc submit(home_case *f, const ac_archive_lifecycle_setup *setup, uint64_t until)
{
    const ac_span argv[] = {S("usermod"), S("-m"), S("-d"), setup->to, S("outer")};
    ac_archive_lifecycle_result out;
    return ac_archive_lifecycle(&f->profile, setup, argv, 5, 101, until, &out);
}

static int before(home_case *f, peer_case *p, const ac_archive_lifecycle_setup *s)
{
    for (unsigned i = 0; i < 11; i++) {
        ac_archive_lifecycle_setup bad = *s;
        switch (i) {
        case 0:
            bad.cross_volume = 2;
            break;
        case 1:
            bad.cross_volume = 0;
            break;
        case 2:
            bad.parent_absent = 1;
            break;
        case 3:
            bad.never_bound = 1;
            break;
        case 4:
            bad.to = S("/work/view");
            break;
        case 5:
            bad.to = S("/work/view/a/b");
            break;
        case 6:
            bad.to = S("/work/fake/b");
            break;
        case 7:
            bad.to = S("/home/d");
            break;
        case 8:
            bad.ticket++;
            break;
        case 9:
            bad.source_inode++;
            break;
        default:
            bad.owner.serial++;
            break;
        }
        WARD_CHECK(submit(f, &bad, 500) != ACCT_OK && !f->d->tx.issued);
    }
    WARD_CHECK(submit(f, s, p->binding.expires + 1) == ACCT_DENIED && !f->d->tx.issued);
    const char *conflict[] = {"moved", ".home-stage", ".home-retired", ".archive-home-target"};
    for (unsigned i = 0; i < 4; i++) {
        int parent = i < 2 ? p->dir : f->dir;
        WARD_CHECK(!mkdirat(parent, conflict[i], 0700));
        ac_archive_lifecycle_result out;
        const ac_span args[] = {S("usermod"), S("-m"), S("-d"), s->to, S("outer")};
        acct_rc status = ac_archive_lifecycle(&f->profile, s, args, 5, 101, 500, &out);
        WARD_CHECK(status != ACCT_OK && !f->d->tx.issued);
        if (i == 0 || i == 2)
            WARD_CHECK(status == ACCT_CONFLICT && out.exit_code == AC_HOME_EXIT_DIRECTORY);
        else
            WARD_CHECK(out.exit_code == AC_HOME_NO_EXIT);
        WARD_CHECK(!unlinkat(parent, conflict[i], AT_REMOVEDIR));
    }
    return 0;
}

static int no_action(home_case *f, acct_id id)
{
    ac_home_notice n;
    ac_home_report report;
    ac_archive_release_result release;
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_UNRESOLVED && n.restricted &&
               n.account == AC_TX_NEW && n.exit_code == AC_HOME_NO_EXIT);
    WARD_CHECK(home_step(f, id, &report) == AC_HOME_UNKNOWN && !report.action);
    WARD_CHECK(home_release(f, id, 102, &release) != ACCT_OK && !release.id.number.number);
    WARD_CHECK(f->d->tx.issued == 1 && acct_held(f->d));
    return 0;
}

static int swap(int dir)
{
    const char *one = ac_sidecar(0, AC_SIDECAR_TARGET), *two = ac_sidecar(0, AC_SIDECAR_RESULT);
    WARD_CHECK(!renameat(dir, one, dir, "parked") && !renameat(dir, two, dir, one) &&
               !renameat(dir, "parked", dir, two));
    return 0;
}

static int changed_path(home_case *f, ac_span path, uint64_t request)
{
    const ac_span args[] = {S("usermod"), S("-d"), path, S("outer")};
    ac_dispatch_result out;
    WARD_CHECK(!ac_dispatch_run(&f->profile, args, 4, request, 500, &out) &&
               out.receipt.outcome == AC_TX_NEW);
    return 0;
}

static int frame_check(acct_domain *d)
{
    unsigned char frame[AC_ARCHIVE_FRAME];
    operation *o = &d->ops[0];
    operation prior = *o;
    WARD_CHECK((o->event.changed_tables >> ACCT_HOME_SHIFT) == AC_MOVE_COPY &&
               ac_archive_pack(d, &d->tx, 1, 32, frame));
    o->attempt = 3;
    WARD_CHECK(!ac_archive_pack(d, &d->tx, 1, 32, frame));
    o->attempt = o->completion = 1;
    WARD_CHECK(!ac_archive_pack(d, &d->tx, 1, 32, frame));
    *o = prior;
    o->event.changed_tables |= 1u << AC_SHADOW;
    WARD_CHECK(!ac_archive_pack(d, &d->tx, 1, 32, frame));
    *o = prior;
    o->event.changed_tables += 1u << ACCT_HOME_SHIFT;
    WARD_CHECK(!ac_archive_pack(d, &d->tx, 1, 32, frame));
    *o = prior;
    return 0;
}

/* Matching copies of malformed input still have to satisfy the independent
 * actor, account, operation and endpoint checks. */
static int framing(home_case *f)
{
    ac_archive_seal s;
    WARD_CHECK(ac_seal_read(f->d, 0, f->d->current, &s));
    WARD_CHECK(s.target_inode && s.target_parent && s.source_end > s.offset &&
               s.size > s.source_end);
    const uint64_t invalid[] = {s.job.mount + 1, 0, s.job.parent + 1, 0, 0, 0, 0, 0, 0, 2};
    for (size_t i = 0; i < 10; i++) {
        if (i == 3 || i == 4 || i == 7)
            continue;
        off_t at = (off_t)(s.source_end + i * 8);
        unsigned char value[8];
        WARD_CHECK(!ward_store_le(value, sizeof(value), 0, 8, invalid[i]));
        for (unsigned phase = 0; phase < 2; phase++) {
            const void *data = phase ? (const unsigned char *)s.data.data + at : value;
            for (unsigned k = 0; k < 2; k++) {
                int fd = openat(f->dir, ac_sidecar(0, k), O_CLOEXEC | O_NOFOLLOW | O_WRONLY);
                WARD_CHECK(fd >= 0 && pwrite(fd, data, 8, at) == 8 && !fsync(fd) && !close(fd));
            }
            ac_archive_seal loaded;
            WARD_CHECK(ac_seal_read(f->d, 0, f->d->current, &loaded) == (int)phase);
            if (phase)
                ac_seal_drop(&loaded);
        }
    }
    ac_seal_drop(&s);
    return 0;
}

static int binding(int root)
{
    home_case f;
    peer_case p;
    ac_archive_lifecycle_setup s;
    WARD_CHECK(!prepare(&f, &p, root, &s));
    WARD_CHECK(submit(&f, &s, 500) == ACCT_DENIED && !f.d->tx.issued);
    WARD_CHECK(!acct_archive_attach_peer(f.d, p.root, &p.binding));
    WARD_CHECK(!before(&f, &p, &s));
    WARD_CHECK(!submit(&f, &s, 500));
    acct_id id = f.issued;
    WARD_CHECK(!frame_check(f.d) && !framing(&f));
    /* Binding a different legitimate peer under the same ticket must not
     * let it claim either an outstanding or a completed delivery. */
    peer_case alternate;
    WARD_CHECK(!home_close(&f) && !open_outer(&f, root, 0));
    WARD_CHECK(!peer_create(&alternate, root, s.ticket));
    WARD_CHECK(!acct_archive_attach_peer(f.d, alternate.root, &alternate.binding));
    WARD_CHECK(!no_action(&f, id) && gone(alternate.dir, "moved") &&
               gone(alternate.dir, ".home-stage"));
    WARD_CHECK(!home_close(&f) && !peer_drop(&alternate));
    WARD_CHECK(!open_outer(&f, root, 0) && !acct_archive_attach_peer(f.d, p.root, &p.binding));
    WARD_CHECK(!mkdirat(p.dir, "moved", 0700) && !no_action(&f, id) &&
               !unlinkat(p.dir, "moved", AT_REMOVEDIR));
    WARD_CHECK(!mkdirat(f.dir, ".home-retired", 0700) && !no_action(&f, id) &&
               !unlinkat(f.dir, ".home-retired", AT_REMOVEDIR));
    ac_home_notice n;
    ac_home_report report;
    WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_WAITING);
    WARD_CHECK(!home_step(&f, id, &report) && !report.pending && report.restricted &&
               report.attempt == 2);
    WARD_CHECK(!payload(p.dir, "moved", 0) && !payload(f.dir, ".home-retired", 0));
    WARD_CHECK(gone(p.dir, ".home-stage") && gone(f.dir, "home"));
    ac_archive_release_result release;
    WARD_CHECK(!swap(f.dir) && !no_action(&f, id) && !swap(f.dir));
    for (unsigned i = 0; i < 2; i++) {
        const char *name = ac_sidecar(0, i ? AC_SIDECAR_TARGET : AC_SIDECAR_RESULT);
        WARD_CHECK(!renameat(f.dir, name, f.dir, "missing") && !no_action(&f, id) &&
                   !renameat(f.dir, "missing", f.dir, name));
        WARD_CHECK(!fchmodat(f.dir, name, 0400, 0) && !no_action(&f, id) &&
                   !fchmodat(f.dir, name, 0600, 0));
    }
    ac_archive_home_access grant = home_access(&f, id, AC_HOME_RELEASE);
    WARD_CHECK(acct_archive_home_release(f.d, id, &grant, 102, p.binding.expires + 1, &release) ==
                   ACCT_DENIED &&
               !release.id.number.number);
    WARD_CHECK(!home_release(&f, id, 102, &release));
    ac_archive_home_access access = home_access(&f, id, AC_HOME_RETIRE);
    ac_archive_retire_result retired;
    WARD_CHECK(!changed_path(&f, S("/home/not-bound"), 103));
    WARD_CHECK(acct_archive_home_retire(f.d, id, release.id, &access, &retired) != ACCT_OK &&
               !retired.complete);
    WARD_CHECK(!payload(f.dir, ".home-retired", 0) && !f.d->retire_mask);
    WARD_CHECK(!changed_path(&f, s.to, 104));
    WARD_CHECK(!renameat(p.dir, "moved", p.dir, "reserved") && !payload(p.dir, "moved", 1));
    WARD_CHECK(acct_archive_home_retire(f.d, id, release.id, &access, &retired) != ACCT_OK &&
               !retired.complete && !f.d->retire_mask && gone(f.dir, ".archive-home-retire"));
    WARD_CHECK(!payload(f.dir, ".home-retired", 0) && !clear_tree(p.dir, "moved") &&
               !renameat(p.dir, "reserved", p.dir, "moved"));
    WARD_CHECK(!acct_archive_home_retire(f.d, id, release.id, &access, &retired) &&
               retired.complete && retired.removed == 4);
    WARD_CHECK(!changed_path(&f, S("/home/after"), 105));
    WARD_CHECK(!home_close(&f) && !clear_tree(p.dir, "moved") && !peer_drop(&p));
    WARD_CHECK(!open_outer(&f, root, 0));
    WARD_CHECK(!acct_archive_home_retire(f.d, id, release.id, &access, &retired) &&
               retired.complete && retired.repeated && retired.removed == 4);
    WARD_CHECK(!home_close(&f));
    return 0;
}

enum cut {
    BEFORE_DECISION,
    STAGE_CHANGED,
    SOURCE_CHANGED,
    STAGE_OVERLAP,
    BEFORE_INSTALL,
    TARGET_CHANGED,
    SOURCE_LATE,
    BEFORE_ISOLATION,
    COMPLETE_EXPIRED,
    RETIRE_CHANGED,
    COUNT
};
static enum cut point;
static ac_tx_rc (*saved)(acct_domain *, ac_tx_step, const ac_tx_state *);
static int used, destination_fd, corrupt;

static int alter(int parent, const char *leaf)
{
    int dir = openat(parent, leaf, DIR_FLAGS);
    WARD_CHECK(dir >= 0);
    int fd = openat(dir, "file", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && pwrite(fd, "other!", 6, 0) == 6 && !fsync(fd) && !close(fd) &&
               !close(dir));
    return 0;
}

static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = saved(d, step, next);
    if (rc)
        return rc;
    home_case *f = d->cfg.context;
    if (step == AC_TX_BUSY_PAGE && point == BEFORE_DECISION)
        corrupt = alter(destination_fd, ".home-stage");
    if (step != AC_TX_RESYNC)
        return AC_TX_OK;
    used++;
    if (used == 1) {
        if (point == STAGE_CHANGED)
            corrupt = alter(destination_fd, ".home-stage");
        else if (point == SOURCE_CHANGED)
            corrupt = alter(f->dir, "home");
        else if (point == STAGE_OVERLAP)
            corrupt = mkdirat(destination_fd, "moved", 0700);
        else if (point == BEFORE_INSTALL)
            f->who.grant++;
    } else if (used == 2) {
        if (point == TARGET_CHANGED)
            corrupt = alter(destination_fd, "moved");
        else if (point == SOURCE_LATE)
            corrupt = mkdirat(f->dir, ".home-retired", 0700);
        else if (point == BEFORE_ISOLATION)
            f->who.grant++;
    } else if (used == 3 && point == COMPLETE_EXPIRED) {
        f->who.now = 900;
    }
    return AC_TX_OK;
}

static int interrupted(int root)
{
    home_case f;
    peer_case p;
    ac_archive_lifecycle_setup s;
    WARD_CHECK(!prepare(&f, &p, root, &s) && !acct_archive_attach_peer(f.d, p.root, &p.binding));
    saved = f.d->save;
    destination_fd = p.dir;
    used = corrupt = 0;
    if (point == BEFORE_DECISION)
        f.d->save = checkpoint;
    acct_rc rc = submit(&f, &s, 500);
    f.d->save = checkpoint;
    acct_id id = f.issued;
    ac_home_report report;
    ac_home_notice n;
    int installed = point >= TARGET_CHANGED;
    int moved = point >= COMPLETE_EXPIRED;
    if (point == BEFORE_DECISION) {
        WARD_CHECK(rc != ACCT_OK && id.number.number && !acct_held(f.d));
        f.d->save = saved;
        WARD_CHECK(!home_close(&f) && !open_outer(&f, root, 0));
        ac_tx_result tx;
        WARD_CHECK(!acct_lookup(f.d, id, &tx) && tx.outcome == AC_TX_OLD && !f.d->old_count);
    } else {
        WARD_CHECK(!rc && acct_held(f.d));
        ac_home_rc status = home_step(&f, id, &report);
        if (point == RETIRE_CHANGED)
            WARD_CHECK(!status && !report.pending);
        else
            WARD_CHECK(status == AC_HOME_UNKNOWN && !report.action);
        WARD_CHECK(used == (moved ? 3 : installed ? 2 : 1) && acct_held(f.d));
        if (point == COMPLETE_EXPIRED) {
            WARD_CHECK(!home_inspect(&f, id, &n) && n.progress == AC_HOME_UNRESOLVED &&
                       n.restricted);
            WARD_CHECK(home_step(&f, id, &report) == AC_HOME_DENIED && !report.action);
        }
        if (point == STAGE_OVERLAP)
            WARD_CHECK(!unlinkat(p.dir, "moved", AT_REMOVEDIR));
        if (point == SOURCE_LATE)
            WARD_CHECK(!unlinkat(f.dir, ".home-retired", AT_REMOVEDIR));
        WARD_CHECK(gone(f.dir, ".archive-home-target") == !installed &&
                   gone(f.dir, ".archive-home-result") == !moved);
        f.d->save = saved;
        WARD_CHECK(!home_close(&f) && !open_outer(&f, root, 0));
        WARD_CHECK(!acct_archive_attach_peer(f.d, p.root, &p.binding));
        if (!moved)
            WARD_CHECK(!no_action(&f, id));
        else if (point == COMPLETE_EXPIRED)
            WARD_CHECK(!home_step(&f, id, &report) && !report.pending && !report.action);
        else {
            ac_archive_release_result release;
            WARD_CHECK(!home_release(&f, id, 102, &release) && !alter(p.dir, "moved"));
            ac_archive_home_access access = home_access(&f, id, AC_HOME_RETIRE);
            ac_archive_retire_result result;
            WARD_CHECK(acct_archive_home_retire(f.d, id, release.id, &access, &result) != ACCT_OK &&
                       !f.d->retire_mask && !result.complete &&
                       gone(f.dir, ".archive-home-retire"));
        }
    }
    WARD_CHECK(!corrupt && gone(f.dir, moved ? "home" : ".home-retired") &&
               gone(p.dir, installed ? ".home-stage" : "moved"));
    WARD_CHECK(!clear_tree(f.dir, moved ? ".home-retired" : "home") &&
               !clear_tree(p.dir, installed ? "moved" : ".home-stage"));
    WARD_CHECK(!home_close(&f) && !peer_drop(&p));
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    (void)home_create;
    (void)home_open;
    row = &observed[0];
    WARD_CHECK(!home_suite(binding));
    for (point = BEFORE_DECISION; point < COUNT; point++)
        WARD_CHECK(!home_suite(interrupted));
    return 0;
}
