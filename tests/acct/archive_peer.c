#include "archive_peer_fixture.h"
#include "archive_peer_internal.h"
#include "journal_io.h"

static int no_locks(const peer_case *p)
{
    struct stat st;
    return fstatat(p->dir, ".domain", &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

static int policy(int root)
{
    home_case f;
    peer_case p;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&p, root, 77));
    WARD_CHECK(ac_archive_peer_source(root, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_archive_peer_identity(-1, &p.binding) == ACCT_INVALID);
    WARD_CHECK(ac_archive_peer_identity(p.dir, &p.binding) == ACCT_CONFLICT);
    WARD_CHECK(acct_archive_attach_peer(NULL, p.root, &p.binding) == ACCT_INVALID);
    WARD_CHECK(acct_archive_attach_peer(f.d, -1, &p.binding) == ACCT_INVALID);
    WARD_CHECK(acct_archive_attach_peer(f.d, p.root, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_archive_peer_check(NULL, 77) == ACCT_INVALID);
    WARD_CHECK(acct_archive_peer_check(f.d, 0) == ACCT_INVALID);
    WARD_CHECK(acct_archive_peer_check(f.d, 77) == ACCT_NOT_FOUND);
    for (unsigned i = 0; i < 20; i++) {
        ac_archive_peer a = p.binding;
        switch (i) {
        case 0:
            a.key.id++;
            break;
        case 1:
            a.key.root++;
            break;
        case 2:
            a.key.ns++;
            break;
        case 3:
            a.grant++;
            break;
        case 4:
            a.session++;
            break;
        case 5:
            a.service++;
            break;
        case 6:
            a.boot++;
            break;
        case 7:
            a.ticket = 0;
            break;
        case 8:
            a.expires = f.who.now;
            break;
        case 9:
            a.expires = f.who.expires + 1;
            break;
        case 10:
            a.issued = 0;
            break;
        case 11:
            a.issued = f.who.now + 1;
            break;
        case 12:
            a.source_device++;
            break;
        case 13:
            a.source_root++;
            break;
        case 14:
            a.source_child++;
            break;
        case 15:
            a.source_mount++;
            break;
        case 16:
            a.device++;
            break;
        case 17:
            a.root++;
            break;
        case 18:
            a.child++;
            break;
        default:
            a.mount++;
            break;
        }
        WARD_CHECK(acct_archive_attach_peer(f.d, p.root, &a) ==
                   (i < 12 ? ACCT_DENIED : ACCT_CONFLICT));
        WARD_CHECK(no_locks(&p) && !f.d->tx.issued && f.d->tx.epoch == 1);
    }
    WARD_CHECK(!fchmod(p.dir, 0750));
    WARD_CHECK(ac_archive_peer_identity(p.root, &p.binding) == ACCT_CONFLICT);
    WARD_CHECK(acct_archive_attach_peer(f.d, p.root, &p.binding) == ACCT_CONFLICT && no_locks(&p));
    WARD_CHECK(!fchmod(p.dir, 0700) && !fchmod(p.root, 0750));
    WARD_CHECK(acct_archive_attach_peer(f.d, p.root, &p.binding) == ACCT_CONFLICT && no_locks(&p));
    WARD_CHECK(!fchmod(p.root, 0700) && !mkdirat(f.dir, "offline-fixture", 0700));
    ac_archive_peer nested = p.binding;
    WARD_CHECK(!ac_archive_peer_identity(f.dir, &nested));
    WARD_CHECK(acct_archive_attach_peer(f.d, f.dir, &nested) == ACCT_CONFLICT);
    WARD_CHECK(!unlinkat(f.dir, "offline-fixture", AT_REMOVEDIR));
    /* A bad late lock must be recognized before creating an earlier lock. */
    WARD_CHECK(!mkdirat(p.dir, ".beta", 0700));
    WARD_CHECK(acct_archive_attach_peer(f.d, p.root, &p.binding) == ACCT_CONFLICT && no_locks(&p));
    WARD_CHECK(!unlinkat(p.dir, ".beta", AT_REMOVEDIR));
    WARD_CHECK(!acct_archive_attach_peer(f.d, p.root, &p.binding));
    p.binding.ticket = 90;
    WARD_CHECK(!acct_archive_peer_check(f.d, 77) &&
               acct_archive_peer_check(f.d, 90) == ACCT_DENIED);
    f.who.service++;
    WARD_CHECK(acct_archive_peer_check(f.d, 77) == ACCT_DENIED);
    f.who.service--;
    f.who.now = p.binding.expires;
    WARD_CHECK(acct_archive_peer_check(f.d, 77) == ACCT_DENIED);
    WARD_CHECK(!home_close(&f));
    return peer_drop(&p);
}

static void *foreign(void *ctx)
{
    acct_domain *copy = ctx;
    const ac_peer_binding *p = ac_archive_companion(copy);
    if (ac_storage_peer_revalidate(&p->guard) != WARD_INVALID ||
        acct_archive_peer_check(copy, 77) == ACCT_OK || acct_archive_close(&copy) != ACCT_DENIED ||
        copy != ctx)
        return ctx;
    return NULL;
}

static int binding(int root)
{
    home_case f;
    peer_case p;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&p, root, 77));
    WARD_CHECK(!acct_archive_attach_peer(f.d, p.root, &p.binding));
    WARD_CHECK(!acct_archive_peer_check(f.d, 77));
    ac_storage_guard *g = &ac_archive_companion(f.d)->guard;
    const ac_storage_guard *primary = ac_archive_guard(f.d);
    WARD_CHECK(!ac_storage_peer_revalidate(g) &&
               ac_storage_peer_revalidate(primary) == WARD_INVALID);
    WARD_CHECK(ac_storage_revalidate(g, AC_STORAGE_A) == WARD_INVALID && !ac_storage_owned(g));
    WARD_CHECK(ac_storage_release(g) == WARD_INVALID && ac_storage_detach(g, g) == WARD_INVALID);
    ac_storage_guard copy;
    WARD_CHECK(ac_storage_attach(primary, p.root, p.dir, &copy) == WARD_BUSY);
    WARD_CHECK(ac_storage_attach(NULL, p.root, p.dir, &copy) == WARD_INVALID);
    WARD_CHECK(ac_storage_attach(primary, p.root, p.dir, NULL) == WARD_INVALID);
    ac_storage_value value;
    ac_storage_evidence evidence;
    ac_storage_change update = {AC_STORAGE_A, {0}, {1, 1, 1}};
    WARD_CHECK(ac_storage_read(g, AC_STORAGE_A, &value) == WARD_INVALID);
    WARD_CHECK(ac_storage_observe(g, AC_STORAGE_A, &evidence) == WARD_INVALID);
    WARD_CHECK(ac_storage_stage(g, &update) == WARD_INVALID);
    WARD_CHECK(ac_storage_discard(g, &update) == WARD_INVALID);
    WARD_CHECK(ac_storage_install(g, &update, AC_STORAGE_PRIMARY) == WARD_INVALID);

    /* Even a regular, fixed-size, same-name synthetic file under these
     * locks cannot authorize a primary account checkpoint operation. */
    int fd =
        openat(p.dir, AC_ARCHIVE_NAME, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    unsigned char data[2 * AC_ARCHIVE_FRAME] = {0};
    WARD_CHECK(fd >= 0 && !ftruncate(fd, (off_t)sizeof(data)));
    ac_checkpoint_file file = {g, fd, 1};
    WARD_CHECK(!ac_checkpoint_pinned(file));
    WARD_CHECK(ac_checkpoint_load(file, data, sizeof(data)) == AC_TX_MAINTENANCE);
    data[0] = 1;
    WARD_CHECK(ac_checkpoint_save(file, data, AC_ARCHIVE_FRAME, 0, AC_TX_RESYNC) ==
               AC_TX_MAINTENANCE);
    WARD_CHECK(pread(fd, data, 1, 0) == 1 && !data[0] && !close(fd) &&
               !unlinkat(p.dir, AC_ARCHIVE_NAME, 0));
    pthread_t other;
    void *status;
    WARD_CHECK(!pthread_create(&other, NULL, foreign, f.d) && !pthread_join(other, &status) &&
               !status);
    WARD_CHECK(!acct_archive_peer_check(f.d, 77));
    WARD_CHECK(!home_close(&f));
    return peer_drop(&p);
}

static unsigned samples, revoke_at;
static acct_rc monitor(void *ctx, acct_execution *who)
{
    *who = ((home_case *)ctx)->who;
    if (++samples == revoke_at)
        who->session++;
    return ACCT_OK;
}

static int changed(int root)
{
    home_case f;
    peer_case p;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&p, root, 77));
    f.d->cfg.current = monitor;
    for (revoke_at = 2; revoke_at <= 3; revoke_at++) {
        samples = 0;
        WARD_CHECK(acct_archive_attach_peer(f.d, p.root, &p.binding) == ACCT_DENIED);
        WARD_CHECK(!ac_archive_companion(f.d)->attached &&
                   !ac_storage_revalidate(ac_archive_guard(f.d), AC_STORAGE_A));
        if (revoke_at == 2)
            WARD_CHECK(no_locks(&p));
    }
    f.d->cfg.current = home_monitor;
    WARD_CHECK(!acct_archive_attach_peer(f.d, p.root, &p.binding));
    WARD_CHECK(!renameat(p.dir, ".mode", p.dir, "saved"));
    WARD_CHECK(acct_archive_peer_check(f.d, 77) == ACCT_RECOVERY);
    WARD_CHECK(!renameat(p.dir, "saved", p.dir, ".mode"));
    WARD_CHECK(acct_archive_peer_check(f.d, 77) == ACCT_RECOVERY);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(acct_archive_peer_check(f.d, 77) == ACCT_NOT_FOUND);
    WARD_CHECK(!acct_archive_attach_peer(f.d, p.root, &p.binding));
    WARD_CHECK(!renameat(p.root, "offline-fixture", p.root, "saved"));
    WARD_CHECK(acct_archive_peer_check(f.d, 77) == ACCT_RECOVERY);
    WARD_CHECK(!renameat(p.root, "saved", p.root, "offline-fixture"));
    WARD_CHECK(!home_close(&f));
    return peer_drop(&p);
}

static int lifetime(int root)
{
    peer_case p;
    ac_storage_guard primary, peer;
    WARD_CHECK(!peer_create(&p, root, 77));
    WARD_CHECK(!ac_storage_acquire(root, 3, &primary));
    WARD_CHECK(ac_storage_attach(&primary, root, primary.dir.fd, &peer) == WARD_TRUST);
    WARD_CHECK(ac_storage_attach(&primary, p.root, primary.dir.fd, &peer) == WARD_TRUST);
    WARD_CHECK(ac_storage_attach(&primary, p.root, p.dir, &primary) == WARD_INVALID);
    WARD_CHECK(ac_storage_attach(&primary, -1, p.dir, &peer) == WARD_INVALID);
    WARD_CHECK(ac_storage_attach(&primary, p.root, -1, &peer) == WARD_INVALID);
    WARD_CHECK(!ac_storage_attach(&primary, p.root, p.dir, &peer));
    WARD_CHECK(ac_storage_release(&primary) == WARD_BUSY && !ac_storage_peer_revalidate(&peer));
    WARD_CHECK(ac_storage_detach(&primary, &primary) == WARD_INVALID);
    WARD_CHECK(!ac_storage_detach(&primary, &peer));
    WARD_CHECK(ac_storage_detach(&primary, &peer) == WARD_INVALID);
    int prev;
    sigset_t during;
    WARD_CHECK(!pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &prev) &&
               prev == PTHREAD_CANCEL_DISABLE);
    WARD_CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &during) && sigismember(&during, SIGTERM) == 1);
    WARD_CHECK(!ac_storage_release(&primary));
    return peer_drop(&p);
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    (void)home_create;
    (void)home_step;
    (void)home_inspect;
    WARD_CHECK(!home_suite(binding));
    WARD_CHECK(!home_suite(policy));
    WARD_CHECK(!home_suite(changed));
    WARD_CHECK(!home_suite(lifetime));
    return 0;
}
