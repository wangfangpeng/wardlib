#include "archive_retire.h"
#include "archive_codec.h"
#include "archive_lifecycle.h"
#include "archive_release_fixture.h"

static int deliver(home_case *f, acct_id id)
{
    ac_home_report r;
    WARD_CHECK(!home_step(f, id, &r) && !r.pending && r.restricted);
    ac_archive_release_result released;
    WARD_CHECK(!home_release(f, id, id.request + 1, &released) && !released.repeated);
    ac_home_notice n;
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_RELEASED);
    return 0;
}

static int setup(home_case *f, int root)
{
    WARD_CHECK(!home_open(f, root, 1));
    ac_archive_home_result created;
    WARD_CHECK(!home_create(f, 11, &created) && !deliver(f, created.edit.id));
    int home = openat(f->dir, "home", DIR_FLAGS);
    WARD_CHECK(home >= 0 && !mkdirat(home, "parent", 0700));
    int parent = openat(home, "parent", DIR_FLAGS);
    WARD_CHECK(parent >= 0 && !mkdirat(parent, "child", 0700));
    int child = openat(parent, "child", DIR_FLAGS);
    WARD_CHECK(child >= 0);
    int item = openat(child, "item", O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
    WARD_CHECK(item >= 0 && write(item, "payload", 7) == 7 && !fsync(item) && !close(item));
    WARD_CHECK(!close(child) && !close(parent) && !close(home));
    ac_id_snapshot s;
    WARD_CHECK(!ac_id_read(&f->d->current->ids, S("c"), &s));
    ac_archive_lifecycle_setup spec = {.owner = s.target.owner,
                                       .epoch = f->d->tx.epoch,
                                       .config = s.version.config,
                                       .ticket = 88,
                                       .previous = 77,
                                       .uid = s.target.uid,
                                       .from = S("/home/c")};
    const ac_span args[] = {S("userdel"), S("-r"), S("c")};
    ac_archive_lifecycle_result out;
    WARD_CHECK(!ac_defaults_parse(f->setup.login, f->setup.login_source, &f->creation.login, NULL));
    f->setup.ticket = 88;
    WARD_CHECK(!ac_archive_lifecycle(&f->profile, &spec, args, 3, 21, 500, &out));
    return deliver(f, out.edit.id);
}

static int nested(int root)
{
    home_case f;
    WARD_CHECK(!setup(&f, root));
    ac_release_record r = f.d->released;
    f.setup.ticket = 99;
    ac_archive_home_result created;
    WARD_CHECK(!home_create(&f, 31, &created) && !deliver(&f, created.edit.id));
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    f.setup.ticket = 88;
    ac_archive_home_access a = home_access(&f, r.original, AC_HOME_RETIRE);
    ac_archive_retire_result out;
    WARD_CHECK(!acct_archive_home_retire(f.d, r.original, r.id, &a, &out) && out.complete &&
               out.isolated && !out.repeated && out.removed == 5);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    WARD_CHECK(!acct_archive_home_retire(f.d, r.original, r.id, &a, &out) && out.complete &&
               out.isolated && out.repeated && out.removed == 5);
    struct stat st;
    WARD_CHECK(!fstatat(f.dir, "home", &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
    return home_close(&f);
}

static acct_rc retire(home_case *f, ac_archive_retire_result *out)
{
    const ac_release_record *r = &f->d->released;
    ac_archive_home_access a = home_access(f, r->original, AC_HOME_RETIRE);
    return acct_archive_home_retire(f->d, r->original, r->id, &a, out);
}

static unsigned calls, cut;
static acct_rc revoke_grant(void *ctx, acct_execution *who)
{
    *who = ((home_case *)ctx)->who;
    if (++calls == cut)
        who->grant++;
    return ACCT_OK;
}

static int policy(int root)
{
    home_case f;
    WARD_CHECK(!setup(&f, root));
    ac_release_record r = f.d->released;
    ac_archive_home_access good = home_access(&f, r.original, AC_HOME_RETIRE);
    ac_archive_retire_result out;
    WARD_CHECK(acct_archive_home_retire(NULL, r.original, r.id, &good, &out) == ACCT_INVALID);
    WARD_CHECK(acct_archive_home_retire(f.d, r.original, r.id, NULL, &out) == ACCT_INVALID);
    WARD_CHECK(acct_archive_home_retire(f.d, r.original, r.id, &good, NULL) == ACCT_INVALID);
    for (unsigned i = 0; i < 19; i++) {
        ac_archive_home_access a = good;
        acct_id id = r.original, release = r.id;
        switch (i) {
        case 0:
            a.ticket = 77;
            break;
        case 1:
            a.ticket = 1000;
            break;
        case 2:
            a.ticket = 0;
            break;
        case 3:
            a.use = AC_HOME_FINISH;
            break;
        case 4:
            a.use = AC_HOME_RELEASE;
            break;
        case 5:
            a.grant++;
            break;
        case 6:
            a.service++;
            break;
        case 7:
            a.session++;
            break;
        case 8:
            a.boot++;
            break;
        case 9:
            a.issued = f.who.now + 1;
            break;
        case 10:
            a.expires = f.who.now;
            break;
        case 11:
            a.id.request++;
            break;
        case 12:
            id.number.number = 0;
            break;
        case 13:
            id.scope = ACCT_GROUPS;
            a.id = id;
            break;
        case 14:
            id.request++;
            a.id = id;
            break;
        case 15:
            release.number.number = 0;
            break;
        case 16:
            release.scope = ACCT_ACCOUNTS;
            break;
        case 17:
            release.key.ns++;
            break;
        default:
            release.request++;
            break;
        }
        WARD_CHECK(acct_archive_home_retire(f.d, id, release, &a, &out) != ACCT_OK &&
                   !out.complete && !out.removed && !out.repeated && !out.isolated &&
                   !f.d->retire_mask);
    }
    calls = 0;
    cut = 2;
    f.d->cfg.current = revoke_grant;
    WARD_CHECK(retire(&f, &out) == ACCT_DENIED && !f.d->retire_mask);
    f.d->cfg.current = home_monitor;
    const char *slot = ".home-recycle-1", *held = ".home-retired";
    WARD_CHECK(!mkdirat(f.dir, slot, 0700));
    WARD_CHECK(retire(&f, &out) == ACCT_CONFLICT && !f.d->retire_mask);
    WARD_CHECK(!unlinkat(f.dir, slot, AT_REMOVEDIR));
    WARD_CHECK(!renameat(f.dir, held, f.dir, "reserved") && !mkdirat(f.dir, held, 0700));
    WARD_CHECK(retire(&f, &out) == ACCT_CONFLICT && !f.d->retire_mask);
    WARD_CHECK(!unlinkat(f.dir, held, AT_REMOVEDIR) && !renameat(f.dir, "reserved", f.dir, held));
    const char *proof = ac_sidecar(1, AC_SIDECAR_RESULT);
    WARD_CHECK(!renameat(f.dir, proof, f.dir, "proof"));
    WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !f.d->retire_mask);
    WARD_CHECK(!renameat(f.dir, "proof", f.dir, proof));
    const char *seal = ac_sidecar(1, AC_SIDECAR_COPY);
    WARD_CHECK(!renameat(f.dir, seal, f.dir, "copy"));
    WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !f.d->retire_mask);
    WARD_CHECK(!renameat(f.dir, "copy", f.dir, seal));
    const char *orphan = ac_sidecar(1, AC_SIDECAR_RETIRE);
    int file = openat(f.dir, orphan, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    WARD_CHECK(file >= 0 && write(file, "x", 1) == 1 && !close(file));
    WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !f.d->retire_mask);
    WARD_CHECK(!unlinkat(f.dir, orphan, 0));
    WARD_CHECK(!retire(&f, &out) && out.removed == 5 && f.d->retire_mask == 2);
    return home_close(&f);
}

/* Halt with a confirmed isolation, before any child may be removed. */
static int changed(int root)
{
    home_case f;
    WARD_CHECK(!setup(&f, root));
    calls = 0;
    cut = 4;
    f.d->cfg.current = revoke_grant;
    ac_archive_retire_result out;
    WARD_CHECK(retire(&f, &out) == ACCT_DENIED && !out.complete && f.d->retire_mask == 2);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    f.setup.ticket = 88;
    int tree = openat(f.dir, ".home-recycle-1", DIR_FLAGS);
    WARD_CHECK(tree >= 0);
    int parent = openat(tree, "parent", DIR_FLAGS);
    WARD_CHECK(parent >= 0);
    int child = openat(parent, "child", DIR_FLAGS);
    WARD_CHECK(child >= 0);
    int item = openat(child, "item", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(item >= 0 && pwrite(item, "altered", 7, 0) == 7 && !fsync(item) && !close(item));
    WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !out.removed && !out.complete);
    struct stat st;
    WARD_CHECK(!fstatat(tree, "item", &st, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(!renameat(child, "item", child, "other"));
    WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !out.removed);
    WARD_CHECK(!mkdirat(child, "item", 0700));
    WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !out.removed);
    WARD_CHECK(!unlinkat(child, "item", AT_REMOVEDIR) && !unlinkat(child, "other", 0) &&
               !close(child));
    WARD_CHECK(!unlinkat(parent, "child", AT_REMOVEDIR) && !close(parent));
    WARD_CHECK(!unlinkat(tree, "parent", AT_REMOVEDIR) && !unlinkat(tree, "item", 0) &&
               !close(tree));
    WARD_CHECK(!unlinkat(f.dir, ".home-recycle-1", AT_REMOVEDIR));
    return home_close(&f);
}

static int damaged(int root)
{
    home_case f;
    WARD_CHECK(!setup(&f, root));
    unsigned char frame[AC_ARCHIVE_FRAME];
    WARD_CHECK(ac_archive_pack(f.d, &f.d->tx, 4, 40, frame));
    const uint64_t wrong[] = {1, 4, 3, 256, UINT64_MAX};
    for (size_t i = 0; i < sizeof(wrong) / sizeof(*wrong); i++) {
        f.d->retire_mask = wrong[i];
        WARD_CHECK(!ac_archive_pack(f.d, &f.d->tx, 4, 40, frame));
    }
    f.d->retire_mask = 0;
    ac_archive_retire_result out;
    WARD_CHECK(!retire(&f, &out) && out.complete && out.removed == 5);
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0) && f.d->retire_mask == 2);
    f.setup.ticket = 88;
    const char *name = ac_sidecar(1, AC_SIDECAR_RETIRE);
    int fd = openat(f.dir, name, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    enum { HALF = 24 * 8 };
    unsigned char saved[2 * HALF], forged[2 * HALF];
    WARD_CHECK(fd >= 0 && pread(fd, saved, sizeof(saved), 0) == (ssize_t)sizeof(saved));
    for (size_t i = 0; i < HALF; i += 8) {
        memcpy(forged, saved, sizeof(forged));
        forged[i] ^= 1;
        WARD_CHECK(pwrite(fd, forged, sizeof(forged), 0) == (ssize_t)sizeof(forged));
        WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !out.complete);
    }
    const uint64_t wrong_field[][2] = {{0, 0}, {0, 6}, {0, 1}, {0, 2},  {0, 3},
                                       {1, 4}, {1, 6}, {2, 0}, {2, 11}, {15, 89}};
    for (size_t i = 0; i < sizeof(wrong_field) / sizeof(*wrong_field); i++) {
        memcpy(forged, saved, sizeof(forged));
        WARD_CHECK(
            !ward_store_le(forged, HALF, 8 * (size_t)wrong_field[i][0], 8, wrong_field[i][1]));
        for (size_t k = 0; k < HALF; k++)
            forged[HALF + k] = (unsigned char)~forged[k];
        WARD_CHECK(pwrite(fd, forged, sizeof(forged), 0) == (ssize_t)sizeof(forged));
        WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !out.complete);
    }
    WARD_CHECK(pwrite(fd, saved, sizeof(saved), 0) == (ssize_t)sizeof(saved) && !fsync(fd) &&
               !close(fd));
    WARD_CHECK(!retire(&f, &out) && out.complete && out.repeated);
    WARD_CHECK(!unlinkat(f.dir, name, 0));
    WARD_CHECK(retire(&f, &out) == ACCT_RECOVERY && !out.complete && !out.removed);
    return home_close(&f);
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    WARD_CHECK(!home_suite(nested));
    WARD_CHECK(!home_suite(policy));
    WARD_CHECK(!home_suite(changed));
    WARD_CHECK(!home_suite(damaged));
    return 0;
}
