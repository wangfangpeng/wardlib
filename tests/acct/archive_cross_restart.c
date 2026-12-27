#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "archive_lifecycle.h"
#include "archive_compensate.h"
#include "archive_cross_fault.h"
#include "archive_retire.h"
#include "archive_lifecycle_fixture.h"
#include "archive_peer_fixture.h"

enum stop {
    NONE,
    TARGET_INTENT,
    TARGET_RENAME,
    TARGET_PROOF,
    SOURCE_INTENT,
    SOURCE_RENAME,
    SOURCE_PROOF,
    BOTH_DONE
};
static enum stop boundary, progress;
static ac_tx_step account_cut;
static int direct, prepared_mode;
static int account_worker, delivery_worker;
static ac_tx_rc (*backend)(acct_domain *, ac_tx_step, const ac_tx_state *);

/* Exactly two independently durable outcomes must separate the three
 * account checkpoints. A replay can execute only the unproved suffix
 * that has never acquired its own intent. */
static void saved(enum stop point)
{
    if ((unsigned)point != (unsigned)progress + 1u)
        _exit(69);
    progress = point;
    if (delivery_worker && progress == boundary && !prepared_mode)
        _exit(76);
}

static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *state)
{
    ac_tx_rc rc = backend(d, step, state);
    if (!rc && account_worker && step == account_cut)
        _exit(76);
    if (!rc && !account_worker && step == AC_TX_RESYNC)
        saved(progress == NONE           ? TARGET_INTENT
              : progress == TARGET_PROOF ? SOURCE_INTENT
                                         : BOTH_DONE);
    return rc;
}

int archive_cross_rename(int src, const char *old, int dst, const char *target, unsigned flags)
{
    if (!flags)
        _exit(71);
    enum stop point = TARGET_RENAME;
    if (same(old, "home") && same(target, ".home-retired"))
        point = SOURCE_RENAME;
    else if (!same(old, ".home-stage") || !same(target, "moved"))
        _exit(72);
    if (delivery_worker && prepared_mode && progress == TARGET_INTENT && point == TARGET_RENAME)
        _exit(76);
#if defined(__APPLE__)
    int rc = renameatx_np(src, old, dst, target, flags);
#elif defined(__linux__)
    int rc = renameat2(src, old, dst, target, flags);
#else
    (void)src;
    (void)dst;
    errno = ENOTSUP;
    int rc = -1;
#endif
    if (!rc)
        saved(point);
    return rc;
}

ward_err_t archive_cross_write(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t length,
                               ward_publish_t options, ward_publish_result_t *result)
{
    ward_err_t rc = ward_fs_atomic_write(dir, leaf, data, length, options, result);
    if (!rc) {
        const char *name =
            progress == TARGET_RENAME ? ".archive-home-target" : ".archive-home-result";
        if (leaf.length != strlen(name) || memcmp(leaf.data, name, leaf.length))
            _exit(73);
        saved(progress == TARGET_RENAME ? TARGET_PROOF : SOURCE_PROOF);
    }
    return rc;
}

static int attach(home_case *f, peer_case *p)
{
    WARD_CHECK(!acct_archive_attach_peer(f->d, p->root, &p->binding));
    WARD_CHECK(!acct_archive_peer_check(f->d, p->binding.ticket));
    return 0;
}
static int request(home_case *f, ino_t source)
{
    ac_id_snapshot s;
    WARD_CHECK(!ac_id_read(&f->d->current->ids, S("outer"), &s));
    ac_archive_lifecycle_setup setup = {.owner = s.target.owner,
                                        .epoch = f->d->tx.epoch,
                                        .config = s.version.config,
                                        .ticket = f->setup.ticket,
                                        .uid = s.target.uid,
                                        .from = S("/home/outer"),
                                        .to = S("/work/view/moved"),
                                        .source_inode = (uint64_t)source,
                                        .cross_volume = 1};
    ac_span args[AC_CMD_ARGS];
    size_t count = 0;
    while (count < AC_CMD_ARGS && row->args[count]) {
        args[count] = span(row->args[count]);
        count++;
    }
    WARD_CHECK(count == 5 && !row->args[count] && !row->code && same(row->preset, "tree"));
    ac_archive_lifecycle_result out;
    WARD_CHECK(!ac_archive_lifecycle(&f->profile, &setup, args, count, 51, 500, &out));
    WARD_CHECK(out.exit_code == AC_HOME_NO_EXIT && out.edit.receipt.outcome == AC_TX_NEW);
    return 0;
}

static int halt(int root, peer_case *p, acct_id original, ino_t inode, int account)
{
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        home_case f;
        if (open_outer(&f, root, 0) || attach(&f, p))
            _exit(1);
        backend = f.d->save;
        f.d->save = checkpoint;
        account_worker = account;
        delivery_worker = !account;
        progress = NONE;
        if (account) {
            (void)request(&f, inode);
        } else {
            ac_home_report out;
            (void)home_step(&f, original, &out);
        }
        _exit(2);
    }
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 76);
    return 0;
}

static int image(home_case *f, int changed)
{
    ac_record account;
    const char *expected = changed ? "/work/view/moved" : "/home/outer";
    WARD_CHECK(!ac_image_find(f->d->current, AC_PASSWD, S("outer"), &account, NULL));
    WARD_CHECK(account.number[2] == 1000 && account.number[3] == 1000);
    WARD_CHECK(account.fields[5].size == strlen(expected) &&
               !memcmp(account.fields[5].data, expected, strlen(expected)));
    return 0;
}

static int copy_at(peer_case *p, ino_t *inode, enum stop cut)
{
    int installed = cut >= TARGET_RENAME;
    const char *name = installed ? "moved" : ".home-stage";
    WARD_CHECK(gone(p->dir, installed ? ".home-stage" : "moved"));
    int dir = openat(p->dir, name, DIR_FLAGS);
    struct stat st;
    WARD_CHECK(dir >= 0 && !fstat(dir, &st) && st.st_uid == geteuid() &&
               (uint64_t)st.st_dev == p->binding.device);
    if (*inode)
        WARD_CHECK(*inode == st.st_ino);
    *inode = st.st_ino;
    WARD_CHECK((st.st_mode & 07777u) ==
               (installed || (prepared_mode && cut == TARGET_INTENT) ? 0750u : 0700u));
    WARD_CHECK(!ordinary(dir, "file", S("sample\n"), 0));
    int deep = openat(dir, "deep", DIR_FLAGS);
    WARD_CHECK(deep >= 0 && !ordinary(deep, ".note", S("child\n"), 0) && !close(deep) &&
               !close(dir));
    return 0;
}

static int both(home_case *f, peer_case *p, ino_t source, ino_t *target, enum stop cut)
{
    int moved = cut >= SOURCE_RENAME;
    const char *path = moved ? ".home-retired" : "home";
    struct stat st;
    WARD_CHECK(!fstatat(f->dir, path, &st, AT_SYMLINK_NOFOLLOW) && st.st_ino == source &&
               (uint64_t)st.st_dev == p->binding.source_device);
    WARD_CHECK(gone(f->dir, moved ? "home" : ".home-retired") && !payload(f->dir, path, 0));
    WARD_CHECK(!copy_at(p, target, cut));
    WARD_CHECK(p->binding.source_device != p->binding.device || source != *target);
    WARD_CHECK(gone(f->dir, ".archive-home-target") == (cut < TARGET_PROOF));
    WARD_CHECK(gone(f->dir, ".archive-home-result") == (cut < SOURCE_PROOF));
    WARD_CHECK(gone(f->dir, "moved") && gone(p->dir, "home"));
    return 0;
}

static int probe(home_case *f, peer_case *p, acct_id id)
{
    ac_home_notice n;
    ac_home_report report;
    ac_archive_release_result release;
    WARD_CHECK(!home_inspect(f, id, &n) && n.account == AC_TX_NEW && n.restricted &&
               n.progress == AC_HOME_UNRESOLVED);
    WARD_CHECK(home_step(f, id, &report) == AC_HOME_DENIED && !report.action);
    WARD_CHECK(home_release(f, id, 52, &release) != ACCT_OK && !release.id.number.number);
    ac_archive_peer wrong = p->binding;
    wrong.child++;
    WARD_CHECK(acct_archive_attach_peer(f->d, p->root, &wrong) == ACCT_CONFLICT);
    WARD_CHECK(!attach(f, p));
    f->setup.ticket++;
    WARD_CHECK(home_step(f, id, &report) == AC_HOME_DENIED && !report.action);
    f->setup.ticket--;
    WARD_CHECK(acct_held(f->d));
    return 0;
}
static int release_pair(int root, home_case *f, peer_case *p, acct_id id, ino_t target)
{
    ac_archive_release_result release;
    WARD_CHECK(!home_release(f, id, 52, &release) && !release.repeated && !acct_held(f->d));
    WARD_CHECK(!home_close(f) && !open_outer(f, root, 0));
    ac_archive_home_access a = home_access(f, id, AC_HOME_RETIRE);
    ac_archive_retire_result out;
    WARD_CHECK(acct_archive_home_retire(f->d, id, release.id, &a, &out) != ACCT_OK &&
               !out.complete);
    WARD_CHECK(!attach(f, p));
    WARD_CHECK(!acct_archive_home_retire(f->d, id, release.id, &a, &out) && !out.repeated &&
               out.complete && out.removed == 4);
    WARD_CHECK(!home_close(f) && !open_outer(f, root, 0) && !attach(f, p));
    WARD_CHECK(!acct_archive_home_retire(f->d, id, release.id, &a, &out) && out.repeated &&
               out.complete);
    WARD_CHECK(!image(f, 1) && !acct_held(f->d) && f->d->tx.epoch == 3 && f->d->tx.issued == 2);
    WARD_CHECK(gone(f->dir, ".home-retired") && gone(f->dir, "home") &&
               !copy_at(p, &target, BOTH_DONE));
    return 0;
}

static int replay(int root)
{
    home_case f;
    peer_case p;
    WARD_CHECK(!open_outer(&f, root, 1) && !payload(f.dir, "home", 1));
    struct stat st;
    WARD_CHECK(!fstatat(f.dir, "home", &st, AT_SYMLINK_NOFOLLOW));
    const ino_t source = st.st_ino;
    ino_t target = 0;
    const acct_id id = {f.cfg.key, {f.cfg.key.id, 1}, 51, ACCT_ACCOUNTS};
    WARD_CHECK(!peer_create(&p, root, f.setup.ticket));
    if (direct) {
        WARD_CHECK(!attach(&f, &p) && !request(&f, source) && !home_close(&f));
    } else {
        WARD_CHECK(!home_close(&f) && !halt(root, &p, id, source, 1));
    }
    int committed = direct || (account_cut != AC_TX_BEGIN && account_cut != AC_TX_BUSY_PAGE);
    WARD_CHECK(!open_outer(&f, root, 0) && !image(&f, committed) && acct_held(f.d) == committed);
    ac_tx_result tx;
    WARD_CHECK(!acct_lookup(f.d, id, &tx) && tx.outcome == (committed ? AC_TX_NEW : AC_TX_OLD));
    WARD_CHECK(!both(&f, &p, source, &target, NONE));
    if (!committed) {
        ac_home_report report;
        WARD_CHECK(!attach(&f, &p) && home_step(&f, id, &report) != AC_HOME_OK && !report.action);
        ac_archive_compensate_result rejected;
        ac_archive_home_access a = home_access(&f, id, AC_HOME_COMPENSATE_OLD);
        WARD_CHECK(acct_archive_home_compensate(f.d, id, &a, &rejected) != ACCT_OK &&
                   !rejected.complete);
        WARD_CHECK(!both(&f, &p, source, &target, NONE));
        WARD_CHECK(!clear_tree(f.dir, "home") && !clear_tree(p.dir, ".home-stage"));
        WARD_CHECK(!home_close(&f));
        return peer_drop(&p);
    }
    WARD_CHECK(!home_close(&f));
    if (boundary != NONE)
        WARD_CHECK(!halt(root, &p, id, source, 0));
    int uncertain = boundary == TARGET_INTENT || boundary == TARGET_RENAME ||
                    boundary == SOURCE_INTENT || boundary == SOURCE_RENAME;
    progress = boundary;
    for (unsigned pass = 0; pass < 2; pass++) {
        WARD_CHECK(!open_outer(&f, root, 0) && !image(&f, 1) && acct_held(f.d));
        WARD_CHECK(!both(&f, &p, source, &target, progress));
        WARD_CHECK(!probe(&f, &p, id));
        backend = f.d->save;
        f.d->save = checkpoint;
        ac_home_report report;
        ac_home_notice notice;
        if (uncertain) {
            WARD_CHECK(!home_inspect(&f, id, &notice) && notice.progress == AC_HOME_UNRESOLVED);
            WARD_CHECK(home_step(&f, id, &report) == AC_HOME_UNKNOWN && !report.action);
            ac_archive_release_result release;
            WARD_CHECK(home_release(&f, id, 52, &release) != ACCT_OK && !release.id.number.number);
            WARD_CHECK(progress == boundary);
        } else {
            WARD_CHECK(!home_step(&f, id, &report) && !report.pending && report.restricted &&
                       report.attempt == 2 && progress == BOTH_DONE);
            WARD_CHECK(!home_inspect(&f, id, &notice) && notice.progress == AC_HOME_COMPLETE);
        }
        f.d->save = backend;
        WARD_CHECK(!both(&f, &p, source, &target, progress));
        WARD_CHECK(f.d->tx.issued == 1 && f.d->tx.epoch == 2 && acct_held(f.d));
        if (!pass)
            WARD_CHECK(!home_close(&f));
    }
    if (uncertain)
        WARD_CHECK(!clear_tree(f.dir, progress >= SOURCE_RENAME ? ".home-retired" : "home"));
    else
        WARD_CHECK(!release_pair(root, &f, &p, id, target));
    WARD_CHECK(!home_close(&f));
    WARD_CHECK(!clear_tree(p.dir, progress >= TARGET_RENAME ? "moved" : ".home-stage"));
    return peer_drop(&p);
}

/* Exercise all three tree limits at once. The deepest regular file
 * carries all bytes. The remaining 56 siblings are distinct empty files. */
enum shape { POPULATE, MATCH, CLEAR };
static int at_capacity(int parent, const char *name, enum shape action)
{
    if (action == POPULATE)
        WARD_CHECK(!mkdirat(parent, name, 0700));
    int fds[AC_STAGE_DEPTH];
    fds[0] = openat(parent, name, DIR_FLAGS);
    WARD_CHECK(fds[0] >= 0);
    if (action == POPULATE)
        WARD_CHECK(!fchmod(fds[0], 0750));
    struct stat st;
    WARD_CHECK(!fstat(fds[0], &st) && (st.st_mode & 07777u) == 0750);
    for (unsigned i = 0; i < AC_STAGE_ENTRIES - AC_STAGE_DEPTH; i++) {
        char leaf[] = "empty-00";
        leaf[6] = (char)('0' + i / 10);
        leaf[7] = (char)('0' + i % 10);
        WARD_CHECK(!ordinary(fds[0], leaf, S(""), action == POPULATE));
        if (action == CLEAR)
            WARD_CHECK(!unlinkat(fds[0], leaf, 0));
    }
    for (size_t i = 1; i < AC_STAGE_DEPTH; i++) {
        if (action == POPULATE)
            WARD_CHECK(!mkdirat(fds[i - 1], "deep", 0700));
        fds[i] = openat(fds[i - 1], "deep", DIR_FLAGS);
        WARD_CHECK(fds[i] >= 0 && !fstat(fds[i], &st) && (st.st_mode & 07777u) == 0700);
    }
    const int deepest = fds[AC_STAGE_DEPTH - 1];
    const int flags = action == POPULATE ? (O_WRONLY | O_CREAT | O_EXCL) : O_RDONLY;
    int fd = openat(deepest, ".binary", flags | O_NOFOLLOW | O_CLOEXEC, 0600);
    WARD_CHECK(fd >= 0);
    unsigned char expected[4096], actual[4096];
    _Static_assert(AC_STAGE_BYTES % 4096 == 0, "whole blocks");
    for (size_t b = 0; b < AC_STAGE_BYTES / sizeof(expected); b++) {
        for (size_t i = 0; i < sizeof(expected); i++)
            expected[i] = (unsigned char)(i + b);
        if (action == POPULATE)
            WARD_CHECK(write(fd, expected, sizeof(expected)) == (ssize_t)sizeof(expected));
        else
            WARD_CHECK(read(fd, actual, sizeof(actual)) == (ssize_t)sizeof(actual) &&
                       !memcmp(expected, actual, sizeof(expected)));
    }
    if (action == POPULATE)
        WARD_CHECK(!fchmod(fd, 0500) && !fsync(fd));
    WARD_CHECK(!fstat(fd, &st) && (st.st_mode & 07777u) == 0500 && st.st_size == AC_STAGE_BYTES &&
               !close(fd));
    if (action == CLEAR)
        WARD_CHECK(!unlinkat(deepest, ".binary", 0));
    for (size_t i = AC_STAGE_DEPTH; i > 0; i--) {
        WARD_CHECK(!close(fds[i - 1]));
        if (action == CLEAR)
            WARD_CHECK(
                !unlinkat(i == 1 ? parent : fds[i - 2], i == 1 ? name : "deep", AT_REMOVEDIR));
    }
    return 0;
}

static int maximum(int root)
{
    home_case f;
    peer_case p;
    WARD_CHECK(!open_outer(&f, root, 1) && !at_capacity(f.dir, "home", POPULATE));
    WARD_CHECK(!peer_create(&p, root, f.setup.ticket) && !attach(&f, &p));
    struct stat st;
    WARD_CHECK(!fstatat(f.dir, "home", &st, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(!request(&f, st.st_ino) && !home_close(&f));
    WARD_CHECK(!open_outer(&f, root, 0) && !image(&f, 1) && !attach(&f, &p));
    backend = f.d->save;
    f.d->save = checkpoint;
    const acct_id id = {f.cfg.key, {f.cfg.key.id, 1}, 51, ACCT_ACCOUNTS};
    ac_home_report out;
    WARD_CHECK(!home_step(&f, id, &out) && progress == BOTH_DONE && out.restricted && !out.pending);
    f.d->save = backend;
    WARD_CHECK(!at_capacity(f.dir, ".home-retired", MATCH) && !at_capacity(p.dir, "moved", MATCH));
    WARD_CHECK(!home_close(&f) && !open_outer(&f, root, 0) && !attach(&f, &p));
    ac_archive_release_result granted;
    WARD_CHECK(!home_release(&f, id, 52, &granted) && !acct_held(f.d));
    WARD_CHECK(!at_capacity(f.dir, ".home-retired", CLEAR) && !at_capacity(p.dir, "moved", CLEAR));
    WARD_CHECK(!home_close(&f) && !peer_drop(&p));
    return 0;
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    (void)home_create;
    (void)home_open;
    for (size_t i = 0; i < sizeof(observed) / sizeof(observed[0]); i++)
        if (same(observed[i].id, "mv11"))
            row = &observed[i];
    WARD_CHECK(row);
    WARD_CHECK(!home_suite(maximum));
    progress = NONE;
    direct = 1;
    WARD_CHECK(!home_suite(replay));
    direct = 0;
    const ac_tx_step phases[] = {AC_TX_BEGIN, AC_TX_BUSY_PAGE, AC_TX_PUBLISH, AC_TX_RECEIPT};
    for (size_t i = 0; i < sizeof(phases) / sizeof(phases[0]); i++) {
        account_cut = phases[i];
        progress = NONE;
        if (i < 2) {
            boundary = NONE;
            WARD_CHECK(!home_suite(replay));
        } else {
            for (boundary = TARGET_INTENT; boundary <= BOTH_DONE; boundary++) {
                progress = NONE;
                WARD_CHECK(!home_suite(replay));
            }
            /* The private copy has its final mode, but the destination
             * rename has not happened. This still lacks a result. */
            progress = NONE;
            boundary = TARGET_INTENT;
            prepared_mode = 1;
            WARD_CHECK(!home_suite(replay));
            prepared_mode = 0;
        }
    }
    return 0;
}
