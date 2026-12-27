#include "archive_lifecycle.h"
#include "archive_release_fixture.h"
#include "option_probes.h"

static const ac_span outer[AC_TABLES] = {
    S("root:x:0:0::/root:/bin/sh\nouter:x:1000:1000::/home/outer:/bin/sh\n"),
    S("root:!:::::::\nouter:!FIXTURE:::::::\n"), S("root:x:0:\nbase:x:1000:\naux:x:1002:\n"),
    S("root:!::\nbase:!::\naux:!::\n")};
typedef struct {
    const char *id, *preset;
    int code;
    const char *args[AC_CMD_ARGS + 1];
} lifecycle;
#define LIFECYCLE(id, preset, code, ...) {id, preset, code, {__VA_ARGS__}},
static const lifecycle observed[] = {
#include "home_lifecycle.inc"
};
#undef LIFECYCLE
_Static_assert(sizeof(observed) / sizeof(*observed) == 18, "frozen home lifecycle");
static const lifecycle *row;
static const option_probe *probe;

static int open_outer(home_case *f, int root, int fresh)
{
    WARD_CHECK(!home_open_from(f, root, fresh ? outer : NULL));
    f->creation.ceiling = 3000;
    f->creation.file = S("HOME=/home\nGROUP=1000\nSHELL=/bin/sh\nSKEL=/etc/"
                         "skel\nLOG_INIT=no\nCREATE_MAIL_SPOOL=no\n");
    f->setup.login = S("GID_MIN 1000\nGID_MAX 1010\nUID_MIN 1000\nUID_MAX 1010\n"
                       "CREATE_HOME no\nUSERGROUPS_ENAB no\nUMASK 022\n");
    WARD_CHECK(!ac_defaults_parse(f->setup.login, f->setup.login_source, &f->creation.login, NULL));
    return 0;
}

static int same(const char *s, const char *t)
{
    return !strcmp(s, t);
}

static ac_span span(const char *s)
{
    return (ac_span){s, strlen(s)};
}

static int ordinary(int dir, const char *name, ac_span content, int write_it)
{
    int flags = write_it ? O_WRONLY | O_CREAT | O_EXCL : O_RDONLY;
    int fd = openat(dir, name, flags | O_CLOEXEC | O_NOFOLLOW, 0600);
    WARD_CHECK(fd >= 0);
    if (write_it)
        WARD_CHECK(write(fd, content.data, content.size) == (ssize_t)content.size && !fsync(fd));
    else {
        char bytes[32];
        WARD_CHECK(read(fd, bytes, sizeof(bytes)) == (ssize_t)content.size &&
                   !memcmp(bytes, content.data, content.size));
    }
    WARD_CHECK(!close(fd));
    return 0;
}

static int payload(int dir, const char *name, int fill)
{
    if (fill)
        WARD_CHECK(!mkdirat(dir, name, 0700));
    int tree = openat(dir, name, DIR_FLAGS);
    WARD_CHECK(tree >= 0);
    if (fill)
        WARD_CHECK(!fchmod(tree, 0750));
    struct stat st;
    WARD_CHECK(!fstat(tree, &st) && (st.st_mode & 07777u) == 0750 && st.st_uid == geteuid());
    if (!same(row->preset, "empty")) {
        WARD_CHECK(!ordinary(tree, "file", S("sample\n"), fill));
        if (fill)
            WARD_CHECK(!mkdirat(tree, "deep", 0700));
        int sub = openat(tree, "deep", DIR_FLAGS);
        WARD_CHECK(sub >= 0 && !ordinary(sub, ".note", S("child\n"), fill) && !close(sub));
    } else {
        WARD_CHECK(fstatat(tree, "file", &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
        WARD_CHECK(fstatat(tree, "deep", &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
    }
    WARD_CHECK(!close(tree));
    return 0;
}

static int gone(int dir, const char *name)
{
    struct stat st;
    return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT;
}

static int clear_tree(int dir, const char *leaf)
{
    int tree = openat(dir, leaf, DIR_FLAGS);
    WARD_CHECK(tree >= 0);
    if (!same(row->preset, "empty")) {
        int deep = openat(tree, "deep", DIR_FLAGS);
        WARD_CHECK(deep >= 0 && !unlinkat(deep, ".note", 0) && !close(deep));
        WARD_CHECK(!unlinkat(tree, "deep", AT_REMOVEDIR) && !unlinkat(tree, "file", 0));
    }
    WARD_CHECK(!close(tree) && !unlinkat(dir, leaf, AT_REMOVEDIR));
    return 0;
}

static int install_release(home_case *f, int root, acct_id id)
{
    ac_home_notice n;
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_WAITING && n.restricted);
    ac_home_report report;
    WARD_CHECK(!home_step(f, id, &report) && report.restricted && !report.pending);
    WARD_CHECK(!home_close(f) && !open_outer(f, root, 0));
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_COMPLETE && n.restricted);
    ac_archive_release_result release;
    WARD_CHECK(!home_release(f, id, 70, &release) && !release.repeated &&
               release.receipt.outcome == AC_TX_NEW);
    WARD_CHECK(!home_close(f) && !open_outer(f, root, 0));
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_RELEASED && !n.restricted &&
               n.related_request == 70 && n.related_scope == ACCT_HOME_RELEASE);
    return 0;
}

static int creation_probe(int root)
{
    home_case f;
    WARD_CHECK(!open_outer(&f, root, 1));
    int explicit_template = same(probe->id, "useradd.12");
    f.setup.skel = explicit_template ? S("/home/template") : S("/etc/skel");
    f.setup.home = S("/home/extra");
    int skel = openat(f.dir, "skel", DIR_FLAGS);
    WARD_CHECK(skel >= 0 && !unlinkat(skel, "item", 0));
    if (explicit_template)
        WARD_CHECK(!ordinary(skel, "test", S("sample\n"), 1));
    WARD_CHECK(!close(skel));
    ac_span args[AC_CMD_ARGS];
    size_t argc = probe_arguments(probe, args);
    WARD_CHECK(argc);
    ac_archive_home_result out;
    acct_rc rc = ac_archive_useradd(&f.profile, &f.setup, args, argc, 55, 500, &out);
    WARD_CHECK(!home_close(&f) && !open_outer(&f, root, 0));
    ac_record record;
    ac_id_result status = ac_image_find(f.d->current, AC_PASSWD, S("extra"), &record, NULL);
    if (same(probe->probe, "primary")) {
        WARD_CHECK(!probe->code && !rc && out.edit.receipt.outcome == AC_TX_NEW && !status);
        WARD_CHECK(record.fields[5].size == 11 &&
                   !memcmp(record.fields[5].data, "/home/extra", 11));
        WARD_CHECK(!install_release(&f, root, out.edit.id));
        int home = openat(f.dir, "home", DIR_FLAGS);
        WARD_CHECK(home >= 0);
        if (explicit_template) {
            WARD_CHECK(same(probe->home, "template") && !ordinary(home, "test", S("sample\n"), 0));
            WARD_CHECK(!unlinkat(home, "test", 0));
        } else
            WARD_CHECK(same(probe->home, "created") && gone(home, "test"));
        WARD_CHECK(!close(home));
    } else {
        WARD_CHECK(probe->code == 2 && rc == ACCT_FORMAT && status == AC_ID_MISSING &&
                   f.d->tx.epoch == 1 && gone(f.dir, "home") && gone(f.dir, ".home-stage"));
    }
    if (explicit_template) {
        skel = openat(f.dir, "skel", DIR_FLAGS);
        WARD_CHECK(skel >= 0 && !unlinkat(skel, "test", 0) && !close(skel));
    }
    WARD_CHECK(!home_close(&f));
    return 0;
}

/* The trusted test monitor maps physical ownership to one logical UID.
 * Foreign contents never become a source for automatic handoff. */
static int replay(int root)
{
    home_case f;
    WARD_CHECK(!open_outer(&f, root, 1));
    int move = same(row->args[0], "usermod");
    int missing = same(row->preset, "missing");
    int foreign = same(row->preset, "other");
    int occupied = same(row->preset, "occupied");
    int leaf = same(row->preset, "leaf");
    int cross = same(row->id, "mv11");
    int unchanged = same(row->id, "mv10");
    int ordinary_edit = same(row->id, "mv12") || same(row->id, "rm06");
    int absent_parent = same(row->id, "mv07");
    const char *destination = same(row->id, "local-short")  ? "/home/B4"
                              : same(row->id, "local-long") ? "/home/team-b"
                                                            : "/home/moved";
    int refuse =
        foreign || occupied || leaf || absent_parent || cross || row->code == 2 || row->code == 6;
    int active = !refuse && !ordinary_edit && !missing && !unchanged;
    struct stat old = {0};
    if (!missing) {
        WARD_CHECK(!payload(f.dir, "home", 1));
        WARD_CHECK(!fstatat(f.dir, "home", &old, AT_SYMLINK_NOFOLLOW));
    }
    if (occupied) {
        WARD_CHECK(!mkdirat(f.dir, "moved", 0700));
        int fd = openat(f.dir, "moved", DIR_FLAGS);
        WARD_CHECK(fd >= 0 && !ordinary(fd, "kept", S("kept\n"), 1) && !close(fd));
    }
    if (leaf)
        WARD_CHECK(!ordinary(f.dir, "moved", S("kept\n"), 1));
    ac_id_snapshot s;
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("outer"), &s));
    ac_archive_lifecycle_setup setup = {.owner = s.target.owner,
                                        .epoch = f.d->tx.epoch,
                                        .config = s.version.config,
                                        .ticket = f.setup.ticket,
                                        .uid = foreign ? 1001u : 1000u,
                                        .from = S("/home/outer"),
                                        .never_bound = missing,
                                        .parent_absent = absent_parent,
                                        .source_inode = (uint64_t)old.st_ino};
    if (move)
        setup.to = span(cross           ? "/work/view/moved"
                        : absent_parent ? "/home/missing/moved"
                        : unchanged     ? "/home/outer"
                                        : destination);
    ac_span args[AC_CMD_ARGS];
    size_t count = 0;
    while (row->args[count]) {
        WARD_CHECK(count < AC_CMD_ARGS);
        args[count] = span(row->args[count]);
        ++count;
    }
    ac_archive_lifecycle_result out;
    acct_rc rc = ac_archive_lifecycle(&f.profile, &setup, args, count, 55, 500, &out);
    if (refuse) {
        WARD_CHECK(rc && out.edit.receipt.outcome != AC_TX_NEW);
        if (row->code == 2 || row->code == 6)
            WARD_CHECK(out.exit_code == row->code);
        else if (!cross)
            WARD_CHECK(out.exit_code == AC_HOME_EXIT_DIRECTORY);
    } else if (unchanged) {
        WARD_CHECK(!rc && !out.exit_code && !out.warning && !out.edit.id.number.number);
    } else {
        WARD_CHECK(!rc && out.edit.receipt.outcome == AC_TX_NEW && out.warning == missing);
        WARD_CHECK(out.exit_code == (active ? AC_HOME_NO_EXIT : 0));
    }
    WARD_CHECK(!home_close(&f) && !open_outer(&f, root, 0));
    WARD_CHECK(f.d->tx.epoch == (refuse || unchanged ? 1u : 2u) && acct_held(f.d) == active);
    if (active) {
        WARD_CHECK(!payload(f.dir, "home", 0) && gone(f.dir, "moved") &&
                   gone(f.dir, ".home-retired"));
        WARD_CHECK(!install_release(&f, root, out.edit.id));
        if (move) {
            /* Re-select the released logical path. Only the new physical position exists. */
            setup.from = setup.to;
            setup.previous = setup.ticket;
            setup.ticket = 99;
            setup.source_inode = 0;
            setup.epoch = f.d->tx.epoch;
            uint64_t issued = f.d->tx.issued;
            WARD_CHECK(!ac_archive_lifecycle(&f.profile, &setup, args, count, 95, 500, &out));
            WARD_CHECK(!out.exit_code && !out.warning && !out.edit.id.number.number &&
                       f.d->tx.issued == issued && f.d->tx.epoch == setup.epoch && !acct_held(f.d));
        }
    }
    ac_record after;
    ac_id_result found = ac_image_find(f.d->current, AC_PASSWD, S("outer"), &after, NULL);
    ac_id_snapshot last;
    if (!refuse && !move) {
        WARD_CHECK(found == AC_ID_MISSING &&
                   ac_image_find(f.d->current, AC_SHADOW, S("outer"), &after, NULL) ==
                       AC_ID_MISSING &&
                   ac_id_read(&f.d->current->ids, S("outer"), &last) == AC_ID_MISSING);
    } else {
        const char *path = refuse || unchanged ? "/home/outer" : destination;
        WARD_CHECK(!found && after.fields[5].size == strlen(path) &&
                   !memcmp(after.fields[5].data, path, strlen(path)));
        WARD_CHECK(!ac_id_read(&f.d->current->ids, S("outer"), &last) &&
                   last.target.owner.serial == s.target.owner.serial &&
                   last.target.owner.account == s.target.owner.account);
    }
    if (!missing) {
        const char *where = active ? (move ? "moved" : ".home-retired") : "home";
        struct stat now;
        WARD_CHECK(!fstatat(f.dir, where, &now, AT_SYMLINK_NOFOLLOW) && now.st_dev == old.st_dev &&
                   now.st_ino == old.st_ino);
        WARD_CHECK(!payload(f.dir, where, 0));
        WARD_CHECK(!clear_tree(f.dir, where));
    }
    if (occupied) {
        int fd = openat(f.dir, "moved", DIR_FLAGS);
        WARD_CHECK(fd >= 0 && !ordinary(fd, "kept", S("kept\n"), 0));
        WARD_CHECK(!unlinkat(fd, "kept", 0) && !close(fd) &&
                   !unlinkat(f.dir, "moved", AT_REMOVEDIR));
    }
    if (leaf)
        WARD_CHECK(!ordinary(f.dir, "moved", S("kept\n"), 0) && !unlinkat(f.dir, "moved", 0));
    WARD_CHECK(gone(f.dir, "home") && gone(f.dir, "moved") && gone(f.dir, ".home-retired"));
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int run_row(const lifecycle *entry)
{
    row = entry;
    if (home_suite(replay)) {
        (void)fputs(row->id, stderr);
        (void)fputs(" lifecycle replay failed\n", stderr);
        return 1;
    }
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    (void)home_create;
    (void)home_open;
    int failed = 0;
    for (size_t i = 0; i < sizeof(observed) / sizeof(*observed); ++i)
        failed |= run_row(&observed[i]);
    /* Arbitrary authorized logical leaves, separate from the original observations. */
    const lifecycle variants[] = {
        {"local-short", "tree", 0, {"usermod", "-m", "-d/home/B4", "outer"}},
        {"local-long", "tree", 0, {"usermod", "--home=/home/team-b", "--move-home", "outer"}}};
    for (size_t i = 0; i < sizeof(variants) / sizeof(*variants); ++i)
        failed |= run_row(&variants[i]);
    unsigned count = 0;
    for (size_t i = 0; i < PROBE_COUNT; ++i) {
        probe = &probes[i];
        if (same(probe->id, "useradd.12") || same(probe->id, "useradd.15")) {
            if (home_suite(creation_probe)) {
                (void)fputs(probe->id, stderr);
                (void)fputs(" creation replay failed\n", stderr);
                failed = 1;
            }
            ++count;
        }
        if (same(probe->id, "usermod.11") || same(probe->id, "userdel.03")) {
            lifecycle separate = {.id = probe->id, .preset = "tree", .code = probe->code};
            for (size_t j = 0; j < AC_CMD_ARGS; ++j)
                separate.args[j] = probe->args[j];
            failed |= run_row(&separate);
            ++count;
        }
    }
    WARD_CHECK(count == 8 && !failed);
    return 0;
}
