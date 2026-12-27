#include "archive_home_fixture.h"
#include <stdio.h>

/* Reuse the measured argv, including order and repeated spellings. Synthetic
 * ownership is intentionally never transferred to any real account. */
typedef struct {
    const char *id, *create, *mask, *mode, *preset;
    acct_rc parsed;
    unsigned bits;
    const char *path, *template, *args[AC_CMD_ARGS + 1];
} vector;
#define HOME_CASE(id, create, mask, mode, preset, rc, bits, path, source, ...)                     \
    {id, create, mask, mode, preset, ACCT_##rc, bits, path, source, {__VA_ARGS__}},
static const vector vectors[] = {
#include "home_vectors.inc"
};
#undef HOME_CASE
_Static_assert(sizeof(vectors) / sizeof(*vectors) == 30, "expected 30 observations");
static const vector *row;

static ac_span span(const char *s)
{
    return (ac_span){s, strlen(s)};
}

static int preset(const char *s)
{
    return !strcmp(row->preset, s);
}

static int seed_group(home_case *f)
{
    const ac_change group = {.kind = AC_GROUP_CREATE, .name = S("staff"), .id = 1000};
    acct_id id;
    acct_view *v = NULL;
    acct_plan *p = NULL;
    WARD_CHECK(!acct_issue_op(f->d, 1, ACCT_GROUPS, 500, &id));
    WARD_CHECK(!acct_snapshot(f->d, &id, &v) && !acct_prepare(f->d, v, &group, 1, &p));
    acct_view_drop(&v);
    ac_tx_result receipt;
    WARD_CHECK(!acct_apply(f->d, &p, &receipt) && receipt.outcome == AC_TX_NEW);
    return 0;
}

static int tree_file(int dir, const char *name, mode_t mode, ac_span content, int prepare)
{
    int flags = prepare ? O_WRONLY | O_CREAT | O_EXCL : O_RDONLY;
    int fd = openat(dir, name, flags | O_CLOEXEC | O_NOFOLLOW, 0600);
    WARD_CHECK(fd >= 0);
    if (prepare) {
        WARD_CHECK(write(fd, content.data, content.size) == (ssize_t)content.size);
        WARD_CHECK(!fchmod(fd, mode) && !fsync(fd));
    } else {
        char bytes[16];
        struct stat st;
        WARD_CHECK(!fstat(fd, &st) && S_ISREG(st.st_mode) && (st.st_mode & 07777u) == mode &&
                   st.st_uid == geteuid() && st.st_nlink == 1);
        WARD_CHECK(read(fd, bytes, sizeof(bytes)) == (ssize_t)content.size &&
                   !memcmp(bytes, content.data, content.size));
    }
    WARD_CHECK(!close(fd));
    return 0;
}

static int tree(int dir, int prepare)
{
    if (!strcmp(row->template, "/etc/alt"))
        return tree_file(dir, "item", 0644, S("alternate\n"), prepare);
    if (preset("blank"))
        return 0;
    WARD_CHECK(!tree_file(dir, ".note", 0640, S("\0A\377B"), prepare));
    if (prepare)
        WARD_CHECK(!mkdirat(dir, "sub", 0700));
    int sub = openat(dir, "sub", DIR_FLAGS);
    struct stat st;
    WARD_CHECK(sub >= 0);
    if (prepare)
        WARD_CHECK(!fchmod(sub, 0750));
    WARD_CHECK(!fstat(sub, &st) && (st.st_mode & 07777u) == 0750);
    WARD_CHECK(!tree_file(sub, "file", 0755, S("nested\n"), prepare));
    WARD_CHECK(!close(sub));
    return 0;
}

static int tidy(int dir, const char *leaf)
{
    int fd = openat(dir, leaf, DIR_FLAGS);
    WARD_CHECK(fd >= 0 && !unlinkat(fd, ".note", 0));
    int sub = openat(fd, "sub", DIR_FLAGS);
    WARD_CHECK(sub >= 0 && !unlinkat(sub, "file", 0) && !close(sub));
    WARD_CHECK(!unlinkat(fd, "sub", AT_REMOVEDIR) && !close(fd));
    return 0;
}

static int template_setup(int dir)
{
    int source = openat(dir, "skel", DIR_FLAGS);
    WARD_CHECK(source >= 0);
    int missing = preset("missing") || preset("implicit") || preset("configured") ||
                  !strcmp(row->template, "/etc/absent");
    WARD_CHECK(!unlinkat(source, "item", 0));
    if (!missing && row->bits)
        WARD_CHECK(!tree(source, 1));
    WARD_CHECK(!close(source));
    if (missing)
        WARD_CHECK(!unlinkat(dir, "skel", AT_REMOVEDIR));
    if (preset("occupied") || preset("same"))
        WARD_CHECK(!mkdirat(dir, "home", 0700));
    if (preset("link") || preset("absent_link"))
        WARD_CHECK(!symlinkat(preset("link") ? "skel" : "absent", dir, "home"));
    if (preset("leaf")) {
        int fd = openat(dir, "home", O_CREAT | O_EXCL | O_CLOEXEC | O_WRONLY | O_NOFOLLOW, 0600);
        WARD_CHECK(fd >= 0 && write(fd, "kept", 4) == 4 && !close(fd));
    }
    return 0;
}

static int installed(home_case *f, acct_id id)
{
    ac_home_notice notice;
    ac_home_report report;
    WARD_CHECK(home_inspect(f, id, &notice) == AC_HOME_OK && notice.account == AC_TX_NEW &&
               notice.progress == AC_HOME_WAITING && notice.restricted);
    WARD_CHECK(home_step(f, id, &report) == AC_HOME_OK && !report.pending && report.restricted);
    WARD_CHECK(!home_close(f));
    return 0;
}

static int delivered(home_case *f, acct_id id)
{
    ac_home_notice notice;
    WARD_CHECK(!home_inspect(f, id, &notice) && notice.progress == AC_HOME_COMPLETE &&
               notice.restricted);
    int dir = openat(f->dir, "home", DIR_FLAGS);
    struct stat st;
    WARD_CHECK(dir >= 0 && !fstat(dir, &st) && (st.st_mode & 0777u) == row->bits);
    WARD_CHECK(!tree(dir, 0));
    if (!strcmp(row->template, "/etc/alt") || preset("blank"))
        WARD_CHECK(fstatat(dir, ".note", &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
    if (strcmp(row->template, "/etc/alt"))
        WARD_CHECK(fstatat(dir, "item", &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
    WARD_CHECK(!close(dir));
    return 0;
}

static int replay(int root)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !seed_group(&f) && !template_setup(f.dir));
    f.creation.ceiling = 2000;
    f.creation.allow_no_log_init = 1;
    char file[200], login[160];
    int selected = strcmp(row->mode, "-") != 0;
    int n = snprintf(login, sizeof(login),
                     "UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\n"
                     "CREATE_HOME %s\nUMASK %s\n%s%s%s",
                     row->create, row->mask, selected ? "HOME_MODE " : "",
                     selected ? row->mode : "", selected ? "\n" : "");
    WARD_CHECK(n > 0 && (size_t)n < sizeof(login));
    n = snprintf(file, sizeof(file),
                 "HOME=/home\nSHELL=/bin/sh\nGROUP=1000\n%sCREATE_MAIL_SPOOL=no\n%s",
                 preset("implicit")     ? ""
                 : preset("configured") ? "SKEL=/etc/absent\n"
                                        : "SKEL=/etc/skel\n",
                 preset("missing") ? "SKEL=/etc/absent\n" : "");
    WARD_CHECK(n > 0 && (size_t)n < sizeof(file));
    f.creation.file = span(file);
    f.setup.login = span(login);
    f.setup.home = span(row->path);
    f.setup.skel = span(row->template);
    ac_span args[AC_CMD_ARGS];
    size_t count = 0;
    while (row->args[count]) {
        WARD_CHECK(count < AC_CMD_ARGS);
        args[count] = span(row->args[count]);
        ++count;
    }
    struct stat original;
    int occupied = fstatat(f.dir, "home", &original, AT_SYMLINK_NOFOLLOW) == 0;
    WARD_CHECK(occupied || errno == ENOENT);
    ac_archive_home_result out;
    acct_rc rc = ac_archive_useradd(&f.profile, &f.setup, args, count, 2, 500, &out);
    int missing = preset("implicit") || !strcmp(row->template, "/etc/absent");
    int create = row->bits != 0;
    int accepted = !row->parsed && !(create && (missing || occupied));
    if (row->parsed) {
        WARD_CHECK(rc == row->parsed && out.exit_code != AC_HOME_EXIT_DIRECTORY);
    } else if (!accepted) {
        WARD_CHECK(rc && out.exit_code == AC_HOME_EXIT_DIRECTORY &&
                   out.cause == (occupied ? AC_STAGE_OCCUPIED : AC_STAGE_MISSING));
    } else {
        WARD_CHECK(!rc && out.edit.receipt.outcome == AC_TX_NEW);
    }
    WARD_CHECK(!home_close(&f) && !home_open(&f, root, 0));
    ac_record record;
    ac_id_result found = ac_image_find(f.d->current, AC_PASSWD, S("sample"), &record, NULL);
    WARD_CHECK(f.d->tx.epoch == (accepted ? 3u : 2u));
    if (accepted) {
        WARD_CHECK(!found && record.fields[2].size == 4 &&
                   !memcmp(record.fields[2].data, "1001", 4) && record.fields[3].size == 4 &&
                   !memcmp(record.fields[3].data, "1000", 4) &&
                   record.fields[5].size == strlen(row->path) &&
                   !memcmp(record.fields[5].data, row->path, record.fields[5].size));
        if (create) {
            WARD_CHECK(!installed(&f, out.edit.id));
            WARD_CHECK(!home_open(&f, root, 0) && !delivered(&f, out.edit.id));
        }
    } else {
        WARD_CHECK(found == AC_ID_MISSING);
    }
    if (create && !missing && !strcmp(row->template, "/etc/skel")) {
        WARD_CHECK(!tidy(f.dir, "skel"));
        if (accepted)
            WARD_CHECK(!tidy(f.dir, "home"));
    }
    if (occupied) {
        struct stat same;
        WARD_CHECK(!fstatat(f.dir, "home", &same, AT_SYMLINK_NOFOLLOW) &&
                   same.st_dev == original.st_dev && same.st_ino == original.st_ino &&
                   same.st_mode == original.st_mode && same.st_size == original.st_size);
        if (!S_ISDIR(same.st_mode))
            WARD_CHECK(!unlinkat(f.dir, "home", 0));
    } else if (!accepted || !create) {
        struct stat absent;
        WARD_CHECK(fstatat(f.dir, "home", &absent, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
    }
    WARD_CHECK(!home_close(&f));
    return 0;
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    (void)home_create;
    for (size_t i = 0; i < sizeof(vectors) / sizeof(*vectors); ++i) {
        row = &vectors[i];
        if (home_suite(replay)) {
            (void)fputs(row->id, stderr);
            (void)fputs(" archive home case failed\n", stderr);
            return 1;
        }
    }
    return 0;
}
