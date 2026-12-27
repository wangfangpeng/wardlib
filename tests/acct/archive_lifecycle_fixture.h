#ifndef WARD_ACCT_ARCHIVE_LIFECYCLE_FIXTURE_H
#define WARD_ACCT_ARCHIVE_LIFECYCLE_FIXTURE_H

#include "archive_release_fixture.h"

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

#endif
