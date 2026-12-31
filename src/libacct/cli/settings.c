#include "settings.h"
#include "user_defaults.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    dev_t device;
    ino_t inode;
    size_t size;
    int present;
    char data[AC_LINE_BYTES];
} source;

typedef struct {
    source login, user;
} settings;

static int owned(const struct stat *st, int dir)
{
    if (st->st_uid != geteuid() || !st->st_nlink)
        return 0;
    if (dir)
        return S_ISDIR(st->st_mode) && (st->st_mode & 07777) == 0700;
    return S_ISREG(st->st_mode) && st->st_nlink == 1 && (st->st_mode & 07777) == 0600 &&
           st->st_size >= 0 && st->st_size <= AC_LINE_BYTES;
}

static int same_object(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size;
}

/* A missing file means built-ins. A null destination is the guard for writes:
 * reject any custom source until its generation participates in commit. */
static int read_source(int dir, const char *name, source *out)
{
    struct stat before, after;
    if (fstatat(dir, name, &before, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? 0 : 1;
    if (!owned(&before, 0))
        return 1;
    if (!out) {
        fputs("Custom defaults are read-only in this workspace.\n", stderr);
        return 2;
    }
    int file = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (file < 0)
        return 1;
    int error = fstat(file, &after) || !owned(&after, 0) || !same_object(&before, &after);
    size_t length = (size_t)before.st_size;
    while (!error && out->size < length) {
        ssize_t got = read(file, out->data + out->size, length - out->size);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            error = 1;
        else
            out->size += (size_t)got;
    }
    if (close(file) || error || fstatat(dir, name, &after, AT_SYMLINK_NOFOLLOW) ||
        !owned(&after, 0) || !same_object(&before, &after))
        return 1;
    out->present = 1;
    out->device = before.st_dev;
    out->inode = before.st_ino;
    return 0;
}

static int read_settings(int fd, settings *out)
{
    struct stat st;
    if (fstat(fd, &st) || !owned(&st, 1))
        return 1;
    int rc = read_source(fd, "login.defs", out ? &out->login : NULL);
    if (rc)
        return rc;
    int dir = openat(fd, "default", O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return errno == ENOENT ? 0 : 1;
    rc = fstat(dir, &st) || !owned(&st, 1) ? 1
                                           : read_source(dir, "useradd", out ? &out->user : NULL);
    return close(dir) ? 1 : rc;
}

int cli_builtin_only(int fd)
{
    return read_settings(fd, NULL);
}

static int unchanged(const source *a, const source *b)
{
    return a->present == b->present && a->device == b->device && a->inode == b->inode &&
           a->size == b->size && !memcmp(a->data, b->data, a->size);
}

static int problem(const char *path, ac_def_rc rc, size_t line, size_t other, const char *key)
{
    fprintf(stderr, "%s: %s %s at line %zu", path,
            rc == AC_DEF_DUPLICATE     ? "duplicate"
            : rc == AC_DEF_UNSUPPORTED ? "unsupported"
                                       : "invalid",
            key ? key : "setting", line);
    if (other)
        fprintf(stderr, " (related line %zu)", other);
    fputc('\n', stderr);
    return 1;
}

static int render(const settings *s, const ac_scratch *index, uint64_t epoch, char *text,
                  size_t *length)
{
    ac_defaults defs;
    ac_def_issue bad;
    ac_def_rc rc = ac_defaults_parse((ac_span){s->login.data, s->login.size}, epoch, &defs, &bad);
    if (rc) {
        static const char *const names[AC_DEF_KEYS + 1] = {[AC_DEF_CREATE_HOME] = "CREATE_HOME",
                                                           [AC_DEF_HOME_MODE] = "HOME_MODE",
                                                           [AC_DEF_UMASK] = "UMASK"};
        return problem("login.defs", rc, bad.line, bad.other_line, names[bad.key]);
    }
    ac_user_source src = {.file = {s->user.data, s->user.size},
                          .source = epoch,
                          .login = &defs,
                          .index = index,
                          .mail_default = AC_UD_MAIL_NO};
    ac_user_defaults parsed;
    ac_user_issue issue;
    rc = ac_user_defaults_read(&src, &parsed, &issue);
    if (rc) {
        static const char *const names[AC_UD_KEYS + 1] = {[AC_UD_HOME] = "HOME",
                                                          [AC_UD_SKEL] = "SKEL"};
        return problem("default/useradd", rc, issue.line, issue.previous, names[issue.key]);
    }
    if (defs.warnings)
        fprintf(stderr, "login.defs: %zu unknown settings, first at line %zu\n", defs.warnings,
                defs.first_unknown);
    if (parsed.warnings)
        fprintf(stderr, "default/useradd: %zu unknown settings, first at line %zu\n",
                parsed.warnings, parsed.first_unknown);
    const ac_span argv[] = {{"useradd", 7}, {"-D", 2}};
    ac_user_result result;
    if (ac_user_defaults_command(&src, argv, 2, text, AC_LINE_BYTES, &result, NULL) ||
        result.action != AC_UD_SHOW)
        return 1;
    *length = result.length;
    return 0;
}

/* Shared lock against cooperating workspace writers, two independent reads
 * of the optional inputs, no default-file edit or path expansion. The epoch
 * binds the group lookup only. Configurations are not transaction members. */
int cli_defaults(int fd, acct_domain *domain, const acct_actor *actor, int show)
{
    if (flock(fd, LOCK_SH | LOCK_NB))
        return 1;
    settings *pair = calloc(2, sizeof(*pair));
    char *text = malloc(AC_LINE_BYTES);
    size_t n = 0;
    acct_query query = {0};
    acct_view *view = NULL;
    acct_summary first, last;
    ac_scratch index;
    int error = !pair || !text || acct_snapshot(domain, actor, &query, &view) != ACCT_OK ||
                acct_status(view, &first) != ACCT_OK ||
                ac_api_read_index(view, &index) != ACCT_OK || read_settings(fd, pair) ||
                render(pair, &index, first.epoch, text, &n);
    acct_view_drop(&view);
    if (!error)
        error = read_settings(fd, pair + 1) || !unchanged(&pair[0].login, &pair[1].login) ||
                !unchanged(&pair[0].user, &pair[1].user) ||
                acct_snapshot(domain, actor, &query, &view) != ACCT_OK ||
                acct_status(view, &last) != ACCT_OK || last.epoch != first.epoch;
    acct_view_drop(&view);
    free(pair);
    if (flock(fd, LOCK_UN))
        error = 1;
    if (!error && show)
        error = fwrite(text, 1, n, stdout) != n || fflush(stdout);
    free(text);
    return error;
}
