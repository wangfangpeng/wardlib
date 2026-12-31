/* Closed synthetic migration set. The input inventory and admitted account
 * tables live in different directories. No operating-system account lookup. */
#include "api_disk.h"
#include "api_state.h"
#include "ward_test.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define S(s) ((ac_span){s, sizeof(s) - 1})
#define DIRECTORY_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define PASSWORD "root:x:0:0::/:/bin/sh\n"
#define AGE "root:!:1:0:90:7:::\n"
#define GROUP "root:x:0:\n"
#define PROTECTED "root:!::\n"

typedef struct {
    acct_config cfg;
    acct_actor actor;
    acct_domain *d;
    acct_view *v;
    ac_image *copy;
    ad_candidate_files *proof;
    int dir;
} fixture;

static acct_rc current(void *ctx, acct_actor *a)
{
    *a = *(acct_actor *)ctx;
    return ACCT_OK;
}

static int file(int fd, const char *name, const char *data, mode_t mode)
{
    int dst = openat(fd, name, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, mode);
    size_t n = strlen(data);
    WARD_CHECK(dst >= 0 && write(dst, data, n) == (ssize_t)n && !fchmod(dst, mode));
    return close(dst);
}

static int candidate(int dir)
{
    WARD_CHECK(!file(dir, "passwd", PASSWORD, 0644));
    WARD_CHECK(!file(dir, "shadow", AGE, 0600));
    WARD_CHECK(!file(dir, "group", GROUP, 0644));
    if (ACCT_GSHADOW)
        WARD_CHECK(!file(dir, "gshadow", PROTECTED, 0600));
    return 0;
}

static int view(fixture *f)
{
    acct_view_drop(&f->v);
    acct_query q = {0};
    WARD_CHECK(acct_snapshot(f->d, &f->actor, &q, &f->v) == ACCT_OK);
    memcpy(f->copy, f->v->image, sizeof(*f->copy));
    return 0;
}

static int start(fixture *f)
{
    char path[] = "migration-files.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, DIRECTORY_FLAGS);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, ACCT_GSHADOW) == ACCT_OK);
    WARD_CHECK(!mkdirat(fd, "candidate", 0700));
    f->dir = openat(fd, "candidate", DIRECTORY_FLAGS);
    WARD_CHECK(f->dir >= 0 && !candidate(f->dir));
    f->actor = (acct_actor){
        .role = ACCT_MIGRATE, .grant = 1, .session = 2, .service = 3, .now = 5, .expires = 500};
    f->cfg = (acct_config){.fd = fd,
                           .gshadow = ACCT_GSHADOW,
                           .context = &f->actor,
                           .current = current,
                           .retention = 86400,
                           .recipients = 1,
                           .supported_schemes = 1u << AC_SCHEME_SM3};
    f->copy = malloc(sizeof(*f->copy));
    WARD_CHECK(f->copy && acct_open(&f->cfg, &f->d) == ACCT_OK && !view(f));
    return 0;
}

static int finish(fixture *f)
{
    ad_candidate_drop(&f->proof);
    ad_candidate_drop(&f->proof);
    WARD_CHECK(!f->proof);
    ac_image_clear(f->copy);
    free(f->copy);
    acct_view_drop(&f->v);
    acct_close(&f->d);
    WARD_CHECK(!f->d && !close(f->dir) && !close(f->cfg.fd));
    return 0;
}

static int pin(fixture *f)
{
    WARD_CHECK(!f->proof && ad_candidate_pin(f->v, f->copy, &f->proof) == ACCT_OK && f->proof);
    WARD_CHECK(ad_candidate_current(f->v, f->proof) == ACCT_OK &&
               ad_candidate_current(f->v, f->proof) == ACCT_OK);
    WARD_CHECK(!memcmp(&f->copy->ids, &f->v->image->ids, sizeof(f->copy->ids)) &&
               !memcmp(f->copy->history, f->v->image->history, sizeof(f->copy->history)));
    return 0;
}

enum fault {
    EXTRA,
    EXTRA_DIRECTORY,
    EXTRA_PROTECTED,
    MISSING,
    WRONG_MODE,
    PARENT_MODE,
    LINK,
    HARD_LINK,
    FIFO,
    WRONG_KIND,
    TOO_BIG,
    WRONG_UID,
    BAD_SHADOW,
    BAD_GROUP,
    BAD_PAIR,
    BAD_FRAGMENT,
    REPLACE_IDENTICAL,
    RENAME_DIRECTORY,
    EDIT_SAME_SIZE,
    LOGIN_CHANGED,
    USER_CHANGED,
    END
};

static int damage(fixture *f, enum fault fault)
{
    int root = f->cfg.fd, dir = f->dir;
    switch (fault) {
    case EXTRA:
        return file(dir, "opasswd", "", 0600);
    case EXTRA_DIRECTORY:
        return mkdirat(dir, "backup", 0700);
    case EXTRA_PROTECTED:
        return file(dir, ACCT_GSHADOW ? "gshadow-" : "gshadow", PROTECTED, 0600);
    case MISSING:
        return unlinkat(dir, "passwd", 0);
    case WRONG_MODE:
        return fchmodat(dir, "shadow", 0644, 0);
    case PARENT_MODE:
        return fchmod(dir, 0755);
    case LINK:
        WARD_CHECK(!unlinkat(dir, "group", 0));
        return symlinkat("../group", dir, "group");
    case HARD_LINK:
        return linkat(dir, "group", root, "shared", 0);
    case FIFO:
        WARD_CHECK(!unlinkat(dir, "group", 0));
        return mkfifoat(dir, "group", 0644);
    case WRONG_KIND:
        WARD_CHECK(!unlinkat(dir, "passwd", 0));
        return mkdirat(dir, "passwd", 0700);
    case TOO_BIG: {
        int fd = openat(dir, "group", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        WARD_CHECK(fd >= 0 && !ftruncate(fd, AC_TABLE_BYTES + 1));
        return close(fd);
    }
    case WRONG_UID:
        return file(dir, "passwd", PASSWORD "foreign:x:1234:0::/home/foreign:/bin/sh\n", 0644);
    case BAD_SHADOW:
        return file(dir, "shadow", "root:!:one::::::\n", 0600);
    case BAD_GROUP:
        return file(dir, "group", "root:x:0:unknown\n", 0644);
    case BAD_PAIR:
        if (ACCT_GSHADOW)
            return file(dir, "gshadow", "root:!::root\n", 0600);
        return file(dir, "group", "other:x:1701:\n", 0644);
    case BAD_FRAGMENT:
        return file(dir, "group", GROUP GROUP, 0644);
    case REPLACE_IDENTICAL:
        WARD_CHECK(!renameat(dir, "shadow", root, "older"));
        return file(dir, "shadow", AGE, 0600);
    case RENAME_DIRECTORY: {
        WARD_CHECK(!renameat(root, "candidate", root, "earlier") &&
                   !mkdirat(root, "candidate", 0700));
        int fresh = openat(root, "candidate", DIRECTORY_FLAGS);
        WARD_CHECK(fresh >= 0 && !candidate(fresh));
        return close(fresh);
    }
    case EDIT_SAME_SIZE:
        return file(dir, "shadow", "root:!:2:0:90:7:::\n", 0600);
    case LOGIN_CHANGED:
        return file(root, "login.defs", "MAX_MEMBERS_PER_GROUP 1\n", 0600);
    case USER_CHANGED: {
        WARD_CHECK(!mkdirat(root, "default", 0700));
        int d = openat(root, "default", DIRECTORY_FLAGS);
        WARD_CHECK(d >= 0 && !file(d, "useradd", "GROUP=0\n", 0600));
        return close(d);
    }
    case END:
        break;
    }
    return 1;
}

static int mutation(enum fault fault)
{
    fixture f = {0};
    WARD_CHECK(!start(&f) && !pin(&f));
    WARD_CHECK(!damage(&f, fault));
    WARD_CHECK(ad_candidate_current(f.v, f.proof) != ACCT_OK);
    ad_candidate_drop(&f.proof);
    memcpy(f.copy, f.v->image, sizeof(*f.copy));
    if (fault < REPLACE_IDENTICAL) {
        acct_rc rc = ad_candidate_pin(f.v, f.copy, &f.proof);
        WARD_CHECK(rc != ACCT_OK && !f.proof && !memcmp(f.copy, f.v->image, sizeof(*f.copy)));
        if (fault == TOO_BIG)
            WARD_CHECK(rc == ACCT_LIMIT);
    } else {
        WARD_CHECK(!pin(&f));
    }
    acct_summary active = {0};
    WARD_CHECK(acct_workspace_status(f.cfg.fd, &active) == ACCT_OK && active.epoch == 1);
    return finish(&f);
}

static int binding(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f));
    WARD_CHECK(ad_candidate_pin(f.v, f.v->image, &f.proof) == ACCT_INVALID && !f.proof);
    WARD_CHECK(ad_candidate_pin(f.v, f.copy, NULL) == ACCT_INVALID);
    ++f.copy->ids.version.epoch;
    WARD_CHECK(ad_candidate_pin(f.v, f.copy, &f.proof) == ACCT_CONFLICT && !f.proof);
    --f.copy->ids.version.epoch;
    ++f.copy->history[0].length;
    WARD_CHECK(ad_candidate_pin(f.v, f.copy, &f.proof) == ACCT_CONFLICT && !f.proof);
    --f.copy->history[0].length;
    f.actor.role = ACCT_ADMIN;
    WARD_CHECK(!view(&f));
    WARD_CHECK(ad_candidate_pin(f.v, f.copy, &f.proof) == ACCT_DENIED && !f.proof);
    f.actor.role = ACCT_MIGRATE;
    f.actor.allowed = AC_API_ALL;
    WARD_CHECK(!view(&f));
    WARD_CHECK(ad_candidate_pin(f.v, f.copy, &f.proof) == ACCT_DENIED && !f.proof);
    f.actor.allowed = 0;
    WARD_CHECK(!view(&f) && !pin(&f));
    WARD_CHECK(f.copy->tables[AC_SHADOW].length == sizeof(AGE) - 1 &&
               !memcmp(f.copy->tables[AC_SHADOW].bytes, AGE, sizeof(AGE) - 1));
    fixture peer = {0};
    WARD_CHECK(!start(&peer) && ad_candidate_current(peer.v, f.proof) == ACCT_DENIED);
    WARD_CHECK(!finish(&peer));
    ++f.actor.grant;
    WARD_CHECK(ad_candidate_current(f.v, f.proof) == ACCT_DENIED);
    --f.actor.grant;
    WARD_CHECK(!flock(f.cfg.fd, LOCK_EX | LOCK_NB));
    WARD_CHECK(ad_candidate_current(f.v, f.proof) == ACCT_BUSY);
    WARD_CHECK(!flock(f.cfg.fd, LOCK_UN));
    WARD_CHECK(!file(f.cfg.fd, ".acct.decision", "pending", 0600));
    WARD_CHECK(ad_candidate_current(f.v, f.proof) == ACCT_RECOVERY);
    WARD_CHECK(!faccessat(f.cfg.fd, ".acct.decision", F_OK, 0));
    return finish(&f);
}

static int write_batch(fixture *f, uint64_t request, const ac_change *changes, size_t count)
{
    acct_actor admin = {.role = ACCT_ADMIN,
                        .grant = 8,
                        .session = 7,
                        .service = 6,
                        .now = 5,
                        .expires = 500,
                        .allowed = AC_API_COMMANDS};
    acct_config cfg = f->cfg;
    cfg.context = &admin;
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    acct_scope action = {.request = request, .mask = AC_API_ALL, .until = 400};
    acct_query q = {0};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    WARD_CHECK(acct_issue_op(d, &admin, &action, &q.id) == ACCT_OK &&
               acct_snapshot(d, &admin, &q, &v) == ACCT_OK);
    acct_intent intent = {q.id, v->summary.epoch, changes, count};
    WARD_CHECK(acct_prepare(d, &admin, v, &intent, &p) == ACCT_OK);
    acct_view_drop(&v);
    acct_result r;
    WARD_CHECK(acct_apply(d, &admin, &p, &r) == ACCT_OK && r.phase == ACCT_NEW);
    acct_close(&d);
    return 0;
}

static int width(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f));
    WARD_CHECK(!file(f.cfg.fd, "login.defs", "MAX_MEMBERS_PER_GROUP 1\n", 0600));
    ac_change *edits = calloc(4, sizeof(*edits));
    WARD_CHECK(edits);
    edits[0] = (ac_change){.kind = AC_GROUP_CREATE, .name = S("team"), .id = 1700};
    edits[1] = (ac_change){.kind = AC_USER_CREATE, .name = S("az"), .id = 1800, .primary = 1700};
    edits[2] = (ac_change){.kind = AC_USER_CREATE, .name = S("bz"), .id = 1801, .primary = 1700};
    edits[3] = (ac_change){.kind = AC_GROUP_MEMBERS, .name = S("team"), .value = S("az,bz")};
    int rc = write_batch(&f, 1, edits, 4);
    free(edits);
    WARD_CHECK(!rc && !view(&f));
    /* The workspace has a one-member physical layout. A future policy of
     * two is a pinned dependency, not permission to reinterpret bytes. */
    WARD_CHECK(!file(f.cfg.fd, "login.defs", "MAX_MEMBERS_PER_GROUP 2\n", 0600));
    WARD_CHECK(!file(f.dir, "passwd", PASSWORD "az:x:1800:1700:::\nbz:x:1801:1700:::\n", 0644));
    WARD_CHECK(!file(f.dir, "shadow", AGE "az:!:::::::\nbz:!:::::::\n", 0600));
    if (ACCT_GSHADOW)
        WARD_CHECK(!file(f.dir, "gshadow", PROTECTED "team:!::az,bz\n", 0600));
    const char physical[] = GROUP "team:x:1700:az\nteam:x:1700:bz\n";
    const char logical[] = GROUP "team:x:1700:az,bz\n";
    WARD_CHECK(!file(f.dir, "group", physical, 0644) && !pin(&f));
    WARD_CHECK(!f.copy->split && f.copy->tables[AC_GROUP].length == sizeof(logical) - 1 &&
               !memcmp(f.copy->tables[AC_GROUP].bytes, logical, sizeof(logical) - 1));
    WARD_CHECK(!renameat(f.cfg.fd, "login.defs", f.cfg.fd, "previous") &&
               !file(f.cfg.fd, "login.defs", "MAX_MEMBERS_PER_GROUP 2\n", 0600));
    WARD_CHECK(ad_candidate_current(f.v, f.proof) == ACCT_CONFLICT);
    ad_candidate_drop(&f.proof);
    WARD_CHECK(!file(f.dir, "group", logical, 0644));
    WARD_CHECK(ad_candidate_pin(f.v, f.copy, &f.proof) == ACCT_FORMAT && !f.proof);
    WARD_CHECK(!file(f.dir, "group", physical, 0644));
    WARD_CHECK(!file(f.dir, "passwd", PASSWORD "az:x:1811:1700:::\nbz:x:1801:1700:::\n", 0644));
    WARD_CHECK(ad_candidate_pin(f.v, f.copy, &f.proof) != ACCT_OK && !f.proof);
    WARD_CHECK(!file(f.dir, "passwd", PASSWORD "az:x:1800:1700:::\nbz:x:1801:1700:::\n", 0644));
    WARD_CHECK(!pin(&f));
    WARD_CHECK(!write_batch(
        &f, 2, &(ac_change){.kind = AC_USER_COMMENT, .name = S("az"), .value = S("local")}, 1));
    WARD_CHECK(ad_candidate_current(f.v, f.proof) == ACCT_CONFLICT);
    ad_candidate_drop(&f.proof);
    WARD_CHECK(ad_candidate_pin(f.v, f.copy, &f.proof) == ACCT_CONFLICT && !f.proof);
    return finish(&f);
}

int main(void)
{
    WARD_CHECK(!binding());
    WARD_CHECK(!width());
    for (enum fault i = EXTRA; i < END; ++i)
        WARD_CHECK(!mutation(i));
    return 0;
}
