/* Only synthetic private directories created inside isolated.py. */
#include "api_disk.h"
#include "ward_test.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define SPAN(s) ((ac_span){s, sizeof(s) - 1})
#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
#define LEAF SPAN("fixture")

static unsigned stop;
void ac_disk_interrupt(unsigned point);
void ac_disk_interrupt(unsigned point)
{
    if (stop == point)
        _exit(64 + (int)point);
}

typedef struct {
    acct_actor actor;
    acct_config cfg;
    uint64_t request;
    ino_t root;
} fixture;

static acct_rc current(void *ctx, acct_actor *out)
{
    *out = *(const acct_actor *)ctx;
    return ACCT_OK;
}

static void actor(fixture *f, acct_role role)
{
    f->actor = (acct_actor){.role = role,
                            .grant = 1,
                            .service = 2,
                            .session = 3,
                            .now = 10,
                            .expires = 100,
                            .allowed = role == ACCT_ADMIN ? AC_API_COMMANDS : 0,
                            .recipient = role == ACCT_DELIVER ? 1u : 0u};
}

static const ac_change create[] = {
    {.kind = AC_GROUP_CREATE, .name = LEAF, .id = 1001},
    {.kind = AC_USER_CREATE, .name = LEAF, .id = 1001, .primary = 1001},
    {.kind = AC_USER_HOME, .name = LEAF, .value = SPAN("/home/original")}};
static const ac_change move = {.kind = AC_USER_HOME, .name = LEAF, .value = SPAN("/home/new")};
static const ac_change retire[] = {{.kind = AC_USER_DROP, .name = LEAF},
                                   {.kind = AC_GROUP_DROP, .name = LEAF}};

static int reserve(fixture *f, uint64_t effect, const ac_change *steps, size_t count, acct_id *out)
{
    actor(f, ACCT_ADMIN);
    acct_scope scope = {.request = ++f->request, .until = 90, .mask = effect};
    for (size_t i = 0; i < count; ++i)
        scope.mask |= AC_API_BIT(steps[i].kind);
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&f->cfg, &d) == ACCT_OK);
    WARD_CHECK(acct_issue_op(d, &f->actor, &scope, out) == ACCT_OK);
    acct_close(&d);
    return 0;
}

static int prepare(fixture *f, acct_domain *d, acct_id id, const ac_change *steps, size_t n,
                   acct_rc want, acct_plan **plan)
{
    acct_query q = {.id = id};
    acct_view *v = NULL;
    acct_summary s;
    WARD_CHECK(acct_snapshot(d, &f->actor, &q, &v) == ACCT_OK && acct_status(v, &s) == ACCT_OK);
    acct_intent in = {id, s.epoch, steps, n};
    WARD_CHECK(acct_prepare(d, &f->actor, v, &in, plan) == want && (!!*plan == !want));
    acct_view_drop(&v);
    return 0;
}

static int issue(fixture *f, uint64_t effect, const ac_change *steps, size_t n, acct_rc expected,
                 acct_phase phase)
{
    acct_id id;
    WARD_CHECK(!reserve(f, effect, steps, n, &id));
    acct_domain *d = NULL;
    acct_plan *plan = NULL;
    acct_result result;
    WARD_CHECK(acct_open(&f->cfg, &d) == ACCT_OK && !prepare(f, d, id, steps, n, expected, &plan));
    if (expected == ACCT_OK) {
        WARD_CHECK(acct_apply(d, &f->actor, &plan, &result) == ACCT_OK && result.phase == phase);
    } else {
        WARD_CHECK(acct_cancel_op(d, &f->actor, &id, &result) == ACCT_OK &&
                   result.phase == ACCT_OLD);
    }
    WARD_CHECK(acct_lookup(d, &f->actor, &id, &result) == ACCT_OK && result.phase == phase);
    acct_close(&d);
    return 0;
}

static int file(int dir, const char *name)
{
    int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    WARD_CHECK(fd >= 0 && write(fd, "copy", 4) == 4 && !close(fd));
    return 0;
}

static int setup(fixture *f, int gs)
{
    char path[] = "managed.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, DIR_FLAGS);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, gs) == ACCT_OK);
    WARD_CHECK(!mkdirat(fd, "etc", 0700) && !mkdirat(fd, "home", 0700) &&
               !mkdirat(fd, "etc/skel", 0700) && !file(fd, "etc/skel/.note"));
    f->cfg = (acct_config){.fd = fd,
                           .current = current,
                           .context = &f->actor,
                           .gshadow = gs,
                           .retention = 120,
                           .recipients = 1};
    WARD_CHECK(!issue(f, AC_API_HOME, create, 3, ACCT_OK, ACCT_NEW));
    struct stat st;
    WARD_CHECK(!fstatat(fd, "home/original", &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
    f->root = st.st_ino;
    return 0;
}

static int claim(const fixture *f, size_t n, uint64_t kind, const char *leaf)
{
    ac_api_store *s = NULL;
    WARD_CHECK(ad_attach(f->cfg.fd, 0, f->cfg.gshadow, &s) == ACCT_OK && ad_load(s, 0) == ACCT_OK);
    WARD_CHECK(s->homes.count == n);
    for (size_t i = 0; i < n; ++i) {
        const ad_home_claim *r = &s->homes.rows[i];
        if (!i)
            WARD_CHECK(r->action == kind && !strcmp(r->leaf, leaf) &&
                       r->root == (uint64_t)f->root && r->origin == 1 && r->account == 2 &&
                       r->serial == 3);
        WARD_CHECK(ad_home_matches(s->dir, r));
    }
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return 0;
}

static int cut(fixture *f, acct_id id, int erase, unsigned point, int recover)
{
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        stop = point;
        actor(f, recover ? ACCT_MAINTAIN : ACCT_ADMIN);
        acct_domain *d = NULL;
        acct_plan *plan = NULL;
        acct_result r;
        if (acct_open(&f->cfg, &d) != ACCT_OK)
            _exit(1);
        if (recover)
            (void)acct_recover(d, &f->actor, &r);
        else {
            if (prepare(f, d, id, erase ? retire : &move, erase ? 2u : 1u, ACCT_OK, &plan))
                _exit(2);
            (void)acct_apply(d, &f->actor, &plan, &r);
        }
        _exit(3);
    }
    int rc;
    while (waitpid(pid, &rc, 0) < 0)
        WARD_CHECK(errno == EINTR);
    WARD_CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 64 + (int)point);
    return 0;
}

static int missing(int dir, const char *name)
{
    struct stat st;
    return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT;
}

static int validate(int dir, const char *name, ino_t ino)
{
    int fd = openat(dir, name, DIR_FLAGS);
    struct stat st;
    WARD_CHECK(fd >= 0 && !fstat(fd, &st) && st.st_ino == ino);
    int item = openat(fd, ".note", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    char data[5];
    WARD_CHECK(item >= 0 && read(item, data, sizeof(data)) == 4 && !memcmp(data, "copy", 4));
    WARD_CHECK(!close(item) && !close(fd));
    return 0;
}

enum change { CLEAN, SECOND, CLAIMED, UNLINKED, ALTERED, BOTH, BOUND };
static int replay(int erase, unsigned point, int gs, enum change fault)
{
    fixture f = {0};
    WARD_CHECK(!setup(&f, gs));
    int dir = f.cfg.fd;
    acct_id id;
    WARD_CHECK(!reserve(&f, erase ? AC_API_REMOVE : AC_API_MOVE, erase ? retire : &move,
                        erase ? 2u : 1u, &id));
    WARD_CHECK(!cut(&f, id, erase, point, 0));
    const char *old = "home/original", *to = erase ? ".acct.retired.0000000000000002" : "home/new";
    int committed = point != 1 && point != 50;
    const char *actual = point == 20 ? to : old;
    WARD_CHECK(!validate(dir, actual, f.root));
    switch (fault) {
    case SECOND:
        WARD_CHECK(!cut(&f, id, erase, 20, 1));
        break;
    case CLAIMED:
        WARD_CHECK(!mkdirat(dir, to, 0700) &&
                   !file(dir, erase ? ".acct.retired.0000000000000002/held" : "home/new/held"));
        break;
    case UNLINKED:
        WARD_CHECK(!renameat(dir, actual, dir, "kept"));
        break;
    case ALTERED: {
        int fd = openat(dir, actual, DIR_FLAGS);
        WARD_CHECK(fd >= 0 && !file(fd, "added") && !close(fd));
        break;
    }
    case BOTH:
        WARD_CHECK(!mkdirat(dir, old, 0700));
        break;
    case BOUND:
        WARD_CHECK(!renameat(dir, "home", dir, "saved") && !mkdirat(dir, "home", 0700));
        break;
    case CLEAN:
        break;
    }
    for (int pass = 0; pass < 2; ++pass) {
        actor(&f, ACCT_MAINTAIN);
        acct_domain *d = NULL;
        acct_result r;
        WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK);
        acct_rc rc = acct_recover(d, &f.actor, &r);
        if (fault == CLEAN || fault == SECOND) {
            WARD_CHECK(rc == ACCT_OK && r.epoch == (committed ? (erase ? 6u : 5u) : 4u));
            WARD_CHECK(!validate(dir, committed ? to : old, f.root) &&
                       missing(dir, committed ? old : to));
            WARD_CHECK(!claim(&f, 1,
                              committed ? (erase ? AD_HOME_REMOVE : AD_HOME_MOVE) : AD_HOME_CREATE,
                              committed && !erase ? "new" : "original"));
            actor(&f, ACCT_ADMIN);
            WARD_CHECK(acct_lookup(d, &f.actor, &id, &r) == ACCT_OK &&
                       r.phase == (committed ? ACCT_NEW : ACCT_RESERVED));
        } else {
            WARD_CHECK(rc == ACCT_RECOVERY && !r.epoch && !missing(dir, ".acct.decision"));
            if (fault == CLAIMED)
                WARD_CHECK(
                    !validate(dir, old, f.root) &&
                    !missing(dir, erase ? ".acct.retired.0000000000000002/held" : "home/new/held"));
            if (fault == UNLINKED)
                WARD_CHECK(!validate(dir, "kept", f.root) && missing(dir, actual));
        }
        acct_close(&d);
    }
    return close(dir);
}

/* Retain a prepared move while another operation takes its intended target,
 * or the source itself changes. No stale plan may win either race. */
enum race { OCCUPIED, CONTENT, OWNER, REFERENCE, SAME };
static int concurrent(enum race race)
{
    fixture f = {0};
    WARD_CHECK(!setup(&f, 1));
    const ac_change same = {.kind = AC_USER_HOME, .name = LEAF, .value = SPAN("/home/original")};
    const ac_change *edit = race == SAME ? &same : &move;
    acct_id id;
    acct_domain *d = NULL;
    acct_plan *p = NULL;
    WARD_CHECK(!reserve(&f, AC_API_MOVE, edit, 1, &id));
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !prepare(&f, d, id, edit, 1, ACCT_OK, &p));
    int fd = f.cfg.fd;
    if (race == OCCUPIED)
        WARD_CHECK(!mkdirat(fd, "home/new", 0700) && !file(fd, "home/new/held"));
    if (race == CONTENT || race == SAME)
        WARD_CHECK(!file(fd, "home/original/extra"));
    if (race == OWNER) {
        const ac_change uid = {.kind = AC_USER_ID, .name = LEAF, .id = 1009};
        WARD_CHECK(!issue(&f, 0, &uid, 1, ACCT_OK, ACCT_NEW));
    }
    if (race == REFERENCE) {
        const ac_change peer[] = {
            {.kind = AC_USER_CREATE, .name = SPAN("peer"), .id = 1009, .primary = 1001},
            {.kind = AC_USER_HOME, .name = SPAN("peer"), .value = SPAN("/home/new")}};
        WARD_CHECK(!issue(&f, 0, peer, 2, ACCT_OK, ACCT_NEW));
    }
    acct_result r;
    WARD_CHECK(acct_apply(d, &f.actor, &p, &r) == ACCT_CONFLICT && !p && !r.epoch);
    WARD_CHECK(acct_cancel_op(d, &f.actor, &id, &r) == ACCT_OK && r.phase == ACCT_OLD);
    acct_close(&d);
    WARD_CHECK(!validate(fd, "home/original", f.root));
    if (race == OWNER) {
        /* The owner number survived the UID change, and then a rename. */
        const ac_change rename = {.kind = AC_USER_NAME, .name = LEAF, .value = SPAN("renamed")};
        ac_change moved = move;
        moved.name = SPAN("renamed");
        WARD_CHECK(!issue(&f, 0, &rename, 1, ACCT_OK, ACCT_NEW));
        WARD_CHECK(!issue(&f, AC_API_MOVE, &moved, 1, ACCT_OK, ACCT_NEW));
        WARD_CHECK(!claim(&f, 1, AD_HOME_MOVE, "new") && !validate(fd, "home/new", f.root));
    } else {
        WARD_CHECK(!issue(&f, AC_API_MOVE, &move, 1, ACCT_DENIED, ACCT_OLD));
        if (race == OCCUPIED)
            WARD_CHECK(!missing(fd, "home/new/held"));
        else
            WARD_CHECK(missing(fd, "home/new"));
    }
    return close(fd);
}

static int lifetime(void)
{
    fixture f = {0};
    WARD_CHECK(!setup(&f, 1));
    const ac_change forbidden[] = {
        {.kind = AC_USER_CREATE, .name = SPAN("peer"), .id = 1010, .primary = 1001},
        {.kind = AC_USER_HOME, .name = SPAN("peer"), .value = SPAN("/home/Original/inside")}};
    WARD_CHECK(!issue(&f, 0, forbidden, 2, ACCT_DENIED, ACCT_OLD));
    const ac_change alias = {.kind = AC_USER_HOME, .name = LEAF, .value = SPAN("/home/ORIGINAL")};
    WARD_CHECK(!issue(&f, AC_API_MOVE, &alias, 1, ACCT_DENIED, ACCT_OLD));
    WARD_CHECK(!issue(&f, AC_API_MOVE, &create[2], 1, ACCT_OK, ACCT_OLD));
    WARD_CHECK(!issue(&f, AC_API_MOVE, &move, 1, ACCT_OK, ACCT_NEW));
    WARD_CHECK(!issue(&f, AC_API_REMOVE, retire, 2, ACCT_OK, ACCT_NEW));
    WARD_CHECK(!claim(&f, 1, AD_HOME_REMOVE, "new"));
    int fd = f.cfg.fd;
    const char *old = ".acct.retired.0000000000000006";
    WARD_CHECK(!validate(fd, old, f.root));
    /* Recreate the very same name, UID, group and home. Neither a lookup
     * nor administrative checking of the old retirement acts on this tree. */
    WARD_CHECK(!issue(&f, AC_API_HOME, create, 3, ACCT_OK, ACCT_NEW));
    WARD_CHECK(!claim(&f, 2, AD_HOME_REMOVE, "new"));
    WARD_CHECK(!issue(&f, AC_API_MOVE, &move, 1, ACCT_OK, ACCT_NEW));
    WARD_CHECK(!claim(&f, 2, AD_HOME_REMOVE, "new"));
    WARD_CHECK(!issue(&f, AC_API_REMOVE, retire, 2, ACCT_OK, ACCT_NEW));
    WARD_CHECK(!claim(&f, 2, AD_HOME_REMOVE, "new"));
    WARD_CHECK(!validate(fd, old, f.root));
    struct stat st;
    WARD_CHECK(!fstatat(fd, ".acct.retired.0000000000000009", &st, AT_SYMLINK_NOFOLLOW) &&
               st.st_ino != f.root);
    return close(fd);
}

static int ledger(void)
{
    fixture f = {0};
    ac_api_store *s = NULL;
    WARD_CHECK(!setup(&f, 0) && !issue(&f, AC_API_MOVE, &move, 1, ACCT_OK, ACCT_NEW));
    WARD_CHECK(ad_attach(f.cfg.fd, 0, 0, &s) == ACCT_OK && ad_load(s, 0) == ACCT_OK);
    unsigned char record[512], bad[512];
    size_t n, used;
    WARD_CHECK(ad_homes_encode(s, record, sizeof(record), &n) == ACCT_OK && n == 16 + 15 * 8 + 256);
    WARD_CHECK(ad_homes_encode(s, bad, n - 1, &used) == ACCT_LIMIT && !used);
    for (size_t i = 8; i < n; ++i)
        WARD_CHECK(ad_homes_decode(s, record, i, &used) == ACCT_RECOVERY && !used &&
                   !s->homes.count);
    /* Structural contradictions, independent of the enclosing checksum. */
    static const uint64_t mutations[][2] = {{8, 129},   {16, 1},
                                            {24, 1},    {32, 3},
                                            {40, 3},    {48, 1},
                                            {64, 0},    {72, 0},
                                            {80, 0777}, {88, AD_HOME_REMOVE},
                                            {96, 65},   {104, AD_TREE_BYTES + 1},
                                            {136, '/'}, {144, 'x'}};
    for (size_t i = 0; i < sizeof(mutations) / sizeof(*mutations); ++i) {
        memcpy(bad, record, n);
        ad_pack(bad + (size_t)mutations[i][0], mutations[i][1]);
        WARD_CHECK(ad_homes_decode(s, bad, n, &used) == ACCT_RECOVERY && !used && !s->homes.count);
    }
    WARD_CHECK(ad_homes_decode(s, record, n, &used) == ACCT_OK && used == n && s->homes.count == 1);
    ad_home_claim *r = &s->homes.rows[0];
    WARD_CHECK(ad_home_matches(s->dir, r));
    ++r->tree.copy;
    WARD_CHECK(!ad_home_matches(s->dir, r));
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return close(f.cfg.fd);
}

int main(void)
{
    static const unsigned points[] = {50, 1, 3, 2, 10, 18, 19, 20};
    for (int erase = 0; erase <= 1; ++erase) {
        for (int gs = 0; gs <= 1; ++gs)
            for (size_t i = 0; i < sizeof(points) / sizeof(*points); ++i)
                WARD_CHECK(!replay(erase, points[i], gs, CLEAN));
        WARD_CHECK(!replay(erase, 2, 1, SECOND));
        WARD_CHECK(!replay(erase, 2, 1, CLAIMED));
        WARD_CHECK(!replay(erase, 2, 1, BOUND));
        WARD_CHECK(!replay(erase, 2, 1, UNLINKED));
        WARD_CHECK(!replay(erase, 2, 1, ALTERED));
        WARD_CHECK(!replay(erase, 20, 1, UNLINKED));
        WARD_CHECK(!replay(erase, 20, 1, ALTERED));
        WARD_CHECK(!replay(erase, 20, 1, BOTH));
    }
    for (enum race which = OCCUPIED; which <= SAME; ++which)
        WARD_CHECK(!concurrent(which));
    WARD_CHECK(!lifetime() && !ledger());
    return 0;
}
