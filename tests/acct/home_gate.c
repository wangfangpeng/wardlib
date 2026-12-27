#include "home_gate.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const char child[] = "offline-fixture", stage[] = ".home-stage";
static const int directory = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
static ac_home_plan authorized, live;

typedef struct {
    char name[48];
    int root, dir, parent;
    ac_journal journal;
    ac_home_route route;
    ac_home_gate gate;
} fixture;

static int absent(int dir, const char *name)
{
    struct stat st;
    return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

static int resolve(ac_home_plan *out, int create)
{
    ac_home_config config = {.user_source = 7,
                             .login_source = 8,
                             .login = S("HOME_MODE 0700"),
                             .mail_default = AC_UD_MAIL_NO};
    const ac_span args[] = {S("useradd"), create ? S("-m") : S("-M"), S("sample")};
    return ac_home_preflight(&config, args, COUNT(args), out, NULL) != ACCT_OK;
}

static int start(fixture *f, int populated)
{
    *f = (fixture){.name = "acct-home-gate-XXXXXX"};
    WARD_CHECK(mkdtemp(f->name));
    f->root = open(f->name, directory);
    WARD_CHECK(f->root >= 0 && !mkdirat(f->root, child, 0700));
    f->parent = f->dir = openat(f->root, child, directory);
    WARD_CHECK(f->dir >= 0 && !mkdirat(f->dir, "skel", 0700));
    if (populated) {
        int fd =
            openat(f->dir, "skel/note", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        WARD_CHECK(fd >= 0 && write(fd, "x", 1) == 1 && !close(fd));
    }
    WARD_CHECK(!resolve(&authorized, 1) && !resolve(&live, 1));
    WARD_CHECK(!ac_journal_open(&f->journal, f->root, 3, 1));
    ac_tx_request owner = {{1, 1, 1}, 1, 91, 1};
    ac_tx_result r;
    WARD_CHECK(!ac_tx_reserve(&f->journal.store, owner, 40, &r) && r.outcome == AC_TX_RESERVED);
    f->route = (ac_home_route){.owner = owner,
                               .stage = {.operation = r.id,
                                         .subject = {owner.domain, 5, 6},
                                         .epoch = 1,
                                         .config = 9,
                                         .home_mode = authorized.mode,
                                         .max_entries = AC_STAGE_ENTRIES,
                                         .max_bytes = AC_STAGE_BYTES},
                               .ticket = 14,
                               .plan = &authorized};
    return 0;
}

static int finish(fixture *f)
{
    ac_home_gate_drop(&f->gate);
    WARD_CHECK(!f->gate.hold && f->gate.state == AC_STAGE_NONE);
    WARD_CHECK(!ac_journal_close(&f->journal));
    WARD_CHECK(absent(f->dir, "home") && absent(f->parent, "home"));
    const char *files[] = {".domain",          ".mode",    ".alpha", "alpha.dat", "alpha.copy",
                           ".fixture-journal", "skel/note"};
    for (size_t i = 0; i < COUNT(files); ++i)
        WARD_CHECK(!unlinkat(f->dir, files[i], 0) || errno == ENOENT);
    if (!absent(f->parent, stage)) {
        WARD_CHECK(!unlinkat(f->parent, ".home-stage/note", 0) || errno == ENOENT);
        WARD_CHECK(!unlinkat(f->parent, stage, AT_REMOVEDIR));
    }
    if (f->parent != f->dir)
        WARD_CHECK(!close(f->parent));
    struct stat st;
    if (!fstatat(f->dir, "projects", &st, AT_SYMLINK_NOFOLLOW)) {
        if (S_ISDIR(st.st_mode)) {
            WARD_CHECK(!unlinkat(f->dir, "projects/group", AT_REMOVEDIR) || errno == ENOENT);
            WARD_CHECK(!unlinkat(f->dir, "projects", AT_REMOVEDIR));
        } else
            WARD_CHECK(S_ISREG(st.st_mode) && !unlinkat(f->dir, "projects", 0));
    }
    WARD_CHECK(!unlinkat(f->dir, "skel", AT_REMOVEDIR));
    WARD_CHECK(!close(f->dir) && !unlinkat(f->root, child, AT_REMOVEDIR));
    WARD_CHECK(!close(f->root) && !rmdir(f->name));
    return 0;
}

static int ready(fixture *f)
{
    WARD_CHECK(!ac_home_gate_prepare(&f->journal, &f->route, &live, &f->gate));
    WARD_CHECK(f->gate.state == AC_STAGE_READY && f->gate.hold);
    WARD_CHECK(!ac_home_gate_check(&f->journal, &f->route, &live, &f->gate));
    return 0;
}

/* The monitor binds each frozen case to a fixed location. Neither argv nor
 * the projected account path is ever passed to a filesystem operation.
 * One synthetic byte distinguishes templates. Full trees are exercised by
 * home_stage.c. The fixture never changes ownership to emulate a target UID. */
static int vector_byte(int dir, const char *name, mode_t mode, char value, int verify)
{
    int flags = verify ? O_RDONLY | O_NONBLOCK : O_CREAT | O_EXCL | O_WRONLY;
    int fd = openat(dir, name, flags | O_NOFOLLOW | O_CLOEXEC, 0600);
    WARD_CHECK(fd >= 0);
    if (verify) {
        struct stat st;
        char byte;
        WARD_CHECK(!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1);
        WARD_CHECK(st.st_uid == geteuid() && (st.st_mode & 07777) == mode);
        WARD_CHECK(read(fd, &byte, 1) == 1 && byte == value && read(fd, &byte, 1) == 0);
    } else
        WARD_CHECK(write(fd, &value, 1) == 1 && !fchmod(fd, mode));
    WARD_CHECK(!close(fd));
    return 0;
}

/* h14/15/24-27/29/30. Set up, then check and remove only our own objects. */
static int vector_target(int dir, const char *preset, struct stat *before, int verify)
{
    int linked = !strcmp(preset, "link"), dangling = !strcmp(preset, "absent_link");
    int leaf = !strcmp(preset, "leaf"), same = !strcmp(preset, "same");
    if (!linked && !dangling && !leaf && !same && strcmp(preset, "occupied"))
        return 0;
    if (verify) {
        struct stat after;
        WARD_CHECK(!fstatat(dir, "home", &after, AT_SYMLINK_NOFOLLOW));
        WARD_CHECK(ward_fs_same_version(before, &after));
    }
    if (linked || dangling) {
        if (!verify)
            WARD_CHECK(!symlinkat("prior", dir, "home"));
        else {
            char target[6];
            WARD_CHECK(readlinkat(dir, "home", target, sizeof(target)) == 5 &&
                       !memcmp(target, "prior", 5));
            WARD_CHECK(!unlinkat(dir, "home", 0));
        }
    }
    if (leaf) {
        WARD_CHECK(!vector_byte(dir, "home", 0644, 'F', verify));
        if (verify)
            WARD_CHECK(!unlinkat(dir, "home", 0));
    } else if (dangling)
        WARD_CHECK(absent(dir, "prior"));
    else {
        const char *name = linked ? "prior" : "home";
        if (!verify)
            WARD_CHECK(!mkdirat(dir, name, 0700) && !fchmodat(dir, name, 0711, 0));
        int fd = openat(dir, name, directory);
        struct stat st;
        WARD_CHECK(fd >= 0 && !fstat(fd, &st) && (st.st_mode & 07777) == 0711);
        WARD_CHECK(!vector_byte(fd, "kept", 0644, same ? 'S' : 'K', verify));
        if (verify)
            WARD_CHECK(!unlinkat(fd, "kept", 0));
        WARD_CHECK(!close(fd));
        if (verify)
            WARD_CHECK(!unlinkat(dir, name, AT_REMOVEDIR));
    }
    if (!verify)
        WARD_CHECK(!fstatat(dir, "home", before, AT_SYMLINK_NOFOLLOW));
    return 0;
}

static int home_vectors(void)
{
    typedef struct {
        const char *id, *create, *mask, *mode, *preset;
        acct_rc expected;
        unsigned bits;
        const char *home, *skel, *args[AC_CMD_ARGS + 1];
    } vector;
#define HOME_CASE(id, create, mask, mode, preset, rc, bits, home, skel, ...)                       \
    {id, create, mask, mode, preset, ACCT_##rc, bits, home, skel, {__VA_ARGS__}},
    static const vector rows[] = {
#include "home_vectors.inc"
#include "home_parent_vectors.inc"
    };
#undef HOME_CASE
    enum outcome {
        SKIP_GATE,
        BAD_OPTIONS,
        BAD_CONFIG,
        STAGED,
        TARGET_TAKEN,
        NO_TEMPLATE,
        MISSING_FIRST,
        MISSING_SECOND,
        PARENT_FILE
    };
    static const struct {
        const char *id;
        ac_home_parent location;
        enum outcome result;
    } cases[] = {
        {"h01", AC_PARENT_BASE, SKIP_GATE},
        {"h02", AC_PARENT_BASE, STAGED},
        {"h03", AC_PARENT_BASE, STAGED},
        {"h04", AC_PARENT_BASE, STAGED},
        {"h05", AC_PARENT_BASE, SKIP_GATE},
        {"h06", AC_PARENT_BASE, BAD_OPTIONS},
        {"h07", AC_PARENT_BASE, BAD_OPTIONS},
        {"h08", AC_PARENT_BASE, BAD_OPTIONS},
        {"h09", AC_PARENT_BASE, BAD_OPTIONS},
        {"h10", AC_PARENT_BASE, STAGED},
        {"h11", AC_PARENT_BASE, STAGED},
        {"h12", AC_PARENT_BASE, NO_TEMPLATE},
        {"h13", AC_PARENT_BASE, BAD_CONFIG},
        {"h14", AC_PARENT_BASE, TARGET_TAKEN},
        {"h15", AC_PARENT_BASE, TARGET_TAKEN},
        {"h16", AC_PARENT_BASE, STAGED},
        {"h17", AC_PARENT_BASE, BAD_OPTIONS},
        {"h18", AC_PARENT_BASE, SKIP_GATE},
        {"h19", AC_PARENT_BASE, STAGED},
        {"h20", AC_PARENT_BASE, STAGED},
        {"h21", AC_PARENT_BASE, NO_TEMPLATE},
        {"h22", AC_PARENT_BASE, NO_TEMPLATE},
        {"h23", AC_PARENT_BASE, STAGED},
        {"h24", AC_PARENT_BASE, TARGET_TAKEN},
        {"h25", AC_PARENT_BASE, TARGET_TAKEN},
        {"h26", AC_PARENT_BASE, TARGET_TAKEN},
        {"h27", AC_PARENT_BASE, SKIP_GATE},
        {"h28", AC_PARENT_BASE, SKIP_GATE},
        {"h29", AC_PARENT_BASE, SKIP_GATE},
        {"h30", AC_PARENT_BASE, SKIP_GATE},
        {"b01", AC_PARENT_PROJECTS, MISSING_FIRST},
        {"b02", AC_PARENT_PROJECTS, MISSING_FIRST},
        {"b03", AC_PARENT_GROUP, MISSING_FIRST},
        {"b04", AC_PARENT_GROUP, MISSING_FIRST},
        {"b05", AC_PARENT_GROUP, MISSING_SECOND},
        {"b06", AC_PARENT_GROUP, STAGED},
        {"b07", AC_PARENT_PROJECTS, MISSING_FIRST},
        {"b08", AC_PARENT_PROJECTS, SKIP_GATE},
        {"b09", AC_PARENT_GROUP, SKIP_GATE},
        {"b10", AC_PARENT_PROJECTS, SKIP_GATE},
        {"b11", AC_PARENT_PROJECTS, PARENT_FILE},
        {"b12", AC_PARENT_PROJECTS, SKIP_GATE},
        {"b13", AC_PARENT_PROJECTS, MISSING_FIRST},
        {"b14", AC_PARENT_PROJECTS, STAGED},
        {"b15", AC_PARENT_BASE, STAGED},
        {"b16", AC_PARENT_BASE, STAGED},
        {"b17", AC_PARENT_BASE, SKIP_GATE},
        {"b18", AC_PARENT_BASE, SKIP_GATE},
        {"b19", AC_PARENT_BASE, SKIP_GATE},
        {"b20", AC_PARENT_BASE, SKIP_GATE},
        {"b21", AC_PARENT_BASE, STAGED},
        {"b22", AC_PARENT_BASE, STAGED},
        {"b23", AC_PARENT_BASE, STAGED},
        {"b24", AC_PARENT_BASE, STAGED},
    };
    _Static_assert(COUNT(rows) == 30 + 24 && COUNT(rows) == COUNT(cases), "frozen home cases");
    const ac_span files[AC_TABLES] = {
        S("root:x:0:0::/root:/bin/sh"), S("root:!:::::::"), S("root:x:0:\nbase:x:1000:"), {0}};
    ac_scratch index;
    WARD_CHECK(!ac_index_files(files, 0, 0, &index).error);
    for (size_t i = 0; i < COUNT(rows); ++i) {
        const vector *v = &rows[i];
        enum outcome want = cases[i].result;
        WARD_CHECK(!strcmp(v->id, cases[i].id));
        fixture f;
        WARD_CHECK(!start(&f, 0));
        int mode = strcmp(v->mode, "-") != 0;
        char login[160];
        int n = snprintf(login, sizeof(login),
                         "UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\n"
                         "CREATE_HOME %s\nUMASK %s\n%s%s\n",
                         v->create, v->mask, mode ? "HOME_MODE " : "", mode ? v->mode : "");
        WARD_CHECK(n > 0 && (size_t)n < sizeof(login));
        int configured = !strcmp(v->preset, "configured"),
            implicit = !strcmp(v->preset, "implicit");
        int duplicate = !strcmp(v->preset, "missing");
        char user[160];
        int size = snprintf(user, sizeof(user),
                            "HOME=%s\nSHELL=/bin/sh\nGROUP=1000\n%sCREATE_MAIL_SPOOL=no\n%s",
                            !strcmp(v->preset, "base") ? "/home/projects" : "/home",
                            implicit     ? ""
                            : configured ? "SKEL=/etc/absent\n"
                                         : "SKEL=/etc/skel\n",
                            duplicate ? "SKEL=/etc/absent\n" : "");
        WARD_CHECK(size > 0 && (size_t)size < sizeof(user));
        ac_home_config config = {.login = {login, (size_t)n},
                                 .user = {user, (size_t)size},
                                 .user_source = 7,
                                 .login_source = 8,
                                 .index = &index};
        ac_span args[AC_CMD_ARGS];
        size_t count = 0;
        while (v->args[count]) {
            WARD_CHECK(count < COUNT(args));
            args[count] = (ac_span){v->args[count], strlen(v->args[count])};
            ++count;
        }
        ac_home_issue issue;
        WARD_CHECK(ac_home_preflight(&config, args, count, &authorized, NULL) == v->expected);
        WARD_CHECK(ac_home_preflight(&config, args, count, &live, &issue) == v->expected);
        if (want == BAD_CONFIG) {
            WARD_CHECK(v->expected == ACCT_FORMAT && issue.origin == AC_HOME_USER_FILE);
            WARD_CHECK(issue.reason == AC_DEF_DUPLICATE && issue.source == config.user_source);
            WARD_CHECK(issue.user.key == AC_UD_SKEL && issue.user.previous == 4 &&
                       issue.user.line == 6);
        } else if (want == BAD_OPTIONS)
            WARD_CHECK(v->expected == ACCT_FORMAT && issue.origin == AC_HOME_OPTIONS);
        else
            WARD_CHECK(v->expected == ACCT_OK && issue.origin == AC_HOME_NO_ISSUE);
        int create = v->expected == ACCT_OK && want != SKIP_GATE;
        WARD_CHECK(authorized.create == create && live.create == create && live.mode == v->bits);
        WARD_CHECK(live.home_size == strlen(v->home) &&
                   !memcmp(live.home, v->home, live.home_size));
        WARD_CHECK(live.skel_size == strlen(v->skel) &&
                   !memcmp(live.skel, v->skel, live.skel_size));
        f.route.stage.location = cases[i].location;
        f.route.stage.home_mode = authorized.mode;

        int file = !strcmp(v->preset, "file"), nested = !strcmp(v->preset, "nested");
        int parent = !strcmp(v->preset, "parent");
        if (file) {
            int fd = openat(f.dir, "projects", O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
                            0600);
            WARD_CHECK(fd >= 0 && !close(fd));
        } else if (parent || nested) {
            WARD_CHECK(!mkdirat(f.dir, "projects", 0700) && !fchmodat(f.dir, "projects", 0711, 0));
            if (nested)
                WARD_CHECK(!mkdirat(f.dir, "projects/group", 0700) &&
                           !fchmodat(f.dir, "projects/group", 0750, 0));
        } else if (v->id[0] == 'b')
            WARD_CHECK(!strcmp(v->preset, "empty") || !strcmp(v->preset, "base"));

        struct stat before = {0};
        WARD_CHECK(!vector_target(f.dir, v->preset, &before, 0));
        int missing = configured || implicit || duplicate || !strcmp(v->skel, "/etc/absent");
        int blank = !strcmp(v->preset, "blank"), alt = !strcmp(v->skel, "/etc/alt");
        char value = alt ? 'A' : 'D';
        mode_t mode_bits = alt ? 0644 : 0640;
        if (missing)
            WARD_CHECK(!unlinkat(f.dir, "skel", AT_REMOVEDIR));
        else if (blank)
            f.route.stage.max_entries = f.route.stage.max_bytes = 0;
        else if (live.create)
            WARD_CHECK(!vector_byte(f.dir, "skel/note", mode_bits, value, 0));

        struct stat st;
        if (want == STAGED) {
            if (nested || parent)
                f.parent = openat(f.dir, nested ? "projects/group" : "projects", directory);
            WARD_CHECK(f.parent >= 0 && !ready(&f));
            WARD_CHECK(!f.gate.parent_level && f.gate.cause == AC_STAGE_UNCLASSIFIED);
            WARD_CHECK(!fstatat(f.parent, stage, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
            WARD_CHECK((st.st_mode & 07777) == 0700 && (f.parent == f.dir || absent(f.dir, stage)));
            if (blank)
                WARD_CHECK(absent(f.parent, ".home-stage/note"));
            else
                WARD_CHECK(!vector_byte(f.parent, ".home-stage/note", mode_bits, value, 1));
        } else {
            if (live.create) {
                ward_err_t rc = ac_home_gate_prepare(&f.journal, &f.route, &live, &f.gate);
                if (want == TARGET_TAKEN)
                    WARD_CHECK(rc == WARD_BUSY && f.gate.cause == AC_STAGE_OCCUPIED &&
                               !f.gate.parent_level);
                else if (want == NO_TEMPLATE)
                    WARD_CHECK(rc == WARD_NOENT && f.gate.cause == AC_STAGE_MISSING &&
                               !f.gate.parent_level);
                else {
                    WARD_CHECK(rc == (want == PARENT_FILE ? WARD_TRUST : WARD_NOENT));
                    WARD_CHECK(f.gate.cause == (want == PARENT_FILE ? AC_STAGE_PARENT_TYPE
                                                                    : AC_STAGE_PARENT_MISSING));
                    WARD_CHECK(f.gate.parent_level == (want == MISSING_SECOND ? 2u : 1u));
                }
            } else
                WARD_CHECK(!f.gate.parent_level && f.gate.cause == AC_STAGE_UNCLASSIFIED);
            WARD_CHECK(f.gate.state == AC_STAGE_NONE && !f.gate.hold && absent(f.dir, stage));
        }
        if (parent || nested)
            WARD_CHECK(!fstatat(f.dir, "projects", &st, AT_SYMLINK_NOFOLLOW) &&
                       S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0711);
        if (nested)
            WARD_CHECK(!fstat(f.parent, &st) && (st.st_mode & 07777) == 0750);
        if (file)
            WARD_CHECK(!fstatat(f.dir, "projects", &st, AT_SYMLINK_NOFOLLOW) &&
                       S_ISREG(st.st_mode));
        else if (parent) {
            WARD_CHECK(absent(f.dir, "projects/group"));
            if (want == MISSING_SECOND)
                WARD_CHECK(absent(f.dir, "projects/.home-stage") && absent(f.dir, "projects/home"));
        } else if (!nested)
            WARD_CHECK(absent(f.dir, "projects"));
        ac_tx_result r;
        WARD_CHECK(!ac_tx_lookup(&f.journal.store, f.route.owner, f.route.stage.operation, &r));
        WARD_CHECK(r.outcome == AC_TX_RESERVED);
        WARD_CHECK(!vector_target(f.dir, v->preset, &before, 1));
        if (missing)
            WARD_CHECK(absent(f.dir, "skel") && !mkdirat(f.dir, "skel", 0700));
        else if (!blank && live.create)
            WARD_CHECK(!vector_byte(f.dir, "skel/note", mode_bits, value, 1));
        WARD_CHECK(absent(f.parent, "home"));
        WARD_CHECK(!finish(&f));
    }
    memset(&index, 0, sizeof(index));
    return 0;
}

/* No rejected projection may implicitly cancel or consume the reservation. */
static int refused(fixture *f, const ac_home_route *route, ward_err_t expected,
                   ac_home_stage_cause cause)
{
    ac_home_gate gate = {.cause = AC_STAGE_RESIDUE};
    ward_err_t rc = ac_home_gate_prepare(&f->journal, route, &live, &gate);
    WARD_CHECK(rc && (!expected || rc == expected));
    WARD_CHECK(!gate.hold && gate.state == AC_STAGE_NONE && absent(f->dir, stage));
    WARD_CHECK(gate.cause == cause);
    ac_tx_result r;
    WARD_CHECK(!ac_tx_lookup(&f->journal.store, f->route.owner, f->route.stage.operation, &r));
    WARD_CHECK(r.outcome == AC_TX_RESERVED);
    return 0;
}

static int bindings(void)
{
    fixture f;
    WARD_CHECK(!start(&f, 0));
    WARD_CHECK(!mkdirat(f.dir, "home", 0700));
    WARD_CHECK(!refused(&f, &f.route, WARD_BUSY, AC_STAGE_OCCUPIED));
    WARD_CHECK(!unlinkat(f.dir, "home", AT_REMOVEDIR) && !unlinkat(f.dir, "skel", AT_REMOVEDIR));
    WARD_CHECK(!refused(&f, &f.route, WARD_NOENT, AC_STAGE_MISSING));
    WARD_CHECK(!mkdirat(f.dir, "skel", 0700));
    WARD_CHECK(!mkdirat(f.dir, stage, 0700));
    ac_home_gate prior = {0};
    WARD_CHECK(ac_home_gate_prepare(&f.journal, &f.route, &live, &prior) == WARD_BUSY);
    WARD_CHECK(!prior.hold && prior.state == AC_STAGE_REVIEW && prior.cause == AC_STAGE_RESIDUE);
    ac_home_gate_drop(&prior);
    WARD_CHECK(!prior.cause && !unlinkat(f.dir, stage, AT_REMOVEDIR));
    ac_home_route r;
#define REJECT(change)                                                                             \
    do {                                                                                           \
        r = f.route;                                                                               \
        live = authorized;                                                                         \
        change;                                                                                    \
        WARD_CHECK(!refused(&f, &r, WARD_OK, AC_STAGE_UNCLASSIFIED));                              \
    } while (0)
    REJECT(r.plan = NULL);
    REJECT(r.stage.location = AC_PARENT_PROJECTS);
    REJECT(r.stage.location = AC_PARENT_COUNT);
    REJECT(r.plan = &live; live.home[1] = 'x');
    REJECT(r.plan = &live; live.home_size = 5);
    REJECT(r.plan = &live; live.system = -1);
    REJECT(r.plan = &live; live.source = 0);
    REJECT(r.plan = &live; live.login_source = 0);
    REJECT(r.plan = &live; live.name_size = 0);
    REJECT(r.plan = &live; live.name_size = AC_ID_NAME_MAX + 1);
    REJECT(r.plan = &live; live.home_size = AC_LINE_BYTES + 1);
    REJECT(r.plan = &live; live.skel_size = AC_LINE_BYTES + 1);
    REJECT(++r.owner.domain.root);
    REJECT(++r.owner.domain.id);
    REJECT(live.system = -1);
    REJECT(live.create = 0);
    REJECT(live.source = 0);
    REJECT(live.login_source = 0);
    REJECT(live.name_size = 0);
    REJECT(--live.name_size);
    REJECT(--live.home_size);
    REJECT(--live.skel_size);
    REJECT(live.mode = r.stage.home_mode = 0750);
    REJECT(r.ticket = 0);
    REJECT(++r.owner.actor);
    REJECT(++r.owner.scope);
    REJECT(++r.stage.operation.number);
    REJECT(++r.stage.epoch);
    REJECT(++r.stage.subject.domain.ns);
    REJECT(r.stage.config = 0);
    REJECT(r.stage.home_mode = 0750);
    REJECT(++live.source);
    REJECT(++live.login_source);
    REJECT(live.system = 1);
    REJECT(live.name[0] = 'x');
    REJECT(live.home[1] = 'x');
    REJECT(live.skel[1] = 'x');
    REJECT(live.name_size = AC_ID_NAME_MAX + 1);
    REJECT(live.home_size = AC_LINE_BYTES + 1);
    REJECT(live.skel_size = AC_LINE_BYTES + 1);
#undef REJECT
    WARD_CHECK(!resolve(&authorized, 0) && !resolve(&live, 0));
    r = f.route;
    r.stage.home_mode = authorized.mode;
    WARD_CHECK(!refused(&f, &r, WARD_OK, AC_STAGE_UNCLASSIFIED));
    WARD_CHECK(!resolve(&authorized, 1) && !resolve(&live, 1));
    ac_home_gate invalid = {0};
    WARD_CHECK(ac_home_gate_prepare(NULL, &f.route, &live, &invalid) == WARD_INVALID &&
               ac_home_gate_prepare(&f.journal, NULL, &live, &invalid) &&
               ac_home_gate_prepare(&f.journal, &f.route, NULL, &invalid) &&
               ac_home_gate_prepare(&f.journal, &f.route, &live, NULL));
    ac_home_gate_drop(&invalid);
    ac_home_gate_drop(NULL);
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, NULL));
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &invalid));
    WARD_CHECK(!ready(&f));
    WARD_CHECK(ac_home_gate_check(NULL, &f.route, &live, &f.gate) == WARD_INVALID);
    WARD_CHECK(ac_home_gate_check(&f.journal, NULL, &live, &f.gate) == WARD_INVALID);
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, NULL, &f.gate) == WARD_INVALID);
    r = f.route;
    r.plan = NULL;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate) == WARD_INVALID);
    ++live.source;
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate) == WARD_CONCURRENT_MOD);
    --live.source;
    WARD_CHECK(!resolve(&live, 0));
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate) == WARD_CONCURRENT_MOD);
    WARD_CHECK(!resolve(&live, 1));
    r = f.route;
    ++r.owner.request;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate));
    r = f.route;
    ++r.ticket;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate));
    r = f.route;
    ++r.stage.subject.serial;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate));
    r = f.route;
    ++r.stage.config;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate));
    ++authorized.source;
    ++live.source;
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    --authorized.source;
    --live.source;
    WARD_CHECK(!renameat(f.dir, ".alpha", f.dir, "saved"));
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    WARD_CHECK(!renameat(f.dir, "saved", f.dir, ".alpha"));
    WARD_CHECK(!ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    f.journal.store.now = 40;
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    return finish(&f);
}

typedef struct {
    ac_home_grant grant;
    ac_home_sample sample;
    const ac_journal *move_lock;
    unsigned writes, lookups, reads;
    int lose_reply;
} provider;

static ac_home_io lookup(void *ctx, ac_tx_id op, ac_home_grant *out)
{
    provider *p = ctx;
    ++p->lookups;
    ac_tx_id id = p->grant.access.job.operation;
    if (id.domain != op.domain || id.number != op.number)
        return AC_HOME_REVOKED;
    *out = p->grant;
    return AC_HOME_IO_OK;
}

static ac_home_io read_slot(void *ctx, ac_tx_id op, ac_home_sample *out)
{
    provider *p = ctx;
    ++p->reads;
    ac_tx_id id = p->sample.task.job.operation;
    if (id.domain != op.domain || id.number != op.number)
        return AC_HOME_UNAVAILABLE;
    memcpy(out, &p->sample, sizeof(*out));
    if (p->move_lock) {
        int fd = p->move_lock->guard.dir.fd;
        if (renameat(fd, ".alpha", fd, "old-lock"))
            return AC_HOME_UNAVAILABLE;
    }
    return AC_HOME_IO_OK;
}

static ac_home_io save(void *ctx, const ac_home_sample *expected, const ac_home_task *next)
{
    provider *p = ctx;
    if (memcmp(&p->sample, expected, sizeof(*expected)))
        return AC_HOME_REPLACED;
    p->sample.task = *next;
    ++p->writes;
    return p->lose_reply ? AC_HOME_UNAVAILABLE : AC_HOME_IO_OK;
}

static provider queued(ac_home_job job, ac_tx_result receipt)
{
    ac_home_access access = {job, AC_HOME_FINISH, 23, 24, 25, 26};
    ac_home_node tree = {AC_HOME_DIRECTORY, job.mount,     job.parent, job.parent_birth,
                         job.staging,       job.inode,     job.birth,  job.seal,
                         job.entries,       job.operation, job.subject};
    return (provider){.grant = {access, 2, 10},
                      .sample = {.task = {job, AC_HOME_QUEUED, AC_TX_PENDING, 0, 0},
                                 .current = access,
                                 .now = 3,
                                 .hold = job.ticket,
                                 .receipt = receipt,
                                 .stage = tree,
                                 .final = {.kind = AC_HOME_ABSENT,
                                           .mount = job.mount,
                                           .parent = job.parent,
                                           .parent_birth = job.parent_birth,
                                           .name = job.destination}}};
}

static int step(fixture *f, provider *p, ac_home_action action)
{
    ac_home_store store = {p, lookup, read_slot, save};
    ac_home_report out;
    memset(&out, 0x55, sizeof(out));
    unsigned before = p->writes;
    ac_home_rc rc = ac_home_gate_step(&f->journal, &f->gate, &store, &out);
    WARD_CHECK(out.action == action && absent(f->parent, "home"));
    if (action == AC_HOME_NONE) {
        WARD_CHECK(rc != AC_HOME_OK && p->writes == before);
    } else {
        WARD_CHECK(!rc && out.pending && out.restricted &&
                   out.account == p->sample.receipt.outcome);
        WARD_CHECK(p->writes == before + 1 && p->sample.task.phase == AC_HOME_IN_FLIGHT &&
                   out.attempt == p->writes && p->sample.task.attempt == out.attempt);
    }
    return 0;
}

/* Even mutually consistent grant, task and node samples must match the
 * private hold, the physical directory pair and the journal decision. */
static int drift(fixture *f, ac_home_job job, ac_tx_result result)
{
    uint64_t *fields[] = {&job.request.actor,   &job.request.scope, &job.subject.serial,
                          &job.subject.account, &job.ticket,        &job.config,
                          &job.entries,         &job.parent,        &job.inode};
    for (size_t i = 0; i < COUNT(fields); ++i) {
        ++*fields[i];
        provider changed = queued(job, result);
        WARD_CHECK(!step(f, &changed, AC_HOME_NONE));
        --*fields[i];
    }
    provider p;
#define REJECT(change)                                                                             \
    do {                                                                                           \
        p = queued(job, result);                                                                   \
        change;                                                                                    \
        WARD_CHECK(!step(f, &p, AC_HOME_NONE));                                                    \
    } while (0)
    REJECT(p.sample.task = (ac_home_task){0});
    REJECT(++p.sample.task.job.request.request);
    REJECT(++p.sample.task.job.request.domain.ns);
    REJECT(++p.sample.task.job.subject.domain.id);
    REJECT(++p.sample.task.job.epoch);
    REJECT(p.sample.receipt.outcome = AC_TX_OLD);
    REJECT(++p.sample.task.job.operation.number);
    REJECT(++p.grant.access.job.operation.number);
    REJECT(++p.sample.current.grant);
    REJECT(p.sample.now = p.grant.expires);
    REJECT(++p.sample.receipt.epoch);
    REJECT(++p.sample.receipt.id.number);
    REJECT(p.sample.receipt.pending = 0);
#undef REJECT
    return 0;
}

/* No status may escape on failed authorization or unverified evidence. */
static int no_report(fixture *f, provider *p, ac_home_rc expected)
{
    ac_home_store store = {p, lookup, read_slot, save};
    ac_home_report out;
    memset(&out, 0x55, sizeof(out));
    unsigned before = p->writes;
    WARD_CHECK(ac_home_gate_step(&f->journal, &f->gate, &store, &out) == expected);
    struct stat tree;
    WARD_CHECK(!fstatat(f->parent, stage, &tree, AT_SYMLINK_NOFOLLOW) && S_ISDIR(tree.st_mode) &&
               (uint64_t)tree.st_ino == p->sample.task.job.inode);
    WARD_CHECK(out.account == AC_TX_EMPTY && out.action == AC_HOME_NONE && !out.attempt &&
               !out.pending && !out.restricted && p->writes == before && absent(f->parent, "home"));
    return 0;
}

/* Malformed task data must still be referred for review after authentication. */
static int review(fixture *f, provider p)
{
    ac_home_store store = {&p, lookup, read_slot, save};
    ac_home_report out;
    WARD_CHECK(ac_home_gate_step(&f->journal, &f->gate, &store, &out) == AC_HOME_REVIEW);
    WARD_CHECK(out.pending && out.restricted && out.action == AC_HOME_NONE && !p.writes);
    return 0;
}

/* The test monitor alone simulates the outside effect. A matching layout
 * cannot replace the attempt receipt, even when the journal is settled. */
static int observed(fixture *f, provider *p, ac_home_rc expected, unsigned writes, int complete)
{
    ac_home_store store = {p, lookup, read_slot, save};
    ac_home_report report;
    unsigned before = p->writes;
    ac_home_rc rc = ac_home_gate_step(&f->journal, &f->gate, &store, &report);
    WARD_CHECK(rc == expected && p->writes == before + writes && !report.action);
    if (complete) {
        WARD_CHECK(!report.pending && report.account == p->sample.receipt.outcome &&
                   report.attempt == 2 && report.restricted == (report.account == AC_TX_NEW));
    } else if (report.account == AC_TX_EMPTY) {
        WARD_CHECK(expected == AC_HOME_CHANGED || expected == AC_HOME_DENIED);
        WARD_CHECK(!report.pending && !report.restricted && !report.attempt);
    } else {
        WARD_CHECK(report.pending && report.restricted && report.attempt == 2);
    }
    return 0;
}

/* Queries consume a distinct grant. Test both a read-only provider and
 * one that also exposes save. Neither may dispatch or change any state. */
static int query(fixture *f, provider p, ac_tx_outcome account, ac_home_progress progress)
{
    p.grant.access.use = p.sample.current.use = AC_HOME_INSPECT;
    ac_home_store store = {&p, lookup, read_slot, NULL};
    unsigned writes = p.writes;
    ac_home_sample original;
    memcpy(&original, &p.sample, sizeof(original));
    for (int i = 0; i < 2; ++i) {
        ac_home_notice out;
        memset(&out, 0x55, sizeof(out));
        ac_home_rc rc = ac_home_gate_inspect(&f->journal, &f->gate, &store, &out);
        WARD_CHECK(rc == (account == AC_TX_EMPTY ? AC_HOME_UNKNOWN : AC_HOME_OK));
        WARD_CHECK(p.writes == writes && !memcmp(&p.sample, &original, sizeof(original)));
        WARD_CHECK(out.account == account && out.progress == progress);
        if (account == AC_TX_EMPTY) {
            WARD_CHECK(!out.operation.domain && !out.operation.number && !out.restricted);
        } else {
            WARD_CHECK(out.operation.domain == f->route.stage.operation.domain &&
                       out.operation.number == f->route.stage.operation.number);
            WARD_CHECK(out.restricted == (progress != AC_HOME_COMPLETE || account == AC_TX_NEW));
        }
        if (progress == AC_HOME_COMPENSATE) {
            const char expected[] = "useradd: operation 1/1: account committed, access restricted, "
                                    "home delivery failed, residue isolated, compensation pending. "
                                    "Do not repeat useradd.\n";
            WARD_CHECK(out.exit_code == 12 && out.account == AC_TX_NEW && out.restricted);
            WARD_CHECK(out.size == sizeof(expected) - 1 &&
                       !memcmp(out.diagnostic, expected, sizeof(expected)));
        } else {
            static const char empty[AC_HOME_NOTICE_CAP];
            WARD_CHECK(out.exit_code == AC_HOME_NO_EXIT && !out.size &&
                       !memcmp(out.diagnostic, empty, sizeof(empty)));
        }
        store.save = save;
    }
    return 0;
}

/* A valid grant and sample cannot outlive the named fixture lock. In
 * particular an OLD receipt needs no NEW manifest read to expose drift. */
static int changed_lock(fixture *f, provider p)
{
    p.grant.access.use = p.sample.current.use = AC_HOME_INSPECT;
    p.move_lock = &f->journal;
    ac_home_store store = {&p, lookup, read_slot, save};
    ac_home_notice out;
    unsigned reads = p.reads, writes = p.writes;
    ac_home_rc rc = ac_home_gate_inspect(&f->journal, &f->gate, &store, &out);
    int fd = f->journal.guard.dir.fd;
    WARD_CHECK(!renameat(fd, "old-lock", fd, ".alpha"));
    WARD_CHECK(p.reads == reads + 1 && p.writes == writes);
    WARD_CHECK(rc == AC_HOME_UNKNOWN && !out.operation.number && !out.account && !out.size &&
               out.exit_code == AC_HOME_NO_EXIT);
    return 0;
}

static int failed_delivery(fixture *f, provider p)
{
    ac_home_notice out;
    ac_home_store callbacks = {&p, lookup, read_slot, save};
    WARD_CHECK(ac_home_gate_inspect(NULL, &f->gate, &callbacks, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_inspect(&f->journal, NULL, &callbacks, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_inspect(&f->journal, &f->gate, NULL, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_inspect(&f->journal, &f->gate, &callbacks, NULL) == AC_HOME_INVALID);
    /* Do not open a provider slot until the journal guard and its named
     * locks have been verified. A stale INSPECT grant is not authority. */
    ac_journal unlocked = {0};
    unsigned lookups = p.lookups, reads = p.reads, writes = p.writes;
    WARD_CHECK(ac_home_gate_inspect(&unlocked, &f->gate, &callbacks, &out) == AC_HOME_UNKNOWN);
    WARD_CHECK(out.exit_code == AC_HOME_NO_EXIT && !out.operation.number && !out.size);
    int fd = f->journal.guard.dir.fd;
    WARD_CHECK(!renameat(fd, ".alpha", fd, "old-lock"));
    WARD_CHECK(ac_home_gate_inspect(&f->journal, &f->gate, &callbacks, &out) == AC_HOME_UNKNOWN);
    ac_home_report action;
    WARD_CHECK(ac_home_gate_step(&f->journal, &f->gate, &callbacks, &action) == AC_HOME_UNKNOWN);
    WARD_CHECK(!action.action && !out.size && !out.operation.number && !out.account);
    WARD_CHECK(p.lookups == lookups && p.reads == reads && p.writes == writes);
    WARD_CHECK(!renameat(fd, "old-lock", fd, ".alpha"));
    /* A FINISH grant cannot be reused for status. */
    WARD_CHECK(ac_home_gate_inspect(&f->journal, &f->gate, &callbacks, &out) == AC_HOME_UNKNOWN);
    WARD_CHECK(out.exit_code == AC_HOME_NO_EXIT && !out.operation.number && !out.size);
    p.sample.proof.outcome = AC_HOME_FAILED;
    WARD_CHECK(!changed_lock(f, p));
    WARD_CHECK(!query(f, p, AC_TX_NEW, AC_HOME_COMPENSATE));
    WARD_CHECK(!observed(f, &p, AC_HOME_REVIEW, 0, 0));
    provider probe;
#define CHECK(change, account)                                                                     \
    do {                                                                                           \
        probe = p;                                                                                 \
        change;                                                                                    \
        WARD_CHECK(!query(f, probe, account, AC_HOME_UNRESOLVED));                                 \
    } while (0)
    CHECK(probe.sample.now = probe.grant.expires, AC_TX_EMPTY);
    CHECK(++probe.sample.hold, AC_TX_EMPTY);
    CHECK(++probe.sample.current.job.ticket, AC_TX_EMPTY);
    CHECK(++probe.sample.current.session, AC_TX_EMPTY);
    CHECK(++probe.grant.access.job.request.actor, AC_TX_EMPTY);
    CHECK(++probe.sample.receipt.id.number, AC_TX_NEW);
    CHECK(++probe.sample.receipt.pending, AC_TX_NEW);
    CHECK(probe.sample.receipt.outcome = AC_TX_OLD, AC_TX_NEW);
    CHECK(probe.sample.proof.marker = 0, AC_TX_NEW);
    CHECK(--probe.sample.proof.attempt, AC_TX_NEW);
    CHECK(probe.sample.proof = (ac_home_proof){0}, AC_TX_NEW);
    CHECK(++probe.sample.proof.operation.domain, AC_TX_NEW);
    CHECK(probe.sample.proof.outcome = AC_HOME_APPLIED, AC_TX_NEW);
    CHECK(probe.sample.task.phase = AC_HOME_DONE, AC_TX_NEW);
    CHECK(probe.sample.final.kind = AC_HOME_OTHER, AC_TX_NEW);
    CHECK(++probe.sample.stage.inode, AC_TX_NEW);
    WARD_CHECK(!renameat(f->parent, stage, f->parent, "saved"));
    WARD_CHECK(!query(f, p, AC_TX_NEW, AC_HOME_UNRESOLVED));
    WARD_CHECK(!renameat(f->parent, "saved", f->parent, stage));
    /* Use a fresh fixture for the late arrival case. Moving the staged
     * root above may have changed its ctime. */
#undef CHECK
    return 0;
}

static int late_occupant(fixture *f, provider p)
{
    int fd = f->parent;
    WARD_CHECK(!symlinkat("missing", fd, "home"));
    struct stat before, after;
    WARD_CHECK(!fstatat(fd, "home", &before, AT_SYMLINK_NOFOLLOW) && S_ISLNK(before.st_mode));
    p.sample.proof.outcome = AC_HOME_FAILED;
    WARD_CHECK(!query(f, p, AC_TX_NEW, AC_HOME_UNRESOLVED));
    p.sample.final.kind = AC_HOME_OTHER;
    p.sample.final.inode = (uint64_t)before.st_ino;
    provider probe = p;
    probe.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!query(f, probe, AC_TX_NEW, AC_HOME_UNRESOLVED));
    probe = p;
    ++probe.sample.final.inode;
    WARD_CHECK(!query(f, probe, AC_TX_NEW, AC_HOME_UNRESOLVED));
    WARD_CHECK(!query(f, p, AC_TX_NEW, AC_HOME_COMPENSATE));
    WARD_CHECK(!observed(f, &p, AC_HOME_CHANGED, 0, 0));
    WARD_CHECK(!fstatat(fd, "home", &after, AT_SYMLINK_NOFOLLOW) &&
               ward_fs_same_version(&before, &after) && absent(fd, "missing"));
    WARD_CHECK(!unlinkat(fd, "home", 0));
    WARD_CHECK(!query(f, p, AC_TX_NEW, AC_HOME_UNRESOLVED));
    return 0;
}

static int completion(fixture *f, provider after, int install, int populated, int lost)
{
    int fd = f->parent;
    if (install) {
        WARD_CHECK(!renameat(fd, stage, fd, "home"));
        WARD_CHECK(!renameat(fd, "home", fd, "saved") && !mkdirat(fd, "home", 0700));
        WARD_CHECK(!observed(f, &after, AC_HOME_CHANGED, 0, 0));
        WARD_CHECK(!unlinkat(fd, "home", AT_REMOVEDIR) && !renameat(fd, "saved", fd, "home"));
        WARD_CHECK(!fchmodat(fd, "home", 0755, 0));
        WARD_CHECK(!observed(f, &after, AC_HOME_CHANGED, 0, 0));
        WARD_CHECK(!fchmodat(fd, "home", 0700, 0));
    } else {
        WARD_CHECK(!populated && !unlinkat(fd, stage, AT_REMOVEDIR));
        WARD_CHECK(!symlinkat("missing", fd, "home"));
        WARD_CHECK(!observed(f, &after, AC_HOME_CHANGED, 0, 0));
        WARD_CHECK(!unlinkat(fd, "home", 0));
    }
    WARD_CHECK(!symlinkat("home", fd, stage));
    WARD_CHECK(!observed(f, &after, AC_HOME_CHANGED, 0, 0));
    WARD_CHECK(!unlinkat(fd, stage, 0));
    if (fd != f->dir) {
        WARD_CHECK(!fchmodat(f->dir, "projects", 0750, 0));
        WARD_CHECK(!observed(f, &after, AC_HOME_CHANGED, 0, 0));
        WARD_CHECK(!fchmodat(f->dir, "projects", 0700, 0));
    }

    provider probe = after;
    probe.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!observed(f, &probe, AC_HOME_UNKNOWN, 0, 0));
    probe = after;
    probe.sample.proof.outcome = AC_HOME_UNCERTAIN;
    probe.sample.proof.marker = 0;
    WARD_CHECK(!observed(f, &probe, AC_HOME_UNKNOWN, 0, 0));
    probe.sample.proof.marker = 99;
    WARD_CHECK(!observed(f, &probe, AC_HOME_REVIEW, 0, 0));
#define CHANGED(change)                                                                            \
    do {                                                                                           \
        probe = after;                                                                             \
        change;                                                                                    \
        WARD_CHECK(!observed(f, &probe, AC_HOME_CHANGED, 0, 0));                                   \
    } while (0)
    CHANGED(--probe.sample.proof.attempt);
    CHANGED(++probe.sample.proof.ticket);
    CHANGED(probe.sample.proof.marker = 0);
    CHANGED(probe.sample.proof.outcome = AC_HOME_NO_EFFECT);
    CHANGED(probe.sample.proof.action = AC_HOME_NONE);
    CHANGED(probe.sample.task.phase = AC_HOME_QUEUED);
    CHANGED(++probe.sample.stage.parent_birth);
    CHANGED(++probe.sample.final.inode);
    CHANGED(++probe.sample.receipt.epoch);
#undef CHANGED
    probe = after;
    probe.sample.now = probe.grant.expires;
    WARD_CHECK(!observed(f, &probe, AC_HOME_DENIED, 0, 0));

    ac_tx_outcome account = after.sample.receipt.outcome;
    WARD_CHECK(!query(f, after, account, AC_HOME_WAITING));
    after.lose_reply = lost;
    WARD_CHECK(!observed(f, &after, lost ? AC_HOME_UNKNOWN : AC_HOME_OK, 1, !lost));
    WARD_CHECK(!query(f, after, account, AC_HOME_COMPLETE));
    WARD_CHECK(after.sample.task.phase == AC_HOME_DONE &&
               after.sample.task.completion == after.sample.proof.marker);
    WARD_CHECK(!observed(f, &after, AC_HOME_OK, 0, 1));
    probe = after;
    probe.sample.proof.outcome = AC_HOME_NO_EFFECT;
    WARD_CHECK(!observed(f, &probe, AC_HOME_REVIEW, 0, 0));
    probe.sample.proof.outcome = AC_HOME_UNCERTAIN;
    probe.sample.proof.marker = 0;
    WARD_CHECK(!observed(f, &probe, AC_HOME_REVIEW, 0, 0));
    probe = after;
    ++probe.sample.task.completion;
    WARD_CHECK(!observed(f, &probe, AC_HOME_REVIEW, 0, 0));
    after.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!query(f, after, account, AC_HOME_COMPLETE));
    WARD_CHECK(!observed(f, &after, AC_HOME_OK, 0, 1));
    WARD_CHECK(!mkdirat(fd, stage, 0700));
    WARD_CHECK(!query(f, after, account, AC_HOME_UNRESOLVED));
    WARD_CHECK(!observed(f, &after, AC_HOME_CHANGED, 0, 0));
    WARD_CHECK(!unlinkat(fd, stage, AT_REMOVEDIR));
    if (install) {
        if (populated) {
            int file = openat(fd, "home/note", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
            WARD_CHECK(file >= 0 && write(file, "y", 1) == 1 && !close(file));
            WARD_CHECK(!observed(f, &after, AC_HOME_CHANGED, 0, 0));
            WARD_CHECK(!unlinkat(fd, "home/note", 0));
        }
        WARD_CHECK(!unlinkat(fd, "home", AT_REMOVEDIR));
        WARD_CHECK(!observed(f, &after, AC_HOME_CHANGED, 0, 0));
    }
    return 0;
}

static int nested_route(fixture *f)
{
    const ac_home_config config = {.user_source = 7,
                                   .login_source = 8,
                                   .login = S("HOME_MODE 0700"),
                                   .mail_default = AC_UD_MAIL_NO};
    const ac_span args[] = {S("useradd"), S("-m"), S("-b"), S("/home/projects/group"), S("sample")};
    WARD_CHECK(!ac_home_preflight(&config, args, COUNT(args), &authorized, NULL));
    WARD_CHECK(!ac_home_preflight(&config, args, COUNT(args), &live, NULL));
    WARD_CHECK(!refused(f, &f->route, WARD_INVALID, AC_STAGE_UNCLASSIFIED));
    f->route.stage.location = AC_PARENT_GROUP;
    WARD_CHECK(!mkdirat(f->dir, "projects", 0700) && !mkdirat(f->dir, "projects/group", 0700));
    f->parent = openat(f->dir, "projects/group", directory);
    WARD_CHECK(f->parent >= 0);
    return 0;
}

enum delivery_case { UNCONFIRMED, CONFIRMED, FAILED };
static int delivery(int commit, int populated, int wrong_ticket, int nested,
                    enum delivery_case result)
{
    fixture f;
    WARD_CHECK(!start(&f, populated));
    if (nested)
        WARD_CHECK(!nested_route(&f));
    WARD_CHECK(!ready(&f));
    if (nested) {
        WARD_CHECK(absent(f.dir, stage));
        WARD_CHECK(!renameat(f.dir, "projects", f.dir, "prior"));
        WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
        WARD_CHECK(!renameat(f.dir, "prior", f.dir, "projects"));
        WARD_CHECK(!fchmod(f.parent, 0755));
        WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
        WARD_CHECK(!fchmod(f.parent, 0700));
    }
    struct stat parent, tree;
    WARD_CHECK(!fstat(f.parent, &parent) && !fstatat(f.parent, stage, &tree, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(S_ISDIR(tree.st_mode) && absent(f.parent, ".home-stage/note") == !populated);
    ac_home_job job = {.request = f.route.owner,
                       .operation = f.route.stage.operation,
                       .subject = f.route.stage.subject,
                       .epoch = f.route.stage.epoch,
                       .config = f.route.stage.config,
                       .ticket = f.route.ticket,
                       .mount = 15,
                       .parent = (uint64_t)parent.st_ino,
                       .parent_birth = 17,
                       .staging = 18,
                       .destination = 19,
                       .inode = (uint64_t)tree.st_ino,
                       .birth = 21,
                       .seal = 22,
                       .entries = (uint64_t)populated};
    ac_tx_store *store = &f.journal.store;
    ac_tx_result r;
    WARD_CHECK(!ac_tx_lookup(store, job.request, job.operation, &r) && r.outcome == AC_TX_RESERVED);
    provider p = queued(job, r);
    WARD_CHECK(!query(&f, p, AC_TX_EMPTY, AC_HOME_UNRESOLVED));
    WARD_CHECK(ac_home_check_sample(NULL, &p.grant) == AC_HOME_REVOKED);
    WARD_CHECK(ac_home_check_sample(&p.sample, NULL) == AC_HOME_REVOKED);
    ac_home_grant inspect = p.grant;
    inspect.access.use = AC_HOME_INSPECT;
    WARD_CHECK(ac_home_check_sample(&p.sample, &inspect) == AC_HOME_REVOKED);
    ac_home_report out;
    ac_home_store callbacks = {&p, lookup, read_slot, save};
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, &callbacks, NULL) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_step(NULL, &f.gate, &callbacks, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_step(&f.journal, NULL, &callbacks, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, NULL, &out) == AC_HOME_INVALID);
    callbacks.save = NULL;
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, &callbacks, &out) == AC_HOME_INVALID);
    callbacks.read = NULL;
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, &callbacks, &out) == AC_HOME_INVALID);
    callbacks.lookup = NULL;
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, &callbacks, &out) == AC_HOME_INVALID);
    WARD_CHECK(!p.writes && !out.action && !out.account);
    WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
    WARD_CHECK(!ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    if (commit) {
        ac_tx_plan plan;
        WARD_CHECK(!ac_journal_plan(&f.journal, job.request, job.operation,
                                    job.ticket + (uint64_t)wrong_ticket, &plan));
        WARD_CHECK(!ac_tx_apply(store, job.request, job.operation, &plan, &r));
    } else {
        WARD_CHECK(!ac_tx_cancel(store, job.request, job.operation, &r));
    }
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    WARD_CHECK(!ac_tx_lookup(store, job.request, job.operation, &r));
    WARD_CHECK(r.outcome == (commit ? AC_TX_NEW : AC_TX_OLD) &&
               r.epoch == job.epoch + (uint64_t)commit);
    p = queued(job, r);
    if (wrong_ticket) {
        WARD_CHECK(!query(&f, p, AC_TX_EMPTY, AC_HOME_UNRESOLVED));
        WARD_CHECK(!no_report(&f, &p, AC_HOME_CHANGED));
        return finish(&f);
    }
    WARD_CHECK(!changed_lock(&f, p));
    if (commit) {
        /* A complete slot cannot stand in for an unreadable NEW manifest. */
        WARD_CHECK(!renameat(f.dir, "alpha.dat", f.dir, "saved"));
        WARD_CHECK(!query(&f, p, AC_TX_EMPTY, AC_HOME_UNRESOLVED));
        provider expired = p;
        expired.sample.now = expired.grant.expires;
        WARD_CHECK(!no_report(&f, &expired, AC_HOME_DENIED));
        expired = p;
        ++expired.sample.current.grant;
        WARD_CHECK(!no_report(&f, &expired, AC_HOME_DENIED));
        WARD_CHECK(!no_report(&f, &p, AC_HOME_UNKNOWN));
        WARD_CHECK(!renameat(f.dir, "saved", f.dir, "alpha.dat"));
    }
    if (!commit && populated) {
        WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
        WARD_CHECK(!absent(f.parent, ".home-stage/note"));
        return finish(&f);
    }
    WARD_CHECK(!query(&f, p, r.outcome, AC_HOME_WAITING));
    if (commit)
        WARD_CHECK(!drift(&f, job, r));
    provider malformed = p;
    malformed.sample.task.phase = AC_HOME_DONE;
    WARD_CHECK(!review(&f, malformed));
    malformed = p;
    malformed.sample.proof.outcome = AC_HOME_APPLIED;
    WARD_CHECK(!review(&f, malformed));
    ac_home_action act = commit ? AC_HOME_INSTALL : AC_HOME_DISCARD_EMPTY;
    if (nested) {
        /* The same terminal directory and staged tree under a different
         * ancestor are insufficient, even with a matching journal receipt. */
        WARD_CHECK(!renameat(f.dir, "projects", f.dir, "prior"));
        WARD_CHECK(!mkdirat(f.dir, "projects", 0700));
        WARD_CHECK(!renameat(f.dir, "prior/group", f.dir, "projects/group"));
        WARD_CHECK(!no_report(&f, &p, AC_HOME_CHANGED));
        WARD_CHECK(!renameat(f.dir, "projects/group", f.dir, "prior/group"));
        WARD_CHECK(!unlinkat(f.dir, "projects", AT_REMOVEDIR));
        WARD_CHECK(!renameat(f.dir, "prior", f.dir, "projects"));
    }
    WARD_CHECK(!step(&f, &p, act));
    WARD_CHECK(!step(&f, &p, AC_HOME_NONE)); /* no reply */
    WARD_CHECK(!query(&f, p, r.outcome, AC_HOME_UNRESOLVED));
    p.sample.proof = (ac_home_proof){AC_HOME_NO_EFFECT, act, job.operation, job.ticket, 1, 77};
    if (nested) {
        WARD_CHECK(!fchmod(f.parent, 0750));
        WARD_CHECK(!no_report(&f, &p, AC_HOME_CHANGED));
        WARD_CHECK(!fchmod(f.parent, 0700));
    }
    WARD_CHECK(!step(&f, &p, act));
    WARD_CHECK(!step(&f, &p, AC_HOME_NONE)); /* previous proof */
    p.sample.proof.attempt = 2;
    WARD_CHECK(!query(&f, p, r.outcome, AC_HOME_WAITING));
    if (result == FAILED) {
        WARD_CHECK(!(nested ? late_occupant(&f, p) : failed_delivery(&f, p)));
        return finish(&f);
    }
    provider done = p;
    done.sample.proof.outcome = AC_HOME_APPLIED;
    WARD_CHECK(!observed(&f, &done, AC_HOME_CHANGED, 0, 0));
    if (commit) {
        done.sample.final = done.sample.stage;
        done.sample.final.name = job.destination;
    }
    done.sample.stage = (ac_home_node){.kind = AC_HOME_ABSENT,
                                       .mount = job.mount,
                                       .parent = job.parent,
                                       .parent_birth = job.parent_birth,
                                       .name = job.staging};
    WARD_CHECK(!no_report(&f, &done, AC_HOME_CHANGED));
    provider uncertain = done;
    uncertain.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!no_report(&f, &uncertain, AC_HOME_CHANGED));
    if (result == CONFIRMED) {
        WARD_CHECK(!completion(&f, done, commit, populated, nested));
        return finish(&f);
    }
    done.sample.task.phase = AC_HOME_DONE;
    done.sample.task.completion = done.sample.proof.marker;
    done.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!step(&f, &done, AC_HOME_NONE));
    if (commit && populated) {
        /* The decision still exists after ACK and a later account edit.
         * Neither its old notification mask nor a stale epoch can authorize a retry. */
        WARD_CHECK(!ac_tx_ack(store, 1, job.operation));
        WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
        WARD_CHECK(!ac_tx_lookup(store, job.request, job.operation, &p.sample.receipt));
        WARD_CHECK(!p.sample.receipt.pending);
        ac_tx_request next = job.request;
        ++next.request;
        ac_tx_plan plan;
        WARD_CHECK(!ac_tx_reserve(store, next, 40, &r));
        WARD_CHECK(!ac_journal_plan(&f.journal, next, r.id, 22, &plan));
        WARD_CHECK(!ac_tx_apply(store, next, plan.id, &plan, &r));
        WARD_CHECK(r.epoch == p.sample.receipt.epoch + 1);
        WARD_CHECK(!query(&f, p, AC_TX_EMPTY, AC_HOME_UNRESOLVED));
        WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
        return finish(&f);
    }
    WARD_CHECK(!renameat(f.parent, stage, f.parent, "saved") && !mkdirat(f.parent, stage, 0700));
    WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
    WARD_CHECK(!unlinkat(f.parent, stage, AT_REMOVEDIR) &&
               !renameat(f.parent, "saved", f.parent, stage));
    return finish(&f);
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    WARD_CHECK(!bindings());
    WARD_CHECK(!home_vectors());
    for (int nested = 0; nested <= 1; ++nested) {
        WARD_CHECK(!delivery(1, 0, 1, nested, UNCONFIRMED) &&
                   !delivery(0, 1, 0, nested, UNCONFIRMED));
        WARD_CHECK(!delivery(1, 1, 0, nested, FAILED));
        for (enum delivery_case apply = UNCONFIRMED; apply <= CONFIRMED; ++apply) {
            WARD_CHECK(!delivery(1, 0, 0, nested, apply));
            WARD_CHECK(!delivery(1, 1, 0, nested, apply));
            WARD_CHECK(!delivery(0, 0, 0, nested, apply));
        }
    }
    return 0;
}
