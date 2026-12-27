#include "archive_path.h"
#include "archive_peer_fixture.h"
#include "option_probes.h"
#include <dirent.h>

/* The complete original argv and observed effects are checked separately. */
typedef enum {
    AGE,
    IMPORT,
    MEMBER,
    CREATE_GROUP,
    DROP_GROUP,
    RENAME_GROUP,
    CHECK_GROUPS,
    CHECK_USERS,
    CREATE_USER,
    DROP_USER,
    EDIT_USER
} effect;
typedef struct {
    const char *id;
    ac_path_mode mode;
    effect action;
    const char *subject;
} route;
static const route routes[] = {
    {"chage.09", AC_PATH_ROOT, AGE, "inner"},
    {"chage.10", AC_PATH_PREFIX, AGE, "inner"},
    {"chpasswd.05", AC_PATH_ROOT, IMPORT, "inner"},
    {"chpasswd.06", AC_PATH_PREFIX, IMPORT, "inner"},
    {"gpasswd.04", AC_PATH_ROOT, MEMBER, "aux"},
    {"groupadd.08", AC_PATH_ROOT, CREATE_GROUP, "team"},
    {"groupadd.09", AC_PATH_PREFIX, CREATE_GROUP, "team"},
    {"groupdel.03", AC_PATH_ROOT, DROP_GROUP, "aux"},
    {"groupdel.04", AC_PATH_PREFIX, DROP_GROUP, "aux"},
    {"groupmod.07", AC_PATH_ROOT, RENAME_GROUP, "aux"},
    {"groupmod.08", AC_PATH_PREFIX, RENAME_GROUP, "aux"},
    {"grpck.03", AC_PATH_ROOT, CHECK_GROUPS, ""},
    {"pwck.05", AC_PATH_ROOT, CHECK_USERS, ""},
    {"useradd.21", AC_PATH_ROOT, CREATE_USER, "extra"},
    {"useradd.22", AC_PATH_PREFIX, CREATE_USER, "extra"},
    {"userdel.04", AC_PATH_ROOT, DROP_USER, "inner"},
    {"userdel.05", AC_PATH_PREFIX, DROP_USER, "inner"},
    {"usermod.15", AC_PATH_ROOT, EDIT_USER, "inner"},
    {"usermod.16", AC_PATH_PREFIX, EDIT_USER, "inner"},
};
#define PATH_SAMPLE(sample, id, code, err, ...)                                                    \
    {id, sample, "empty", "-", "-", "-", code, 0, err, {__VA_ARGS__}},
static const option_probe extra[] = {
#include "group_paths.inc"
};
#undef PATH_SAMPLE
static const ac_span inner[] = {
    S("root:x:0:0::/root:/bin/sh\ninner:x:2000:2000::/home/inner:/bin/sh\n"),
    S("root:!:::::::\ninner:!FIXTURE:::::::\n"), S("root:x:0:\nbase:x:2000:\naux:x:2002:\n"),
    S("root:!::\nbase:!::\naux:!::\n")};
static const ac_span outside[] = {
    S("root:x:0:0::/root:/bin/sh\nouter:x:1000:1000::/home/outer:/bin/sh\n"),
    S("root:!:::::::\nouter:!FIXTURE:::::::\n"), S("root:x:0:\nbase:x:1000:\naux:x:1002:\n"),
    S("root:!::\nbase:!::\naux:!::\n")};
static const ac_domain outer_key = {19, 18, 17};
static const option_probe *row;
static const route *selected;
static int number, missing, interrupting;
static ac_tx_step stop;
static ac_tx_rc (*save)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *state)
{
    ac_tx_rc rc = save(d, step, state);
    if (!rc && step == stop)
        _exit(76);
    return rc;
}
static ac_span span(const char *s)
{
    return (ac_span){s, strlen(s)};
}
static int same(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || !memcmp(a.data, b.data, a.size));
}
static int key(ac_domain a, ac_domain b)
{
    return a.id == b.id && a.root == b.root && a.ns == b.ns;
}
static effect action(void)
{
    return number == 4 || number == 5 ? MEMBER : selected->action;
}
static int query(void)
{
    return action() == CHECK_USERS || action() == CHECK_GROUPS;
}
static acct_scope purpose(void)
{
    switch (action()) {
    case IMPORT:
        return ACCT_IMPORT_CHPASSWD;
    case CREATE_GROUP:
    case DROP_GROUP:
    case RENAME_GROUP:
    case MEMBER:
        return ACCT_GROUPS;
    default:
        return ACCT_ACCOUNTS;
    }
}
#define BIT(n) (1u << (unsigned)(n))
static unsigned expected_tables(void)
{
    switch (action()) {
    case EDIT_USER:
        return BIT(AC_PASSWD);
    case AGE:
    case IMPORT:
        return BIT(AC_SHADOW);
    case CREATE_USER:
    case DROP_USER:
        return BIT(AC_PASSWD) | BIT(AC_SHADOW) | BIT(AC_TABLES);
    case CHECK_USERS:
    case CHECK_GROUPS:
        return 0;
    default:
        return BIT(AC_GROUP) | BIT(AC_GSHADOW);
    }
}
static int outer_state(const peer_case *p, int fresh)
{
    home_case f = {.who = {.grant = 1,
                           .session = 2,
                           .service = 3,
                           .now = 10,
                           .expires = 1000,
                           .role = ACCT_ADMIN}};
    f.cfg = (acct_config){.key = outer_key,
                          .context = &f,
                          .current = home_monitor,
                          .retention = 20,
                          .recipients = 1,
                          .gshadow = 1};
    WARD_CHECK(!acct_archive_open(&f.cfg, p->root, fresh ? outside : NULL, &f.d));
    WARD_CHECK(f.d->tx.epoch == 1 && !f.d->tx.issued && f.d->current->ids.count == 2);
    for (unsigned i = 0; i < AC_TABLES; i++)
        WARD_CHECK(same(ac_image_table(f.d->current, (ac_kind)i), outside[i]));
    ac_id_snapshot found;
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("outer"), &found) && found.target.uid == 1000 &&
               key(found.target.owner.domain, outer_key));
    acct_id id = {p->binding.key, {p->binding.key.id, 1}, 51, purpose()};
    ac_tx_result result;
    WARD_CHECK(acct_lookup(f.d, id, &result) != ACCT_OK);
    f.who.role = ACCT_DELIVER;
    f.who.recipient = 1;
    acct_event event;
    WARD_CHECK(acct_notify_next(f.d, &event) == ACCT_UNKNOWN && !event.operation);
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

/* Compare every existing outer archive file before opening it again. */
typedef struct {
    char name[96];
    struct stat st;
    size_t offset;
    int checked;
} saved_file;
typedef struct {
    saved_file files[32];
    size_t count, used;
    unsigned char data[65536];
} snapshot;
static int outer_files(int fd, snapshot *files, int capture)
{
    unsigned char buffer[32768];
    int copy = openat(fd, ".", DIR_FLAGS);
    WARD_CHECK(copy >= 0);
    DIR *dir = fdopendir(copy);
    WARD_CHECK(dir);
    struct dirent *e;
    size_t count = 0;
    for (;;) {
        errno = 0;
        e = readdir(dir);
        if (!e) {
            WARD_CHECK(!errno);
            break;
        }
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        size_t i = 0;
        while (i < files->count && strcmp(files->files[i].name, e->d_name))
            ++i;
        WARD_CHECK(i < sizeof(files->files) / sizeof(files->files[0]));
        saved_file *item = &files->files[i];
        WARD_CHECK(capture ? i == files->count : i < files->count);
        int in = openat(fd, e->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        struct stat st;
        WARD_CHECK(in >= 0 && !fstat(in, &st) && S_ISREG(st.st_mode) && st.st_size >= 0 &&
                   (uintmax_t)st.st_size <= sizeof(buffer));
        size_t n = (size_t)st.st_size;
        size_t cursor = 0;
        while (cursor < n) {
            ssize_t used = read(in, buffer + cursor, n - cursor);
            WARD_CHECK(used > 0);
            cursor += (size_t)used;
        }
        WARD_CHECK(!close(in));
        if (capture) {
            WARD_CHECK(strlen(e->d_name) < sizeof(item->name));
            memcpy(item->name, e->d_name, strlen(e->d_name) + 1);
            item->st = st;
            WARD_CHECK(n <= sizeof(files->data) - files->used);
            item->offset = files->used;
            memcpy(files->data + files->used, buffer, n);
            files->used += n;
            ++files->count;
        } else {
            WARD_CHECK(!item->checked && item->st.st_dev == st.st_dev &&
                       item->st.st_ino == st.st_ino && item->st.st_mode == st.st_mode &&
                       item->st.st_size == st.st_size &&
                       !memcmp(files->data + item->offset, buffer, n));
            item->checked = 1;
        }
        ++count;
    }
    WARD_CHECK(!closedir(dir) && count == files->count && count);
    return 0;
}
static int inspect_group(const ac_image *im, ac_span name, uint32_t gid, int member)
{
    ac_record g, h;
    WARD_CHECK(!ac_image_find(im, AC_GROUP, name, &g, NULL) &&
               !ac_image_find(im, AC_GSHADOW, name, &h, NULL));
    WARD_CHECK(g.number[2] == gid && same(g.fields[1], S("x")) && same(h.fields[1], S("!")) &&
               !h.fields[2].size);
    WARD_CHECK(same(g.fields[3], member ? S("inner") : S("")) && same(h.fields[3], g.fields[3]));
    return 0;
}

static int verify_fields(home_case *f, int applied)
{
    const ac_image *im = f->d->current;
    effect op = action();
    ac_scratch scratch;
    ac_span tables[AC_TABLES];
    for (unsigned i = 0; i < AC_TABLES; i++) {
        tables[i] = ac_image_table(im, (ac_kind)i);
        WARD_CHECK(same(tables[i], inner[i]) == !(applied && (expected_tables() & BIT(i))));
    }
    WARD_CHECK(!ac_index_files(tables, 1, 0, &scratch).error);
    size_t users =
        2u + (unsigned)(applied && op == CREATE_USER) - (unsigned)(applied && op == DROP_USER);
    size_t groups =
        3u + (unsigned)(applied && op == CREATE_GROUP) - (unsigned)(applied && op == DROP_GROUP);
    WARD_CHECK(im->ids.count == users && scratch.used[AC_PASSWD] == users &&
               scratch.used[AC_SHADOW] == users && scratch.used[AC_GROUP] == groups &&
               scratch.used[AC_GSHADOW] == groups);
    ac_id_snapshot subject;
    ac_record a, s;
    WARD_CHECK(ac_id_read(&im->ids, S("outer"), &subject) == AC_ID_MISSING);
    if (applied && op == DROP_USER) {
        WARD_CHECK(ac_id_read(&im->ids, S("inner"), &subject) == AC_ID_MISSING);
        WARD_CHECK(ac_image_find(im, AC_PASSWD, S("inner"), &a, NULL) == AC_ID_MISSING &&
                   ac_image_find(im, AC_SHADOW, S("inner"), &s, NULL) == AC_ID_MISSING);
    } else {
        int imported = applied && op == IMPORT;
        WARD_CHECK(!ac_id_read(&im->ids, S("inner"), &subject) && subject.target.uid == 2000 &&
                   subject.target.owner.account == 2 &&
                   key(subject.target.owner.domain, f->cfg.key) &&
                   subject.target.credential == 1u + (unsigned)imported);
        WARD_CHECK(!ac_image_find(im, AC_PASSWD, S("inner"), &a, NULL) &&
                   !ac_image_find(im, AC_SHADOW, S("inner"), &s, NULL));
        WARD_CHECK(a.number[2] == 2000 && a.number[3] == 2000 && same(a.fields[1], S("x")) &&
                   same(a.fields[4], applied && op == EDIT_USER ? S("edited") : S("")) &&
                   same(a.fields[5], S("/home/inner")) && same(a.fields[6], S("/bin/sh")));
        WARD_CHECK(same(s.fields[1], imported ? S("!IMPORT") : S("!FIXTURE")) &&
                   same(s.fields[2], imported ? S("20000") : S("")) &&
                   same(s.fields[3], applied && op == AGE ? S("3") : S("")));
    }
    if (applied && op == CREATE_USER) {
        WARD_CHECK(!ac_id_read(&im->ids, S("extra"), &subject) && subject.target.uid == 2004 &&
                   subject.target.owner.account == 3 &&
                   key(subject.target.owner.domain, f->cfg.key));
        WARD_CHECK(!ac_image_find(im, AC_PASSWD, S("extra"), &a, NULL) &&
                   !ac_image_find(im, AC_SHADOW, S("extra"), &s, NULL));
        WARD_CHECK(a.number[2] == 2004 && a.number[3] == 2000 && same(a.fields[1], S("x")) &&
                   same(a.fields[5], S("/home/extra")));
        WARD_CHECK(same(s.fields[1], S("!")) && same(s.fields[2], S("20000")));
    }
    WARD_CHECK(!inspect_group(im, S("base"), 2000, 0));
    if (applied && (op == DROP_GROUP || op == RENAME_GROUP)) {
        WARD_CHECK(ac_image_find(im, AC_GROUP, S("aux"), &a, NULL) == AC_ID_MISSING &&
                   ac_image_find(im, AC_GSHADOW, S("aux"), &s, NULL) == AC_ID_MISSING);
    } else
        WARD_CHECK(!inspect_group(im, S("aux"), 2002, applied && op == MEMBER));
    if (applied && (op == CREATE_GROUP || op == RENAME_GROUP)) {
        uint32_t gid = op == RENAME_GROUP ? 2002u : number ? 2003u : 2004u;
        WARD_CHECK(!inspect_group(im, number ? S("extra") : S("team"), gid, 0));
    }
    return 0;
}

static int state(int root, int applied, int issued, int pass)
{
    home_case f;
    WARD_CHECK(!home_open(&f, root, 0));
    WARD_CHECK(f.d->tx.epoch == 1u + (unsigned)applied && f.d->tx.issued == (unsigned)issued);
    WARD_CHECK(!verify_fields(&f, applied));
    acct_id id = {f.cfg.key, {f.cfg.key.id, 1}, 51, purpose()};
    ac_dispatch_result old;
    if (issued) {
        acct_view *edit = NULL;
        WARD_CHECK(acct_snapshot(f.d, &id, &edit) != ACCT_OK && !edit);
        WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &old) &&
                   old.receipt.outcome == (applied ? AC_TX_NEW : AC_TX_OLD) &&
                   old.receipt.pending == (uint64_t)(applied && !pass) && !old.unchanged);
    } else
        WARD_CHECK(ac_dispatch_lookup(&f.profile, id, &old) != ACCT_OK);
    acct_audit_record audit;
    size_t changes = 0;
    if (applied) {
        WARD_CHECK(!acct_audit_lookup(f.d, id, &audit) && audit.operation == 1 &&
                   audit.epoch == 2 && audit.changes &&
                   audit.kind ==
                       (action() == IMPORT ? ACCT_AUDIT_IMPORT_CHPASSWD : ACCT_AUDIT_EDIT));
        changes = audit.changes;
    } else
        WARD_CHECK(acct_audit_lookup(f.d, id, &audit) != ACCT_OK);
    f.who.role = ACCT_DELIVER;
    f.who.recipient = 1;
    acct_event event;
    if (applied && !pass) {
        WARD_CHECK(!acct_notify_next(f.d, &event) && key(event.key, f.cfg.key) &&
                   event.operation == 1 && event.epoch == 2 &&
                   event.changed_tables == expected_tables() && event.changes == changes);
        WARD_CHECK(!acct_notify_ack(f.d, &event));
    }
    WARD_CHECK(acct_notify_next(f.d, &event) == ACCT_UNKNOWN && !event.operation);
    return home_close(&f);
}

/* In p02/r02 another process holds all outer locks throughout. In p03/r03
 * the second process instead checks both sets at the point of delivery. */
static int signal_check, from_child;
static int recv_byte(int fd)
{
    char value;
    return read(fd, &value, 1) == 1 && value == 'x';
}
static acct_rc challenge(void *context, acct_id id)
{
    if (write(signal_check, "x", 1) != 1 || !recv_byte(from_child))
        return ACCT_IO;
    return home_deliver(context, id);
}

static int writer(int root, const peer_case *p, int *issued);

static int concurrent(int root, const peer_case *p, int *issued)
{
    int first[2], second[2];
    WARD_CHECK(!pipe(first) && !pipe(second));
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        ac_storage_guard g;
        if (close(first[1]) || close(second[0]))
            _exit(1);
        if (number == 2) {
            if (ac_storage_acquire(p->root, 3, &g) || write(second[1], "x", 1) != 1 ||
                !recv_byte(first[0]) || ac_storage_release(&g))
                _exit(2);
        } else {
            if (!recv_byte(first[0]) || ac_storage_acquire(root, 3, &g) != WARD_BUSY ||
                ac_storage_acquire(p->root, 3, &g) || ac_storage_release(&g) ||
                write(second[1], "x", 1) != 1)
                _exit(3);
        }
        _exit(0);
    }
    WARD_CHECK(!close(first[0]) && !close(second[1]));
    signal_check = first[1];
    from_child = second[0];
    if (number == 2)
        WARD_CHECK(recv_byte(from_child));
    int rc = writer(root, p, issued);
    if (number == 2)
        WARD_CHECK(write(signal_check, "x", 1) == 1);
    WARD_CHECK(!close(signal_check) && !close(from_child));
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    return rc;
}

static int writer(int root, const peer_case *p, int *issued)
{
    home_case f;
    WARD_CHECK(!home_open_from(&f, root, inner));
    WARD_CHECK(!verify_fields(&f, 0));
    f.creation.ceiling = 3000;
    f.creation.allow_group_force = 1;
    f.creation.file = S("GROUP=base\nHOME=/home\nSHELL=/bin/sh\nSKEL=/"
                        "template\nLOG_INIT=no\nCREATE_MAIL_SPOOL=no\n");
    f.setup.login = S("UID_MIN 2000\nUID_MAX 2010\nGID_MIN 2000\nGID_MAX 2010\nCREATE_HOME "
                      "no\nUSERGROUPS_ENAB no\nHOME_MODE 0700\n");
    f.setup.home = S("/home/extra");
    ac_span args[AC_CMD_ARGS], approved[AC_CMD_ARGS];
    size_t n = probe_arguments(row, args);
    WARD_CHECK(n > 1 && probe_arguments(row, approved) == n);
    ac_span name = number == 7                          ? S("base")
                   : number && action() == CREATE_GROUP ? S("extra")
                                                        : span(selected->subject);
    ac_archive_path_access access = {.roots = p->binding,
                                     .outer_key = outer_key,
                                     .outer_fd = p->root,
                                     .mode = selected->mode,
                                     .directory = missing       ? S("/work/absent")
                                                  : number == 8 ? S("view")
                                                                : S("/work/view"),
                                     .tool = approved[0],
                                     .subject = name.size ? name : (ac_span){0},
                                     .authorized = approved,
                                     .count = n,
                                     .epoch = 1,
                                     .config = 1,
                                     .day = 20000,
                                     .missing = (unsigned)missing};
    if (action() == CREATE_USER || action() == CREATE_GROUP || action() == DROP_USER)
        access.setup = &f.setup;
    ac_archive_import_policy policy = {.count = 1,
                                       .day = 20000,
                                       .allow_unverified = 1,
                                       .history_exception = 1,
                                       .scheme = AC_SCHEME_SM3,
                                       .supported = BIT(AC_SCHEME_SM3)};
    ac_import_input in = {0};
    if (action() == IMPORT) {
        WARD_CHECK(!strcmp(row->input, "inner-marker"));
        policy.access[0] = (ac_archive_admin_access){.key = f.cfg.key,
                                                     .target = S("inner"),
                                                     .purpose = ACCT_IMPORT_CHPASSWD,
                                                     .identity = 2000,
                                                     .owner = f.d->current->ids.rows[1].owner,
                                                     .epoch = 1,
                                                     .config = 1,
                                                     .grant = 1,
                                                     .session = 2,
                                                     .service = 3,
                                                     .issued = 1,
                                                     .expires = 900};
        access.import_policy = &policy;
        f.profile.edit_tools |= AC_IMPORT_CHPASSWD_TOOL;
        f.profile.edit_mask |= ac_admin_mask(ACCT_IMPORT_CHPASSWD);
        in.used = sizeof("inner:@marker\n") - 1;
        memcpy(in.bytes, "inner:@marker\n", in.used);
    } else
        WARD_CHECK(!strcmp(row->input, "empty"));
    if (interrupting) {
        save = f.d->save;
        f.d->save = checkpoint;
    }
    if (number == 3)
        f.profile.deliver = challenge;
    ac_archive_path_result out;
    acct_rc rc = ac_archive_path_run(&f.profile, &access, args, n, action() == IMPORT ? &in : NULL,
                                     51, 500, &out);
    WARD_CHECK(!interrupting && !in.used);
    for (size_t i = 0; i < sizeof(in.bytes); ++i)
        WARD_CHECK(in.bytes[i] == 0);
    WARD_CHECK(out.exit_code == row->code && !!rc == !!row->code);
    WARD_CHECK(!!out.error.size == !!row->error && !!out.output.size == !!row->output);
    WARD_CHECK((!out.error.size || out.error.data) && (!out.output.size || out.output.data));
    *issued = !!f.issued.request;
    WARD_CHECK(out.edit.id.request == f.issued.request);
    if (*issued) {
        WARD_CHECK(f.issued.scope == purpose() && out.edit.id.scope == purpose() &&
                   f.issued.request == 51 && key(f.issued.key, f.cfg.key) &&
                   key(out.edit.id.key, f.cfg.key) && out.edit.id.number.number == 1);
        WARD_CHECK(out.edit.receipt.outcome == (row->code ? AC_TX_OLD : AC_TX_NEW));
    }
    if (row->code) {
        WARD_CHECK(!out.notice.size);
        if (number == 5 || number == 7)
            WARD_CHECK(*issued);
        if (missing || number == 8)
            WARD_CHECK(!*issued && rc == (missing ? ACCT_NOT_FOUND : ACCT_FORMAT));
    } else if (query()) {
        WARD_CHECK(!*issued &&
                   out.edit.kind ==
                       (action() == CHECK_USERS ? AC_CMD_CHECK_USERS : AC_CMD_CHECK_GROUPS) &&
                   out.edit.summary.epoch == 1 && out.edit.summary.accounts == 2 &&
                   out.edit.summary.group_rows == 3);
    } else {
        WARD_CHECK(*issued && !out.edit.unchanged && !!out.notice.size == (action() == IMPORT));
    }
    return home_close(&f);
}

static int replay(int root)
{
    peer_case p;
    WARD_CHECK(!peer_create(&p, root, 77));
    WARD_CHECK(!outer_state(&p, 1));
    snapshot files = {0};
    WARD_CHECK(!outer_files(p.dir, &files, 1));
    struct stat before, after;
    WARD_CHECK(!stat(".", &before));
    int issued = 0;
    if (interrupting) {
        pid_t child = fork();
        WARD_CHECK(child >= 0);
        if (!child)
            _exit(writer(root, &p, &issued));
        int status;
        WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                   WEXITSTATUS(status) == 76);
        issued = 1;
    } else if (number == 2 || number == 3)
        WARD_CHECK(!concurrent(root, &p, &issued));
    else
        WARD_CHECK(!writer(root, &p, &issued));
    WARD_CHECK(!stat(".", &after) && before.st_dev == after.st_dev &&
               before.st_ino == after.st_ino);
    int applied = !row->code && !query() && (!interrupting || stop >= AC_TX_PUBLISH);
    for (int pass = 0; pass < 2; pass++)
        WARD_CHECK(!state(root, applied, issued, pass));
    WARD_CHECK(!outer_files(p.dir, &files, 0) && !outer_state(&p, 0));
    WARD_CHECK(!close(p.dir) && !home_dispose_fixture(p.root) && !close(p.root) && !rmdir(p.path));
    return 0;
}
static int run_one(void)
{
    interrupting = 0;
    WARD_CHECK(!home_suite(replay));
    if (!number && !query() && !row->code) {
        interrupting = 1;
        stop = AC_TX_RESERVE;
        WARD_CHECK(!home_suite(replay));
        stop = AC_TX_BUSY_PAGE;
        WARD_CHECK(!home_suite(replay));
        stop = AC_TX_PUBLISH;
        WARD_CHECK(!home_suite(replay));
    }
    return 0;
}
int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    (void)home_create;
    (void)home_step;
    (void)home_inspect;
    (void)peer_drop;
    _Static_assert(sizeof(routes) / sizeof(*routes) == 19, "path IDs");
    _Static_assert(sizeof(extra) / sizeof(*extra) == 20, "AG-09 vectors");
    size_t count = 0;
    for (size_t i = 0; i < sizeof(routes) / sizeof(*routes); i++) {
        selected = &routes[i];
        unsigned seen = 0;
        for (size_t j = 0; j < PROBE_COUNT; j++) {
            row = &probes[j];
            if (strcmp(selected->id, row->id))
                continue;
            missing = !strcmp(row->probe, "alternate");
            unsigned flag = missing ? 2u : 1u;
            WARD_CHECK(!(seen & flag) && !strcmp(row->outer, "-") && missing == !!row->code);
            seen |= flag;
            number = 0;
            WARD_CHECK(!run_one());
        }
        WARD_CHECK(seen == 3);
        for (size_t j = 0; j < sizeof(extra) / sizeof(*extra); j++) {
            row = &extra[j];
            if (strcmp(selected->id, row->id))
                continue;
            number = (int)(j % 10) + 1;
            missing = number == 10;
            WARD_CHECK(!run_one());
            ++count;
        }
    }
    WARD_CHECK(count == 20);
    return 0;
}
