#include "archive_path.h"
#include "archive_peer_fixture.h"

#define LEN(t) (sizeof(t) / sizeof((t)[0]))
#define BIT(n) (1u << (unsigned)(n))
#define SEL S("/pool/selected")

static ac_archive_path_access projection(const peer_case *peer, const ac_span *v, size_t n,
                                         ac_span target)
{
    return (ac_archive_path_access){.roots = peer->binding,
                                    .outer_key = {19, 18, 17},
                                    .outer_fd = peer->root,
                                    .mode = AC_PATH_ROOT,
                                    .directory = SEL,
                                    .tool = v[0],
                                    .subject = target,
                                    .authorized = v,
                                    .count = n,
                                    .epoch = 1,
                                    .config = 1,
                                    .day = 20000};
}

static int exact(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || !memcmp(a.data, b.data, a.size));
}

static int words(int root)
{
    peer_case peer;
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&peer, root, 77));
    const ac_span changes[][8] = {
        {S("usermod"), S("-c"), S("-R"), S("--root=/pool/selected"), S("a")},
        {S("usermod"), S("-c--root=/opaque"), S("-P/pool/selected"), S("--"), S("a")},
        {S("usermod"), S("--root"), SEL, S("--comment=-P"), S("a")},
        {S("usermod"), S("--comment"), S("--"), S("a"), S("--prefix"), SEL},
        {S("usermod"), S("-R/pool/selected"), S("-c"), S("--prefix"), S("a")},
    };
    const ac_span values[] = {S("-R"), S("--root=/opaque"), S("-P"), S("--"), S("--prefix")};
    for (size_t i = 0; i < LEN(changes); i++) {
        const ac_span *v = changes[i];
        size_t n = 0;
        while (n < LEN(changes[i]) && v[n].data)
            ++n;
        ac_archive_path_access a = projection(&peer, v, n, S("a"));
        a.mode = i % 2 ? AC_PATH_PREFIX : AC_PATH_ROOT;
        a.epoch = i + 1;
        ac_archive_path_result out;
        WARD_CHECK(!ac_archive_path_run(&f.profile, &a, v, n, NULL, 100 + i, 500, &out));
        WARD_CHECK(!out.exit_code && !out.error.size && !out.output.size &&
                   out.edit.receipt.outcome == AC_TX_NEW && out.edit.id.request == 100 + i &&
                   f.d->tx.epoch == i + 2 && !f.d->selection);
        ac_record row;
        WARD_CHECK(!ac_image_find(f.d->current, AC_PASSWD, S("a"), &row, NULL) &&
                   exact(row.fields[4], values[i]));
    }
    WARD_CHECK(!home_close(&f) && !peer_drop(&peer));
    return 0;
}

static int rejected(home_case *f, const ac_archive_path_access *a, const ac_span *v, size_t n)
{
    ac_archive_path_result out;
    memset(&out, 0x5a, sizeof(out));
    acct_rc rc = ac_archive_path_run(&f->profile, a, v, n, NULL, 41, 500, &out);
    WARD_CHECK(rc && out.exit_code == -1 && !out.output.size && !out.error.size &&
               !out.edit.id.request && !out.notice.size && !f->d->selection && !f->issued.request &&
               f->d->tx.epoch == 1 && !f->d->tx.issued);
    return 0;
}

static int grammar(int root)
{
    peer_case p;
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&p, root, 77));
    const ac_span bad[][9] = {
        {S("usermod"), S("-c"), S("x"), S("a")},
        {S("usermod"), S("-R"), SEL, S("-R"), SEL, S("-c"), S("x"), S("a")},
        {S("usermod"), S("-R"), SEL, S("-P"), SEL, S("-c"), S("x"), S("a")},
        {S("usermod"), S("--"), S("-R"), SEL, S("-c"), S("x"), S("a")},
        {S("usermod"), S("-c"), S("-R"), SEL, S("a")},
        {S("usermod"), S("-c"), S("x"), S("a"), S("--root")},
        {S("usermod"), S("-R"), SEL, S("-c")},
        {S("usermod"), S("-c"), S("x"), S("a"), S("--root=")},
        {S("usermod"), S("-R"), S(""), S("-c"), S("x"), S("a")},
        {S("usermod"), S("-R"), SEL, S("-c"), S("x\0z"), S("a")},
        {S("usermod"), S("--roo"), SEL, S("-c"), S("x"), S("a")},
        {S("usermod"), S("-Q"), SEL, S("-c"), S("x"), S("a")},
        {S("usermod"), S("-R"), SEL, S("-c"), S("x"), S("-g"), S("users"), S("a")},
        {S("groupmod"), S("-U"), S("-R"), SEL, S("users")},
        {S("groupmod"), S("-aU"), S("-R"), SEL, S("users")},
        {S("groupmod"), S("-g"), S("-R"), SEL, S("users")},
        {S("groupmod"), S("-R"), SEL, S("-aX"), S("-U"), S("b"), S("users")},
        {S("groupmod"), S("-R"), SEL, S("--help"), S("users")},
        {S("gpasswd"), S("-R"), SEL, S("-a"), S("b"), S("users")},
        {S("gpasswd"), S("--prefix=/pool/selected"), S("-a"), S("b"), S("users")},
        {S("gpasswd"), S("-Q"), SEL, S("-d"), S("a"), S("users")},
        {S("grpck"), S("-P"), SEL, S("-r")},
        {S("pwck"), S("--prefix=/pool/selected"), S("-r")},
        {S("grpck"), S("-R"), SEL, S("--read-only=1")},
        {S("pwck"), S("-R"), SEL, S("-s")},
        {S("chage"), S("-R"), SEL, S("-l"), S("a")},
        {S("faillock"), S("-R"), SEL, S("--user"), S("a")}};
    for (size_t i = 0; i < LEN(bad); ++i) {
        size_t n = 0;
        const ac_span *v = bad[i];
        while (n < LEN(bad[i]) && v[n].data)
            ++n;
        ac_span who = i < 13 || i >= 25 ? S("a") : i < 21 ? S("users") : (ac_span){0};
        ac_archive_path_access a = projection(&p, v, n, who);
        a.missing = 1;
        if (i == 19 || i == 21 || i == 22)
            a.mode = AC_PATH_PREFIX;
        WARD_CHECK(!rejected(&f, &a, v, n));
    }
    const ac_span paths[] = {S("/"),      S("/pool//a"), S("/pool/../a"), S("/pool/."),
                             S("/pool/"), S("p/a"),      S("-R")};
    for (size_t i = 0; i < LEN(paths); ++i) {
        const ac_span v[] = {S("usermod"), S("-R"), paths[i], S("-cx"), S("a")};
        ac_archive_path_access a = projection(&p, v, LEN(v), S("a"));
        a.directory = paths[i];
        WARD_CHECK(!rejected(&f, &a, v, LEN(v)));
    }
    const ac_span v[] = {S("groupmod"), S("-aU"), S("b"), S("--root=/pool/selected"), S("users")};
    ac_archive_path_access a = projection(&p, v, LEN(v), S("users"));
    WARD_CHECK(!rejected(&f, &a, v, AC_CMD_ARGS + 1));
    WARD_CHECK(!rejected(&f, &a, NULL, LEN(v)));
    ac_dispatch_result edit;
    WARD_CHECK(ac_dispatch_run(&f.profile, v, LEN(v), 41, 500, &edit) && !edit.id.request);
    ac_archive_path_result out;
    WARD_CHECK(!ac_archive_path_run(&f.profile, &a, v, LEN(v), NULL, 42, 500, &out) &&
               !out.exit_code && out.edit.receipt.outcome == AC_TX_NEW && !f.d->selection);
    ac_record g, h;
    WARD_CHECK(!ac_image_find(f.d->current, AC_GROUP, S("users"), &g, NULL) &&
               !ac_image_find(f.d->current, AC_GSHADOW, S("users"), &h, NULL) &&
               exact(g.fields[3], S("a,b")) && exact(h.fields[3], g.fields[3]));
    WARD_CHECK(!home_close(&f) && !peer_drop(&p));
    return 0;
}

static int bind_request(int root)
{
    peer_case p;
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&p, root, 77));
    const ac_span v[] = {S("usermod"), S("-R"), SEL, S("-cx"), S("a")};
    const ac_span changed[] = {S("usermod"), S("-R"), SEL, S("-cy"), S("a")};
    const ac_archive_path_access pristine = projection(&p, v, LEN(v), S("a"));
    home_case saved = f;
    for (int i = 0; i < 45; ++i) {
        ac_archive_path_access a = pristine;
        a.missing = 1;
        f = saved;
        switch (i) {
        case 0:
            a.authorized = changed;
            break;
        case 1:
            a.count--;
            break;
        case 2:
            a.authorized = NULL;
            break;
        case 3:
            a.subject = S("b");
            break;
        case 4:
            a.tool = S("userdel");
            break;
        case 5:
            a.mode = AC_PATH_PREFIX;
            break;
        case 6:
            a.directory = S("/pool/elsewhere");
            break;
        case 7:
            a.outer_key = f.cfg.key;
            break;
        case 8:
            a.outer_key.id = 0;
            break;
        case 9:
            a.outer_key.root = 0;
            break;
        case 10:
            a.outer_key.ns = 0;
            break;
        case 11:
            a.outer_fd = -1;
            break;
        case 12:
            a.outer_fd = p.dir;
            break;
        case 13:
            a.missing = 2;
            break;
        case 14:
            a.roots.issued = 0;
            break;
        case 15:
            a.roots.issued = 11;
            break;
        case 16:
            a.roots.expires = 499;
            break;
        case 17:
            a.roots.expires = 1001;
            break;
        case 18:
            a.roots.ticket = 0;
            break;
        case 19:
            a.roots.boot++;
            break;
        case 20:
            a.roots.grant++;
            break;
        case 21:
            a.roots.service++;
            break;
        case 22:
            a.roots.session++;
            break;
        case 23:
            a.roots.key.root++;
            break;
        case 24:
            a.roots.key.id++;
            break;
        case 25:
            a.roots.source_mount++;
            break;
        case 26:
            a.roots.source_device++;
            break;
        case 27:
            a.roots.source_root++;
            break;
        case 28:
            a.roots.source_child++;
            break;
        case 29:
            a.roots.mount++;
            break;
        case 30:
            a.roots.device++;
            break;
        case 31:
            a.roots.root++;
            break;
        case 32:
            a.roots.child++;
            break;
        case 33:
            a.epoch++;
            break;
        case 34:
            a.config++;
            break;
        case 35:
            f.profile.edit_tools &= ~BIT(AC_TOOL_USERMOD);
            break;
        case 36:
            f.profile.edit_mask &= ~BIT(AC_USER_COMMENT);
            break;
        case 37:
            f.profile.side_effect_mask = BIT(AC_USER_COMMENT);
            break;
        case 38:
            f.profile.deliver = NULL;
            break;
        case 39:
            f.who.role = ACCT_INSPECT;
            break;
        case 40:
            f.who.role = ACCT_DELIVER;
            break;
        case 41:
            f.who.role = ACCT_MIGRATE;
            break;
        case 42:
            a.setup = &f.setup;
            break;
        case 43:
            f.creation.grant++;
            break;
        default:
            a.roots.key.ns++;
            break;
        }
        WARD_CHECK(!rejected(&f, &a, v, LEN(v)));
    }
    f = saved;
    ac_archive_path_access a = pristine;
    a.missing = 1;
    WARD_CHECK(!mkdirat(p.dir, ".path-absent", 0700));
    WARD_CHECK(!rejected(&f, &a, v, LEN(v)));
    WARD_CHECK(!unlinkat(p.dir, ".path-absent", AT_REMOVEDIR));
    WARD_CHECK(!symlinkat("nonexistent", p.dir, ".path-absent"));
    WARD_CHECK(!rejected(&f, &a, v, LEN(v)));
    WARD_CHECK(!unlinkat(p.dir, ".path-absent", 0));
    struct stat st;
    WARD_CHECK(fstatat(p.dir, ".domain", &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT);
    a.outer_fd = root;
    WARD_CHECK(!ac_archive_peer_identity(root, &a.roots));
    WARD_CHECK(!rejected(&f, &a, v, LEN(v)));
    WARD_CHECK(!mkdirat(f.dir, "offline-fixture", 0700));
    a.outer_fd = f.dir;
    WARD_CHECK(!ac_archive_peer_identity(f.dir, &a.roots));
    WARD_CHECK(!rejected(&f, &a, v, LEN(v)));
    WARD_CHECK(!unlinkat(f.dir, "offline-fixture", AT_REMOVEDIR));
    WARD_CHECK(!acct_archive_attach_peer(f.d, p.root, &p.binding));
    WARD_CHECK(!rejected(&f, &pristine, v, LEN(v)));
    WARD_CHECK(!acct_archive_peer_check(f.d, 77));
    WARD_CHECK(!home_close(&f) && !peer_drop(&p));
    return 0;
}

static int configuration(int root)
{
    const ac_span seed[] = {S("root:x:0:0:::\na:x:100:200:::"), S("root:!:::::::\na:!:::::::"),
                            S("root:x:0:\na:x:200:"), S("root:!::\na:!::")};
    peer_case p;
    home_case f;
    WARD_CHECK(!home_open_from(&f, root, seed) && !peer_create(&p, root, 77));
    const ac_span add[] = {S("useradd"), S("-P"), SEL, S("-M"), S("-N"), S("-ga"), S("b")};
    f.creation.file = S("GROUP=a\nHOME=/home\nSKEL=/template\nLOG_INIT=no\n");
    home_case saved = f;
    for (int i = 0; i < 15; ++i) {
        f = saved;
        ac_archive_path_access a = projection(&p, add, LEN(add), S("b"));
        a.setup = &f.setup;
        a.mode = AC_PATH_PREFIX;
        switch (i) {
        case 0:
            a.setup = NULL;
            break;
        case 1:
            f.profile.creation = NULL;
            break;
        case 2:
            f.creation.login.source = 111;
            break;
        case 3:
            f.setup.login_source = 0;
            break;
        case 4:
            f.setup.login = (ac_span){0};
            break;
        case 5:
            f.setup.login = S("UID_MIN 10\nUID_MIN 11\n");
            break;
        case 6:
            f.setup.login.size = AC_LINE_BYTES + 1;
            break;
        case 7:
            f.creation.file.size = AC_LINE_BYTES + 1;
            break;
        case 8:
            f.creation.file = (ac_span){0};
            break;
        case 9:
            f.creation.user_source = 0;
            break;
        case 10:
            f.creation.default_group = 5;
            break;
        case 11:
            a.day = 0;
            break;
        case 12:
            a.day = UINT64_MAX;
            break;
        case 13:
            f.profile.edit_mask &= ~BIT(AC_USER_AGE);
            break;
        default:
            f.profile.side_effect_mask = BIT(AC_USER_HOME);
            break;
        }
        WARD_CHECK(!rejected(&f, &a, add, LEN(add)));
    }
    f = saved;
    f.setup.login = S("USERGROUPS_ENAB yes\n");
    const ac_span remove[] = {S("userdel"), S("--root"), SEL, S("a")};
    ac_archive_path_access a = projection(&p, remove, LEN(remove), S("a"));
    WARD_CHECK(!rejected(&f, &a, remove, LEN(remove)));
    a.setup = &f.setup;
    f.profile.edit_tools &= ~BIT(AC_TOOL_GROUPDEL);
    ac_archive_path_result out;
    WARD_CHECK(ac_archive_path_run(&f.profile, &a, remove, LEN(remove), NULL, 1, 500, &out) ==
                   ACCT_UNSUPPORTED &&
               out.edit.id.scope == ACCT_MIXED && out.edit.receipt.outcome == AC_TX_OLD &&
               out.exit_code == -1);
    f.profile.edit_tools |= BIT(AC_TOOL_GROUPDEL);
    f.profile.side_effect_mask = BIT(AC_GROUP_DROP);
    WARD_CHECK(ac_archive_path_run(&f.profile, &a, remove, LEN(remove), NULL, 2, 500, &out) ==
                   ACCT_UNSUPPORTED &&
               out.edit.id.scope == ACCT_MIXED && out.edit.receipt.outcome == AC_TX_OLD &&
               out.exit_code == -1);
    f.profile.side_effect_mask = 0;
    WARD_CHECK(!ac_archive_path_run(&f.profile, &a, remove, LEN(remove), NULL, 3, 500, &out) &&
               out.edit.receipt.outcome == AC_TX_NEW && f.d->tx.epoch == 2);
    ac_record row;
    for (int i = 0; i < AC_TABLES; ++i)
        WARD_CHECK(ac_image_find(f.d->current, (ac_kind)i, S("a"), &row, NULL) == AC_ID_MISSING);
    WARD_CHECK(!home_close(&f) && !peer_drop(&p));
    return 0;
}

typedef enum {
    CANCEL,
    MUTATE,
    REVOKE,
    EXPIRE,
    BACKTRACK,
    OUTER_REPLACED,
    WITHDRAW_PRE_COMMIT,
    ROOT_PRE_COMMIT,
    LOST_REPLY
} cut;
typedef struct {
    home_case *f;
    peer_case *p;
    ac_archive_path_access *a;
    acct_plan *old;
    acct_id other;
    char *text;
    int verified, changed;
    cut phase;
} observer;

static ac_tx_rc (*save_real)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_rc intercept(acct_domain *d, ac_tx_step step, const ac_tx_state *s)
{
    ac_tx_rc rc = save_real(d, step, s);
    home_case *f = d->cfg.context;
    observer *r = f->profile.context;
    if (!rc && step == AC_TX_BUSY_PAGE) {
        if (r->phase == WITHDRAW_PRE_COMMIT)
            f->who.service++;
        if (r->phase == ROOT_PRE_COMMIT)
            r->changed = !fchmod(r->p->dir, 0750);
    }
    if (!rc && step == AC_TX_PUBLISH && r->phase == LOST_REPLY)
        return AC_TX_MAINTENANCE;
    return rc;
}

static acct_rc receive(void *ctx, acct_id id)
{
    observer *r = ctx;
    home_case *f = r->f;
    f->issued = id;
    acct_domain *d = f->d;
    acct_view *v = NULL;
    ac_tx_result receipt;
    acct_id nested;
    ac_archive_path_result repeated;
    if (acct_archive_close(&d) != ACCT_DENIED || d != f->d ||
        acct_archive_attach_peer(d, r->p->root, &r->p->binding) != ACCT_DENIED ||
        acct_snapshot(d, &id, &v) != ACCT_DENIED || v ||
        acct_issue_op(d, 50, ACCT_ACCOUNTS, 500, &nested) != ACCT_DENIED || nested.request ||
        acct_cancel_op(d, r->other, &receipt) != ACCT_DENIED ||
        acct_apply(d, &r->old, &receipt) != ACCT_DENIED || r->old ||
        ac_archive_path_run(&f->profile, r->a, r->a->authorized, r->a->count, NULL, 50, 500,
                            &repeated) != ACCT_DENIED ||
        repeated.edit.id.request || acct_lookup(d, id, &receipt) ||
        receipt.outcome != AC_TX_RESERVED)
        return ACCT_IO;
    r->verified = 1;
    switch (r->phase) {
    case CANCEL:
        return acct_cancel_op(d, id, &receipt);
    case REVOKE:
        f->who.grant++;
        break;
    case EXPIRE:
        f->who.now = 500;
        break;
    case BACKTRACK:
        f->who.now--;
        break;
    case OUTER_REPLACED:
        r->changed = !renameat(r->p->root, "offline-fixture", r->p->root, "saved") &&
                     !mkdirat(r->p->root, "offline-fixture", 0700);
        break;
    case MUTATE:
        r->a->missing = 1;
        r->a->epoch = 99;
        r->text[0] = 'z';
        f->profile.edit_mask = 0;
        break;
    default:
        break;
    }
    return ACCT_OK;
}

static cut phase;

static int race(int root)
{
    peer_case p;
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&p, root, 77));
    acct_execution first = f.who;
    ac_dispatch_profile initial = f.profile;
    char text[] = "fresh";
    const ac_span v[] = {S("usermod"), S("-R"), SEL, S("-c"), S(text), S("a")};
    ac_archive_path_access a = projection(&p, v, LEN(v), S("a"));
    observer o = {.f = &f, .p = &p, .a = &a, .text = text, .phase = phase};
    acct_view *view = NULL;
    ac_change c = {.name = S("b"), .kind = AC_USER_COMMENT, .value = S("other")};
    WARD_CHECK(!acct_issue_op(f.d, 1, ACCT_ACCOUNTS, 800, &o.other) &&
               !acct_snapshot(f.d, &o.other, &view) && !acct_prepare(f.d, view, &c, 1, &o.old));
    acct_view_drop(&view);
    save_real = f.d->save;
    f.d->save = intercept;
    f.profile.deliver = receive;
    f.profile.context = &o;
    ac_archive_path_result r;
    acct_rc rc = ac_archive_path_run(&f.profile, &a, v, LEN(v), NULL, 41, 500, &r);
    WARD_CHECK(o.verified && !o.old && !f.d->selection && !r.error.size && !r.output.size &&
               r.edit.id.request == 41 && f.issued.request == 41);
    if (phase == MUTATE)
        WARD_CHECK(!rc && !r.exit_code && r.edit.receipt.outcome == AC_TX_NEW && text[0] == 'z');
    else if (phase == CANCEL)
        WARD_CHECK(rc && r.exit_code == -1 && r.edit.receipt.outcome == AC_TX_OLD);
    else
        WARD_CHECK(rc == ACCT_UNKNOWN && r.exit_code == -1);
    if (phase == OUTER_REPLACED) {
        WARD_CHECK(o.changed && !unlinkat(p.root, "offline-fixture", AT_REMOVEDIR) &&
                   !renameat(p.root, "saved", p.root, "offline-fixture"));
    }
    if (phase == ROOT_PRE_COMMIT)
        WARD_CHECK(o.changed && !fchmod(p.dir, 0700));
    f.who = first;
    if (phase == EXPIRE)
        f.who.now = 500;
    if (phase >= REVOKE && phase <= OUTER_REPLACED) {
        ac_tx_result result;
        WARD_CHECK(!acct_lookup(f.d, r.edit.id, &result) &&
                   result.outcome == (phase == EXPIRE ? AC_TX_PENDING : AC_TX_RESERVED));
        acct_rc denied = acct_snapshot(f.d, &r.edit.id, &view);
        WARD_CHECK(denied && !view && (phase == EXPIRE || denied == ACCT_DENIED));
    }
    WARD_CHECK(!acct_archive_close(&f.d) && !acct_archive_open(&f.cfg, root, NULL, &f.d));
    f.profile = initial;
    f.profile.domain = f.d;
    ac_tx_result status;
    int applied = phase == MUTATE || phase == LOST_REPLY;
    WARD_CHECK(!acct_lookup(f.d, r.edit.id, &status) &&
               status.outcome == (applied ? AC_TX_NEW : AC_TX_OLD) &&
               status.pending == (uint64_t)applied && f.d->tx.epoch == 1u + (unsigned)applied &&
               !f.d->selection);
    WARD_CHECK(!acct_lookup(f.d, o.other, &status) && status.outcome == AC_TX_RESERVED);
    WARD_CHECK(!acct_cancel_op(f.d, o.other, &status) && status.outcome == AC_TX_OLD);
    ac_record row;
    WARD_CHECK(!ac_image_find(f.d->current, AC_PASSWD, S("a"), &row, NULL) &&
               exact(row.fields[4], applied ? S("fresh") : S("")));
    WARD_CHECK(!ac_image_find(f.d->current, AC_PASSWD, S("b"), &row, NULL) && !row.fields[4].size);
    a = projection(&p, v, LEN(v), S("a"));
    a.epoch = f.d->tx.epoch;
    WARD_CHECK(ac_archive_path_run(&f.profile, &a, v, LEN(v), NULL, 41, 600, &r) == ACCT_CONFLICT &&
               !r.edit.id.request && r.exit_code == -1);
    WARD_CHECK(!home_close(&f) && !peer_drop(&p));
    return 0;
}

static int empty(const ac_import_input *input)
{
    if (input->used)
        return 0;
    for (size_t i = 0; i < sizeof(input->bytes); ++i)
        if (input->bytes[i])
            return 0;
    return 1;
}

static int imports(int root)
{
    peer_case p;
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&p, root, 77));
    const ac_span v[] = {S("chpasswd"), S("--encrypted"), S("-R/pool/selected")};
    const ac_import_input fresh = {.used = 10, .bytes = "a:@marker\n"};
    f.profile.edit_tools |= AC_IMPORT_CHPASSWD_TOOL;
    f.profile.edit_mask |= ac_admin_mask(ACCT_IMPORT_CHPASSWD);
    const ac_archive_import_policy base = {.count = 1,
                                           .day = 20000,
                                           .scheme = AC_SCHEME_SM3,
                                           .supported = BIT(AC_SCHEME_SM3),
                                           .allow_unverified = 1,
                                           .history_exception = 1,
                                           .access = {{.key = f.cfg.key,
                                                       .target = S("a"),
                                                       .purpose = ACCT_IMPORT_CHPASSWD,
                                                       .identity = 1,
                                                       .owner = f.d->current->ids.rows[1].owner,
                                                       .epoch = 1,
                                                       .config = 1,
                                                       .grant = 1,
                                                       .session = 2,
                                                       .service = 3,
                                                       .issued = 1,
                                                       .expires = 900}}};
    ac_archive_path_result out;
    ac_import_input input = fresh;
    ac_archive_path_access a = projection(&p, v, LEN(v), S("a"));
    a.import_policy = &base;
    WARD_CHECK(ac_archive_path_run(&f.profile, &a, v, LEN(v), &input, 51, 500, NULL) ==
                   ACCT_INVALID &&
               empty(&input));
    WARD_CHECK(ac_archive_path_run(&f.profile, &a, v, LEN(v), NULL, 51, 500, &out) ==
                   ACCT_INVALID &&
               out.exit_code == -1);
    for (int i = 0; i < 29; ++i) {
        ac_dispatch_profile profile = f.profile;
        ac_archive_import_policy policy = base;
        ac_archive_admin_access *row = &policy.access[0];
        ac_archive_path_access copy = a;
        copy.import_policy = &policy;
        copy.missing = (unsigned)(i < 27);
        input = fresh;
        ac_span args[LEN(v)];
        memcpy(args, v, sizeof(v));
        copy.authorized = args;
        switch (i) {
        case 0:
            copy.import_policy = NULL;
            break;
        case 1:
            copy.setup = &f.setup;
            break;
        case 2:
            copy.subject = (ac_span){0};
            break;
        case 3:
            copy.subject.size = AC_ID_NAME_MAX + 1;
            break;
        case 4:
            copy.day++;
            break;
        case 5:
            policy.count++;
            break;
        case 6:
            policy.plaintext_required = 1;
            break;
        case 7:
            policy.supported = 0;
            break;
        case 8:
            profile.edit_tools &= ~AC_IMPORT_CHPASSWD_TOOL;
            break;
        case 9:
            profile.edit_mask &= ~ac_admin_mask(ACCT_IMPORT_CHPASSWD);
            break;
        case 10:
            row->target = S("b");
            break;
        case 11:
            row->owner.domain.id++;
            break;
        case 12:
            row->owner.serial = 0;
            break;
        case 13:
            row->owner.account = 0;
            break;
        case 14:
            row->key.root++;
            break;
        case 15:
            row->epoch++;
            break;
        case 16:
            row->config++;
            break;
        case 17:
            row->grant++;
            break;
        case 18:
            row->service++;
            break;
        case 19:
            row->session++;
            break;
        case 20:
            row->issued = 0;
            break;
        case 21:
            row->issued = 11;
            break;
        case 22:
            row->expires = 499;
            break;
        case 23:
            row->expires = 1001;
            break;
        case 24:
            args[1] = S("-s5");
            break;
        case 25:
            input.bytes[0] = 'b';
            break;
        case 26:
            input.used = AC_IMPORT_BYTES + 1;
            break;
        case 27:
            row->owner.account++;
            break;
        default:
            row->identity++;
            break;
        }
        WARD_CHECK(ac_archive_path_run(&profile, &copy, args, LEN(args), &input, 51, 500, &out) &&
                   out.exit_code == -1 && !out.error.size && !out.notice.size &&
                   !out.edit.id.request && !f.d->tx.issued && !f.d->selection && empty(&input));
    }
    input = fresh;
    WARD_CHECK(!ac_archive_path_run(&f.profile, &a, v, LEN(v), &input, 51, 500, &out) &&
               empty(&input) && out.notice.size && !out.exit_code &&
               out.edit.id.scope == ACCT_IMPORT_CHPASSWD && out.edit.receipt.outcome == AC_TX_NEW);
    a.epoch = 2;
    input = fresh;
    WARD_CHECK(ac_archive_path_run(&f.profile, &a, v, LEN(v), &input, 52, 500, &out) &&
               empty(&input) && out.exit_code == -1 && !out.edit.id.request && f.d->tx.epoch == 2);
    WARD_CHECK(!home_close(&f) && !peer_drop(&p));
    return 0;
}

static int calls;
static acct_rc short_authority(void *ctx, acct_execution *who)
{
    *who = ((home_case *)ctx)->who;
    if (++calls == 2)
        who->now = 500;
    return ACCT_OK;
}

static int inspection(int root)
{
    peer_case p;
    home_case f;
    WARD_CHECK(!home_open(&f, root, 1) && !peer_create(&p, root, 77));
    const ac_span v[] = {S("grpck"), S("--root"), SEL, S("--read-only")};
    ac_archive_path_access a = projection(&p, v, LEN(v), (ac_span){0});
    ac_archive_path_result r;
    f.d->cfg.current = short_authority;
    a.missing = 1;
    calls = 0;
    WARD_CHECK(!rejected(&f, &a, v, LEN(v)) && calls == 2);
    f.d->cfg.current = home_monitor;
    a.missing = 0;
    f.who.role = ACCT_INSPECT;
    WARD_CHECK(!rejected(&f, &a, v, LEN(v)));
    f.who.role = ACCT_ADMIN;
    ac_dispatch_profile read = {.domain = f.d};
    WARD_CHECK(!ac_archive_path_run(&read, &a, v, LEN(v), NULL, 41, 500, &r) && !r.exit_code &&
               r.edit.kind == AC_CMD_CHECK_GROUPS && r.edit.summary.epoch == 1 && !f.d->tx.issued &&
               !f.d->selection);
    ac_archive_home_result h;
    WARD_CHECK(!home_create(&f, 42, &h) && h.edit.receipt.outcome == AC_TX_NEW);
    a.epoch = 2;
    a.missing = 1;
    WARD_CHECK(ac_archive_path_run(&read, &a, v, LEN(v), NULL, 43, 500, &r) == ACCT_BUSY &&
               r.exit_code == -1 && !r.error.size && !f.d->selection && f.d->tx.issued == 1);
    WARD_CHECK(!home_close(&f) && !peer_drop(&p));
    return 0;
}

int main(void)
{
    (void)home_create;
    (void)home_step;
    (void)home_inspect;
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    WARD_CHECK(!home_suite(words));
    WARD_CHECK(!home_suite(imports));
    WARD_CHECK(!home_suite(inspection));
    for (phase = CANCEL; phase <= LOST_REPLY; ++phase)
        WARD_CHECK(!home_suite(race));
    WARD_CHECK(!home_suite(bind_request));
    WARD_CHECK(!home_suite(configuration));
    WARD_CHECK(!home_suite(grammar));
    return 0;
}
