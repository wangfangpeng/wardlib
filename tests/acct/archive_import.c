#include "archive_import.h"
#include "archive_home_fixture.h"
#include "archive_codec.h"
#include <stdio.h>

#define BIT(n) (UINT32_C(1) << (unsigned)(n))
static const ac_span seed[AC_TABLES] = {S("root:x:0:0:::\na:x:1:10:::\nb:x:2:10:::"),
                                        S("root:!:::::::\na:FIXTURE:2:1:90:5:6:200:1\nb:!:::::::"),
                                        S("root:x:0:\nusers:x:10:a"), S("users:!:b:a\nroot:!::")};

static int begin(home_case *f, int root, const ac_span files[AC_TABLES])
{
    WARD_CHECK(!home_open_from(f, root, files));
    f->profile.edit_tools |= AC_IMPORT_CHPASSWD_TOOL;
    for (int i = ACCT_IMPORT_USERADD; i <= ACCT_IMPORT_CHPASSWD; i++)
        f->profile.edit_mask |= ac_admin_mask((acct_scope)i);
    return 0;
}

static ac_archive_import_policy policy(home_case *f, acct_scope scope)
{
    ac_archive_import_policy p = {.count = 1,
                                  .allow_unverified = 1,
                                  .history_exception = 1,
                                  .scheme = AC_SCHEME_SM3,
                                  .supported = BIT(AC_SCHEME_SM3),
                                  .day = 20000};
    p.access[0] = (ac_archive_admin_access){.key = f->cfg.key,
                                            .target = S("a"),
                                            .epoch = f->d->tx.epoch,
                                            .config = 1,
                                            .identity = 1,
                                            .owner = f->d->current->ids.rows[1].owner,
                                            .purpose = scope,
                                            .grant = 1,
                                            .session = 2,
                                            .service = 3,
                                            .issued = 1,
                                            .expires = 900};
    return p;
}

#define ARGS(...)                                                                                  \
    (const ac_span[]){__VA_ARGS__}, sizeof((const ac_span[]){__VA_ARGS__}) / sizeof(ac_span)
#define RUN(...) ac_archive_import_run(&f.profile, &p, ARGS(__VA_ARGS__), NULL, 1, 500, &out)
#define SEND()                                                                                     \
    ac_archive_import_run(&f.profile, &p, ARGS(S("chpasswd"), S("--encrypted")), &in, 1, 500, &out)

static ac_import_input input(ac_span s)
{
    ac_import_input result = {.used = s.size};
    memcpy(result.bytes, s.data, s.size);
    return result;
}
static int wiped(const ac_import_input *in)
{
    ac_import_input zero = {0};
    return !in->used && !memcmp(in->bytes, zero.bytes, sizeof(in->bytes));
}
static int equal(ac_span a, ac_span b)
{
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
}
static ac_archive_import_policy pair_policy(home_case *f)
{
    ac_archive_import_policy p = policy(f, ACCT_IMPORT_CHPASSWD);
    p.count = 2;
    p.access[1] = p.access[0];
    p.access[1].target = S("b");
    p.access[1].identity = 2;
    p.access[1].owner = f->d->current->ids.rows[2].owner;
    return p;
}
static int basic(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed));
    ac_archive_import_policy p = policy(&f, ACCT_IMPORT_USERMOD);
    ac_archive_admin_result out;
    WARD_CHECK(!RUN(S("usermod"), S("--password=@marker"), S("a")));
    WARD_CHECK(!out.exit_code && out.notice.size && out.edit.receipt.outcome == AC_TX_NEW);
    acct_id first = out.edit.id;
    WARD_CHECK(!home_close(&f) && !begin(&f, root, NULL));
    p = policy(&f, ACCT_IMPORT_USERMOD);
    WARD_CHECK(RUN(S("usermod"), S("-p@marker"), S("a")) == ACCT_CONFLICT && !out.edit.id.request);
    /* First row unchanged. Only the other row consumes an import, without
     * altering the earlier date, credential generation or previous audit. */
    p = pair_policy(&f);
    p.day = 20001;
    p.history_exception = 0;
    ac_import_input in = input(S("a:@marker\nb:@marker"));
    WARD_CHECK(
        !ac_archive_import_run(&f.profile, &p, ARGS(S("chpasswd"), S("-e")), &in, 2, 500, &out) &&
        wiped(&in) && out.edit.receipt.outcome == AC_TX_NEW);
    acct_id second = out.edit.id;
    WARD_CHECK(!home_close(&f) && !begin(&f, root, NULL));
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(f.d, first, &audit) && audit.changes == 1 &&
               audit.unverified == 1 && audit.exceptions == 1);
    WARD_CHECK(!acct_audit_lookup(f.d, second, &audit) && audit.changes == 1 &&
               audit.unverified == 1 && !audit.exceptions);
    WARD_CHECK(equal(ac_image_table(f.d->current, AC_SHADOW),
                     S("root:!:::::::\na:!IMPORT:20000:1:90:5:6:200:1\nb:!IMPORT:20001::::::")));
    WARD_CHECK(f.d->current->ids.rows[1].credential == 2 &&
               f.d->current->ids.rows[2].credential == 2);
    p = pair_policy(&f);
    p.day = 20002;
    in = input(S("a:@marker\nb:@marker\n"));
    WARD_CHECK(
        !ac_archive_import_run(&f.profile, &p, ARGS(S("chpasswd"), S("-e")), &in, 3, 500, &out) &&
        wiped(&in) && out.edit.unchanged && !out.edit.id.request && !f.issued.request &&
        f.d->tx.epoch == 3);
    /* The dedicated import marker cannot be turned into a login label. */
    ac_archive_admin_access a = p.access[0];
    a.purpose = ACCT_USER_UNLOCK;
    f.profile.edit_tools = BIT(AC_TOOL_USERMOD);
    f.profile.edit_mask = ac_admin_mask(a.purpose);
    WARD_CHECK(ac_archive_admin_run(&f.profile, &a, ARGS(S("usermod"), S("-U"), S("a")), 3, 500,
                                    &out) == ACCT_DENIED &&
               !f.issued.request);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int denial(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed));
    ac_archive_import_policy p = pair_policy(&f);
    ac_archive_admin_result out;
    ac_import_input in = input(S("a:@marker\nb:@marker\n"));
    WARD_CHECK(ac_archive_import_run(&f.profile, &p, ARGS(S("chpasswd"), S("-e")), &in, 1, 500,
                                     NULL) == ACCT_INVALID &&
               wiped(&in));
    in = input(S("a:@marker\nb:@marker\n"));
    WARD_CHECK(ac_archive_import_run(&f.profile, &p, NULL, 0, &in, 1, 500, &out) == ACCT_INVALID &&
               wiped(&in));
    in = input(S("a:@marker\nb:@marker\n"));
    WARD_CHECK(ac_archive_import_run(NULL, &p, ARGS(S("chpasswd"), S("-e")), &in, 1, 500, &out) ==
                   ACCT_INVALID &&
               wiped(&in));
    WARD_CHECK(ac_archive_import_run(&f.profile, NULL, ARGS(S("chpasswd"), S("-e")), &in, 1, 500,
                                     &out) == ACCT_INVALID &&
               wiped(&in));
    WARD_CHECK(RUN(S("chpasswd"), S("-e")) == ACCT_INVALID);
    ac_span bad[] = {S(""),
                     S("a:@marker"),
                     S("a:@marker\nb:@marker\n\n"),
                     S("a:@marker\nb:@marker\r\n"),
                     S("a:@marker\nb:@marker\0"),
                     S("a:@marker\nb:unknown"),
                     S("a:@marker\nb:@marker\nc:@marker"),
                     S("a:@marker\na:@marker"),
                     S("a:@marker\n:@marker"),
                     S("a:@marker\n-:@marker"),
                     S("a:@marker\nc:@marker")};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        in = input(bad[i]);
        WARD_CHECK(SEND() != ACCT_OK && wiped(&in) && !out.notice.size && !out.edit.id.request &&
                   out.exit_code == -1);
    }
    ac_dispatch_profile profile = f.profile;
    for (unsigned i = 0; i < 42; ++i) {
        p = pair_policy(&f);
        f.profile = profile;
        in = input(S("a:@marker\nb:@marker\n"));
        ac_archive_admin_access *b = &p.access[1];
        switch (i) {
        case 0:
            in.used = AC_IMPORT_BYTES + 1;
            break;
        case 1:
            p.count = 0;
            break;
        case 2:
            p.count = ACCT_BATCH_MAX + 1;
            break;
        case 3:
            p.count = 1;
            break;
        case 4:
            p.scheme = AC_SCHEME_MD5;
            break;
        case 5:
            p.scheme = AC_SCHEME_DES;
            break;
        case 6:
            p.scheme = AC_SCHEME_NONE;
            break;
        case 7:
            p.scheme = AC_SCHEME_END;
            break;
        case 8:
            p.scheme = AC_SCHEME_SHA512;
            break;
        case 9:
            p.supported = 0;
            break;
        case 10:
            p.supported |= BIT(AC_SCHEME_MD5);
            break;
        case 11:
            p.allow_unverified = 0;
            break;
        case 12:
            p.allow_unverified = 2;
            break;
        case 13:
            p.history_exception = 0;
            break;
        case 14:
            p.history_exception = 2;
            break;
        case 15:
            p.plaintext_required = 1;
            break;
        case 16:
            p.ipmi_managed = 1;
            break;
        case 17:
            p.day = 0;
            break;
        case 18:
            p.day = UINT64_MAX;
            break;
        case 19:
            b->key.id++;
            break;
        case 20:
            b->owner.serial--;
            break;
        case 21:
            b->grant++;
            break;
        case 22:
            b->issued = 11;
            break;
        case 23:
            b->expires = 499;
            break;
        case 24:
            b->epoch++;
            break;
        case 25:
            b->config++;
            break;
        case 26:
            b->identity = 0;
            break;
        case 27:
            b->identity = UINT32_MAX;
            break;
        case 28:
            b->identity = 1;
            break;
        case 29:
            b->identity = 3;
            break;
        case 30:
            b->purpose = ACCT_USER_LOCK;
            break;
        case 31:
            b->target.data = NULL;
            break;
        case 32:
            *b = p.access[0];
            in = input(S("a:@marker\na:@marker"));
            break;
        case 33:
            f.profile.edit_tools = BIT(AC_TOOL_USERMOD);
            break;
        case 34:
            f.profile.edit_mask = ac_admin_mask(ACCT_USER_LOCK);
            break;
        case 35:
            f.profile.side_effect_mask = ac_admin_mask(b->purpose);
            break;
        case 36:
            f.profile.edit_mask = UINT32_MAX;
            break;
        case 37:
            f.profile.edit_tools = UINT32_MAX;
            break;
        case 38:
            f.profile.sort_tools = UINT32_MAX;
            break;
        case 39:
            f.profile.deliver = NULL;
            break;
        case 40:
            f.profile.domain = NULL;
            break;
        case 41:
            b->target = S("absent");
            in = input(S("a:@marker\nabsent:@marker"));
            break;
        }
        WARD_CHECK(SEND() != ACCT_OK && !out.edit.id.request && out.exit_code == -1 &&
                   !out.notice.size && wiped(&in));
    }
    WARD_CHECK(!f.issued.request && !f.d->tx.issued && f.d->tx.epoch == 1 &&
               equal(ac_image_table(f.d->current, AC_SHADOW), seed[AC_SHADOW]));
    WARD_CHECK(!home_close(&f));
    return 0;
}

static ac_archive_import_policy creation(home_case *f, int group)
{
    ac_archive_import_policy p = policy(f, group ? ACCT_IMPORT_GROUPADD : ACCT_IMPORT_USERADD);
    p.access[0].owner = (ac_owner){0};
    p.access[0].identity = group ? 200u : 100u;
    p.access[0].target = S("new");
    if (!group)
        p.primary = 10;
    p.login = f->setup.login;
    p.login_source = f->setup.login_source;
    return p;
}

static int syntax(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed));
    ac_archive_import_policy p = creation(&f, 0);
    ac_archive_admin_result out;
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-N"), S("-gusers"), S("-M"), S("-M"),
                   S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-N"), S("-gusers"), S("-M"),
                   S("--no-user-group"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-N"), S("-gusers"), S("-M"), S("--gid=users"),
                   S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-N"), S("-gusers"), S("-M"), S("-p"),
                   S("@marker"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p"), S("@marker"), S("-N"), S("-gusers"), S("-M"),
                   S("-p@marker"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-N"), S("-gusers"), S("-M"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-gusers"), S("-M"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-N"), S("-M"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-N"), S("-gusers"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-N"), S("-M"), S("-g")) == ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-N"), S("-M"), S("-g"), S("-p"), S("@marker"), S("new")) ==
               ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-N"), S("--gid="), S("-M"), S("new")) ==
               ACCT_FORMAT);
    WARD_CHECK(RUN(S("useradd"), S("-M"), S("-p"), S("other"), S("-N"), S("-gusers"), S("new")) ==
               ACCT_DENIED);
    WARD_CHECK(RUN(S("useradd"), S("-m"), S("-p@marker"), S("new")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(S("useradd"), S("-p@marker"), S("-R"), S("new")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(S("usermod"), S("-p@marker"), S("-M"), S("a")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(S("groupdel"), S("-p@marker"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(S("groupadd")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(S("chpasswd"), S("--password")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!f.issued.request && !f.d->tx.issued);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int alternate;
static int creating(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed));
    ac_archive_import_policy p = creation(&f, 0);
    ac_archive_admin_result out;
    if (alternate)
        WARD_CHECK(!RUN(S("useradd"), S("--no-create-home"), S("--gid=users"),
                        S("--password=@marker"), S("--no-user-group"), S("new")));
    else
        WARD_CHECK(
            !RUN(S("useradd"), S("-gusers"), S("-N"), S("-M"), S("-p@marker"), S("--"), S("new")));
    WARD_CHECK(!out.exit_code && !home_close(&f) && !begin(&f, root, NULL));
    ac_id_snapshot id;
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("new"), &id) && id.target.uid == 100 &&
               id.target.marked && id.target.credential == 1 && id.target.owner.account == 4);
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int creation_limits(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed));
    ac_creation_policy before = f.creation;
    ac_dispatch_profile profile = f.profile;
    ac_archive_admin_result out;
    for (unsigned i = 0; i < 23; ++i) {
        ac_archive_import_policy p = creation(&f, 0);
        f.profile = profile;
        f.creation = before;
        switch (i) {
        case 0:
            p.login_source = 0;
            break;
        case 1:
            p.login = S("GID_MIN 1\nGID_MIN 2\n");
            break;
        case 2:
            p.login.data = NULL;
            break;
        case 3:
            p.login.size = AC_LINE_BYTES + 1;
            break;
        case 4:
            p.primary = 0;
            break;
        case 5:
            p.primary = 11;
            break;
        case 6:
            p.access[0].owner = f.d->current->ids.rows[1].owner;
            break;
        case 7:
            p.access[0].identity++;
            break;
        case 8:
            f.profile.creation = NULL;
            break;
        case 9:
            f.creation.grant++;
            break;
        case 10:
            f.creation.login.source = 1;
            break;
        case 11:
            f.creation.default_group = 10;
            break;
        case 12:
            f.creation.user_source = 0;
            break;
        case 13:
            f.creation.file.data = NULL;
            break;
        case 14:
            f.creation.file.size = AC_LINE_BYTES + 1;
            break;
        case 15:
            f.creation.file = S("GROUP=users\nLOG_INIT=no\nCREATE_MAIL_SPOOL=yes\n");
            break;
        case 16:
            f.creation.file = S("GROUP=users\nLOG_INIT=yes\n");
            break;
        case 17:
            f.creation.uid_count = 1;
            f.creation.uids[0] = 100;
            break;
        case 18:
            f.creation.ceiling = 98;
            break;
        case 19:
            f.creation.row_limit = 2;
            break;
        case 20:
            f.creation.probe_limit = 0;
            break;
        case 21:
            f.profile.side_effect_mask = BIT(AC_USER_HOME);
            break;
        case 22:
            f.profile.edit_mask &= ~BIT(AC_USER_CREATE);
            break;
        }
        WARD_CHECK(RUN(S("useradd"), S("-N"), S("-gusers"), S("-M"), S("-p@marker"), S("new")) !=
                       ACCT_OK &&
                   !out.edit.id.request && !out.notice.size && f.d->tx.epoch == 1);
    }
    f.profile = profile;
    f.creation = before;
    ac_archive_import_policy p = creation(&f, 1);
    f.creation.gid_count = 1;
    f.creation.gids[0] = 200;
    WARD_CHECK(RUN(S("groupadd"), S("--password"), S("@marker"), S("new")) != ACCT_OK &&
               !out.edit.id.request);
    WARD_CHECK(!f.d->tx.issued && !home_close(&f));
    return 0;
}

static int evidence(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed));
    ac_archive_import_policy p = policy(&f, ACCT_IMPORT_GROUPMOD);
    p.access[0].target = S("users");
    p.access[0].identity = 10;
    ac_archive_admin_result out;
    WARD_CHECK(RUN(S("groupmod"), S("-p@marker"), S("users")) == ACCT_DENIED);
    p.access[0].owner = (ac_owner){0};
    WARD_CHECK(!RUN(S("groupmod"), S("-p@marker"), S("users")));
    WARD_CHECK(equal(ac_image_table(f.d->current, AC_GSHADOW), S("users:!IMPORT:b:a\nroot:!::")));
    unsigned char pair[2 * AC_ARCHIVE_FRAME];
    acct_domain restored = {.cfg = f.d->cfg};
    uint64_t id, seq;
    unsigned char *active = pair + AC_ARCHIVE_FRAME;
    WARD_CHECK(ac_archive_pack(f.d, &f.d->tx, 1, 2, pair) &&
               ac_archive_pack(f.d, &f.d->tx, 1, 3, active));
    WARD_CHECK(ac_archive_unpack(&restored, &id, &seq, pair) &&
               restored.ops[0].audit.unverified == 1 && !restored.ops[0].audit.exceptions);
    size_t at = 0;
    while (at + 8 <= AC_ARCHIVE_PAGE && memcmp(active + at + 4, "IMP1", 4))
        at += 8;
    WARD_CHECK(at + 8 <= AC_ARCHIVE_PAGE);
    for (size_t i = 0; i < 8; i++) {
        active[at + i] ^= 1;
        active[at + i + AC_ARCHIVE_PAGE] ^= 1;
        WARD_CHECK(!ac_archive_unpack(&restored, &id, &seq, pair));
        active[at + i] ^= 1;
        active[at + i + AC_ARCHIVE_PAGE] ^= 1;
    }
    operation prior = f.d->ops[0];
    f.d->ops[0].audit.unverified = 0;
    WARD_CHECK(!ac_archive_pack(f.d, &f.d->tx, 1, 3, active));
    f.d->ops[0] = prior;
    f.d->ops[0].audit.exceptions = 2;
    WARD_CHECK(!ac_archive_pack(f.d, &f.d->tx, 1, 3, active));
    f.d->ops[0] = prior;
    f.d->ops[0].audit.old_skipped = 0;
    WARD_CHECK(!ac_archive_pack(f.d, &f.d->tx, 1, 3, active));
    f.d->ops[0] = prior;
    WARD_CHECK(!home_close(&f));
    return 0;
}

#define TEN "aaaaaaaaaa"
#define PREVIOUS "$5$row$" TEN TEN TEN TEN "aaa"
static int history(int root)
{
    home_case f;
    const ac_span records[] = {seed[0],
                               S("root:!:::::::\na:!" PREVIOUS ":2:1:90:5:6:200:1\nb:!:::::::"),
                               seed[2], seed[3]};
    WARD_CHECK(!begin(&f, root, records));
    ac_archive_import_policy p = policy(&f, ACCT_IMPORT_USERMOD);
    ac_archive_admin_result out;
    WARD_CHECK(RUN(S("usermod"), S("-p@marker"), S("a")) == ACCT_DENIED);
    p.supported |= BIT(AC_SCHEME_SHA256);
    ac_image *im = f.d->current;
    ac_id_snapshot before;
    WARD_CHECK(!ac_id_read(&im->ids, S("a"), &before));
    WARD_CHECK(!ac_id_apply(&im->ids, &before, (ac_id_edit){.op = AC_DISABLE}));
    f.d->checkpoint = im->ids;
    ac_history entries = {.owner = before.target.owner, .count = AC_HISTORY_MAX};
    for (size_t i = 0; i < AC_HISTORY_MAX; i++)
        entries.entries[i] = S("aaaaaaaaaaaaa");
    ac_history_row *row = &im->history[1];
    WARD_CHECK(
        !ac_history_write(&im->ids.rows[1], &entries, row->data, sizeof(row->data), &row->length));
    WARD_CHECK(RUN(S("usermod"), S("-p@marker"), S("a")) == ACCT_LIMIT && !f.issued.request);
    entries.count = 9;
    WARD_CHECK(
        !ac_history_write(&im->ids.rows[1], &entries, row->data, sizeof(row->data), &row->length));
    WARD_CHECK(!RUN(S("usermod"), S("-p@marker"), S("a")) && out.notice.size);
    WARD_CHECK(!home_close(&f) && !begin(&f, root, NULL));
    im = f.d->current;
    row = &im->history[1];
    WARD_CHECK(!ac_history_read((ac_span){row->data, row->length - 1}, &im->ids.rows[1], row->owner,
                                &entries));
    WARD_CHECK(entries.count == 10 && equal(entries.entries[9], S(PREVIOUS)) &&
               im->ids.rows[1].disabled && im->ids.rows[1].marked);
    for (size_t i = 0; i < 9; i++)
        WARD_CHECK(equal(entries.entries[i], S("aaaaaaaaaaaaa")));
    WARD_CHECK(!home_close(&f));
    return 0;
}

static int maximum(int root)
{
    char names[ACCT_BATCH_MAX][AC_ID_NAME_MAX + 1];
    char users[8192] = "root:x:0:0:::\n", protected_rows[8192] = "root:!:::::::\n";
    ac_import_input in = {0};
    for (unsigned i = 0; i < ACCT_BATCH_MAX; ++i) {
        memset(names[i], 'a' + (int)i, AC_ID_NAME_MAX);
        names[i][AC_ID_NAME_MAX] = 0;
        size_t used = strlen(users), columns = strlen(protected_rows);
        int n = snprintf(users + used, sizeof(users) - used, "%s:x:%u:10:::\n", names[i], i + 1);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(users) - used);
        n = snprintf(protected_rows + columns, sizeof(protected_rows) - columns, "%s:!:::::::\n",
                     names[i]);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(protected_rows) - columns);
        memcpy(in.bytes + in.used, names[i], AC_ID_NAME_MAX);
        in.used += AC_ID_NAME_MAX;
        memcpy(in.bytes + in.used, ":@marker\n", 9);
        in.used += 9;
    }
    WARD_CHECK(in.used == AC_IMPORT_BYTES);
    ac_span files[] = {{users, strlen(users)},
                       {protected_rows, strlen(protected_rows)},
                       S("root:x:0:\nusers:x:10:"),
                       S("root:!::\nusers:!::")};
    home_case f;
    WARD_CHECK(!begin(&f, root, files));
    ac_archive_import_policy p = policy(&f, ACCT_IMPORT_CHPASSWD);
    p.count = ACCT_BATCH_MAX;
    p.history_exception = 0;
    for (unsigned i = 0; i < ACCT_BATCH_MAX; i++) {
        p.access[i] = p.access[0];
        p.access[i].identity = i + 1;
        p.access[i].target = (ac_span){names[i], AC_ID_NAME_MAX};
        p.access[i].owner = f.d->current->ids.rows[i + 1].owner;
    }
    ac_archive_admin_result out;
    WARD_CHECK(!SEND() && wiped(&in) && out.edit.receipt.outcome == AC_TX_NEW);
    WARD_CHECK(!home_close(&f) && !begin(&f, root, NULL));
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(f.d, out.edit.id, &audit) && audit.changes == ACCT_BATCH_MAX &&
               audit.unverified == ACCT_BATCH_MAX && !audit.exceptions);
    for (size_t i = 1; i <= ACCT_BATCH_MAX; ++i)
        WARD_CHECK(f.d->current->ids.rows[i].marked && f.d->current->ids.rows[i].credential == 2);
    WARD_CHECK(!home_close(&f));
    return 0;
}

enum disruption {
    INPUT_CHANGED,
    EARLY_CANCEL,
    OWNER_REPLACED,
    EXPIRED,
    AUTHORITY_LOST,
    LOST_REPLIES,
    END_CASES
};
static enum disruption scenario;
static ac_archive_import_policy *issued_policy;
static ac_import_input *issued_input;
static int observed;
static ac_tx_rc (*save)(acct_domain *, ac_tx_step, const ac_tx_state *);

static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = save(d, step, next);
    if (!rc && step == AC_TX_BUSY_PAGE && scenario == AUTHORITY_LOST) {
        home_case *f = d->cfg.context;
        f->who.real_uid = 1;
    }
    if (!rc && step == AC_TX_PUBLISH && scenario == LOST_REPLIES)
        return AC_TX_MAINTENANCE;
    return rc;
}

static acct_rc deliver(void *ctx, acct_id id)
{
    home_case *f = ctx;
    f->issued = id;
    ac_tx_result result;
    acct_view *v = NULL;
    observed = wiped(issued_input) && acct_snapshot(f->d, &id, &v) == ACCT_DENIED && !v;
    if (scenario == EARLY_CANCEL)
        return acct_cancel_op(f->d, id, &result);
    if (scenario == EXPIRED)
        f->who.now = 500;
    if (scenario == INPUT_CHANGED) {
        issued_policy->access[1].target = S("root");
        issued_policy->history_exception = 0;
        f->profile.domain = NULL;
    }
    if (scenario == OWNER_REPLACED) {
        const ac_change edits[] = {
            {.kind = AC_USER_DROP, .name = S("b")},
            {.kind = AC_USER_CREATE, .name = S("b"), .id = 2, .primary = 10}};
        acct_id other;
        acct_plan *plan = NULL;
        if (acct_issue_op(f->d, 2, ACCT_ACCOUNTS, 500, &other) || acct_snapshot(f->d, &other, &v) ||
            acct_prepare(f->d, v, edits, 2, &plan) || acct_apply(f->d, &plan, &result) ||
            result.outcome != AC_TX_NEW)
            observed = 0;
        acct_plan_drop(&plan);
        acct_view_drop(&v);
    }
    return ACCT_OK;
}

static int interrupted(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed));
    ac_archive_import_policy p = pair_policy(&f);
    ac_owner before = p.access[1].owner;
    ac_archive_admin_result out;
    ac_import_input in = input(S("a:@marker\nb:@marker\n"));
    issued_input = &in;
    issued_policy = &p;
    observed = 0;
    f.profile.deliver = deliver;
    save = f.d->save;
    f.d->save = checkpoint;
    acct_rc rc = SEND();
    WARD_CHECK(observed && wiped(&in) && out.edit.id.request == 1);
    if (scenario == INPUT_CHANGED)
        WARD_CHECK(!rc && out.edit.receipt.outcome == AC_TX_NEW && out.notice.size);
    else if (scenario == EARLY_CANCEL || scenario == OWNER_REPLACED)
        WARD_CHECK(rc && out.edit.receipt.outcome == AC_TX_OLD && !out.notice.size &&
                   out.exit_code == -1);
    else
        WARD_CHECK(rc == ACCT_UNKNOWN && out.exit_code == -1 && out.notice.size &&
                   strstr(out.notice.data, "pending") && !strstr(out.notice.data, "was used"));
    f.d->save = save;
    WARD_CHECK(!acct_archive_close(&f.d));
    f.who.real_uid = 0;
    WARD_CHECK(!acct_archive_open(&f.cfg, root, NULL, &f.d));
    f.profile.domain = f.d;
    ac_dispatch_result old;
    int published = scenario == INPUT_CHANGED || scenario == LOST_REPLIES;
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, out.edit.id, &old) &&
               old.receipt.outcome == (published ? AC_TX_NEW : AC_TX_OLD));
    ac_id_snapshot b;
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("b"), &b) &&
               (b.target.owner.account != before.account) == (scenario == OWNER_REPLACED));
    WARD_CHECK(f.d->current->ids.rows[1].marked == published && b.target.marked == published);
    WARD_CHECK(!home_close(&f));
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    (void)home_open;
    (void)home_create;
    (void)home_step;
    (void)home_inspect;
    WARD_CHECK(!home_suite(basic) && !home_suite(denial) && !home_suite(syntax));
    WARD_CHECK(!home_suite(creation_limits) && !home_suite(evidence));
    WARD_CHECK(!home_suite(history) && !home_suite(maximum));
    for (scenario = INPUT_CHANGED; scenario < END_CASES; ++scenario)
        WARD_CHECK(!home_suite(interrupted));
    for (alternate = 0; alternate < 2; alternate++)
        WARD_CHECK(!home_suite(creating));
    return 0;
}
