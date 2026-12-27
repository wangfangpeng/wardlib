#include "archive_admin.h"
#include "archive_home_fixture.h"
#include "archive_codec.h"

#define BIT(n) (UINT32_C(1) << (unsigned)(n))

static const ac_span seed[AC_TABLES] = {
    S("root:x:0:0:::\na:x:1:10:::\nb:x:2:10:::"),
    S("root:!:::::::\na:FIXTURE:2:1:90:5:6:200:1\nb:!FIXTURE:::::::"), S("root:x:0:\nusers:x:10:a"),
    S("users:!FIXTURE:b:a\nroot:!::")};

static int begin(home_case *f, int root, const ac_span files[AC_TABLES], int paired, int split)
{
    *f = (home_case){.who = {.grant = 1,
                             .session = 2,
                             .service = 3,
                             .now = 10,
                             .expires = 1000,
                             .role = ACCT_ADMIN}};
    f->cfg = (acct_config){.key = {9, 8, 7},
                           .context = f,
                           .current = home_monitor,
                           .retention = 20,
                           .recipients = 1,
                           .gshadow = paired,
                           .split = split};
    WARD_CHECK(!acct_archive_open(&f->cfg, root, files, &f->d));
    f->profile = (ac_dispatch_profile){
        .domain = f->d,
        .context = f,
        .deliver = home_deliver,
        .edit_tools = BIT(AC_TOOL_USERMOD) | BIT(AC_TOOL_GPASSWD),
        .edit_mask = ac_admin_mask(ACCT_USER_LOCK) | ac_admin_mask(ACCT_USER_UNLOCK) |
                     ac_admin_mask(ACCT_GROUP_CLEAR) | ac_admin_mask(ACCT_GROUP_RESTRICT)};
    return 0;
}
static ac_archive_admin_access grant(home_case *f, acct_scope scope)
{
    int group = acct_group_marker(scope);
    return (ac_archive_admin_access){.key = f->cfg.key,
                                     .owner =
                                         group ? (ac_owner){0} : f->d->current->ids.rows[1].owner,
                                     .target = group ? S("users") : S("a"),
                                     .epoch = f->d->tx.epoch,
                                     .config = 1,
                                     .grant = 1,
                                     .session = 2,
                                     .service = 3,
                                     .issued = 1,
                                     .expires = 600,
                                     .identity = group ? 10u : 1u,
                                     .purpose = scope};
}
static acct_rc invoke(home_case *f, const ac_archive_admin_access *a, uint64_t request,
                      ac_archive_admin_result *out)
{
    ac_span args[] = {acct_group_marker(a->purpose) ? S("gpasswd") : S("usermod"),
                      a->purpose == ACCT_USER_LOCK     ? S("--lock")
                      : a->purpose == ACCT_USER_UNLOCK ? S("--unlock")
                      : a->purpose == ACCT_GROUP_CLEAR ? S("--remove-password")
                                                       : S("--restrict"),
                      a->target};
    return ac_archive_admin_run(&f->profile, a, args, 3, request, 500, out);
}
static int same(ac_span a, ac_span b)
{
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
}

static int proof(acct_domain *d)
{
    unsigned char pair[2 * AC_ARCHIVE_FRAME];
    operation prior = d->ops[0];
    ac_tx_state copy = d->tx;
    WARD_CHECK(ac_archive_pack(d, &copy, 1, 2, pair) &&
               ac_archive_pack(d, &copy, 1, 3, pair + AC_ARCHIVE_FRAME));
    acct_domain restored = {.cfg = d->cfg};
    uint64_t seq, id;
    WARD_CHECK(ac_archive_unpack(&restored, &id, &seq, pair) && id == 1 && seq == 3 &&
               restored.ops[0].audit.kind == ACCT_AUDIT_USER_LOCK);
    /* The marker audit tag is independent of the ordinary scope field.
     * Even a matching opposite byte in the inverted copy cannot repair it. */
    size_t j = 0;
    unsigned char *frame = pair + AC_ARCHIVE_FRAME;
    for (; j + 8 <= AC_ARCHIVE_PAGE; j += 8)
        if (!memcmp(frame + j + 4, "MKR1", 4))
            break;
    WARD_CHECK(j + 8 <= AC_ARCHIVE_PAGE);
    frame[j] ^= 1;
    frame[j + AC_ARCHIVE_PAGE] ^= 1;
    WARD_CHECK(!ac_archive_unpack(&restored, &id, &seq, pair));

    d->ops[0].event.changes = 2;
    WARD_CHECK(!ac_archive_pack(d, &copy, 1, 2, pair));
    d->ops[0] = prior;
    d->ops[0].event.changed_tables |= BIT(AC_GSHADOW);
    WARD_CHECK(!ac_archive_pack(d, &copy, 1, 2, pair));
    d->ops[0] = prior;
    d->ops[0].audit.old_skipped = 1;
    WARD_CHECK(!ac_archive_pack(d, &copy, 1, 2, pair));
    d->ops[0] = prior;
    copy.slots[0].owner.scope = ACCT_USER_UNLOCK;
    WARD_CHECK(!ac_archive_pack(d, &copy, 1, 2, pair));
    return 0;
}

static int basic(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed, 1, 0));
    /* Provision synthetic metadata in the unpublished fixture before the
     * first command. No runtime API accepts arbitrary history or flags. */
    ac_id_snapshot id;
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("a"), &id));
    WARD_CHECK(!ac_id_apply(&f.d->current->ids, &id, (ac_id_edit){.op = AC_DISABLE}));
    f.d->checkpoint = f.d->current->ids;
    ac_history_row *row = &f.d->current->history[1];
    ac_span prior = S("a:1:1:aaaaaaaaaaaaa\n");
    memcpy(row->data, prior.data, prior.size);
    row->length = prior.size;
    ac_archive_admin_access a = grant(&f, ACCT_USER_LOCK);
    ac_archive_admin_result out;
    acct_id invalid;
    WARD_CHECK(acct_issue_op(f.d, 1, a.purpose, 500, &invalid) == ACCT_INVALID);
    WARD_CHECK(!invoke(&f, &a, 1, &out) && out.edit.receipt.outcome == AC_TX_NEW && !out.exit_code);
    acct_id original = out.edit.id;
    WARD_CHECK(!proof(f.d));
    acct_view *view = NULL;
    WARD_CHECK(acct_snapshot(f.d, &original, &view) == ACCT_DENIED && !view);
    WARD_CHECK(!acct_archive_close(&f.d) && !begin(&f, root, NULL, 1, 0));
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("a"), &id) && id.target.disabled &&
               id.target.marked && id.target.credential == 2 && id.target.runtime == 1);
    WARD_CHECK(same(ac_image_table(f.d->current, AC_SHADOW),
                    S("root:!:::::::\na:!FIXTURE:2:1:90:5:6:200:1\nb:!FIXTURE:::::::")));
    WARD_CHECK(invoke(&f, &a, 2, &out) == ACCT_CONFLICT && !out.edit.id.request);
    a = grant(&f, ACCT_USER_LOCK);
    WARD_CHECK(invoke(&f, &a, 1, &out) == ACCT_CONFLICT && !out.edit.unchanged);
    WARD_CHECK(!invoke(&f, &a, 2, &out) && out.edit.unchanged && !out.edit.id.request &&
               !f.issued.request);
    a = grant(&f, ACCT_USER_UNLOCK);
    WARD_CHECK(!invoke(&f, &a, 2, &out) && out.edit.id.request == 2 &&
               out.edit.receipt.outcome == AC_TX_NEW);
    WARD_CHECK(!ac_id_read(&f.d->current->ids, S("a"), &id) && id.target.disabled &&
               !id.target.marked && id.target.credential == 3 &&
               id.target.owner.account == a.owner.account &&
               id.target.owner.serial == a.owner.serial && id.target.runtime == 1);
    WARD_CHECK(same(ac_image_table(f.d->current, AC_SHADOW), seed[AC_SHADOW]));
    a = grant(&f, ACCT_GROUP_CLEAR);
    WARD_CHECK(!invoke(&f, &a, 3, &out) &&
               same(ac_image_table(f.d->current, AC_GSHADOW), S("users::b:a\nroot:!::")));
    a = grant(&f, ACCT_GROUP_RESTRICT);
    WARD_CHECK(!invoke(&f, &a, 4, &out) &&
               same(ac_image_table(f.d->current, AC_GSHADOW), S("users:!:b:a\nroot:!::")));
    WARD_CHECK(!acct_archive_close(&f.d) && !begin(&f, root, NULL, 1, 0));
    row = &f.d->current->history[1];
    WARD_CHECK(same((ac_span){row->data, row->length}, prior) &&
               same(ac_image_table(f.d->current, AC_GROUP), seed[AC_GROUP]) &&
               same(ac_image_table(f.d->current, AC_PASSWD), seed[AC_PASSWD]) &&
               f.d->tx.epoch == 5 && f.d->current->ids.version.epoch == id.version.epoch);
    ac_dispatch_result lookup;
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, original, &lookup) && lookup.receipt.epoch == 2 &&
               lookup.receipt.outcome == AC_TX_NEW && !lookup.unchanged);
    original.scope = ACCT_USER_UNLOCK;
    WARD_CHECK(ac_dispatch_lookup(&f.profile, original, &lookup) == ACCT_UNKNOWN);
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

static int reject(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed, 1, 0));
    ac_archive_admin_access a = grant(&f, ACCT_USER_LOCK);
    ac_archive_admin_result out;
    const ac_span args[] = {S("usermod"), S("-L"), S("a")};
    WARD_CHECK(!ac_admin_mask(ACCT_GROUPS));
    WARD_CHECK(ac_archive_admin_run(&f.profile, &a, args, 3, 1, 500, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_archive_admin_run(NULL, &a, args, 3, 1, 500, &out) == ACCT_INVALID);
    WARD_CHECK(ac_archive_admin_run(&f.profile, NULL, args, 3, 1, 500, &out) == ACCT_INVALID);
    WARD_CHECK(ac_archive_admin_run(&f.profile, &a, NULL, 3, 1, 500, &out) == ACCT_INVALID);
    WARD_CHECK(ac_archive_admin_run(&f.profile, &a, args, 3, 0, 500, &out) == ACCT_INVALID);
    WARD_CHECK(ac_archive_admin_run(&f.profile, &a, args, 3, 1, 0, &out) == ACCT_INVALID);
    WARD_CHECK(ac_archive_admin_run(&f.profile, &a, args, 1, 1, 500, &out) == ACCT_UNSUPPORTED);
    WARD_CHECK(ac_archive_admin_run(&f.profile, &a, args, 2, 1, 500, &out) == ACCT_FORMAT);
    const ac_span bad[][4] = {
        {S("usermod"), S("-LU"), S("a")},         {S("usermod"), S("--unlock=a"), S("a")},
        {S("usermod"), S("--"), S("-L"), S("a")}, {S("usermod"), S("-L"), S("-L"), S("a")},
        {S("usermod"), S("-L"), S("-n"), S("a")}, {S("usermod"), S("-L"), S("-U"), S("..")},
        {S("usermod"), S("-L"), S("a"), S("b")},  {S("gpasswd"), S("--lock"), S("users")},
        {S("groupmod"), S("-r"), S("users")},     {S("usermod"), S("-L"), S("bad name")},
        {S("usermod"), S("-L"), S("a\0b")},       {S("usermod"), S("-L"), S("root")},
        {S("usermod"), S("-L"), S("b")}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        WARD_CHECK(ac_archive_admin_run(&f.profile, &a, bad[i], bad[i][3].data ? 4 : 3, 1, 500,
                                        &out) != ACCT_OK &&
                   out.exit_code == -1 && !out.edit.id.request);
    }
    a = grant(&f, ACCT_GROUP_CLEAR);
    a.owner = f.d->current->ids.rows[1].owner;
    WARD_CHECK(invoke(&f, &a, 1, &out) == ACCT_DENIED && !out.edit.id.request);
    ac_dispatch_profile p = f.profile;
    for (unsigned i = 0; i < 30; ++i) {
        a = grant(&f, ACCT_USER_LOCK);
        f.profile = p;
        switch (i) {
        case 0:
            a.identity = 0;
            break;
        case 1:
            a.identity = UINT32_MAX;
            break;
        case 2:
            a.identity = 2;
            break;
        case 3:
            a.epoch++;
            break;
        case 4:
            a.config++;
            break;
        case 5:
            a.owner.serial++;
            break;
        case 6:
            a.owner.account++;
            break;
        case 7:
            a.owner.domain.root++;
            break;
        case 8:
            a.key.ns++;
            break;
        case 9:
            a.key.id++;
            break;
        case 10:
            a.grant++;
            break;
        case 11:
            a.session++;
            break;
        case 12:
            a.service++;
            break;
        case 13:
            a.issued = 0;
            break;
        case 14:
            a.issued = 11;
            break;
        case 15:
            a.expires = 499;
            break;
        case 16:
            a.expires = 1001;
            break;
        case 17:
            a.purpose = ACCT_USER_UNLOCK;
            break;
        case 18:
            a.target.data = NULL;
            break;
        case 19:
            f.profile.domain = NULL;
            break;
        case 20:
            f.profile.deliver = NULL;
            break;
        case 21:
            f.profile.edit_mask &= ~ac_admin_mask(a.purpose);
            break;
        case 22:
            f.profile.edit_tools = BIT(AC_TOOL_GPASSWD);
            break;
        case 23:
            f.profile.side_effect_mask = ac_admin_mask(a.purpose);
            break;
        case 24:
            f.profile.edit_mask = UINT32_MAX;
            break;
        case 25:
            f.profile.edit_tools = UINT32_MAX;
            break;
        case 26:
            f.profile.sort_tools = UINT32_MAX;
            break;
        case 27:
            f.who.role = ACCT_INSPECT;
            break;
        case 28:
            f.who.role = ACCT_ADMIN;
            f.who.real_uid = 1;
            break;
        case 29:
            f.who.real_uid = 0;
            f.who.now = 500;
            break;
        }
        WARD_CHECK(ac_archive_admin_run(&f.profile, &a, args, 3, 1, 500, &out) != ACCT_OK &&
                   out.exit_code == -1 && !out.edit.id.request && !out.edit.unchanged);
    }
    WARD_CHECK(!f.d->tx.issued && !f.issued.request && !acct_archive_close(&f.d));
    return 0;
}

static size_t seed_case;
static int unsafe_fields(int root)
{
    home_case f;
    ac_span files[AC_TABLES];
    memcpy(files, seed, sizeof(files));
    acct_scope scope = ACCT_USER_UNLOCK;
    int paired = 1, split = 0;
    switch (seed_case) {
    case 0:
        files[AC_SHADOW] = S("root:!:::::::\na::::::::\nb:!:::::::");
        break;
    case 1:
        files[AC_SHADOW] = S("root:!:::::::\na:!:::::::\nb:!:::::::");
        break;
    case 2:
        files[AC_SHADOW] = S("root:!:::::::\na:!!:::::::\nb:!:::::::");
        break;
    case 3:
        files[AC_SHADOW] = S("root:!:::::::\na:*:::::::\nb:!:::::::");
        break;
    case 4:
        files[AC_SHADOW] = S("root:!:::::::\na:!*:::::::\nb:!:::::::");
        break;
    case 5:
        files[AC_SHADOW] = S("root:!:::::::\na:!OTHER:::::::\nb:!:::::::");
        break;
    case 6:
        files[AC_SHADOW] = S("root:!:::::::\na:!!FIXTURE:::::::\nb:!:::::::");
        break;
    case 7:
        files[AC_PASSWD] = S("root:x:0:0:::\na:!:1:10:::\nb:x:2:10:::");
        break;
    case 8:
        scope = ACCT_GROUP_CLEAR;
        files[AC_GROUP] = S("root:x:0:\nusers:!:10:a");
        break;
    case 9:
        scope = ACCT_GROUP_RESTRICT;
        files[AC_GSHADOW] = S("users:?:b:a\nroot:!::");
        break;
    case 10:
        scope = ACCT_GROUP_CLEAR;
        files[AC_GSHADOW] = S("");
        paired = 0;
        break;
    case 11:
        scope = ACCT_GROUP_RESTRICT;
        files[AC_GROUP] = S("root:x:0:\nusers:x:10:a\nusers:x:10:");
        split = 1;
        break;
    case 12:
        scope = ACCT_GROUP_RESTRICT;
        break;
    case 13:
        scope = ACCT_USER_LOCK;
        break;
    case 14:
        scope = ACCT_USER_LOCK;
        break;
    }
    WARD_CHECK(!begin(&f, root, files, paired, split));
    ac_archive_admin_access a = grant(&f, scope);
    if (seed_case == 12)
        a.target = S("root");
    if (seed_case == 13)
        a.target = S("missing");
    if (seed_case == 14) {
        /* Tested in memory only. This contradiction is not persisted. */
        ac_id_snapshot before;
        WARD_CHECK(!ac_id_read(&f.d->current->ids, a.target, &before));
        WARD_CHECK(!ac_id_apply(&f.d->current->ids, &before, (ac_id_edit){.op = AC_MARK}));
        f.d->checkpoint = f.d->current->ids;
    }
    ac_archive_admin_result out;
    acct_rc rc = invoke(&f, &a, 1, &out);
    acct_rc expected = seed_case == 10   ? ACCT_UNSUPPORTED
                       : seed_case == 11 ? ACCT_CONFLICT
                       : seed_case == 13 ? ACCT_NOT_FOUND
                                         : ACCT_DENIED;
    WARD_CHECK(rc == expected && out.exit_code == -1 && !out.edit.id.request &&
               !out.edit.unchanged);
    for (unsigned k = 0; k < AC_TABLES; k++)
        WARD_CHECK(same(files[k], ac_image_table(f.d->current, (ac_kind)k)));
    WARD_CHECK(!f.d->tx.issued && !f.issued.request && !acct_archive_close(&f.d));
    return 0;
}

enum mutation {
    CANCEL,
    LOST,
    NEW_EPOCH,
    REVOKE,
    LATE,
    ALTER,
    FINAL_ROLE,
    FINAL_TIME,
    FINAL_FAULT,
    FINAL_CLOCK,
    MUTATIONS
};
static enum mutation mutation;
static int failed;
static char mutable_name[2];
static ac_archive_admin_access *mutable_access;
static ac_tx_rc (*save)(acct_domain *, ac_tx_step, const ac_tx_state *);

static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = save(d, step, next);
    home_case *f = d->cfg.context;
    if (!rc && step == AC_TX_BUSY_PAGE) {
        if (mutation == FINAL_ROLE)
            f->who.role = ACCT_INSPECT;
        if (mutation == FINAL_TIME)
            f->who.now = 500;
        if (mutation == FINAL_CLOCK)
            f->who.now = 92;
    }
    if (!rc && step == AC_TX_PUBLISH && mutation == FINAL_FAULT)
        return AC_TX_MAINTENANCE;
    return rc;
}

static acct_rc deliver(void *ctx, acct_id id)
{
    home_case *f = ctx;
    f->issued = id;
    acct_view *v = NULL;
    if (acct_snapshot(f->d, &id, &v) != ACCT_DENIED || v) {
        failed = 1;
        acct_view_drop(&v);
        return ACCT_INVALID;
    }
    ac_tx_result result;
    switch (mutation) {
    case CANCEL:
        return acct_cancel_op(f->d, id, &result);
    case LOST:
        return ACCT_IO;
    case NEW_EPOCH: {
        ac_archive_admin_access a = grant(f, ACCT_GROUP_CLEAR);
        f->profile.deliver = home_deliver;
        ac_archive_admin_result out;
        if (invoke(f, &a, 2, &out) || out.edit.receipt.outcome != AC_TX_NEW)
            failed = 1;
        break;
    }
    case REVOKE:
        f->who.session++;
        break;
    case LATE:
        f->who.now = 500;
        break;
    case ALTER:
        mutable_name[0] = 'b';
        mutable_access->epoch = 0;
        f->profile.domain = NULL;
        break;
    default:
        break;
    }
    return ACCT_OK;
}

static int boundary(int root)
{
    home_case f;
    WARD_CHECK(!begin(&f, root, seed, 1, 0));
    ac_archive_admin_access a = grant(&f, ACCT_USER_LOCK);
    mutable_name[0] = 'a';
    a.target = (ac_span){mutable_name, 1};
    mutable_access = &a;
    f.profile.deliver = deliver;
    save = f.d->save;
    f.d->save = checkpoint;
    ac_archive_admin_result out;
    acct_rc rc = invoke(&f, &a, 1, &out);
    acct_id original = out.edit.id;
    WARD_CHECK(!failed && original.request == 1 && original.scope == ACCT_USER_LOCK);
    int decided = mutation == ALTER || mutation == FINAL_CLOCK;
    int published = decided || mutation == FINAL_FAULT;
    if (decided)
        WARD_CHECK(!rc && !out.exit_code && out.edit.receipt.outcome == AC_TX_NEW);
    else if (mutation == CANCEL || mutation == LOST || mutation == NEW_EPOCH)
        WARD_CHECK(rc && out.exit_code == -1 && out.edit.receipt.outcome == AC_TX_OLD);
    else
        WARD_CHECK(rc == ACCT_UNKNOWN && out.exit_code == -1);
    if (mutation == ALTER)
        WARD_CHECK(mutable_name[0] == 'b' && !a.epoch && !f.profile.domain);
    if (mutation == FINAL_CLOCK)
        WARD_CHECK(f.d->tx.checkpoint == 92);
    f.d->save = save;
    WARD_CHECK(!acct_archive_close(&f.d));
    f.who.role = ACCT_ADMIN;
    f.who.session = 2;
    WARD_CHECK(!acct_archive_open(&f.cfg, root, NULL, &f.d));
    f.profile.domain = f.d;
    ac_dispatch_result recovered;
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, original, &recovered) &&
               recovered.receipt.outcome == (published ? AC_TX_NEW : AC_TX_OLD));
    WARD_CHECK(recovered.receipt.pending == (uint64_t)published &&
               f.d->tx.epoch == (published || mutation == NEW_EPOCH ? 2u : 1u));
    WARD_CHECK(f.d->current->ids.rows[1].credential == (published ? 2u : 1u));
    WARD_CHECK(f.d->current->ids.rows[1].marked == published);
    if (mutation == NEW_EPOCH)
        WARD_CHECK(same(ac_image_table(f.d->current, AC_GSHADOW), S("users::b:a\nroot:!::")));
    else
        WARD_CHECK(same(ac_image_table(f.d->current, AC_GSHADOW), seed[AC_GSHADOW]));
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    (void)home_open;
    (void)home_close;
    (void)home_create;
    (void)home_step;
    (void)home_inspect;
    WARD_CHECK(!home_suite(basic));
    WARD_CHECK(!home_suite(reject));
    for (seed_case = 0; seed_case < 15; seed_case++)
        WARD_CHECK(!home_suite(unsafe_fields));
    for (mutation = CANCEL; mutation < MUTATIONS; mutation++)
        WARD_CHECK(!home_suite(boundary));
    return 0;
}
