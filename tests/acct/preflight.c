#include "preflight.h"
#include "domain_internal.h"
#include "ward_test.h"

#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
#define LEGACY "............."
#define RECORDS "alice:" LEGACY ":::::::\nroot:!:::::::"

typedef struct {
    acct_execution who;
    size_t calls, revoke_at;
} monitor;

static acct_rc current(void *ctx, acct_execution *out)
{
    monitor *m = ctx;
    *out = m->who;
    if (++m->calls == m->revoke_at)
        out->session++;
    return ACCT_OK;
}

static int empty(const ac_migration_report *r)
{
    return r->blocked && !r->issues.count && !r->history_rows && !r->inventory.blocked_count &&
           !r->inventory.counts[AC_MARKED] && !r->inventory.counts[AC_RECOGNIZED] &&
           !r->history_entries && !r->unsupported_entries && !r->unknown_entries &&
           !r->first_bad_history;
}

static int history_binding(const acct_view *v, ac_migration_input in)
{
    ac_migration_report r;
    const ac_owner owner = in.owners[0];
    /* Changing the candidate order must not affect history ownership. */
    in.tables[AC_PASSWD] = S("alice:x:1:0:::\nroot:x:0:0:::");
    WARD_CHECK(!acct_preflight(v, &in, 0, &r) && !r.blocked && r.history_entries == 1);
    in.owners[0] = (ac_owner){0};
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_CONFLICT && r.blocked &&
               r.first_bad_history == 1);
    WARD_CHECK(acct_preflight(v, &in, 0, &r) == ACCT_LIMIT && empty(&r));
    in.owners[0] = owner;
    ++in.owners[0].serial;
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_CONFLICT && r.blocked);
    in.owners[0] = owner;
    ++in.owners[0].domain.ns;
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_CONFLICT && r.blocked);
    in.owners[0] = (ac_owner){in.key, 1, 1}; /* Valid owner of the wrong account. */
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_CONFLICT && r.blocked);
    in.owners[0] = owner;
    in.tables[AC_PASSWD] = S("alice:x:8:0:::\nroot:x:0:0:::");
    in.history = S("alice:8:0:");
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_CONFLICT && r.blocked);
    in.tables[AC_PASSWD] = S("extra:x:1:0:::\nroot:x:0:0:::");
    in.tables[AC_SHADOW] = S("extra:!:::::::\nroot:!:::::::");
    in.history = S("extra:1:0:");
    in.expected[0] = S("extra");
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_CONFLICT && r.blocked);
    return 0;
}

static int history_methods(const acct_view *v, ac_migration_input in)
{
    ac_migration_report r;
    in.history = S("alice:1:2:" LEGACY ",$other$unknown");
    WARD_CHECK(!acct_preflight(v, &in, 8, &r) && r.blocked && r.history_rows == 1 &&
               r.history_entries == 2 && r.unsupported_entries == 1 && r.unknown_entries == 1 &&
               !r.first_bad_history);
    in.supported = 0;
    WARD_CHECK(!acct_preflight(v, &in, 8, &r) && r.blocked && r.unsupported_entries == 2 &&
               r.unknown_entries == 1 && r.inventory.blocked_count == 1);
    ac_migration_input combined = in;
    combined.history = S("alice:1:1:$other$unknown\nroot:0:0:");
    combined.histories = 2;
    combined.expected[1] = S("root");
    combined.owners[1] = in.owners[0];
    WARD_CHECK(acct_preflight(v, &combined, 1, &r) == ACCT_LIMIT && empty(&r));
    WARD_CHECK(acct_preflight(v, &combined, 2, &r) == ACCT_CONFLICT && r.blocked &&
               r.first_bad_history == 2 && r.history_rows == 1 && r.unknown_entries == 1 &&
               r.inventory.blocked_count == 1);
    in.history = S("alice:1:2:$other$unknown,broken");
    WARD_CHECK(acct_preflight(v, &in, 2, &r) == ACCT_FORMAT && r.blocked &&
               r.first_bad_history == 1 && !r.unsupported_entries && !r.history_entries);
    return 0;
}

static int recreated(acct_domain *d, const acct_view *prior, monitor *m, ac_migration_input in)
{
    acct_id id;
    acct_view *v;
    acct_plan *plan;
    ac_tx_result receipt;
    ac_migration_report r;
    ac_id_map checkpoint;
    const ac_change changes[] = {{.kind = AC_USER_DROP, .name = S("alice")},
                                 {.kind = AC_USER_CREATE, .name = S("alice"), .id = 1}};
    m->who.role = ACCT_ADMIN;
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_ACCOUNTS, 8, &id));
    WARD_CHECK(!acct_snapshot(d, &id, &v));
    WARD_CHECK(!acct_prepare(d, v, changes, 2, &plan));
    acct_view_drop(&v);
    WARD_CHECK(!acct_apply(d, &plan, &receipt) && receipt.outcome == AC_TX_NEW);
    m->who.role = ACCT_MIGRATE;
    WARD_CHECK(acct_preflight(prior, &in, 8, &r) == ACCT_CONFLICT && empty(&r));
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    /* Both candidate spelling and UID still match the live account. */
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_CONFLICT && r.blocked &&
               r.first_bad_history == 1);
    WARD_CHECK(!acct_migration_ids(v, in.key, &checkpoint) && checkpoint.count == 2);
    WARD_CHECK(checkpoint.rows[1].owner.account == 3 && checkpoint.rows[1].owner.serial == 4);
    /* Independently supplied manifest for a new, empty history only. */
    in.owners[0] = (ac_owner){in.key, 4, 3};
    in.history = S("alice:1:0:");
    WARD_CHECK(!acct_preflight(v, &in, 8, &r) && !r.blocked && !r.history_entries);
    m->who.now = m->who.expires;
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_DENIED && empty(&r));
    WARD_CHECK(acct_migration_ids(v, in.key, &checkpoint) == ACCT_DENIED && !checkpoint.count &&
               !checkpoint.version.epoch && !checkpoint.rows[1].size);
    WARD_CHECK(acct_migration_ids(v, in.key, NULL) == ACCT_INVALID);
    acct_view_drop(&v);
    return 0;
}

int main(void)
{
    ac_domain key = {4, 5, 6};
    monitor m = {
        .who = {
            .grant = 1, .session = 2, .service = 3, .now = 4, .expires = 10, .role = ACCT_ADMIN}};
    acct_config cfg = {.key = key, .context = &m, .current = current, .retention = 20};
    ac_migration_input in = {
        .key = key,
        .manifest_known = 1,
        .tables = {S("root:x:0:0:::\nalice:x:1:0:::"), S(RECORDS), S("root:x:0:"), {0}},
        .supported = 1u << AC_SCHEME_DES,
        .histories = 1,
        .expected = {S("alice")},
        .owners = {{key, 2, 2}},
        .history = S("alice:1:1:" LEGACY "\n")};
    ac_migration_input original = in;
    acct_domain *d;
    acct_view *v;
    ac_migration_report r;
    WARD_CHECK(!acct_open(&cfg, in.tables, &d));
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_DENIED && empty(&r));
    acct_view_drop(&v);
    m.who.role = ACCT_MIGRATE;
    m.who.real_uid = 1;
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_DENIED && !v);
    m.who.real_uid = 0;
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    acct_id id;
    WARD_CHECK(acct_issue_op(d, 1, ACCT_ACCOUNTS, 8, &id) == ACCT_DENIED);
    WARD_CHECK(!acct_preflight(v, &in, 8, &r) && !r.blocked && r.history_rows == 1 &&
               r.history_entries == 1 && r.inventory.counts[AC_RECOGNIZED] == 1);
    WARD_CHECK(!history_binding(v, in));
    WARD_CHECK(!history_methods(v, in));
    m.revoke_at = m.calls + 2;
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_DENIED && empty(&r));
    in.key.ns++;
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_DENIED && empty(&r));
    in.key = key;
    in.supported = 0;
    WARD_CHECK(!acct_preflight(v, &in, 8, &r) && r.blocked && r.unsupported_entries == 1 &&
               r.inventory.blocked_count == 1 && r.inventory.blocked_lines[0] == 1);
    WARD_CHECK(acct_preflight(v, &in, 0, &r) == ACCT_LIMIT && empty(&r));
    in.history = S("alice:1:33:");
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_LIMIT && empty(&r));
    in.history = S("alice:1:1:");
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_LIMIT && empty(&r));
    WARD_CHECK(acct_preflight(v, &in, 2, &r) == ACCT_FORMAT && r.first_bad_history == 1 &&
               r.blocked);
    in.history = S("alice:1:1:" LEGACY);
    in.tables[AC_SHADOW] = S("root:!:::::::\nalice:*:::::::");
    WARD_CHECK(!acct_preflight(v, &in, 8, &r) && r.blocked && !r.inventory.blocked_count);
    in.history = S("alice:2:0:");
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.first_bad_history == 1);
    in.histories = 2;
    in.expected[1] = S("root");
    in.owners[1] = (ac_owner){key, 1, 1};
    in.history = S("alice:1:0:\nalice:1:0:");
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.first_bad_history == 2);
    in.history = S("root:0:0:\nalice:1:0:");
    WARD_CHECK(!acct_preflight(v, &in, 8, &r) && !r.blocked && r.history_rows == 2);
    in.history = (ac_span){0};
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.blocked);
    in.histories = 0;
    in.manifest_known = 0;
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.blocked);
    in.manifest_known = 1;
    WARD_CHECK(!acct_preflight(v, &in, 0, &r) && !r.blocked);
    WARD_CHECK(acct_preflight(v, &in, 1, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_preflight(v, NULL, 1, &r) == ACCT_INVALID && empty(&r));
    ac_migration_input invalid = in;
    invalid.gshadow = -1;
    WARD_CHECK(acct_preflight(v, &invalid, 0, &r) == ACCT_INVALID && empty(&r));
    invalid = in;
    invalid.split = 2;
    WARD_CHECK(acct_preflight(v, &invalid, 8, &r) == ACCT_INVALID && empty(&r));
    for (size_t k = 0; k < AC_TABLES; ++k) {
        invalid = in;
        invalid.tables[k] = (ac_span){NULL, 1};
        WARD_CHECK(acct_preflight(v, &invalid, 0, &r) == ACCT_INVALID && empty(&r));
    }
    in.supported = 1;
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_INVALID && empty(&r));
    in.supported = 1u << AC_SCHEME_END;
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_INVALID && empty(&r));
    in.supported = 0;
    invalid = in;
    invalid.manifest_known = 2;
    WARD_CHECK(acct_preflight(v, &invalid, 0, &r) == ACCT_INVALID && empty(&r));
    invalid = in;
    invalid.histories = 2;
    invalid.expected[1] = (ac_span){NULL, 1};
    WARD_CHECK(acct_preflight(v, &invalid, 0, &r) == ACCT_INVALID && empty(&r));
    in.history = (ac_span){NULL, 1};
    WARD_CHECK(acct_preflight(v, &in, 0, &r) == ACCT_INVALID && empty(&r));
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_INVALID && empty(&r));
    in.history = S("alice:1:0:");
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.first_bad_history == 1);
    in.histories = AC_ROWS + 1;
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_LIMIT && empty(&r));
    in.histories = 1;
    ac_span malformed[] = {S("\n"), S("alice"), S("carol:1:0:"), S(":1:0:")};
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i) {
        in.history = malformed[i];
        WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.first_bad_history == 1);
    }
    char line[AC_HISTORY_BYTES];
    memset(line, 'X', sizeof(line));
    in.history = (ac_span){line, sizeof(line)};
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_LIMIT && empty(&r));
    in.history = S("carol:1:0:");
    in.expected[0] = S("carol");
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.first_bad_history == 1);
    in.histories = 2;
    in.expected[1] = in.expected[0];
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.blocked);
    in.expected[1] = S(":");
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.blocked);
    in.expected[1] = (ac_span){line, sizeof(line)};
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_FORMAT && r.blocked);
    in.tables[AC_SHADOW].size = AC_TABLE_BYTES + 1;
    WARD_CHECK(acct_preflight(v, &in, 8, &r) == ACCT_LIMIT && empty(&r));
    in.tables[AC_SHADOW] = S("a\nb\nc");
    WARD_CHECK(acct_preflight(v, &in, 1, &r) == ACCT_LIMIT && empty(&r));
    WARD_CHECK(acct_preflight(v, &in, 64, &r) == ACCT_FORMAT && r.issues.count >= 3 && r.blocked);
    WARD_CHECK(acct_preflight(v, &in, AC_ISSUE_CAP + 1, &r) == ACCT_INVALID && empty(&r));
    WARD_CHECK(!recreated(d, v, &m, original));
    acct_view_drop(&v);
    acct_close(&d);
    return 0;
}
