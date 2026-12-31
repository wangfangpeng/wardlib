/* HOST-only projection of an opaque label onto a private operation.
 * Labels are fixed test data. Nothing here issues a product identifier. */
#include "domain.h"
#include "ward_test.h"

#include <string.h>

#define SPAN(s) ((ac_span){(s), sizeof(s) - 1})

typedef struct {
    unsigned char bytes[16];
} label;

typedef struct {
    label external;
    acct_id operation;
} association;

static acct_rc current(void *context, acct_execution *out)
{
    *out = *(const acct_execution *)context;
    return ACCT_OK;
}

/* The issuer retains the entire private binding. A label is never authority.
 * The real domain independently checks the actor, session, scope and lifetime. */
static acct_rc query(const association *entry, label supplied, acct_domain *domain,
                     ac_tx_result *out)
{
    *out = (ac_tx_result){0};
    if (memcmp(entry->external.bytes, supplied.bytes, sizeof(supplied.bytes)) != 0)
        return ACCT_UNKNOWN;
    return acct_lookup(domain, entry->operation, out);
}

int main(void)
{
    const ac_span files[AC_TABLES] = {SPAN("root:x:0:0:::\n"), SPAN("root:!:::::::\n"),
                                      SPAN("root:x:0:\n"), SPAN("root:!::\n")};
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 500, .role = ACCT_ADMIN};
    acct_config cfg = {
        .key = {3, 5, 7}, .current = current, .context = &actor, .retention = 20, .gshadow = 1};
    acct_domain *a = NULL, *b = NULL;
    WARD_CHECK(acct_open(&cfg, files, &a) == ACCT_OK);
    cfg.key.root++; /* same numeric ID and sequence, different root */
    WARD_CHECK(acct_open(&cfg, files, &b) == ACCT_OK);

    const label original = {{1, [15] = 42}}, next = {{1, [15] = 43}};
    association row = {.external = original};
    acct_id other;
    WARD_CHECK(acct_issue_op(a, 1, ACCT_GROUPS, 100, &row.operation) == ACCT_OK);
    WARD_CHECK(acct_issue_op(b, 1, ACCT_GROUPS, 100, &other) == ACCT_OK);
    WARD_CHECK(row.operation.number.number == other.number.number);
    ac_tx_result out;
    WARD_CHECK(query(&row, original, a, &out) == ACCT_OK && out.outcome == AC_TX_RESERVED);
    WARD_CHECK(query(&row, original, b, &out) == ACCT_UNKNOWN && !out.id.number);
    WARD_CHECK(query(&row, next, a, &out) == ACCT_UNKNOWN && !out.id.number);
    actor.session++;
    WARD_CHECK(query(&row, original, a, &out) == ACCT_UNKNOWN && !out.id.number);
    actor.session--;
    acct_id wrong = row.operation;
    wrong.scope = ACCT_ACCOUNTS;
    WARD_CHECK(acct_lookup(a, wrong, &out) == ACCT_UNKNOWN && !out.id.number);

    WARD_CHECK(acct_cancel_op(a, row.operation, &out) == ACCT_OK && out.outcome == AC_TX_OLD);
    WARD_CHECK(acct_cancel_op(a, row.operation, &out) == ACCT_OK && out.outcome == AC_TX_OLD);
    actor.now = 29;
    WARD_CHECK(query(&row, original, a, &out) == ACCT_OK && out.outcome == AC_TX_OLD);
    WARD_CHECK(query(&row, original, a, &out) == ACCT_OK && out.outcome == AC_TX_OLD);
    WARD_CHECK(acct_lookup(b, other, &out) == ACCT_OK && out.outcome == AC_TX_RESERVED);

    actor.now = 30; /* at the exclusive end of retention */
    WARD_CHECK(query(&row, original, a, &out) == ACCT_UNKNOWN && !out.id.number);
    const association retired = row;
    row.external = next;
    WARD_CHECK(acct_issue_op(a, 2, ACCT_GROUPS, 100, &row.operation) == ACCT_OK);
    WARD_CHECK(row.operation.number.number > retired.operation.number.number);
    WARD_CHECK(query(&retired, original, a, &out) == ACCT_UNKNOWN && !out.id.number);
    WARD_CHECK(query(&row, original, a, &out) == ACCT_UNKNOWN && !out.id.number);
    WARD_CHECK(query(&row, next, a, &out) == ACCT_OK && out.outcome == AC_TX_RESERVED);
    WARD_CHECK(acct_cancel_op(a, row.operation, &out) == ACCT_OK);
    WARD_CHECK(acct_cancel_op(b, other, &out) == ACCT_OK);
    acct_close(&a);
    acct_close(&b);
    WARD_CHECK(!a && !b);
    return 0;
}
