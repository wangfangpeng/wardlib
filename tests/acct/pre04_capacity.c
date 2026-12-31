/* HOST-only boundary experiments. Counts include the root account. */
#include "domain_state.h"
#include "ward_test.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
_Static_assert(AC_ROWS == 64 && AC_MEMBERS == 64, "review row and member boundaries");
_Static_assert(ACCT_BATCH_MAX == 16 && AC_TX_SLOTS == 8, "review batch and receipt boundaries");
_Static_assert(AC_HISTORY_MAX == 32, "review history boundary");
_Static_assert(AC_TABLE_BYTES == 131072, "review table byte boundary");

typedef struct {
    char data[2048];
    size_t used;
} buffer;

static int append(buffer *b, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    size_t available = sizeof(b->data) - b->used;
    int n = vsnprintf(b->data + b->used, available, format, args);
    va_end(args);
    WARD_CHECK(n > 0 && (size_t)n < available);
    b->used += (size_t)n;
    return 0;
}

static ac_span span(const buffer *b)
{
    return (ac_span){b->data, b->used};
}

static int seed(buffer tables[AC_TABLES], size_t count, ac_span files[AC_TABLES])
{
    WARD_CHECK(!append(&tables[AC_PASSWD], "root:x:0:0:::\n"));
    WARD_CHECK(!append(&tables[AC_SHADOW], "root:!:::::::\n"));
    WARD_CHECK(!append(&tables[AC_GROUP], "root:x:0:\n"));
    WARD_CHECK(!append(&tables[AC_GSHADOW], "root:!::\n"));
    for (size_t i = 1; i < count; ++i) {
        WARD_CHECK(!append(&tables[AC_PASSWD], "u%zu:x:%zu:0:::\n", i, i));
        WARD_CHECK(!append(&tables[AC_SHADOW], "u%zu:!:::::::\n", i));
        WARD_CHECK(!append(&tables[AC_GROUP], "g%zu:x:%zu:\n", i, i));
        WARD_CHECK(!append(&tables[AC_GSHADOW], "g%zu:!::\n", i));
    }
    for (size_t i = 0; i < AC_TABLES; ++i)
        files[i] = span(&tables[i]);
    return 0;
}

static acct_rc current(void *context, acct_execution *out)
{
    *out = *(const acct_execution *)context;
    return ACCT_OK;
}

static acct_config config(acct_execution *actor, uint64_t recipients)
{
    *actor = (acct_execution){
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 500, .role = ACCT_ADMIN};
    return (acct_config){.key = {3, 4, 5},
                         .current = current,
                         .context = actor,
                         .retention = 20,
                         .recipients = recipients,
                         .gshadow = 1};
}

static int unchanged(acct_domain *d, const ac_span files[AC_TABLES])
{
    /* Initial identity epochs advance once per user, not once per import. */
    const ac_id_map *ids = &d->current->ids;
    WARD_CHECK(d->tx.epoch == 1 && !d->staged && ids->version.epoch == ids->count);
    WARD_CHECK(ids->version.issued == ids->count && ids->count == d->checkpoint.count);
    for (int k = 0; k < AC_TABLES; ++k) {
        ac_span actual = ac_image_table(d->current, (ac_kind)k);
        WARD_CHECK(actual.size == files[k].size &&
                   !memcmp(actual.data, files[k].data, actual.size));
    }
    return 0;
}

/* Even a rejected batch has an issued ID. Explicit cancellation converts the
 * unused reservation to OLD without changing the prior image or notifying. */
static int change(acct_domain *d, uint64_t request, acct_scope scope, const ac_change *ops,
                  size_t count, acct_rc expected, acct_id *id)
{
    uint64_t epoch = d->tx.epoch;
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    ac_tx_result out;
    WARD_CHECK(!acct_issue_op(d, request, scope, 200, id));
    WARD_CHECK(!acct_snapshot(d, id, &view) && !acct_verify(view));
    WARD_CHECK(acct_prepare(d, view, ops, count, &plan) == expected);
    acct_view_drop(&view);
    WARD_CHECK(!acct_lookup(d, *id, &out) && out.outcome == AC_TX_RESERVED);
    if (expected == ACCT_OK) {
        WARD_CHECK(plan && !acct_apply(d, &plan, &out) && !plan);
        WARD_CHECK(out.outcome == AC_TX_NEW && out.epoch == epoch + 1);
        WARD_CHECK(out.pending == d->cfg.recipients);
    } else {
        WARD_CHECK(!plan && !acct_cancel_op(d, *id, &out) && out.outcome == AC_TX_OLD);
        WARD_CHECK(!acct_recover(d) && !acct_lookup(d, *id, &out));
        WARD_CHECK(out.outcome == AC_TX_OLD && out.epoch == epoch && !out.pending);
        acct_audit_record audit;
        WARD_CHECK(acct_audit_lookup(d, *id, &audit) == ACCT_NOT_FOUND && !audit.epoch);
    }
    return 0;
}

static int rows(void)
{
    acct_execution actor;
    acct_config cfg = config(&actor, 1);
    ac_scratch index;
    acct_domain *d = NULL;
    buffer extra[AC_TABLES] = {0};
    ac_span over[AC_TABLES];
    WARD_CHECK(!seed(extra, 65, over));
    for (size_t n = 63; n <= 64; ++n) {
        buffer input[AC_TABLES] = {0};
        ac_span files[AC_TABLES];
        WARD_CHECK(!seed(input, n, files));
        WARD_CHECK(!ac_index_files(files, 1, 0, &index).error);
        for (int k = 0; k < AC_TABLES; ++k)
            WARD_CHECK(index.used[k] == n);
        memset(&index, 0, sizeof(index));
        WARD_CHECK(!acct_open(&cfg, files, &d));
        WARD_CHECK(d->current->ids.count == n);
        /* At 63 the first change fits, but the second must roll back both.
         * At 64 even one additional row is over the bound. */
        ac_change users[] = {{.kind = AC_USER_CREATE, .name = S("first"), .id = 80},
                             {.kind = AC_USER_CREATE, .name = S("last"), .id = 81}};
        ac_change groups[] = {{.kind = AC_GROUP_CREATE, .name = S("first"), .id = 80},
                              {.kind = AC_GROUP_CREATE, .name = S("last"), .id = 81}};
        acct_id id;
        WARD_CHECK(!change(d, 1, ACCT_ACCOUNTS, users, 65 - n, ACCT_LIMIT, &id));
        WARD_CHECK(!change(d, 2, ACCT_GROUPS, groups, 65 - n, ACCT_LIMIT, &id));
        WARD_CHECK(!unchanged(d, files) && d->current->ids.count == n);
        acct_close(&d);
        if (n == 64) {
            for (int k = 0; k < AC_TABLES; ++k) {
                files[k] = over[k];
                ac_issue issue = ac_index_files(files, 1, 0, &index);
                WARD_CHECK(issue.error == AC_LIMIT && issue.table == (ac_kind)k &&
                           issue.line == 65 && !index.used[k] && !index.used[AC_PASSWD]);
                WARD_CHECK(acct_open(&cfg, files, &d) == ACCT_LIMIT && !d);
                files[k] = span(&input[k]);
            }
        }
    }
    /* An arbitrary UID-0 substitute is not another free account slot. */
    ac_span rootless[] = {S("other:x:0:0:::"), S("other:!:::::::"), S("group:x:0:"),
                          S("group:!::")};
    WARD_CHECK(ac_check_files(rootless, 1, 0, &index).error == AC_ROOT);
    rootless[AC_PASSWD] = S("root:x:0:0:::");
    rootless[AC_SHADOW] = S("root:!:::::::");
    WARD_CHECK(!ac_check_files(rootless, 1, 0, &index).error);
    return 0;
}

/* Three valid rows keep single-line and row limits out of this measurement. */
static int table_bytes(void)
{
    static char data[AC_TABLE_BYTES + 1];
    const ac_span headers[] = {S("root:x:0:0:"), S("u1:x:1:0:"), S("u2:x:2:0:")};
    acct_execution actor;
    acct_config cfg = config(&actor, 1);
    for (size_t n = AC_TABLE_BYTES - 1; n <= AC_TABLE_BYTES + 1; ++n) {
        size_t pos = 0;
        for (size_t i = 0; i < 3; ++i) {
            size_t width = (n - pos) / (3 - i);
            WARD_CHECK(width > headers[i].size + 3 && width - 1 < AC_LINE_BYTES);
            memcpy(data + pos, headers[i].data, headers[i].size);
            memset(data + pos + headers[i].size, 'a', width - headers[i].size - 3);
            memcpy(data + pos + width - 3, "::\n", 3);
            pos += width;
        }
        WARD_CHECK(pos == n);
        ac_span files[] = {
            {data, n}, S("root:!:::::::\nu1:!:::::::\nu2:!:::::::"), S("root:x:0:"), S("root:!::")};
        ac_scratch index;
        WARD_CHECK(!ac_check_files(files, 1, 0, &index).error);
        acct_domain *d = NULL;
        if (n > AC_TABLE_BYTES) {
            WARD_CHECK(acct_open(&cfg, files, &d) == ACCT_LIMIT && !d);
        } else {
            WARD_CHECK(!acct_open(&cfg, files, &d));
            ac_change op = {.kind = AC_USER_CREATE, .name = S("overflow"), .id = 100};
            acct_id id;
            WARD_CHECK(!change(d, 1, ACCT_ACCOUNTS, &op, 1, ACCT_LIMIT, &id));
            WARD_CHECK(!unchanged(d, files));
            acct_close(&d);
        }
    }
    return 0;
}

static int members(void)
{
    buffer input[AC_TABLES] = {0};
    ac_span files[AC_TABLES];
    WARD_CHECK(!seed(input, AC_ROWS, files));
    /* Keep the number of users fixed. Root already belongs to the group,
     * so expanding the list never attempts to add or remove root. */
    files[AC_GROUP] = S("root:x:0:\nteam:x:1:root");
    files[AC_GSHADOW] = S("root:!::\nteam:!:root:root");
    acct_execution actor;
    acct_config cfg = config(&actor, 0);
    for (size_t n = 63; n <= 65; ++n) {
        buffer list = {0}, group = {0}, admins = {0}, members_only = {0};
        WARD_CHECK(!append(&list, "root"));
        for (size_t i = 1; i < n; ++i)
            WARD_CHECK(!append(&list, ",u%zu", i));
        WARD_CHECK(!append(&group, "team:x:1:%s", list.data));
        WARD_CHECK(!append(&admins, "team:!:%s:", list.data));
        WARD_CHECK(!append(&members_only, "team:!::%s", list.data));
        ac_record row;
        ac_error want = n == 65 ? AC_LIMIT : AC_OK;
        ac_issue issue = ac_parse(AC_GROUP, span(&group), 1, &row);
        WARD_CHECK(issue.error == want && (n != 65 || issue.field == 4));
        issue = ac_parse(AC_GSHADOW, span(&admins), 1, &row);
        WARD_CHECK(issue.error == want && (n != 65 || issue.field == 3));
        issue = ac_parse(AC_GSHADOW, span(&members_only), 1, &row);
        WARD_CHECK(issue.error == want && (n != 65 || issue.field == 4));

        acct_domain *d = NULL;
        acct_id id;
        WARD_CHECK(!acct_open(&cfg, files, &d));
        ac_change ops[] = {{.kind = AC_GROUP_MEMBERS, .name = S("team"), .value = span(&list)},
                           {.kind = AC_GROUP_ADMINS, .name = S("team"), .value = span(&list)}};
        WARD_CHECK(!change(d, 1, ACCT_GROUPS, ops, 2, n == 65 ? ACCT_LIMIT : ACCT_OK, &id));
        if (n == 65) {
            WARD_CHECK(!unchanged(d, files));
        } else {
            ac_scratch index;
            WARD_CHECK(!ac_image_check(d->current, &d->checkpoint, &index));
            ac_span after[AC_TABLES];
            for (int k = 0; k < AC_TABLES; ++k)
                after[k] = ac_image_table(d->current, (ac_kind)k);
            WARD_CHECK(!ac_index_files(after, 1, 0, &index).error);
            uint64_t expected = n == 64 ? UINT64_MAX : UINT64_MAX >> 1;
            WARD_CHECK(index.rows[AC_GROUP][1].member_bits == expected);
            WARD_CHECK(index.rows[AC_GSHADOW][1].member_bits == expected);
            WARD_CHECK(index.rows[AC_GSHADOW][1].admin_bits == expected);
            memset(&index, 0, sizeof(index));
            if (n == 64) {
                /* Each malformed list still has exactly 64 lexical entries.
                 * Resolve against the fixed local rows before accepting it. */
                for (char last = '2'; last <= '4'; last += 2) {
                    group.data[group.used - 1] = last;
                    WARD_CHECK(!ac_parse(AC_GROUP, span(&group), 1, &row).error);
                    after[AC_GROUP] = span(&group);
                    issue = ac_index_files(after, 1, 0, &index);
                    WARD_CHECK(issue.table == AC_GROUP && issue.field == 4 &&
                               issue.error == (last == '2' ? AC_DUPLICATE : AC_REFERENCE));
                }
            }
        }
        acct_close(&d);
    }
    return 0;
}

static int exercise_batches(ac_change *ops)
{
    const ac_span files[] = {S("root:x:0:0:::"), S("root:!:::::::"), S("root:x:0:"), S("root:!::")};
    char names[ACCT_BATCH_MAX + 1][8];
    for (size_t i = 0; i <= ACCT_BATCH_MAX; ++i) {
        int n = snprintf(names[i], sizeof(names[i]), "a%zu", i);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(names[i]));
        ops[i] = (ac_change){.kind = AC_USER_CREATE, .name = {names[i], (size_t)n}, .id = i + 1};
    }
    for (size_t n = 15; n <= 17; ++n) {
        acct_execution actor;
        acct_config cfg = config(&actor, 1);
        acct_domain *d = NULL;
        acct_id id;
        WARD_CHECK(!acct_open(&cfg, files, &d));
        WARD_CHECK(!change(d, 1, ACCT_ACCOUNTS, ops, n, n == 17 ? ACCT_LIMIT : ACCT_OK, &id));
        acct_view *view = NULL;
        acct_summary summary;
        WARD_CHECK(!acct_snapshot(d, NULL, &view) && !acct_status(view, &summary));
        size_t added = n == 17 ? 0 : n;
        WARD_CHECK(summary.epoch == (added ? 2u : 1u) && summary.accounts == 1 + added);
        for (size_t i = 0; i <= ACCT_BATCH_MAX; ++i) {
            uint32_t uid, gid;
            acct_rc rc = acct_find(view, ops[i].name, &uid, &gid);
            WARD_CHECK(rc == (i < added ? ACCT_OK : ACCT_NOT_FOUND));
            WARD_CHECK(uid == (i < added ? i + 1 : 0) && !gid);
        }
        acct_view_drop(&view);
        if (!added)
            WARD_CHECK(!unchanged(d, files));
        acct_event event;
        actor.role = ACCT_DELIVER;
        actor.recipient = 1;
        if (added) {
            WARD_CHECK(!acct_notify_next(d, &event) && event.operation == id.number.number &&
                       event.changes == added && !acct_notify_ack(d, &event));
        }
        WARD_CHECK(acct_notify_next(d, &event) == ACCT_UNKNOWN && !event.operation);
        acct_close(&d);
    }
    return 0;
}

static int batches(void)
{
    ac_change *ops = calloc(ACCT_BATCH_MAX + 1, sizeof(*ops));
    WARD_CHECK(ops);
    int rc = exercise_batches(ops);
    free(ops);
    return rc;
}

static int acknowledge(acct_domain *d, acct_execution *actor, uint64_t recipient, acct_id id)
{
    actor->role = ACCT_DELIVER;
    actor->recipient = recipient;
    acct_event event;
    WARD_CHECK(!acct_notify_next(d, &event) && event.operation == id.number.number);
    WARD_CHECK(event.recipient == recipient && event.changes == 1);
    WARD_CHECK(!acct_notify_ack(d, &event) && !acct_notify_ack(d, &event));
    actor->role = ACCT_ADMIN;
    actor->recipient = 0;
    return 0;
}

static int full(acct_domain *d, uint64_t request)
{
    uint64_t epoch = d->tx.epoch;
    uint64_t issued = d->tx.issued;
    acct_id id = {.request = request};
    WARD_CHECK(acct_issue_op(d, request, ACCT_GROUPS, 200, &id) == ACCT_LIMIT);
    WARD_CHECK(!id.request && !id.number.number && d->tx.epoch == epoch);
    WARD_CHECK(d->tx.issued == issued && d->tx.last_request == request - 1);
    return 0;
}

static int slots(void)
{
    const ac_span files[] = {S("root:x:0:0:::"), S("root:!:::::::"), S("root:x:0:"), S("root:!::")};
    acct_execution actor;
    acct_config cfg = config(&actor, 3);
    acct_domain *d = NULL;
    WARD_CHECK(!acct_open(&cfg, files, &d));
    acct_id ids[AC_TX_SLOTS];
    ac_tx_result out;
    for (size_t i = 0; i < AC_TX_SLOTS; ++i) {
        char name[] = "g0";
        name[1] = (char)('1' + i);
        ac_change op = {.kind = AC_GROUP_CREATE, .name = S(name), .id = i + 1};
        WARD_CHECK(!change(d, i + 101, ACCT_GROUPS, &op, 1, ACCT_OK, &ids[i]));
        WARD_CHECK(d->tx.issued == i + 1 && d->tx.epoch == i + 2);
        WARD_CHECK(!acct_lookup(d, ids[0], &out) && out.pending == 3 && out.epoch == 2);
    }
    WARD_CHECK(!full(d, 109) && !acct_recover(d) && !full(d, 109));
    for (size_t i = 0; i < AC_TX_SLOTS; ++i) {
        WARD_CHECK(!acct_lookup(d, ids[i], &out) && out.outcome == AC_TX_NEW);
        WARD_CHECK(out.epoch == i + 2 && out.id.number == i + 1 && out.pending == 3);
    }

    /* At age 19 all ACKs on the first item still leave it retained. */
    actor.now = 29;
    WARD_CHECK(!acknowledge(d, &actor, 1, ids[0]));
    WARD_CHECK(!acct_lookup(d, ids[0], &out) && out.pending == 2);
    WARD_CHECK(!acknowledge(d, &actor, 2, ids[0]));
    WARD_CHECK(!acct_lookup(d, ids[0], &out) && !out.pending && !full(d, 109));

    /* At age 20 the first slot can be reused, the other seven remain
     * pinned by delivery although the original lookup lifetime is over. */
    actor.now = 30;
    WARD_CHECK(acct_lookup(d, ids[0], &out) == ACCT_UNKNOWN && !out.id.number);
    ac_change ninth = {.kind = AC_GROUP_CREATE, .name = S("ninth"), .id = 9};
    acct_id id;
    WARD_CHECK(!change(d, 109, ACCT_GROUPS, &ninth, 1, ACCT_OK, &id));
    WARD_CHECK(id.number.number == 9 && d->tx.epoch == 10);
    WARD_CHECK(acct_lookup(d, ids[0], &out) == ACCT_UNKNOWN && !out.id.number);
    WARD_CHECK(!acct_lookup(d, id, &out) && out.epoch == 10 && out.outcome == AC_TX_NEW);
    WARD_CHECK(acct_lookup(d, ids[1], &out) == ACCT_UNKNOWN && !out.id.number);
    WARD_CHECK(!full(d, 110) && !acknowledge(d, &actor, 1, ids[1]));
    WARD_CHECK(!full(d, 110) && !acknowledge(d, &actor, 2, ids[1]));
    WARD_CHECK(!acct_issue_op(d, 110, ACCT_GROUPS, 40, &id) && id.number.number == 10);
    actor.now = 40;
    WARD_CHECK(!acct_recover(d) && !acct_recover(d));
    WARD_CHECK(!acct_lookup(d, id, &out) && out.outcome == AC_TX_OLD && !out.pending);
    WARD_CHECK(!full(d, 111));
    actor.now = 60;
    WARD_CHECK(acct_lookup(d, id, &out) == ACCT_UNKNOWN);
    WARD_CHECK(!acct_issue_op(d, 111, ACCT_GROUPS, 100, &id) && id.number.number == 11);
    WARD_CHECK(!acct_cancel_op(d, id, &out) && out.outcome == AC_TX_OLD && out.epoch == 10);
    acct_close(&d);
    return 0;
}

static int history(void)
{
    /* Non-operational field shapes from inventory.c. No crypt provider. */
    ac_subject subject = {.name = "a", .size = 1, .uid = 1, .owner = {{1, 2, 3}, 4, 5}};
    for (size_t n = 31; n <= 33; ++n) {
        buffer row = {0};
        WARD_CHECK(!append(&row, "a:1:%zu:", n));
        for (size_t i = 0; i < n; ++i)
            WARD_CHECK(!append(&row, "%s", i + 1 == n ? "Z./ABcucq7654" : ".............,"));
        ac_history h;
        ac_history_stats stats;
        ac_id_result expected = n == 33 ? AC_ID_LIMIT : AC_ID_OK;
        WARD_CHECK(ac_history_read(span(&row), &subject, subject.owner, &h) == expected);
        WARD_CHECK(ac_history_review(span(&row), &subject, subject.owner, 1u << AC_SCHEME_DES,
                                     &stats) == expected);
        char output[AC_HISTORY_BYTES], sentinel[AC_HISTORY_BYTES];
        memset(sentinel, 'x', sizeof(sentinel));
        memcpy(output, sentinel, sizeof(output));
        size_t size = SIZE_MAX;
        if (n == 33) {
            WARD_CHECK(!h.count && !stats.entries && !h.entries[0].data);
            h.owner = subject.owner;
            h.count = n; /* Must reject before dereferencing any entries. */
            WARD_CHECK(ac_history_write(&subject, &h, output, sizeof(output), &size) == expected);
        } else {
            WARD_CHECK(h.count == n && stats.entries == n && !stats.unsupported);
            WARD_CHECK(!ac_history_write(&subject, &h, output, row.used + 1, &size));
            WARD_CHECK(size == row.used + 1 && !memcmp(output, row.data, row.used));
            WARD_CHECK(output[row.used] == '\n' && output[size] == 'x');
            memcpy(output, sentinel, sizeof(output));
            WARD_CHECK(ac_history_write(&subject, &h, output, row.used, &size) == AC_ID_LIMIT);
        }
        WARD_CHECK(!size && !memcmp(output, sentinel, sizeof(output)));
    }
    return 0;
}

int main(void)
{
    WARD_CHECK(!rows());
    WARD_CHECK(!table_bytes());
    WARD_CHECK(!members());
    WARD_CHECK(!batches());
    WARD_CHECK(!slots());
    WARD_CHECK(!history());
    return 0;
}
