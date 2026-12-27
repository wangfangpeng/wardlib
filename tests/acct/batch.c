#include "batch.h"
#include "ward_test.h"

#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
#define TEN "aaaaaaaaaa"
#define BODY TEN TEN TEN TEN "aaa"
#define FIELD "$5$row$" BODY
#define NEW_FIELD "$sm3$rounds=5000$0123456789abcdef$" BODY
#define VALUE S("H*2vuXp#5Lb")
#define VIEW "10:0:90:7:::"

typedef struct {
    acct_execution who;
    ac_service_policy service;
    ac_policy_grant grant;
    ac_channel_map map;
    ac_provider provider;
    ward_ctx_t *quality, *second;
    ac_provider other;
    size_t calls, resolves, stale, reject;
    ac_cred_rc scripted;
    int mixed;
    ac_service_policy alternate;
    size_t seen[2];
    uint64_t credential[2];
} fixture;

static acct_rc current(void *ctx, acct_execution *out)
{
    *out = ((fixture *)ctx)->who;
    return ACCT_OK;
}

/* A success script, no platform calculation or account access. */
static ac_cred_rc provide(void *ctx, const ac_policy_plan *policy, ac_span current_field,
                          const ac_history *h, ac_span old, ac_span value, ac_scheme scheme,
                          uint32_t rounds, ac_encoded *out)
{
    fixture *f = ctx;
    size_t i = f->calls++;
    if (i >= 2 || old.size || !current_field.size || !value.size || scheme != AC_SCHEME_SM3 ||
        rounds != 5000 || policy->grant.change != AC_BATCH)
        return AC_CRED_INTERNAL;
    f->seen[i] = h->count;
    f->credential[i] = policy->grant.target.target.credential;
    if (f->scripted)
        return f->scripted;
    if (f->reject == i + 1)
        return AC_CRED_REUSE;
    memcpy(out->data, NEW_FIELD, sizeof(NEW_FIELD) - 1);
    out->length = sizeof(NEW_FIELD) - 1;
    return AC_CRED_OK;
}

static ac_cred_rc alternative(void *ctx, const ac_policy_plan *policy, ac_span current_field,
                              const ac_history *h, ac_span old, ac_span value, ac_scheme scheme,
                              uint32_t rounds, ac_encoded *out)
{
    return provide(ctx, policy, current_field, h, old, value, scheme, rounds, out);
}

static acct_rc source(void *ctx, const acct_execution *who, const acct_id *id,
                      const ac_id_snapshot *target, ac_credential_source *s)
{
    fixture *f = ctx;
    if (who->grant != 9 || target->target.uid == 0 || id->scope != ACCT_ACCOUNTS)
        return ACCT_DENIED;
    f->grant = (ac_policy_grant){.actor = 9,
                                 .session = 2,
                                 .service = 3,
                                 .operation = id->number.number,
                                 .change = AC_BATCH,
                                 .issued = 1,
                                 .expires = 90,
                                 .boot = 7,
                                 .target = *target};
    f->map.owner = target->target.owner;
    ++f->resolves;
    *s = (ac_credential_source){.provider = &f->provider,
                                .quality = f->quality,
                                .view = {.grant = &f->grant,
                                         .channels = &f->map,
                                         .services = (target->target.uid == 8 && f->mixed == 1)
                                                         ? &f->alternate
                                                         : &f->service,
                                         .service_count = 1,
                                         .writable = 1,
                                         .today = f->mixed == 2 && f->resolves == 4 ? 13 : 12,
                                         .boot = 7,
                                         .failure_locked = f->resolves == f->stale}};
    if (f->mixed == 7)
        s->view.today = 0;
    if (target->target.uid == 8) {
        if (f->mixed == 3)
            s->quality = f->second;
        if (f->mixed == 4 && f->resolves == 2) {
            ward_report_t report;
            if (ward_reload(f->quality, NULL, NULL, &report) != WARD_OK)
                return ACCT_IO;
        }
        if (f->mixed == 5)
            s->provider = &f->other;
        if (f->mixed == 6 && f->resolves == 4) {
            ++f->grant.boot;
            ++s->view.boot;
        }
    }
    return ACCT_OK;
}

static int attempt(acct_domain *d, fixture *f, uint64_t serial, const ac_batch_item items[2],
                   acct_rc expected, size_t failed)
{
    f->calls = f->resolves = 0;
    acct_id id;
    WARD_CHECK(!acct_issue_op(d, serial, ACCT_ACCOUNTS, 80, &id));
    acct_view *v;
    WARD_CHECK(!acct_snapshot(d, &id, &v));
    ac_batch_result result;
    ac_batch_monitor m = {f, source};
    WARD_CHECK(acct_batch_update(d, v, &m, items, 2, &result) == expected);
    WARD_CHECK(result.failed == failed);
    ac_tx_result receipt;
    acct_audit_record audit;
    if (expected != ACCT_OK) {
        WARD_CHECK(!result.receipt.epoch);
        WARD_CHECK(acct_audit_lookup(d, id, &audit) == ACCT_NOT_FOUND && !audit.epoch);
        WARD_CHECK(!acct_cancel_op(d, id, &receipt) && receipt.outcome == AC_TX_OLD);
    } else {
        WARD_CHECK(!acct_audit_lookup(d, id, &audit) && audit.kind == ACCT_AUDIT_ADMIN_NO_OLD &&
                   audit.old_skipped == 2 && audit.changes == 2 && audit.epoch == 2 &&
                   audit.operation == id.number.number);
        ++f->who.session;
        WARD_CHECK(acct_audit_lookup(d, id, &audit) == ACCT_UNKNOWN && !audit.epoch);
        --f->who.session;
        WARD_CHECK(result.receipt.outcome == AC_TX_NEW && result.receipt.epoch == 2);
        WARD_CHECK(!acct_lookup(d, id, &receipt) && receipt.epoch == 2);
        WARD_CHECK(acct_batch_update(d, v, &m, items, 2, &result) == ACCT_CONFLICT);
    }
    acct_view_drop(&v);
    return 0;
}

static int inspect(acct_domain *d, uint64_t epoch, int64_t day)
{
    acct_view *v;
    acct_summary summary;
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    WARD_CHECK(!acct_status(v, &summary) && summary.epoch == epoch);
    int64_t days[6];
    WARD_CHECK(!acct_age_summary(v, S("alice"), days) && days[0] == day && days[1] == 0);
    WARD_CHECK(!acct_age_summary(v, S("bob"), days) && days[0] == day && days[2] == 90);
    acct_view_drop(&v);
    return 0;
}

static int edge_cases(fixture *f, acct_config *cfg, const ac_span files[AC_TABLES])
{
    acct_domain *d;
    WARD_CHECK(!acct_open(cfg, files, &d));
    acct_view *v;
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    ac_batch_monitor m = {f, source}, absent = {0};
    ac_batch_result r;
    ac_batch_item items[] = {{S("alice"), VALUE}, {S("bob"), VALUE}};
    WARD_CHECK(acct_batch_update(d, v, &m, items, 2, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_batch_update(NULL, v, &m, items, 2, &r) == ACCT_INVALID);
    WARD_CHECK(acct_batch_update(d, NULL, &m, items, 2, &r) == ACCT_INVALID);
    WARD_CHECK(acct_batch_update(d, v, NULL, items, 2, &r) == ACCT_INVALID);
    WARD_CHECK(acct_batch_update(d, v, &absent, items, 2, &r) == ACCT_INVALID);
    WARD_CHECK(acct_batch_update(d, v, &m, NULL, 2, &r) == ACCT_INVALID);
    WARD_CHECK(acct_batch_update(d, v, &m, items, 0, &r) == ACCT_INVALID);
    WARD_CHECK(acct_batch_update(d, v, &m, items, ACCT_BATCH_MAX + 1, &r) == ACCT_LIMIT);
    WARD_CHECK(acct_batch_update(d, v, &m, items, 2, &r) == ACCT_INVALID);
    acct_view_drop(&v);
    items[1].value = (ac_span){0};
    WARD_CHECK(!attempt(d, f, 1, items, ACCT_INVALID, 2));
    items[1].value = S("");
    WARD_CHECK(!attempt(d, f, 2, items, ACCT_INVALID, 2));
    items[1].value = S("xx\0xx");
    WARD_CHECK(!attempt(d, f, 3, items, ACCT_FORMAT, 2));
    char excessive[WARD_INPUT_MAX + 1] = {0};
    items[1].value = (ac_span){excessive, sizeof(excessive)};
    WARD_CHECK(!attempt(d, f, 4, items, ACCT_LIMIT, 2) && !f->calls);
    items[1].value = VALUE;
    items[1].name = S("bad:");
    WARD_CHECK(!attempt(d, f, 5, items, ACCT_INVALID, 2));
    char big[AC_ID_NAME_MAX + 1] = {0};
    items[1].name = (ac_span){big, sizeof(big)};
    WARD_CHECK(!attempt(d, f, 6, items, ACCT_INVALID, 2));
    acct_id id;
    WARD_CHECK(!acct_issue_op(d, 7, ACCT_ACCOUNTS, 80, &id));
    WARD_CHECK(!acct_snapshot(d, &id, &v));
    items[1].name = S("alice");
    WARD_CHECK(acct_batch_update(d, v, &m, items, 2, &r) == ACCT_CONFLICT && r.failed == 2);
    items[1].name = S("bob");
    WARD_CHECK(acct_batch_update(d, v, &m, items, 2, &r) == ACCT_CONFLICT && !r.failed &&
               !f->calls);
    acct_view_drop(&v);
    acct_close(&d);
    WARD_CHECK(!acct_open(cfg, files, &d));
    f->scripted = AC_CRED_RECORD;
    WARD_CHECK(!attempt(d, f, 1, items, ACCT_FORMAT, 1));
    f->scripted = AC_CRED_INTERNAL;
    WARD_CHECK(!attempt(d, f, 2, items, ACCT_IO, 1));
    f->scripted = AC_CRED_UNSUPPORTED;
    WARD_CHECK(!attempt(d, f, 3, items, ACCT_UNSUPPORTED, 1));
    f->scripted = AC_CRED_OK;
    f->mixed = 1;
    f->alternate = f->service;
    f->alternate.rules[AC_HISTORY_COUNT].value = 0;
    WARD_CHECK(!attempt(d, f, 4, items, ACCT_CONFLICT, 2));
    f->alternate = f->service;
    ++f->alternate.rules[AC_LOCK_INTERVAL].source;
    WARD_CHECK(!attempt(d, f, 5, items, ACCT_CONFLICT, 2));
    f->mixed = 2;
    WARD_CHECK(!attempt(d, f, 6, items, ACCT_CONFLICT, 2));
    f->mixed = 0;
    WARD_CHECK(!inspect(d, 1, 10));
    acct_close(&d);

    WARD_CHECK(!acct_open(cfg, files, &d));
    f->mixed = 3;
    WARD_CHECK(!attempt(d, f, 1, items, ACCT_CONFLICT, 2) && f->resolves == 2);
    f->mixed = 4;
    WARD_CHECK(!attempt(d, f, 2, items, ACCT_CONFLICT, 2) && f->resolves == 2);
    f->mixed = 5;
    f->other = f->provider;
    f->other.replace = alternative;
    WARD_CHECK(!attempt(d, f, 3, items, ACCT_CONFLICT, 2) && f->resolves == 2);
    fixture other_ctx = {0};
    f->other = f->provider;
    f->other.ctx = &other_ctx;
    WARD_CHECK(!attempt(d, f, 4, items, ACCT_CONFLICT, 2) && f->resolves == 2 &&
               other_ctx.calls == 1);
    f->other = f->provider;
    ++f->other.generation;
    WARD_CHECK(!attempt(d, f, 5, items, ACCT_CONFLICT, 2) && f->resolves == 2);
    f->mixed = 6;
    WARD_CHECK(!attempt(d, f, 6, items, ACCT_CONFLICT, 2) && f->resolves == 4);
    f->mixed = 7;
    WARD_CHECK(!attempt(d, f, 7, items, ACCT_RECOVERY, 1) && !f->calls);
    f->mixed = 0;
    WARD_CHECK(!inspect(d, 1, 10));
    acct_close(&d);

    /* A larger old value exercises removal and tail erasure. */
    ac_span other[AC_TABLES];
    memcpy(other, files, sizeof(other));
    other[1] = S("root:!:::::::\nalice:$6$abcd$" BODY BODY ":" VIEW "\nbob:" FIELD ":" VIEW "\n");
    WARD_CHECK(!acct_open(cfg, other, &d));
    WARD_CHECK(!attempt(d, f, 1, items, ACCT_OK, 0));
    WARD_CHECK(!inspect(d, 2, 12));
    acct_close(&d);

    /* Two unrelated marker rows leave no room for a longer first field. */
    static char full[AC_TABLE_BYTES];
    ac_span prefix = S("alice:" FIELD ":" VIEW "\nbob:" FIELD ":" VIEW "\nroot:");
    ac_span join = S(":::::::\nother:");
    ac_span end = S(":::::::\n");
    memset(full, '!', sizeof(full));
    memcpy(full, prefix.data, prefix.size);
    memcpy(full + sizeof(full) / 2 + 64, join.data, join.size);
    memcpy(full + sizeof(full) - end.size, end.data, end.size);
    other[0] = S("root:x:0:0:::\nalice:x:7:0:::\nbob:x:8:0:::\nother:x:9:0:::");
    other[1] = (ac_span){full, sizeof(full)};
    WARD_CHECK(!acct_open(cfg, other, &d));
    WARD_CHECK(!attempt(d, f, 1, items, ACCT_LIMIT, 1));
    WARD_CHECK(!inspect(d, 1, 10));
    acct_close(&d);
    return 0;
}

int main(void)
{
    ac_span files[] = {S("root:x:0:0:::\nalice:x:7:0:::\nbob:x:8:0:::"),
                       S("bob:" FIELD ":" VIEW "\nroot:!:::::::\nalice:" FIELD ":" VIEW),
                       S("root:x:0:"),
                       {0}};
    ac_domain key = {9, 8, 7};
    fixture f = {
        .who =
            {.grant = 9, .session = 2, .service = 3, .now = 10, .expires = 100, .role = ACCT_ADMIN},
        .service = {.domain = key, .config = 1, .service = 3},
        .map = {.config = 1,
                .maxlen = 4096,
                .measure = AC_CODEPOINTS,
                .required = 1,
                .slots = {{512, AC_UTF8}}}};
    f.provider = (ac_provider){&f, 1, AC_SCHEME_SM3, 5000, provide};
    for (size_t i = 0; i < AC_RULES; ++i)
        f.service.rules[i] = (ac_rule_value){1, i + 1};
    f.service.rules[AC_HISTORY_COUNT].value = 5;
    ward_policy_t p;
    ward_report_t report;
    WARD_CHECK(!ward_policy_init_default(&p, WARD_ABI, sizeof(p)));
    p.dictcheck = 0;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &f.quality));
    WARD_CHECK(!ward_ctx_finalize_load(f.quality, NULL, NULL, &report));
    WARD_CHECK(!ward_ctx_create(&p, 50000, &f.second));
    WARD_CHECK(!ward_ctx_finalize_load(f.second, NULL, NULL, &report));
    acct_config cfg = {.key = key, .context = &f, .current = current, .retention = 100};
    acct_domain *d;
    WARD_CHECK(!edge_cases(&f, &cfg, files));
    WARD_CHECK(!acct_open(&cfg, files, &d));
    ac_batch_item items[] = {{S("alice"), VALUE}, {S("alice"), VALUE}};
    WARD_CHECK(!attempt(d, &f, 1, items, ACCT_CONFLICT, 2) && !f.calls);
    items[1].name = S("bob");
    items[1].value = S("x");
    WARD_CHECK(!attempt(d, &f, 2, items, ACCT_DENIED, 2) && f.calls == 1);
    char too_long[513];
    memset(too_long, 'a', sizeof(too_long));
    items[1].value = (ac_span){too_long, sizeof(too_long)};
    WARD_CHECK(!attempt(d, &f, 3, items, ACCT_DENIED, 2) && f.calls == 1);
    items[1].value = VALUE;
    f.reject = 2;
    WARD_CHECK(!attempt(d, &f, 4, items, ACCT_DENIED, 2) && f.calls == 2);
    f.reject = 0;
    f.stale = 4;
    WARD_CHECK(!attempt(d, &f, 5, items, ACCT_CONFLICT, 2) && f.resolves == 4);
    WARD_CHECK(!inspect(d, 1, 10));
    f.stale = 0;
    WARD_CHECK(!attempt(d, &f, 6, items, ACCT_OK, 0) && f.calls == 2);
    WARD_CHECK(!f.seen[0] && !f.seen[1] && f.credential[0] == 1 && f.credential[1] == 1);
    WARD_CHECK(!inspect(d, 2, 12));
    f.reject = 2;
    WARD_CHECK(!attempt(d, &f, 7, items, ACCT_DENIED, 2));
    WARD_CHECK(f.seen[0] == 1 && f.seen[1] == 1 && f.credential[0] == 2 && f.credential[1] == 2);
    WARD_CHECK(!inspect(d, 2, 12));
    acct_close(&d);
    WARD_CHECK(!ward_ctx_destroy(&f.quality));
    WARD_CHECK(!ward_ctx_destroy(&f.second));
    return 0;
}
