#include "credential.h"
#include "ward_test.h"

#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
#define TEN "aaaaaaaaaa"
#define BODY TEN TEN TEN TEN "aaa"
#define CURRENT "$5$row$" BODY
#define RESULT "$sm3$rounds=5000$0123456789abcdef$" BODY
#define OLD "............."
#define TABLE "alice:" CURRENT ":10:0:90:7:::"
#define HIST "alice:7:2:" OLD "," OLD
#define SAMPLE S("6#jFca!H2v")

typedef struct {
    size_t calls, seen;
    int bad;
    ac_cred_rc result;
} monitor;

/* Synthetic status injection. Does not compute, store or compare secrets. */
static ac_cred_rc replace(void *ctx, const ac_policy_plan *plan, ac_span current,
                          const ac_history *history, ac_span old, ac_span value, ac_scheme scheme,
                          uint32_t rounds, ac_encoded *out)
{
    monitor *m = ctx;
    m->calls++;
    m->seen = history->count;
    if (!plan || !value.size || (!current.size && plan->grant.change != AC_INITIAL) ||
        scheme != AC_SCHEME_SM3 || rounds != 5000 || (old.size && plan->grant.change != AC_SELF))
        return AC_CRED_INTERNAL;
    memcpy(out->data, RESULT, sizeof(RESULT) - 1);
    out->length = sizeof(RESULT) - 1;
    if (m->bad == 1)
        out->length = AC_ENCODED_MAX + 1;
    if (m->bad == 2)
        out->data[12] = '7';
    if (m->bad == 3)
        out->length = 0;
    if (m->bad == 4)
        out->data[0] = '?';
    if (m->bad == 5) {
        memcpy(out->data, CURRENT, sizeof(CURRENT) - 1);
        out->length = sizeof(CURRENT) - 1;
    }
    if (m->bad == 6) {
        memmove(out->data + 18, out->data + 19, out->length - 19);
        --out->length;
    }
    return m->result;
}

static ac_id_map ids;
static ac_scratch scratch;

int main(void)
{
    ac_domain key = {1, 2, 3};
    ac_span files[] = {
        S("root:x:0:0:::\nalice:x:7:0:::"), S("root:!:::::::\n" TABLE), S("root:x:0:"), {0}};
    WARD_CHECK(!ac_id_seed(&ids, key, files, 0, 0, &scratch));
    ac_policy_grant grant = {.actor = 7,
                             .session = 4,
                             .service = 1,
                             .operation = 9,
                             .boot = 1,
                             .issued = 8,
                             .expires = 20,
                             .change = AC_RESET};
    WARD_CHECK(!ac_id_read(&ids, S("alice"), &grant.target));
    ac_service_policy service = {.domain = key, .config = 1, .service = 1};
    for (size_t i = 0; i < AC_RULES; ++i)
        service.rules[i] = (ac_rule_value){1, i + 1};
    service.rules[AC_HISTORY_COUNT].value = 2;
    ac_channel_map channels = {.owner = grant.target.target.owner,
                               .config = 1,
                               .maxlen = 4096,
                               .measure = AC_CODEPOINTS,
                               .required = 1,
                               .slots = {{512, AC_UTF8}}};
    ac_policy_view view = {.ids = &ids,
                           .name = S("alice"),
                           .shadow = S(TABLE),
                           .services = &service,
                           .service_count = 1,
                           .channels = &channels,
                           .grant = &grant,
                           .actor = 7,
                           .session = 4,
                           .service = 1,
                           .operation = 9,
                           .change = AC_RESET,
                           .boot = 1,
                           .now = 10,
                           .today = 13,
                           .writable = 1};
    ward_policy_t p;
    WARD_CHECK(!ward_policy_init_default(&p, WARD_ABI, sizeof(p)));
    p.dictcheck = 0;
    ward_ctx_t *ctx = NULL;
    ward_report_t report;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx));
    WARD_CHECK(!ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    monitor m = {0};
    ac_provider backend = {&m, 1, AC_SCHEME_SM3, 5000, replace};
    ac_credential_source s = {.quality = ctx,
                              .provider = &backend,
                              .view = view,
                              .history = S(HIST),
                              .history_owner = channels.owner};
    ac_span none = {0};
    ac_credential *plan;
    ac_replacement out;
    WARD_CHECK(!ac_cred_prepare(&s, none, SAMPLE, &plan) && plan && m.calls == 1 && m.seen == 2);
    WARD_CHECK(!ac_cred_take(&plan, &s, &out) && !plan && out.old_skipped);
    WARD_CHECK(out.next.length == sizeof(RESULT) - 1);
    ac_span expected = S("alice:7:2:" OLD "," CURRENT "\n");
    WARD_CHECK(out.length == expected.size && !memcmp(out.row, expected.data, expected.size));
    WARD_CHECK(ac_cred_take(&plan, &s, &out) == AC_CRED_ARGUMENT && !out.length);
    WARD_CHECK(ac_cred_prepare(&s, none, S("x"), &plan) == AC_CRED_QUALITY && !plan);
    WARD_CHECK(ac_cred_prepare(&s, none, S("a\0b"), &plan) == AC_CRED_DENIED && !plan);
    backend.scheme = AC_SCHEME_MD5;
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_UNSUPPORTED && !plan);
    backend.scheme = AC_SCHEME_SM3;
    s.history_owner.account++;
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_RECORD && !plan);
    s.history_owner = channels.owner;
    s.gecos = (ac_span){NULL, 1};
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_ARGUMENT && !plan);
    s.gecos = (ac_span){"X", WARD_INPUT_MAX + 1};
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_ARGUMENT && !plan);
    s.gecos = S("Example");
    WARD_CHECK(m.calls == 1);
    m.result = AC_CRED_REUSE;
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_REUSE && !plan);
    m.result = AC_CRED_MISMATCH;
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_INTERNAL && !plan);
    s.view.change = grant.change = AC_SELF;
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_DENIED && !plan);
    WARD_CHECK(ac_cred_prepare(&s, S("U4!wY3on"), SAMPLE, &plan) == AC_CRED_MISMATCH && !plan);
    m.result = AC_CRED_OK;
    WARD_CHECK(!ac_cred_prepare(&s, S("U4!wY3on"), SAMPLE, &plan));
    WARD_CHECK(!ac_cred_take(&plan, &s, &out) && !out.old_skipped);
    s.view.change = grant.change = AC_INITIAL;
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_DENIED && !plan);
    s.view.shadow = S("alice::10:0:90:7:::");
    WARD_CHECK(!ac_cred_prepare(&s, none, SAMPLE, &plan));
    WARD_CHECK(!ac_cred_take(&plan, &s, &out) && out.old_skipped && out.length == sizeof(HIST));
    s.view.shadow = S(TABLE);
    s.view.change = grant.change = AC_RESET;
    for (m.bad = 1; m.bad <= 6; ++m.bad)
        WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_INTERNAL && !plan);
    m.bad = 0;
    ac_credential_source invalid = s;
    invalid.quality = NULL;
    WARD_CHECK(ac_cred_prepare(&invalid, none, SAMPLE, &plan) == AC_CRED_ARGUMENT);
    WARD_CHECK(ac_cred_prepare(NULL, none, SAMPLE, &plan) == AC_CRED_ARGUMENT);
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, NULL) == AC_CRED_ARGUMENT);
    WARD_CHECK(ac_cred_prepare(&s, S(""), SAMPLE, &plan) == AC_CRED_ARGUMENT);
    WARD_CHECK(ac_cred_take(NULL, &s, &out) == AC_CRED_ARGUMENT);
    ac_cred_drop(NULL);
    ac_cred_drop(&plan);
    ac_replacement_clear(NULL);
    invalid = s;
    invalid.view.shadow = S("alice:bad:10:0:90:7:::");
    WARD_CHECK(ac_cred_prepare(&invalid, none, SAMPLE, &plan) == AC_CRED_RECORD);
    invalid.view.shadow = S("alice:$y$unsupported:10:0:90:7:::");
    WARD_CHECK(ac_cred_prepare(&invalid, none, SAMPLE, &plan) == AC_CRED_UNSUPPORTED);
    invalid.view.shadow = S("alice::10:0:90:7:::");
    WARD_CHECK(ac_cred_prepare(&invalid, SAMPLE, SAMPLE, &plan) == AC_CRED_DENIED);
    invalid = s;
    invalid.history.size = AC_HISTORY_BYTES + 1;
    WARD_CHECK(ac_cred_prepare(&invalid, none, SAMPLE, &plan) == AC_CRED_UNSUPPORTED);
    service.rules[AC_HISTORY_COUNT].value = AC_HISTORY_MAX + 1;
    WARD_CHECK(ac_cred_prepare(&s, none, SAMPLE, &plan) == AC_CRED_UNSUPPORTED);
    service.rules[AC_HISTORY_COUNT].value = 2;
    for (int i = 0; i < 6; ++i) {
        ac_provider b = backend;
        if (i == 0)
            b.replace = NULL;
        if (i == 1)
            b.generation = 0;
        if (i == 2)
            b.rounds = 999;
        if (i == 3)
            b.rounds = 1000000000;
        if (i == 4)
            b.scheme = AC_SCHEME_SHA256;
        if (i == 5)
            b.scheme = AC_SCHEME_SHA512;
        invalid = s;
        invalid.provider = &b;
        WARD_CHECK(ac_cred_prepare(&invalid, none, SAMPLE, &plan) ==
                   (i < 4 ? AC_CRED_UNSUPPORTED : AC_CRED_INTERNAL));
    }
    WARD_CHECK(!ac_cred_prepare(&s, none, SAMPLE, &plan));
    WARD_CHECK(ac_cred_take(&plan, NULL, &out) == AC_CRED_ARGUMENT && !plan);
    WARD_CHECK(!ac_cred_prepare(&s, none, SAMPLE, &plan));
    WARD_CHECK(ac_cred_take(&plan, &s, NULL) == AC_CRED_ARGUMENT && !plan);
    for (int i = 0; i < 17; ++i) {
        WARD_CHECK(!ac_cred_prepare(&s, none, SAMPLE, &plan));
        ac_credential_source changed = s;
        ac_provider other = backend;
        changed.provider = &other;
        if (i == 9)
            other.ctx = NULL;
        if (i == 10)
            other.rounds++;
        if (i == 11)
            other.scheme = AC_SCHEME_SHA512;
        if (i == 12)
            changed.gecos = S("EXAMPLE");
        if (i == 13)
            changed.quality = NULL;
        if (i == 14)
            changed.view.shadow = S("alice::10:0:90:7:::");
        if (i == 15)
            changed.view.shadow = S("alice:bad:10:0:90:7:::");
        if (i == 16)
            changed.history = S("alice:7:2:aaaaaaaaaaaaa," OLD);
        if (i == 0)
            changed.view.now = grant.expires;
        if (i == 1)
            changed.history = S("alice:7:0:");
        if (i == 2)
            changed.history_owner.serial++;
        if (i == 3)
            changed.view.shadow = S("alice:$5$zzz$" BODY ":10:0:90:7:::");
        if (i == 4)
            changed.view.failure_locked = 1;
        if (i == 5)
            other.generation++;
        if (i == 6)
            changed.provider = NULL;
        if (i == 8)
            changed.gecos = S("foo");
        if (i == 7)
            WARD_CHECK(!ward_reload(ctx, NULL, NULL, &report));
        WARD_CHECK(ac_cred_take(&plan, &changed, &out) == AC_CRED_CONFLICT && !plan);
        WARD_CHECK(!out.length && !out.next.length);
    }
    service.rules[AC_HISTORY_COUNT].value = 0;
    WARD_CHECK(!ac_cred_prepare(&s, none, SAMPLE, &plan));
    WARD_CHECK(!ac_cred_take(&plan, &s, &out) && out.length == sizeof("alice:7:0:\n") - 1);
    ac_replacement_clear(&out);
    WARD_CHECK(!out.row[0] && !out.next.data[0]);
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    return 0;
}
