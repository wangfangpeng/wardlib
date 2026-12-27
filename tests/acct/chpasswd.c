#include "chpasswd.h"
#include "ward_test.h"

#include <stdlib.h>
#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define A(...) (ac_span[]){__VA_ARGS__}, sizeof((ac_span[]){__VA_ARGS__}) / sizeof(ac_span)
#define APP S("chpasswd")
#define METHOD S("--crypt-method")
#define ROUNDS S("--sha-rounds")
#define TEN "aaaaaaaaaa"
#define BODY TEN TEN TEN TEN "aaa"
#define ROW "$5$row$" BODY ":10:0:90:7:::"
#define SAMPLE "H*2v:uXp#5Lr"
#define ONE "a:" SAMPLE
#define THREE ONE "\nb:" SAMPLE "\nc:" SAMPLE
#define CHECK(req, expected, line, data, ...)                                                      \
    WARD_CHECK(!run(&f, (req), (expected), (line), (data), A(__VA_ARGS__)))

typedef struct {
    ac_chpasswd_input *input;
    ac_chpasswd_profile profile;
    ac_chpasswd_result out;
    acct_execution who;
    ac_service_policy service;
    ac_policy_grant grant;
    ac_channel_map map;
    ac_provider provider, changed;
    ward_ctx_t *quality;
    acct_id delivered;
    unsigned deliveries, calls, resolves;
    unsigned reject, drift, missing, fault, probes, monitor_error;
    int transfer;
    acct_rc delivery;
} fixture;

static int erased(const ac_chpasswd_input *input)
{
    const unsigned char *data = (const unsigned char *)input;
    for (size_t i = 0; i < sizeof(*input); ++i)
        if (data[i])
            return 0;
    return 1;
}

static acct_rc current(void *context, acct_execution *out)
{
    fixture *f = context;
    if (++f->probes == f->fault)
        return ACCT_IO;
    *out = f->who;
    return ACCT_OK;
}

static acct_rc deliver(void *context, acct_id id)
{
    fixture *f = context;
    if (!erased(f->input) || !id.number.number || !id.request || id.scope != ACCT_ACCOUNTS)
        return ACCT_INVALID;
    f->delivered = id;
    ++f->deliveries;
    /* Changing the consumed source cannot affect this request. */
    f->input->bytes[0] = 'z';
    if (f->transfer)
        ++f->who.session;
    return f->delivery;
}

/* Scripted output shapes only. No cryptographic operation or user data. */
static ac_cred_rc provide(void *context, const ac_policy_plan *policy, ac_span prior,
                          const ac_history *history, ac_span old, ac_span value, ac_scheme scheme,
                          uint32_t rounds, ac_encoded *out)
{
    fixture *f = context;
    if (!prior.size || old.size || !history || policy->grant.change != AC_BATCH ||
        policy->grant.operation != f->delivered.number.number || scheme != f->provider.scheme ||
        rounds != f->provider.rounds || value.size != sizeof(SAMPLE) - 1 ||
        memcmp(value.data, SAMPLE, value.size))
        return AC_CRED_INTERNAL;
    if (++f->calls == f->reject)
        return AC_CRED_REUSE;
    ac_span shape = S("$sm3$rounds=5000$0123456789abcdef$" BODY);
    if (scheme == AC_SCHEME_SHA256)
        shape = S("$5$rounds=1000$0123456789abcdef$" BODY);
    if (scheme == AC_SCHEME_SHA512)
        shape = S("$6$rounds=999999999$0123456789abcdef$" BODY BODY);
    memcpy(out->data, shape.data, shape.size);
    out->length = shape.size;
    return AC_CRED_OK;
}

static acct_rc source(void *context, const acct_execution *who, const acct_id *id,
                      const ac_id_snapshot *target, ac_credential_source *out)
{
    fixture *f = context;
    if (who->grant != 9 || !target->target.uid || id->request != f->delivered.request ||
        id->number.number != f->delivered.number.number || id->scope != ACCT_ACCOUNTS)
        return ACCT_DENIED;
    ++f->resolves;
    if (f->resolves == f->monitor_error)
        return ACCT_IO;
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
    *out = (ac_credential_source){.provider = f->resolves == f->drift ? &f->changed : &f->provider,
                                  .quality = f->quality,
                                  .view = {.grant = &f->grant,
                                           .channels = &f->map,
                                           .services = &f->service,
                                           .service_count = 1,
                                           .writable = 1,
                                           .today = 12,
                                           .boot = 7}};
    if (f->resolves == f->missing)
        out->provider = NULL;
    return ACCT_OK;
}

static int start(fixture *f)
{
    const ac_span files[] = {S("root:x:0:0:::\na:x:7:0:::\nb:x:8:0:::\nc:x:9:0:::"),
                             S("b:" ROW "\nroot:!:::::::\na:" ROW "\nc:" ROW),
                             S("root:x:0:"),
                             {0}};
    ac_domain key = {9, 8, 7};
    *f = (fixture){
        .who =
            {.grant = 9, .session = 2, .service = 3, .now = 10, .expires = 100, .role = ACCT_ADMIN},
        .service = {.domain = key, .config = 1, .service = 3},
        .map = {.config = 1,
                .maxlen = 4096,
                .measure = AC_CODEPOINTS,
                .required = 1,
                .slots = {{512, AC_UTF8}}},
        .provider = {f, 1, AC_SCHEME_SM3, 5000, provide},
        .profile = {.scheme = AC_SCHEME_SM3,
                    .rounds = 5000,
                    .monitor = {f, source},
                    .context = f,
                    .deliver = deliver}};
    f->input = calloc(1, sizeof(*f->input));
    WARD_CHECK(f->input);
    for (size_t i = 0; i < AC_RULES; ++i)
        f->service.rules[i] = (ac_rule_value){1, i + 1};
    f->service.rules[AC_HISTORY_COUNT].value = 5;
    ward_policy_t p;
    ward_report_t report;
    WARD_CHECK(!ward_policy_init_default(&p, WARD_ABI, sizeof(p)));
    p.dictcheck = 0;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &f->quality));
    WARD_CHECK(!ward_ctx_finalize_load(f->quality, NULL, NULL, &report));
    acct_config cfg = {.key = key, .context = f, .current = current, .retention = 100};
    WARD_CHECK(!acct_open(&cfg, files, &f->profile.domain));
    return 0;
}

static int finish(fixture *f)
{
    acct_close(&f->profile.domain);
    WARD_CHECK(!ward_ctx_destroy(&f->quality));
    free(f->input);
    return 0;
}

static int run(fixture *f, uint64_t request, acct_rc expected, size_t failed, ac_span input,
               const ac_span *args, size_t argc)
{
    memset(f->input, 0x5a, sizeof(*f->input));
    f->input->used = input.size;
    if (input.size && input.size <= sizeof(f->input->bytes))
        memcpy(f->input->bytes, input.data, input.size);
    f->calls = f->resolves = 0;
    acct_rc rc = ac_chpasswd_run(&f->profile, args, argc, f->input, request, 80, &f->out);
    WARD_CHECK(erased(f->input));
    WARD_CHECK(rc == expected && f->out.batch.failed == failed);
    if (rc != ACCT_UNKNOWN)
        WARD_CHECK(f->out.cause == expected);
    if (f->out.id.request) {
        WARD_CHECK(f->out.id.request == request && f->delivered.request == request);
        if (rc != ACCT_UNKNOWN) {
            ac_tx_result receipt;
            WARD_CHECK(!acct_lookup(f->profile.domain, f->out.id, &receipt));
            WARD_CHECK(f->out.batch.receipt.outcome == (rc ? AC_TX_OLD : AC_TX_NEW));
            WARD_CHECK(receipt.outcome == f->out.batch.receipt.outcome);
        }
    }
    return 0;
}

static int inspect(fixture *f, uint64_t epoch, int64_t day)
{
    acct_view *v;
    acct_summary s;
    WARD_CHECK(!acct_snapshot(f->profile.domain, NULL, &v));
    WARD_CHECK(!acct_status(v, &s) && s.epoch == epoch);
    const ac_span names[] = {S("a"), S("b"), S("c")};
    for (size_t i = 0; i < 3; ++i) {
        int64_t days[6];
        WARD_CHECK(!acct_age_summary(v, names[i], days));
        WARD_CHECK(days[0] == day && days[1] == 0 && days[2] == 90);
    }
    acct_view_drop(&v);
    return 0;
}

static int structure(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    CHECK(1, ACCT_FORMAT, 0, S(""), APP);
    CHECK(1, ACCT_FORMAT, 1, S("\n"), APP);
    CHECK(1, ACCT_FORMAT, 2, S(ONE "\n\nc:abc"), APP);
    CHECK(1, ACCT_FORMAT, 2, S(ONE "\nb\nc:xyz"), APP);
    CHECK(1, ACCT_FORMAT, 1, S(":abc"), APP);
    CHECK(1, ACCT_FORMAT, 1, S("a:"), APP);
    CHECK(1, ACCT_FORMAT, 2, S(ONE "\nb:abc\0x"), APP);
    CHECK(1, ACCT_FORMAT, 1, S(ONE "\r\n"), APP);
    CHECK(1, ACCT_FORMAT, 1, S("-a:abc"), APP);
    CHECK(1, ACCT_FORMAT, 1, S("/a:abc"), APP);
    CHECK(1, ACCT_FORMAT, 1, S(".:abc"), APP);
    CHECK(1, ACCT_FORMAT, 1, S("..:abc"), APP);
    CHECK(1, ACCT_CONFLICT, 4, S(THREE "\na:abc"), APP);
    CHECK(1, ACCT_CONFLICT, 2, S(ONE "\na:abc"), APP);
    CHECK(1, ACCT_LIMIT, 17,
          S("a:x\nb:x\nc:x\nd:x\ne:x\nf:x\ng:x\nh:x\ni:x\nj:x\nk:x\nl:x\nm:x\nn:x\no:x\np:x\nq:x"),
          APP);
    ac_span excessive = {NULL, AC_CHPASSWD_BYTES + 1};
    CHECK(1, ACCT_LIMIT, 0, excessive, APP);
    char payload[2 + WARD_INPUT_MAX + 1];
    memset(payload, 'x', sizeof(payload));
    payload[1] = ':';
    CHECK(1, ACCT_LIMIT, 1, ((ac_span){payload, sizeof(payload)}), APP);
    memset(payload, 'x', sizeof(payload));
    payload[AC_ID_NAME_MAX + 1] = ':';
    CHECK(1, ACCT_LIMIT, 1, ((ac_span){payload, AC_ID_NAME_MAX + 3}), APP);
    WARD_CHECK(!f.deliveries && !f.probes);
    WARD_CHECK(!finish(&f));
    return 0;
}

static int arguments(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    ac_span app = APP;
    memset(f.input, 0x5a, sizeof(*f.input));
    WARD_CHECK(ac_chpasswd_run(NULL, &app, 1, f.input, 1, 80, NULL) == ACCT_INVALID &&
               erased(f.input));
    WARD_CHECK(ac_chpasswd_run(&f.profile, &app, 1, NULL, 1, 80, &f.out) == ACCT_INVALID &&
               !f.out.id.request);
    WARD_CHECK(ac_chpasswd_run(NULL, &app, 1, f.input, 1, 80, &f.out) == ACCT_INVALID);
    WARD_CHECK(ac_chpasswd_run(&(ac_chpasswd_profile){0}, &app, 1, f.input, 1, 80, &f.out) ==
               ACCT_INVALID);
    WARD_CHECK(ac_chpasswd_run(&f.profile, &app, 1, f.input, 1, 0, &f.out) == ACCT_INVALID);
    WARD_CHECK(ac_chpasswd_run(&f.profile, NULL, 1, f.input, 1, 80, &f.out) == ACCT_INVALID);
    WARD_CHECK(ac_chpasswd_run(&f.profile, &app, 0, f.input, 1, 80, &f.out) == ACCT_INVALID);
    CHECK(0, ACCT_INVALID, 0, S(ONE), APP);
    CHECK(1, ACCT_LIMIT, 0, S(ONE), APP, APP, APP, APP, APP, APP);
    CHECK(1, ACCT_INVALID, 0, S(ONE), APP, ((ac_span){0}));
    CHECK(1, ACCT_LIMIT, 0, S(ONE), APP, ((ac_span){"x", AC_LINE_BYTES + 1}));
    CHECK(1, ACCT_FORMAT, 0, S(ONE), APP, S("-cSM3\0"));
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), S("other"));
#define REJECT_CASE(id, opt, full, arg)                                                            \
    {                                                                                              \
        id, {S(opt), S(full)}, S(arg),                                                             \
        {                                                                                          \
            S(opt arg), S(full "=" arg)                                                            \
        }                                                                                          \
    }
    const struct {
        const char *id;
        ac_span flags[2], value, joined[2];
    } cases[] = {
        REJECT_CASE("chpasswd.02", "-e", "--encrypted", ""),
        REJECT_CASE("chpasswd.04", "-m", "--md5", ""),
        REJECT_CASE("chpasswd.05", "-R", "--root", "/fixture"),
        REJECT_CASE("chpasswd.06", "-P", "--prefix", "/fixture"),
    };
#undef REJECT_CASE
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        WARD_CHECK(!strncmp(cases[i].id, "chpasswd.", sizeof("chpasswd.") - 1));
        for (size_t j = 0; j < 2; ++j) {
            ac_span flag = cases[i].flags[j];
            CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, flag);
            if (cases[i].value.size) {
                CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, flag, cases[i].value);
                CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, cases[i].joined[j]);
            }
            WARD_CHECK(!f.out.id.request && !f.deliveries && !f.probes && !f.calls && !f.resolves);
        }
    }
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, S("-cSM3"), S("--encrypted"));
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, S("-R"), S("/"));
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, S("--prefix=/"));
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, S("--crypt-methodx=SM3"));
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, S("--crypt-method=MD5"));
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, S("-c"), S("NONE"));
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, S("-c"), S("DES"));
    CHECK(1, ACCT_DENIED, 0, S(ONE), APP, S("-cSHA256"));
    CHECK(1, ACCT_FORMAT, 0, S(ONE), APP, METHOD);
    CHECK(1, ACCT_FORMAT, 0, S(ONE), APP, S("--crypt-method="));
    CHECK(1, ACCT_FORMAT, 0, S(ONE), APP, S("-cSM3"), METHOD, S("SM3"));
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP, S("-s5000"));
    f.profile.scheme = AC_SCHEME_MD5;
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP);
    f.profile.scheme = AC_SCHEME_SHA512;
    CHECK(1, ACCT_FORMAT, 0, S(ONE), APP, S("-s999"));
    CHECK(1, ACCT_FORMAT, 0, S(ONE), APP, S("-s05000"));
    CHECK(1, ACCT_FORMAT, 0, S(ONE), APP, S("-s500x"));
    CHECK(1, ACCT_FORMAT, 0, S(ONE), APP, S("-s1000000000"));
    CHECK(1, ACCT_DENIED, 0, S(ONE), APP, ROUNDS, S("6000"));
    f.profile.rounds = 999;
    CHECK(1, ACCT_INVALID, 0, S(ONE), APP);
    f.profile.rounds = 1000000000;
    CHECK(1, ACCT_INVALID, 0, S(ONE), APP);
    f.profile.rounds = 5000;
    f.profile.deliver = NULL;
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP);
    f.profile.deliver = deliver;
    f.profile.monitor.resolve = NULL;
    CHECK(1, ACCT_UNSUPPORTED, 0, S(ONE), APP);
    WARD_CHECK(!f.deliveries && !f.probes);
    WARD_CHECK(!finish(&f));
    return 0;
}

static int atomic(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    CHECK(1, ACCT_DENIED, 2, S(ONE "\nb:x\nc:" SAMPLE), APP);
    WARD_CHECK(f.calls == 1 && f.out.batch.reason == AC_CRED_QUALITY);
    CHECK(2, ACCT_NOT_FOUND, 2, S(ONE "\nnone:" SAMPLE "\nc:" SAMPLE), APP);
    WARD_CHECK(f.calls == 1 && !inspect(&f, 1, 10));
    f.reject = 2;
    CHECK(3, ACCT_DENIED, 2, S(THREE), APP);
    WARD_CHECK(f.calls == 2 && f.out.batch.reason == AC_CRED_REUSE);
    f.reject = 0;
    char payload[2 + WARD_INPUT_MAX];
    memset(payload, 'x', sizeof(payload));
    payload[0] = 'b';
    payload[1] = ':';
    CHECK(4, ACCT_DENIED, 1, ((ac_span){payload, 515}), APP);
    CHECK(5, ACCT_DENIED, 1, ((ac_span){payload, sizeof(payload)}), APP);
    f.map.required |= 1u << AC_IPMI;
    CHECK(6, ACCT_DENIED, 1, S(THREE), APP);
    f.map.required = 1;
    WARD_CHECK(!f.calls && !inspect(&f, 1, 10));
    CHECK(7, ACCT_OK, 0, S(THREE), APP);
    WARD_CHECK(f.calls == 3 && f.resolves == 6 && f.out.batch.receipt.epoch == 2);
    WARD_CHECK(!inspect(&f, 2, 12));
    CHECK(7, ACCT_CONFLICT, 0, S(ONE), APP);
    WARD_CHECK(f.deliveries == 7 && !f.calls && !f.out.id.request);
    WARD_CHECK(!finish(&f));
    return 0;
}

static int authority(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    f.who.role = ACCT_INSPECT;
    CHECK(1, ACCT_DENIED, 0, S(ONE), APP);
    WARD_CHECK(!f.deliveries);
    f.who.role = ACCT_ADMIN;
    f.missing = 1;
    CHECK(1, ACCT_UNSUPPORTED, 1, S(ONE), APP);
    f.missing = 0;
    f.monitor_error = 2;
    CHECK(2, ACCT_IO, 2, S(THREE), APP);
    f.monitor_error = 0;
    f.changed = f.provider;
    f.changed.scheme = AC_SCHEME_SHA256;
    f.drift = 2;
    CHECK(3, ACCT_CONFLICT, 2, S(THREE), APP, S("-cSM3"));
    WARD_CHECK(f.calls == 1);
    f.changed = f.provider;
    f.changed.rounds++;
    f.drift = 5;
    CHECK(4, ACCT_CONFLICT, 2, S(THREE), APP);
    WARD_CHECK(f.calls == 3 && !inspect(&f, 1, 10));
    f.drift = 0;
    CHECK(5, ACCT_OK, 0, S(ONE "\n"), APP, METHOD, S("SM3"));
    f.profile.scheme = f.provider.scheme = AC_SCHEME_SHA256;
    f.profile.rounds = f.provider.rounds = 1000;
    CHECK(6, ACCT_OK, 0, S("b:" SAMPLE), APP, S("-s1000"), S("--crypt-method=SHA256"));
    f.profile.scheme = f.provider.scheme = AC_SCHEME_SHA512;
    f.profile.rounds = f.provider.rounds = 999999999;
    CHECK(7, ACCT_OK, 0, S("c:" SAMPLE), APP, S("-c"), S("SHA512"), ROUNDS, S("999999999"));
    WARD_CHECK(!inspect(&f, 4, 12));
    WARD_CHECK(!finish(&f));
    return 0;
}

static int interrupted(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    f.delivery = ACCT_IO;
    CHECK(1, ACCT_IO, 0, S(THREE), APP);
    WARD_CHECK(!f.calls && !f.resolves);
    f.delivery = ACCT_OK;
    f.fault = f.probes + 2;
    CHECK(2, ACCT_IO, 0, S(THREE), APP);
    WARD_CHECK(!f.calls && !f.resolves);
    f.transfer = 1;
    CHECK(3, ACCT_UNKNOWN, 0, S(THREE), APP);
    WARD_CHECK(!f.calls && !f.out.batch.receipt.outcome);
    f.transfer = 0;
    --f.who.session;
    ac_tx_result r;
    WARD_CHECK(!acct_cancel_op(f.profile.domain, f.out.id, &r));
    f.fault = f.probes + 4;
    CHECK(4, ACCT_UNKNOWN, 0, S(THREE), APP);
    WARD_CHECK(f.calls == 3 && f.out.batch.receipt.outcome == AC_TX_RESERVED &&
               f.out.cause == ACCT_IO);
    WARD_CHECK(!acct_cancel_op(f.profile.domain, f.out.id, &r) && r.outcome == AC_TX_OLD);
    f.fault = f.probes + 3;
    f.delivery = ACCT_IO;
    CHECK(5, ACCT_UNKNOWN, 0, S(THREE), APP);
    WARD_CHECK(!f.calls && f.out.batch.receipt.outcome == AC_TX_RESERVED);
    WARD_CHECK(!inspect(&f, 1, 10));
    WARD_CHECK(!finish(&f));
    return 0;
}

int main(void)
{
    ac_chpasswd_result out;
    ac_chpasswd_input *input = malloc(sizeof(*input));
    WARD_CHECK(input);
    memset(input, 1, sizeof(*input));
    WARD_CHECK(!ac_chpasswd_run(NULL, A(APP, S("-h")), input, 0, 0, &out));
    WARD_CHECK(out.help.size && !out.id.request && erased(input));
    memset(input, 1, sizeof(*input));
    WARD_CHECK(!ac_chpasswd_run(NULL, A(APP, S("--help")), input, 0, 0, &out));
    WARD_CHECK(out.help.size && !out.id.request && erased(input));
    WARD_CHECK(ac_chpasswd_run(NULL, A(S("useradd"), S("-h")), input, 0, 0, &out) ==
               ACCT_UNSUPPORTED);
    WARD_CHECK(!out.help.size && erased(input));
    free(input);
    WARD_CHECK(!structure());
    WARD_CHECK(!arguments());
    WARD_CHECK(!atomic());
    WARD_CHECK(!authority());
    WARD_CHECK(!interrupted());
    return 0;
}
