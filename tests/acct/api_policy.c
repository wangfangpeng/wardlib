#include "api_import.h"
#include "api_policy.h"
#include "ward_test.h"

#define SPAN(x) ((ac_span){(x), sizeof(x) - 1})
#define NAME SPAN("calendar")
#define DAY UINT64_C(86400)
#define INITIAL UINT64_C(20000)
#define SAMPLE                                                                                     \
    "$sm3$synthetic$"                                                                              \
    "..........................................."

int api_policy_test(int fd, int gshadow);

static acct_rc monitor(void *ctx, acct_actor *out)
{
    *out = *(const acct_actor *)ctx;
    return ACCT_OK;
}

static acct_rc sample_time(void *ctx, ac_fail_time *out)
{
    const acct_actor *a = ctx;
    *out = (ac_fail_time){.boot = 2, .wall = a->now, .mono = a->now, .quality = AC_TIME_TRUSTED};
    return ACCT_OK;
}

static acct_rc profile(void *ctx, const ac_id_snapshot *target, ac_api_profile *out)
{
    (void)ctx;
    *out = (ac_api_profile){.owner = target->target.owner,
                            .config = target->version.config,
                            .category = AC_API_REGULAR};
    return ACCT_OK;
}

/* The migration path accepts one inert structural sample only. Life-state
 * reporting must never try to verify any field. */
static acct_rc unavailable(void *ctx, ac_scheme scheme, ac_span field, acct_secret_span input,
                           acct_verdict *out)
{
    (void)ctx;
    (void)scheme;
    (void)field;
    (void)input;
    *out = ACCT_UNDECIDED;
    return ACCT_UNSUPPORTED;
}

static acct_rc approve(void *ctx, const acct_id *id, const ac_id_snapshot *target, ac_scheme scheme,
                       uint32_t rounds)
{
    (void)ctx;
    return id && target->target.uid == 920 && scheme == AC_SCHEME_SM3 && rounds == 5000
               ? ACCT_OK
               : ACCT_DENIED;
}

static int change(acct_domain *d, acct_actor *a, uint64_t request, const ac_change *steps,
                  size_t count)
{
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_query q = {0};
    acct_result receipt;
    a->allowed = steps ? AC_API_ALL : AC_API_IMPORT;
    acct_scope scope = {request, a->expires, a->allowed};
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK);
    if (steps) {
        acct_summary summary;
        WARD_CHECK(acct_status(v, &summary) == ACCT_OK);
        acct_intent intent = {q.id, summary.epoch, steps, count};
        WARD_CHECK(acct_prepare(d, a, v, &intent, &p) == ACCT_OK);
    } else {
        ac_api_seed seed = {NAME, SPAN(SAMPLE)};
        size_t failed;
        WARD_CHECK(ac_api_seed_plan(v, &seed, 1, &failed, &p) == ACCT_OK && !failed);
    }
    acct_view_drop(&v);
    WARD_CHECK(acct_apply(d, a, &p, &receipt) == ACCT_OK && receipt.phase == ACCT_NEW);
    a->allowed = 0;
    return 0;
}

int api_policy_test(int fd, int gshadow)
{
    acct_actor a = {.grant = 60,
                    .service = 61,
                    .session = 62,
                    .role = ACCT_ADMIN,
                    .now = INITIAL * DAY,
                    .expires = (INITIAL + 200) * DAY};
    acct_config cfg = {.context = &a,
                       .fd = fd,
                       .current = monitor,
                       .retention = 800,
                       .recipients = 1,
                       .gshadow = gshadow,
                       .profile = profile,
                       .clock = sample_time,
                       .supported_schemes = 1u << AC_SCHEME_SM3,
                       .compare = unavailable,
                       .approve_seed = approve,
                       .failure_policy = {.deny = 3,
                                          .interval = 900,
                                          .duration = 300,
                                          .persistent = (uint8_t)gshadow,
                                          .max_boots = 3,
                                          .max_wait = 600,
                                          .tolerance = 5}};
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    ac_change setup[] = {{.kind = AC_USER_CREATE, .name = NAME, .id = 920, .primary = 510},
                         {.kind = AC_USER_AGE, .name = NAME, .field = 5, .value = SPAN("90")},
                         {.kind = AC_USER_AGE, .name = NAME, .field = 6, .value = SPAN("7")},
                         {.kind = AC_USER_AGE, .name = NAME, .field = 7, .value = SPAN("2")},
                         {.kind = AC_USER_AGE, .name = NAME, .field = 8, .value = SPAN("20100")}};
    WARD_CHECK(!change(d, &a, 1, setup, 5));
    WARD_CHECK(!change(d, &a, 2, NULL, 0));
    acct_view *v = NULL;
    acct_query q = {0};
    ac_api_life report;
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK);
    static const struct {
        unsigned day;
        ac_life_state state;
        unsigned reasons;
    } cases[] = {
        {0, AC_LIFE_NORMAL, 0},
        {82, AC_LIFE_NORMAL, 0},
        {83, AC_LIFE_WARNING, AC_REASON_WARNING},
        {90, AC_LIFE_WARNING, AC_REASON_WARNING},
        {91, AC_LIFE_CHANGE, AC_REASON_MAXIMUM},
        {92, AC_LIFE_CHANGE, AC_REASON_MAXIMUM},
        {93, AC_LIFE_EXPIRED, AC_REASON_MAXIMUM | AC_REASON_INACTIVE},
        {100, AC_LIFE_INVALID, AC_REASON_ACCOUNT_END | AC_REASON_MAXIMUM | AC_REASON_INACTIVE}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        a.now = (INITIAL + cases[i].day) * DAY;
        WARD_CHECK(ac_api_lifecycle(d, &a, v, NAME, &report) == ACCT_OK &&
                   report.today == (int64_t)(INITIAL + cases[i].day) &&
                   report.category == AC_API_REGULAR && report.age.last == (int64_t)INITIAL &&
                   report.life.state == cases[i].state && report.life.reasons == cases[i].reasons);
    }
    ac_change first[] = {{.kind = AC_USER_AGE, .name = NAME, .field = 8, .value = SPAN("")},
                         {.kind = AC_USER_AGE, .name = NAME, .field = 3, .value = SPAN("0")}};
    WARD_CHECK(!change(d, &a, 3, first, 2));
    WARD_CHECK(ac_api_lifecycle(d, &a, v, NAME, &report) == ACCT_CONFLICT && !report.epoch);
    acct_view_drop(&v);
    WARD_CHECK(acct_snapshot(d, &a, &q, &v) == ACCT_OK);
    WARD_CHECK(ac_api_lifecycle(d, &a, v, NAME, &report) == ACCT_OK &&
               report.life.state == AC_LIFE_CHANGE && report.life.reasons == AC_REASON_FIRST);
    acct_view_drop(&v);
    acct_close(&d);
    cfg.profile = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_snapshot(d, &a, &q, &v) == ACCT_OK);
    WARD_CHECK(ac_api_lifecycle(d, &a, v, NAME, &report) == ACCT_UNSUPPORTED && !report.epoch);
    acct_view_drop(&v);
    acct_close(&d);
    return 0;
}
