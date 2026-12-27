#ifndef WARD_ACCT_ARCHIVE_BATCH_FIXTURE_H
#define WARD_ACCT_ARCHIVE_BATCH_FIXTURE_H
#include "archive_fixture.h"
#include "archive_ledger_fixture.h"
#include "batch.h"

#define TEN "aaaaaaaaaa"
#define BODY TEN TEN TEN TEN "aaa"
#define INITIAL_A "$5$row$" BODY
#define INITIAL_B "$5$alt$" BODY
#define AGE_FIELDS ":10:0:90:7:::"
#define OUTPUT_A "$sm3$rounds=5000$0123456789abcdef$" BODY
#define OUTPUT_B "$sm3$rounds=5000$fedcba9876543210$" BODY

/* Isolated provider, no account access or platform computation. */
typedef struct {
    acct_execution who;
    acct_config cfg;
    acct_domain *d;
    ac_service_policy service;
    ac_policy_grant grant;
    ac_channel_map channels;
    ac_provider provider;
    ward_ctx_t *quality;
    uint64_t next, boot, floor;
    unsigned external, calls, visits, change;
    int root, interleave;
} fixture;

static ac_cred_rc provide(void *ctx, const ac_policy_plan *policy, ac_span previous,
                          const ac_history *history, ac_span old, ac_span value, ac_scheme scheme,
                          uint32_t rounds, ac_encoded *out)
{
    fixture *f = ctx;
    ++f->calls;
    if (!previous.size || !history || old.size || !value.size || scheme != AC_SCHEME_SM3 ||
        rounds != 5000 || policy->life.state == AC_LIFE_LOCKED)
        return AC_CRED_INTERNAL;
    if (f->interleave) {
        f->interleave = 0;
        acct_id issued;
        if (fixture_ledger(f->d, S("a"), &f->who, ++f->next, 90, 1, AC_EXEC_LOCAL_FINAL,
                           AC_FAIL_WRONG, NULL, &issued))
            return AC_CRED_INTERNAL;
    }
    const ac_span marker = policy->grant.target.target.uid == 1 ? S(OUTPUT_A) : S(OUTPUT_B);
    memcpy(out->data, marker.data, marker.size);
    out->length = marker.size;
    return AC_CRED_OK;
}

static acct_rc resolve(void *ctx, const acct_execution *who, const acct_id *id,
                       const ac_id_snapshot *target, ac_credential_source *src)
{
    fixture *f = ctx;
    f->grant = (ac_policy_grant){.target = *target,
                                 .actor = who->grant,
                                 .session = who->session,
                                 .service = who->service,
                                 .operation = id->number.number,
                                 .boot = f->boot,
                                 .change = AC_BATCH,
                                 .issued = 1,
                                 .expires = who->expires - f->floor};
    f->channels.owner = target->target.owner;
    *src = (ac_credential_source){
        .quality = f->quality,
        .provider = &f->provider,
        .view = {.grant = &f->grant,
                 .channels = &f->channels,
                 .services = &f->service,
                 .service_count = 1,
                 .writable = 1,
                 .today = 12,
                 .boot = f->boot,
                 .failure_locked = f->external},
        .failure_time = {f->boot, who->now - f->floor, 10000 + who->now, AC_TIME_TRUSTED},
        .boot_floor = f->floor};
    unsigned pass = ++f->visits;
    if (pass == 1 && f->change == 5)
        ++src->failure_time.mono;
    if (pass == 2) {
        switch (f->change) {
        case 1:
            ++src->failure_time.boot;
            break;
        case 2:
            --src->failure_time.mono;
            break;
        case 3:
            src->failure_time.quality = AC_TIME_INVALID;
            break;
        case 4:
            ++src->boot_floor;
            break;
        case 6:
            src->boot_floor = who->now + 1;
            break;
        case 7:
            src->failure_time.mono = who->expires;
            break;
        default:
            break;
        }
    }
    return ACCT_OK;
}

static int start(fixture *f, int root)
{
    *f = (fixture){.root = root,
                   .boot = 1,
                   .who = {.grant = 1,
                           .session = 2,
                           .service = 3,
                           .now = 10,
                           .expires = 1000,
                           .role = ACCT_ADMIN},
                   .channels = {.config = 1,
                                .maxlen = 4096,
                                .measure = AC_CODEPOINTS,
                                .required = 1,
                                .slots = {{512, AC_UTF8}}}};
    f->cfg = (acct_config){
        .key = {9, 8, 7}, .current = current, .context = &f->who, .retention = 1, .gshadow = 1};
    f->service = (ac_service_policy){.domain = f->cfg.key, .config = 1, .service = 3};
    const uint64_t values[AC_RULES] = {1, 5, 1, 1, 1, 5, 900, 300, 1, 0, 0, 1, 3, 1000, 1};
    for (size_t i = 0; i < AC_RULES; ++i)
        f->service.rules[i] = (ac_rule_value){values[i], i + 1};
    f->provider = (ac_provider){f, 1, AC_SCHEME_SM3, 5000, provide};
    ward_policy_t policy;
    ward_report_t report;
    WARD_CHECK(!ward_policy_init_default(&policy, WARD_ABI, sizeof(policy)));
    policy.dictcheck = 0;
    WARD_CHECK(!ward_ctx_create(&policy, 50000, &f->quality));
    WARD_CHECK(!ward_ctx_finalize_load(f->quality, NULL, NULL, &report));
    ac_span data[AC_TABLES] = {
        seed[0], S("root:!:::::::\na:" INITIAL_A AGE_FIELDS "\nb:" INITIAL_B AGE_FIELDS), seed[2],
        seed[3]};
    WARD_CHECK(!acct_archive_open(&f->cfg, root, data, &f->d));
    WARD_CHECK(!check_users(f->d, 1, 10));
    return 0;
}

static int close_all(fixture *f)
{
    WARD_CHECK(!acct_archive_close(&f->d));
    WARD_CHECK(!ward_ctx_destroy(&f->quality));
    return 0;
}
#endif
