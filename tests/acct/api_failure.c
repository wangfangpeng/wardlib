#include "api_failure.h"
#include "api_disk.h"
#include "api_policy.h"
#include "ward_test.h"

#include <stdlib.h>
#include <string.h>

#define S(lit) ((ac_span){lit, sizeof(lit) - 1})
#define USER S("alice")

int api_fail_test(int fd, int gshadow);

typedef struct {
    acct_actor actor;
    ac_fail_time instant;
    char *subject;
    int revoke, profile_fault;
} sample;

static acct_rc identity(void *ctx, acct_actor *out)
{
    sample *m = ctx;
    if (m->revoke == 2)
        ++m->actor.session;
    *out = m->actor;
    return ACCT_OK;
}

static acct_rc tick(void *ctx, ac_fail_time *out)
{
    sample *source = ctx;
    *out = source->instant;
    if (source->subject)
        source->subject[0] = 'x';
    if (source->revoke == 1)
        ++source->actor.session;
    return ACCT_OK;
}

static acct_rc mapping(void *ctx, const ac_id_snapshot *target, ac_api_profile *out)
{
    const sample *m = ctx;
    *out = (ac_api_profile){.owner = target->target.owner,
                            .config = target->version.config,
                            .category = target->target.uid ? AC_API_SYSTEM : AC_API_ROOT};
    switch (m->profile_fault) {
    case 1:
        ++out->owner.domain.root;
        break;
    case 2:
        ++out->owner.domain.ns;
        break;
    case 3:
        ++out->owner.domain.id;
        break;
    case 4:
        ++out->owner.account;
        break;
    case 5:
        ++out->owner.serial;
        break;
    case 6:
        ++out->config;
        break;
    case 7:
        out->category = AC_API_ROOT;
        break;
    case 8:
        out->category = AC_API_NO_CLASS;
        break;
    case 9:
        return ACCT_UNSUPPORTED;
    }
    return ACCT_OK;
}

static int projection(acct_domain *d, sample *m, int locked)
{
    acct_actor saved = m->actor;
    acct_actor *a = &m->actor;
    a->role = ACCT_ADMIN;
    acct_query q = {0};
    acct_view *v = NULL;
    ac_api_life life;
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK);
    WARD_CHECK(ac_api_lifecycle(d, a, v, USER, &life) == ACCT_OK && life.epoch &&
               life.life.state == AC_LIFE_LOCKED && (life.life.reasons & AC_REASON_MARKER) &&
               life.category == AC_API_SYSTEM && life.age.maximum == 90 &&
               life.failures.locked == locked &&
               !!(life.life.reasons & AC_REASON_FAILURE) == locked);
    WARD_CHECK(ac_api_lifecycle(d, a, v, S("root"), &life) == ACCT_OK && life.failures.exempt &&
               life.category == AC_API_ROOT);
    WARD_CHECK(ac_api_lifecycle(d, a, v, S("absent"), &life) == ACCT_NOT_FOUND && !life.epoch);
    WARD_CHECK(ac_api_lifecycle(d, a, v, (ac_span){0}, &life) == ACCT_INVALID && !life.epoch);
    for (int i = 1; i <= 9; ++i) {
        m->profile_fault = i;
        WARD_CHECK(ac_api_lifecycle(d, a, v, USER, &life) ==
                       (i == 9 ? ACCT_UNSUPPORTED : ACCT_CONFLICT) &&
                   !life.epoch && !life.failures.count);
    }
    m->profile_fault = 0;
    m->revoke = 1;
    WARD_CHECK(ac_api_lifecycle(d, a, v, USER, &life) == ACCT_DENIED && !life.epoch);
    m->revoke = 0;
    --a->session;
    ac_fail_time t = m->instant;
    m->instant.quality = AC_TIME_UNKNOWN;
    m->instant.wall = 0;
    WARD_CHECK(ac_api_lifecycle(d, a, v, USER, &life) == ACCT_RECOVERY && !life.epoch);
    m->instant = t;
    a->allowed = AC_API_ALL;
    WARD_CHECK(ac_api_lifecycle(d, a, v, USER, &life) == ACCT_DENIED && !life.epoch);
    acct_view_drop(&v);
    *a = saved;
    return 0;
}

static int edit(acct_domain *d, sample *m, uint64_t request, const ac_change *steps, size_t n)
{
    acct_actor saved = m->actor;
    m->actor.role = ACCT_ADMIN;
    m->actor.allowed = AC_API_ALL;
    acct_scope scope = {request, 500, AC_API_ALL};
    acct_query q = {0};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_summary summary;
    acct_result result;
    WARD_CHECK(acct_issue_op(d, &m->actor, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, &m->actor, &q, &v) == ACCT_OK);
    WARD_CHECK(acct_status(v, &summary) == ACCT_OK);
    acct_intent in = {q.id, summary.epoch, steps, n};
    WARD_CHECK(acct_prepare(d, &m->actor, v, &in, &p) == ACCT_OK);
    acct_view_drop(&v);
    WARD_CHECK(acct_apply(d, &m->actor, &p, &result) == ACCT_OK && result.phase == ACCT_NEW);
    m->actor = saved;
    return 0;
}

static int account(acct_domain *d, sample *m, acct_failure *event)
{
    acct_actor *a = &m->actor;
    acct_failure one, two, success;
    acct_result result;
    ac_fail_view view;
    int settled = 1;
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_DENIED && !settled &&
               !view.revision);
    a->role = ACCT_FAIL_ADMIN;
    WARD_CHECK(ac_api_fail_observe(d, a, USER, NULL, &settled) == ACCT_INVALID && !settled);
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, NULL) == ACCT_INVALID && !view.revision);
    WARD_CHECK(ac_api_fail_observe(d, a, S("missing"), &view, &settled) == ACCT_NOT_FOUND &&
               !settled && !view.revision);
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_OK && !settled &&
               !view.count);
    a->role = ACCT_FINALIZE;
    WARD_CHECK(ac_api_fail_query(d, a, S("missing"), &view) == ACCT_NOT_FOUND && !view.revision);
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK && !view.count);
    char name[] = "alice";
    m->subject = name;
    WARD_CHECK(ac_api_fail_query(d, a, (ac_span){name, 5}, &view) == ACCT_OK && name[0] == 'x' &&
               !view.count);
    m->subject = NULL;
    m->revoke = 2;
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_DENIED && !view.revision);
    --a->session;
    m->revoke = 0;
    WARD_CHECK(ac_api_fail_query(d, a, S("root"), &view) == ACCT_OK && view.exempt);
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 1, 500, &one) == ACCT_OK);
    a->role = ACCT_FAIL_ADMIN;
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_OK && !settled &&
               !view.count); /* Issuing a ticket did not settle the empty row. */
    a->role = ACCT_FINALIZE;
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 1, 500, &two) == ACCT_OK &&
               !memcmp(&one.id, &two.id, sizeof(one.id)));
    WARD_CHECK(ac_api_fail_reserve(d, a, S("root"), 1, 500, &two) == ACCT_CONFLICT);
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 2, 500, &success) == ACCT_OK);
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 3, 500, &two) == ACCT_OK);
    WARD_CHECK(acct_lookup(d, a, &one.id, &result) == ACCT_OK && result.phase == ACCT_RESERVED);
    ++a->grant;
    WARD_CHECK(acct_lookup(d, a, &one.id, &result) == ACCT_UNKNOWN && !result.epoch);
    --a->grant;
    one.outcome = two.outcome = AC_FAIL_WRONG;
    success.outcome = AC_FAIL_SUCCESS;
    WARD_CHECK(acct_merge_failure(d, a, &two, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(acct_merge_failure(d, a, &one, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(acct_merge_failure(d, a, &success, &result) == ACCT_CONFLICT && !result.epoch);
    WARD_CHECK(acct_cancel_op(d, a, &success.id, &result) == ACCT_OK && result.phase == ACCT_OLD);
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK && view.count == 2 && !view.locked);
    ++one.ticket.target.credential;
    WARD_CHECK(acct_merge_failure(d, a, &one, &result) == ACCT_CONFLICT && !result.epoch);
    --one.ticket.target.credential;
    one.outcome = AC_FAIL_SUCCESS;
    WARD_CHECK(acct_merge_failure(d, a, &one, &result) == ACCT_CONFLICT && !result.epoch);
    one.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_merge_failure(d, a, &one, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 4, 500, event) == ACCT_OK);
    event->outcome = AC_FAIL_WRONG;
    m->revoke = 1;
    WARD_CHECK(acct_merge_failure(d, a, event, &result) == ACCT_DENIED && !result.epoch);
    m->revoke = 0;
    --a->session;
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK && view.count == 2);
    WARD_CHECK(acct_merge_failure(d, a, event, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK && view.count == 3 && view.locked &&
               view.remaining == 300);
    return 0;
}

static int clearing(acct_domain *d, sample *m, const acct_failure *delivered)
{
    acct_actor *a = &m->actor;
    ac_fail_view view;
    acct_result result;
    WARD_CHECK(acct_merge_failure(d, a, delivered, &result) == ACCT_OK && result.phase == ACCT_NEW);
    ++m->instant.mono;
    ++m->instant.wall;
    ++a->now;
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK && view.locked &&
               view.remaining == 299);
    WARD_CHECK(ac_api_fail_checkpoint(d, a, USER) == ACCT_DENIED);
    a->role = ACCT_FAIL_ADMIN;
    int settled;
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_OK && !settled &&
               view.locked && view.count == 3);
    WARD_CHECK(acct_merge_failure(d, a, delivered, &result) == ACCT_UNKNOWN && !result.epoch);
    acct_failure clear;
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 5, 500, &clear) == ACCT_OK);
    clear.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_merge_failure(d, a, &clear, &result) == ACCT_INVALID);
    clear.outcome = AC_FAIL_NEUTRAL;
    WARD_CHECK(acct_merge_failure(d, a, &clear, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK && !view.count && !view.locked);
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_OK && settled &&
               !view.count);
    m->revoke = 1;
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_DENIED && !settled &&
               !view.revision);
    --a->session;
    m->revoke = 0;
    ac_fail_time saved = m->instant;
    m->instant.quality = AC_TIME_UNKNOWN;
    m->instant.wall = 0;
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_OK && !settled &&
               view.clock_alert);
    m->instant = saved;
    a->role = ACCT_FINALIZE;
    acct_failure next;
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 6, 500, &next) == ACCT_OK);
    next.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_merge_failure(d, a, &next, &result) == ACCT_OK && result.phase == ACCT_NEW);
    a->role = ACCT_FAIL_ADMIN;
    WARD_CHECK(acct_merge_failure(d, a, &clear, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK && view.count == 1);
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_OK && !settled &&
               view.count == 1);
    m->instant.mono += 901;
    m->instant.wall += 901;
    WARD_CHECK(ac_api_fail_observe(d, a, USER, &view, &settled) == ACCT_OK && !settled &&
               !view.count); /* Effective expiration did not clear stored events. */
    m->instant = saved;
    a->role = ACCT_FINALIZE;
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 7, 500, &next) == ACCT_OK);
    next.outcome = AC_FAIL_SUCCESS;
    WARD_CHECK(acct_merge_failure(d, a, &next, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK && !view.count);
    return 0;
}

static int prior_boot(acct_domain *d, sample *m, int persistent, const acct_failure *event)
{
    acct_result result;
    acct_rc expected = persistent ? ACCT_OK : ACCT_UNKNOWN;
    acct_phase phase = persistent ? ACCT_NEW : ACCT_PHASE_NONE;
    WARD_CHECK(acct_lookup(d, &m->actor, &event->id, &result) == expected && result.phase == phase);
    WARD_CHECK(acct_cancel_op(d, &m->actor, &event->id, &result) == expected &&
               result.phase == phase);
    WARD_CHECK(acct_merge_failure(d, &m->actor, event, &result) == expected &&
               result.phase == phase);
    return 0;
}

static int reboot(acct_domain *d, sample *m, int persistent)
{
    acct_actor *a = &m->actor;
    ac_fail_view view;
    acct_failure first, second;
    acct_result result;
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 8, 500, &first) == ACCT_OK);
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 9, 500, &second) == ACCT_OK);
    first.outcome = second.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_merge_failure(d, a, &first, &result) == ACCT_OK && result.phase == ACCT_NEW);
    ++m->instant.boot;
    m->instant.mono = 1;
    m->instant.wall = 0;
    m->instant.quality = AC_TIME_UNKNOWN;
    ++a->now;
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_CONFLICT && !view.revision);
    WARD_CHECK(!prior_boot(d, m, persistent, &first));
    a->role = ACCT_FAIL_ADMIN;
    WARD_CHECK(ac_api_fail_checkpoint(d, a, USER) == ACCT_OK);
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_OK &&
               view.count == (uint32_t)persistent && view.clock_alert);
    a->role = ACCT_FINALIZE;
    WARD_CHECK(!prior_boot(d, m, persistent, &first));
    WARD_CHECK(acct_merge_failure(d, a, &second, &result) ==
                   (persistent ? ACCT_OK : ACCT_UNKNOWN) &&
               result.phase == (persistent ? ACCT_OLD : ACCT_PHASE_NONE));
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 10, 500, &second) == ACCT_OK);
    second.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_merge_failure(d, a, &second, &result) == ACCT_OK && result.phase == ACCT_NEW);
    return 0;
}

static int capacity(acct_domain *d, sample *m, int persistent)
{
    acct_actor *a = &m->actor;
    acct_failure event, held;
    acct_result result;
    ac_fail_view view;
    uint64_t n = 12;
    size_t used = persistent ? 11 : 2;
    for (; used < AC_API_FAIL_CAP; ++used, ++n)
        WARD_CHECK(ac_api_fail_reserve(d, a, S("peer"), n, 500, &held) == ACCT_OK);
    WARD_CHECK(ac_api_fail_reserve(d, a, S("peer"), n, 500, &event) == ACCT_LIMIT &&
               !event.ticket.request);
    WARD_CHECK(ac_api_fail_reserve(d, a, S("peer"), n - 1, 500, &event) == ACCT_OK &&
               !memcmp(&event.id, &held.id, sizeof(event.id)));
    held.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_merge_failure(d, a, &held, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(ac_api_fail_query(d, a, S("peer"), &view) == ACCT_OK && view.count == 1);
    m->instant.mono += 1300 - a->now;
    a->now = 1300;
    WARD_CHECK(acct_lookup(d, a, &held.id, &result) == ACCT_UNKNOWN && !result.epoch);
    WARD_CHECK(ac_api_fail_reserve(d, a, S("peer"), n + 1, 1500, &event) == ACCT_OK &&
               event.ticket.request > held.ticket.request);
    WARD_CHECK(acct_lookup(d, a, &held.id, &result) == ACCT_UNKNOWN && !result.epoch);
    return 0;
}

static int wire(const acct_config *cfg)
{
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(cfg, &s) == ACCT_OK);
    WARD_CHECK(ad_enter(s, 0) == ACCT_OK && ad_load(s, 0) == ACCT_OK);
    unsigned char *buf = malloc(AC_API_FAIL_BYTES);
    ac_api_fail_book *copy = malloc(sizeof(*copy));
    WARD_CHECK(buf && copy);
    size_t n = 0, short_n = 99;
    WARD_CHECK(ac_api_fail_encode(&s->failures, buf, AC_API_FAIL_BYTES, &n) == ACCT_OK);
    WARD_CHECK(ac_api_fail_decode(copy, buf, n, &s->active.ids) == ACCT_OK);
    WARD_CHECK(ac_api_fail_encode(copy, buf, n - 1, &short_n) == ACCT_LIMIT && short_n == 0);
    WARD_CHECK(ac_api_fail_decode(copy, buf, n - 1, &s->active.ids) == ACCT_RECOVERY &&
               !copy->serial);
    WARD_CHECK(ac_api_fail_decode(copy, buf, n + 1, &s->active.ids) == ACCT_RECOVERY &&
               !copy->serial);
    /* Header, high water, selected owner, policy, count and receipt mode. */
    size_t bad[] = {0, 1, 2, 3, 4, 9, 10, 35, n / 8 - 1};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        unsigned char *field = buf + 8 * bad[i];
        uint64_t saved = ad_unpack(field);
        ad_pack(field, UINT64_MAX);
        WARD_CHECK(ac_api_fail_decode(copy, buf, n, &s->active.ids) == ACCT_RECOVERY &&
                   !copy->serial);
        ad_pack(field, saved);
    }
    free(copy);
    free(buf);
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return 0;
}

static int rename_owner(acct_domain *d, sample *m, int persistent)
{
    acct_actor *a = &m->actor;
    acct_failure old;
    acct_result result;
    ac_fail_view view;
    WARD_CHECK(ac_api_fail_reserve(d, a, USER, 11, 500, &old) == ACCT_OK);
    ac_change rename[] = {{.kind = AC_USER_NAME, .name = USER, .value = S("peer")},
                          {.kind = AC_USER_ID, .name = S("peer"), .id = 902}};
    WARD_CHECK(!edit(d, m, 201, rename, 2));
    old.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_merge_failure(d, a, &old, &result) == ACCT_OK && result.phase == ACCT_OLD);
    WARD_CHECK(ac_api_fail_query(d, a, USER, &view) == ACCT_NOT_FOUND);
    WARD_CHECK(ac_api_fail_query(d, a, S("peer"), &view) == ACCT_OK &&
               view.count == (uint32_t)persistent + 1);
    ac_change replace[] = {{.kind = AC_USER_DROP, .name = S("peer")},
                           {.kind = AC_USER_CREATE, .name = S("peer"), .id = 902, .primary = 510}};
    WARD_CHECK(!edit(d, m, 202, replace, 2));
    WARD_CHECK(ac_api_fail_query(d, a, S("peer"), &view) == ACCT_OK && !view.count);
    WARD_CHECK(ac_api_fail_reserve(d, a, S("peer"), 11, 500, &old) == ACCT_CONFLICT);
    return 0;
}

int api_fail_test(int fd, int gshadow)
{
    sample src = {.actor = {.role = ACCT_FINALIZE,
                            .session = 11,
                            .grant = 12,
                            .service = 13,
                            .now = 22,
                            .expires = 2000},
                  .instant = {.boot = 1, .mono = 22, .wall = 9001, .quality = AC_TIME_TRUSTED}};
    acct_config cfg = {.fd = fd,
                       .current = identity,
                       .context = &src,
                       .gshadow = gshadow,
                       .retention = 800,
                       .recipients = 1,
                       .clock = tick,
                       .profile = mapping,
                       .failure_policy = {.deny = 3,
                                          .interval = 900,
                                          .duration = 300,
                                          .persistent = (uint8_t)gshadow,
                                          .max_boots = 3,
                                          .max_wait = 600,
                                          .tolerance = 5}};
    acct_domain *d = NULL;
    acct_failure event;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    WARD_CHECK(!account(d, &src, &event));
    WARD_CHECK(!projection(d, &src, 1));
    acct_close(&d);
    cfg.failure_policy.deny = 4;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    ac_fail_view view;
    WARD_CHECK(ac_api_fail_query(d, &src.actor, USER, &view) == ACCT_CONFLICT && !view.count);
    acct_close(&d);
    cfg.failure_policy.deny = 3;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    WARD_CHECK(!clearing(d, &src, &event));
    WARD_CHECK(!projection(d, &src, 0));
    WARD_CHECK(!reboot(d, &src, gshadow));
    WARD_CHECK(!rename_owner(d, &src, gshadow));
    acct_close(&d);
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    WARD_CHECK(ac_api_fail_query(d, &src.actor, S("peer"), &view) == ACCT_OK && !view.count);
    WARD_CHECK(!capacity(d, &src, gshadow));
    acct_close(&d);
    WARD_CHECK(!wire(&cfg));
    return 0;
}
