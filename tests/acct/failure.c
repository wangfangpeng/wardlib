#include "failure.h"
#include "ward_test.h"

#include <string.h>

/* No real authorization, clock or storage. The B4 limits are fixture values. */
static const ac_fail_target user = {
    .owner = {{7, 5, 3}, 20, 9}, .binding = 30, .credential = 2, .config = 4, .uid = 11};
static const ac_fail_policy policy = {.deny = 5,
                                      .persistent = 1,
                                      .interval = 900,
                                      .duration = 300,
                                      .max_boots = 4,
                                      .max_wait = 2000,
                                      .tolerance = 2};

static ac_fail_time at(uint64_t t)
{
    return (ac_fail_time){1, t, 10000 + t, AC_TIME_TRUSTED};
}

static ac_fail_time offline(uint64_t boot, uint64_t t)
{
    return (ac_fail_time){boot, t, 0, AC_TIME_UNKNOWN};
}

static ac_fail_ticket issue(const ac_fail_state *s, ac_fail_target target, uint64_t id)
{
    return (ac_fail_ticket){AC_FINAL_RESULT, target, s->at.boot, s->revision, id, 1 + id % 2};
}

#define SAME(call, rc)                                                                             \
    do {                                                                                           \
        unsigned char before[sizeof(s)];                                                           \
        memcpy(before, &s, sizeof(s));                                                             \
        WARD_CHECK((call) == (rc));                                                                \
        WARD_CHECK(!memcmp(before, &s, sizeof(s)));                                                \
    } while (0)
#define QUERY(time) SAME(ac_fail_query(&s, &user, time, &v), AC_FAIL_OK)

static int window(void)
{
    ac_fail_state s = {0};
    ac_fail_view v;
    WARD_CHECK(!ac_fail_init(&s, &user, &policy, at(0)));
    for (uint64_t n = 1; n <= 4; ++n) {
        ac_fail_ticket t = issue(&s, user, n);
        WARD_CHECK(!ac_fail_step(&s, &user, at(n), &t, AC_FAIL_WRONG));
    }
    QUERY(at(900));
    WARD_CHECK(v.count == 4 && !v.locked);
    QUERY(at(901));
    WARD_CHECK(v.count == 3 && !v.locked);
    QUERY(at(902));
    WARD_CHECK(v.count == 2);
    ac_fail_ticket t = issue(&s, user, 5);
    WARD_CHECK(!ac_fail_step(&s, &user, at(901), &t, AC_FAIL_WRONG));
    WARD_CHECK(s.count == 4 && s.entries[0].request == 2 && s.entries[3].request == 5);
    t = issue(&s, user, 6);
    WARD_CHECK(!ac_fail_step(&s, &user, at(901), &t, AC_FAIL_WRONG));
    QUERY(at(901));
    WARD_CHECK(v.locked && v.count == 5 && v.remaining == 300 && !v.permanent);
    ac_fail_ticket old = t;
    old.request = 8;
    t = issue(&s, user, 7);
    SAME(ac_fail_step(&s, &user, at(902), &t, AC_FAIL_WRONG), AC_FAIL_LOCKED);
    SAME(ac_fail_step(&s, &user, at(903), &t, AC_FAIL_SUCCESS), AC_FAIL_LOCKED);
    QUERY(at(1200));
    WARD_CHECK(v.locked && v.remaining == 1);
    QUERY(at(1201));
    WARD_CHECK(!v.locked && !v.count);
    QUERY(at(1202));
    WARD_CHECK(!v.count);
    SAME(ac_fail_step(&s, &user, at(1201), &old, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
    SAME(ac_fail_step(&s, &user, at(1201), &t, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
    t = issue(&s, user, 9);
    t.revision = v.revision;
    WARD_CHECK(!ac_fail_step(&s, &user, at(1201), &t, AC_FAIL_WRONG));
    WARD_CHECK(s.count == 1);
    return 0;
}

static int concurrency(void)
{
    ac_fail_state s = {0};
    WARD_CHECK(!ac_fail_init(&s, &user, &policy, at(0)));
    ac_fail_ticket a = issue(&s, user, 1), b = issue(&s, user, 2), c = issue(&s, user, 3);
    WARD_CHECK(!ac_fail_step(&s, &user, at(1), &b, AC_FAIL_WRONG));
    SAME(ac_fail_step(&s, &user, at(2), &a, AC_FAIL_SUCCESS), AC_FAIL_CONFLICT);
    WARD_CHECK(!ac_fail_step(&s, &user, at(2), &a, AC_FAIL_WRONG));
    WARD_CHECK(s.count == 2 && s.entries[0].source != s.entries[1].source);
    SAME(ac_fail_step(&s, &user, at(3), &a, AC_FAIL_WRONG), AC_FAIL_REPEAT);
    SAME(ac_fail_step(&s, &user, at(3), &c, AC_FAIL_NEUTRAL), AC_FAIL_CONFLICT);
    c = issue(&s, user, 3);
    SAME(ac_fail_step(&s, &user, at(3), &c, AC_FAIL_NEUTRAL), AC_FAIL_IGNORED);
    ac_fail_ticket success = issue(&s, user, 4);
    WARD_CHECK(!ac_fail_step(&s, &user, at(3), &success, AC_FAIL_SUCCESS));
    WARD_CHECK(!s.count);
    SAME(ac_fail_step(&s, &user, at(4), &a, AC_FAIL_WRONG), AC_FAIL_REPEAT);
    SAME(ac_fail_step(&s, &user, at(4), &c, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
    ac_fail_ticket fresh = issue(&s, user, 68);
    WARD_CHECK(!ac_fail_step(&s, &user, at(5), &fresh, AC_FAIL_WRONG));
    SAME(ac_fail_step(&s, &user, at(6), &success, AC_FAIL_SUCCESS), AC_FAIL_STALE);
    WARD_CHECK(s.count == 1);
    fresh = issue(&s, user, 5);
    WARD_CHECK(!ac_fail_step(&s, &user, at(7), &fresh, AC_FAIL_WRONG));
    SAME(ac_fail_step(&s, &user, at(7), &fresh, AC_FAIL_WRONG), AC_FAIL_REPEAT);
    WARD_CHECK(s.count == 2);
    return 0;
}

/* All finalizers captured the same preauth revision. Serialize both possible
 * source orders around the threshold; the loser must not restart the lock. */
static int threshold(void)
{
    for (unsigned i = 0; i < 8; ++i) {
        ac_fail_policy p = policy;
        p.persistent = (uint8_t)(i & 1);
        p.duration = i & 2 ? 0 : 300;
        p.deny = i & 4 ? AC_FAIL_CAP : policy.deny;
        ac_fail_state s = {0};
        ac_fail_view v;
        WARD_CHECK(!ac_fail_init(&s, &user, &p, at(0)));
        ac_fail_ticket t = issue(&s, user, 1);
        for (uint64_t n = 1; n <= p.deny; ++n) {
            t.request = n;
            t.source = 1 + (n + i) % 2;
            WARD_CHECK(!ac_fail_step(&s, &user, at(5), &t, AC_FAIL_WRONG));
            QUERY(at(5));
            WARD_CHECK(v.count == n && v.locked == (n == p.deny));
        }
        ++t.request;
        t.source = 3 - t.source;
        SAME(ac_fail_step(&s, &user, at(6), &t, AC_FAIL_WRONG), AC_FAIL_LOCKED);
        QUERY(at(304));
        WARD_CHECK(v.locked && v.permanent == !p.duration && v.remaining == !!p.duration);
        if (p.duration) {
            QUERY(at(305));
            WARD_CHECK(!v.locked && !v.count);
            SAME(ac_fail_step(&s, &user, at(305), &t, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
            ++t.request;
            t.revision = v.revision;
            WARD_CHECK(!ac_fail_step(&s, &user, at(305), &t, AC_FAIL_WRONG));
            QUERY(at(305));
            WARD_CHECK(v.count == 1 && !v.locked);
        } else {
            QUERY(at(90000));
            WARD_CHECK(v.permanent && v.locked && v.count == p.deny);
            t = issue(&s, user, t.request + 1);
            t.scope = AC_RESET_FAILURE;
            WARD_CHECK(!ac_fail_clear(&s, &user, at(90000), &t) && !s.count);
        }
    }
    return 0;
}

static int clear_and_rebuild(void)
{
    ac_fail_policy p = policy;
    p.deny = 1;
    p.duration = 0;
    ac_fail_state s = {0};
    ac_fail_view v;
    WARD_CHECK(!ac_fail_init(&s, &user, &p, at(1)));
    ac_fail_ticket old = issue(&s, user, 2), f = issue(&s, user, 1);
    WARD_CHECK(!ac_fail_step(&s, &user, at(2), &f, AC_FAIL_WRONG));
    QUERY(at(5000));
    WARD_CHECK(v.locked && v.permanent && !v.remaining);
    ac_fail_target blocked = user;
    blocked.disabled = blocked.marked = blocked.expired = 1;
    ac_fail_ticket reset = issue(&s, blocked, 3);
    SAME(ac_fail_clear(&s, &blocked, at(5000), &reset), AC_FAIL_CONFLICT);
    reset.scope = AC_RESET_FAILURE;
    SAME(ac_fail_step(&s, &blocked, at(5000), &reset, AC_FAIL_SUCCESS), AC_FAIL_CONFLICT);
    ac_fail_target changed = blocked;
    changed.owner.account++;
    SAME(ac_fail_clear(&s, &changed, at(5000), &reset), AC_FAIL_CONFLICT);
    WARD_CHECK(!ac_fail_clear(&s, &blocked, at(5000), &reset));
    SAME(ac_fail_clear(&s, &blocked, at(5000), &reset), AC_FAIL_REPEAT);
    SAME(ac_fail_query(&s, &blocked, at(5001), &v), AC_FAIL_OK);
    WARD_CHECK(!v.locked && !v.count && v.disabled && v.marked && v.expired);
    SAME(ac_fail_step(&s, &user, at(5001), &old, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
    f = issue(&s, blocked, 4);
    SAME(ac_fail_step(&s, &blocked, at(5002), &f, AC_FAIL_WRONG), AC_FAIL_LOCKED);

    ac_fail_target rebuilt = user;
    rebuilt.owner.account++;
    rebuilt.owner.serial++;
    ac_fail_state fresh = {0};
    WARD_CHECK(!ac_fail_init(&fresh, &rebuilt, &p, at(1)));
    s = fresh;
    SAME(ac_fail_step(&s, &rebuilt, at(2), &old, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
    SAME(ac_fail_query(&s, &user, at(2), &v), AC_FAIL_CONFLICT);
    WARD_CHECK(!v.count && !v.revision);
    f = issue(&s, rebuilt, 5);
    WARD_CHECK(!ac_fail_step(&s, &rebuilt, at(3), &f, AC_FAIL_WRONG));
    SAME(ac_fail_step(&s, &rebuilt, at(4), &old, AC_FAIL_SUCCESS), AC_FAIL_CONFLICT);
    SAME(ac_fail_clear(&s, &rebuilt, at(4), &reset), AC_FAIL_CONFLICT);
    WARD_CHECK(s.count == 1);
    return 0;
}

static int modes_and_root(void)
{
    for (int mode = 0; mode <= 1; ++mode) {
        ac_fail_state s = {0};
        ac_fail_view v;
        ac_fail_policy p = policy;
        p.persistent = (uint8_t)mode;
        WARD_CHECK(!ac_fail_init(&s, &user, &p, at(1)));
        ac_fail_ticket ticket = issue(&s, user, 1);
        WARD_CHECK(!ac_fail_step(&s, &user, at(2), &ticket, AC_FAIL_WRONG));
        WARD_CHECK(!ac_fail_checkpoint(&s, at(3)) && s.count == 1);
        ac_fail_ticket old = issue(&s, user, 2);
        ticket = issue(&s, user, 3);
        ticket.scope = AC_CHANGE_MODE;
        SAME(ac_fail_migrate(&s, &user, at(4), &ticket, 4), AC_FAIL_CONFLICT);
        WARD_CHECK(!ac_fail_migrate(&s, &user, at(4), &ticket, 5));
        ac_fail_target active = user;
        active.config = 5;
        WARD_CHECK(s.count == 1 && s.policy.persistent != mode);
        SAME(ac_fail_step(&s, &active, at(5), &old, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
        SAME(ac_fail_query(&s, &active, offline(2, 0), &v), AC_FAIL_CONFLICT);
        old = issue(&s, active, 4);
        WARD_CHECK(!ac_fail_checkpoint(&s, offline(2, 0)));
        SAME(ac_fail_step(&s, &active, offline(2, 1), &old, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
        WARD_CHECK(s.count == (uint32_t)!mode);
    }
    ac_fail_target root = user;
    root.uid = 0;
    root.marked = 1;
    for (unsigned i = 0; i < 3; ++i) {
        ac_fail_state s = {0};
        ac_fail_policy p = policy;
        p.deny = 1;
        p.even_deny_root = i > 0;
        p.root_override = i == 2;
        p.root_duration = i == 2 ? 42 : 0;
        WARD_CHECK(!ac_fail_init(&s, &root, &p, at(0)));
        ac_fail_ticket t = issue(&s, root, 1);
        SAME(ac_fail_step(&s, &root, at(1), &t, AC_FAIL_WRONG), AC_FAIL_LOCKED);
        root.marked = 0;
        t = issue(&s, root, 2);
        WARD_CHECK(!ac_fail_step(&s, &root, at(2), &t, AC_FAIL_WRONG));
        WARD_CHECK(s.remaining == (i == 0 ? 0 : i == 1 ? 300 : 42));
        root.marked = 1;
    }
    return 0;
}

static int clock_edges(void)
{
    ac_fail_state s = {0};
    ac_fail_view v;
    WARD_CHECK(!ac_fail_init(&s, &user, &policy, at(0)));
    for (uint64_t i = 1; i <= 4; ++i) {
        ac_fail_ticket f = issue(&s, user, i);
        WARD_CHECK(!ac_fail_step(&s, &user, at(10), &f, AC_FAIL_WRONG));
    }
    WARD_CHECK(!ac_fail_checkpoint(&s, at(110)));
    WARD_CHECK(!ac_fail_checkpoint(&s, offline(2, 0)));
    WARD_CHECK(!ac_fail_checkpoint(&s, offline(2, 10)));
    WARD_CHECK(!ac_fail_checkpoint(&s, offline(2, 10)));
    WARD_CHECK(s.unknown_boots == 1 && s.entries[0].age == 110 && s.waited == 10);
    QUERY(offline(2, 799));
    WARD_CHECK(v.count == 4 && v.clock_alert);
    QUERY(offline(2, 800));
    WARD_CHECK(!v.count);
    QUERY(offline(2, 801));
    WARD_CHECK(!v.count);

    /* Time recovery reconciles prior events once, never resurrecting old IDs. */
    ac_fail_state pending = s;
    ac_fail_time sync = {2, 12, 10910, AC_TIME_RESTORED};
    WARD_CHECK(!ac_fail_checkpoint(&s, sync) && !s.count && !s.unknown_boots);
    ac_fail_ticket retry = issue(&s, user, 3);
    SAME(ac_fail_step(&s, &user, sync, &retry, AC_FAIL_WRONG), AC_FAIL_REPEAT);
    s = pending;
    ac_fail_ticket next = issue(&s, user, 5);
    WARD_CHECK(!ac_fail_step(&s, &user, offline(2, 11), &next, AC_FAIL_WRONG));
    WARD_CHECK(!ac_fail_checkpoint(&s, sync));
    QUERY(sync);
    WARD_CHECK(v.locked && v.remaining == 299);
    ac_fail_time jump = {2, 13, 20000, AC_TIME_TRUSTED};
    WARD_CHECK(!ac_fail_checkpoint(&s, jump));
    QUERY(jump);
    WARD_CHECK(v.clock_alert && v.remaining == 298);
    jump.mono++;
    jump.wall = 99;
    WARD_CHECK(!ac_fail_checkpoint(&s, jump));
    WARD_CHECK(s.remaining == 297 && !s.at.wall);
    SAME(ac_fail_checkpoint(&s, offline(2, 13)), AC_FAIL_RESTRICT);
    SAME(ac_fail_checkpoint(&s, at(14)), AC_FAIL_RESTRICT);

    /* When downtime cannot be measured, start one conservative full period. */
    WARD_CHECK(!ac_fail_checkpoint(&s, offline(3, 7)));
    WARD_CHECK(s.remaining == 300 && s.fallback && s.waited == 7);
    WARD_CHECK(!ac_fail_checkpoint(&s, offline(3, 107)));
    WARD_CHECK(!ac_fail_checkpoint(&s, offline(4, 50)));
    WARD_CHECK(s.remaining == 150 && s.waited == 157);
    sync = (ac_fail_time){4, 51, 50000, AC_TIME_RESTORED};
    WARD_CHECK(!ac_fail_checkpoint(&s, sync));
    WARD_CHECK(s.remaining == 149 && s.fallback);
    QUERY(offline(4, 199));
    WARD_CHECK(v.locked && v.remaining == 1);
    QUERY(offline(4, 200));
    WARD_CHECK(!v.locked && !v.count);

    ac_fail_policy p = policy;
    p.deny = 1;
    s = (ac_fail_state){0};
    WARD_CHECK(!ac_fail_init(&s, &user, &p, at(5)));
    next = issue(&s, user, 1);
    WARD_CHECK(!ac_fail_step(&s, &user, at(5), &next, AC_FAIL_WRONG));
    WARD_CHECK(!ac_fail_checkpoint(&s, (ac_fail_time){2, 0, 10304, AC_TIME_TRUSTED}));
    WARD_CHECK(s.remaining == 1);
    WARD_CHECK(!ac_fail_checkpoint(&s, (ac_fail_time){2, 1, 10305, AC_TIME_TRUSTED}));
    WARD_CHECK(!s.count);
    return 0;
}

static int clock_limits(void)
{
    for (unsigned i = 0; i < 2; ++i) {
        ac_fail_state s = {0};
        ac_fail_policy p = policy;
        p.max_wait = i ? 30 : 500;
        p.max_boots = i ? 4 : 2;
        WARD_CHECK(!ac_fail_init(&s, &user, &p, at(1)));
        ac_fail_ticket a = issue(&s, user, 1);
        WARD_CHECK(!ac_fail_step(&s, &user, at(2), &a, AC_FAIL_WRONG));
        WARD_CHECK(!ac_fail_checkpoint(&s, offline(2, 0)));
        WARD_CHECK(!ac_fail_checkpoint(&s, offline(2, 25)));
        WARD_CHECK(!s.restricted);
        WARD_CHECK(!ac_fail_checkpoint(&s, offline(3, 5)));
        ac_fail_view v;
        QUERY(offline(3, 5));
        WARD_CHECK(v.restricted && v.clock_alert && s.waited == 30);
        a = issue(&s, user, 2);
        SAME(ac_fail_step(&s, &user, offline(3, 6), &a, AC_FAIL_WRONG), AC_FAIL_RESTRICT);
        SAME(ac_fail_step(&s, &user, offline(3, 6), &a, AC_FAIL_NEUTRAL), AC_FAIL_RESTRICT);
        ac_fail_time restored = {3, 6, 10035, AC_TIME_RESTORED};
        QUERY(restored);
        WARD_CHECK(v.restricted && v.clock_alert);
        WARD_CHECK(!ac_fail_checkpoint(&s, restored));
        QUERY(restored);
        WARD_CHECK(!v.restricted && !v.clock_alert && v.count == 1);
    }
    return 0;
}

static int late_checkpoint(void)
{
    for (unsigned i = 0; i < 6; ++i) {
        ac_fail_state s = {0};
        ac_fail_policy p = policy;
        p.max_wait = i == 2 ? 900 : i == 3 ? 901 : 10;
        p.max_boots = i == 4 ? 1 : 4;
        if (i == 4)
            p.max_wait = 1000;
        if (i == 5)
            p.deny = 1;
        WARD_CHECK(!ac_fail_init(&s, &user, &p, at(0)));
        ac_fail_ticket a = issue(&s, user, 1);
        WARD_CHECK(!ac_fail_step(&s, &user, at(0), &a, AC_FAIL_WRONG));
        if (i == 5) {
            WARD_CHECK(!ac_fail_checkpoint(&s, offline(2, 7)) && !s.restricted);
            WARD_CHECK(!ac_fail_checkpoint(&s, offline(3, 301)));
        } else {
            WARD_CHECK(!ac_fail_checkpoint(&s, offline(2, i == 0 ? 10 : 902)));
        }
        WARD_CHECK(s.restricted == (i != 2 && i != 3));
        WARD_CHECK(s.count == (i == 0));
        if (!i)
            WARD_CHECK(s.waited == 10 && s.unknown_boots == 1);
    }
    ac_fail_state s = {0};
    WARD_CHECK(!ac_fail_init(&s, &user, &policy, at(0)));
    ac_fail_state saved = s;
    WARD_CHECK(!ac_fail_checkpoint(&s, (ac_fail_time){2, 9, 10007, AC_TIME_TRUSTED}));
    WARD_CHECK(s.at.quality == AC_TIME_TRUSTED);
    s = saved;
    WARD_CHECK(!ac_fail_checkpoint(&s, (ac_fail_time){2, 9, 10006, AC_TIME_TRUSTED}));
    WARD_CHECK(!s.at.wall);
    s = saved;
    WARD_CHECK(!ac_fail_checkpoint(&s, (ac_fail_time){2, UINT64_MAX, 10006, AC_TIME_RESTORED}));
    WARD_CHECK(!s.at.wall);
    return 0;
}

static int neutral_validation(void)
{
    ac_fail_state s = {0};
    s.entries[AC_FAIL_CAP - 1].source = 1;
    SAME(ac_fail_init(&s, &user, &policy, at(1)), AC_FAIL_CONFLICT);
    s = (ac_fail_state){0};
    s.policy.root_override = 1;
    SAME(ac_fail_init(&s, &user, &policy, at(1)), AC_FAIL_CONFLICT);
    s = (ac_fail_state){0};
    WARD_CHECK(!ac_fail_init(&s, &user, &policy, at(1)));
    ac_fail_ticket a = issue(&s, user, 1);
    SAME(ac_fail_step(NULL, &user, at(1), &a, AC_FAIL_NEUTRAL), AC_FAIL_ARGUMENT);
    SAME(ac_fail_step(&s, &user, at(1), NULL, AC_FAIL_NEUTRAL), AC_FAIL_ARGUMENT);
    SAME(ac_fail_step(&s, &user, at(0), &a, AC_FAIL_NEUTRAL), AC_FAIL_RESTRICT);
    a.target.binding++;
    SAME(ac_fail_step(&s, &user, at(1), &a, AC_FAIL_NEUTRAL), AC_FAIL_CONFLICT);
    a = issue(&s, user, 1);
    a.scope = AC_RESET_FAILURE;
    SAME(ac_fail_step(&s, &user, at(1), &a, AC_FAIL_NEUTRAL), AC_FAIL_CONFLICT);
    a = issue(&s, user, 1);
    a.boot++;
    SAME(ac_fail_step(&s, &user, at(1), &a, AC_FAIL_NEUTRAL), AC_FAIL_CONFLICT);
    a = issue(&s, user, 1);
    WARD_CHECK(!ac_fail_step(&s, &user, at(1), &a, AC_FAIL_WRONG));
    SAME(ac_fail_step(&s, &user, at(1), &a, AC_FAIL_NEUTRAL), AC_FAIL_REPEAT);
    s.seen = 0;
    SAME(ac_fail_step(&s, &user, at(1), &a, AC_FAIL_NEUTRAL), AC_FAIL_CORRUPT);
    return 0;
}

static int boundaries(void)
{
    ac_fail_state s = {0};
    ac_fail_view v;
    SAME(ac_fail_init(NULL, &user, &policy, at(2)), AC_FAIL_ARGUMENT);
    SAME(ac_fail_init(&s, NULL, &policy, at(2)), AC_FAIL_ARGUMENT);
    SAME(ac_fail_init(&s, &user, NULL, at(2)), AC_FAIL_ARGUMENT);
    SAME(ac_fail_checkpoint(NULL, at(2)), AC_FAIL_ARGUMENT);
    SAME(ac_fail_query(NULL, &user, at(2), &v), AC_FAIL_ARGUMENT);
    const ac_fail_time bad[] = {
        {1, 1, 1, AC_TIME_UNKNOWN}, {1, 1, 0, AC_TIME_TRUSTED}, {1, 1, 1, AC_TIME_INVALID}, {0}};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        SAME(ac_fail_checkpoint(&s, bad[i]), AC_FAIL_ARGUMENT);
        SAME(ac_fail_query(&s, &user, bad[i], &v), AC_FAIL_ARGUMENT);
    }
    ac_fail_policy p = policy;
    p.interval = 0;
    SAME(ac_fail_init(&s, &user, &p, at(2)), AC_FAIL_ARGUMENT);
    p = policy;
    p.max_boots = 0;
    SAME(ac_fail_init(&s, &user, &p, at(2)), AC_FAIL_ARGUMENT);
    p = policy;
    p.root_duration = 1;
    SAME(ac_fail_init(&s, &user, &p, at(2)), AC_FAIL_ARGUMENT);
    p = policy;
    p.deny = 1;
    ac_fail_time restored = {1, 2, 10002, AC_TIME_RESTORED};
    WARD_CHECK(!ac_fail_init(&s, &user, &p, restored));
    ac_fail_ticket t = issue(&s, user, 1);
    SAME(ac_fail_query(&s, &user, at(1), &v), AC_FAIL_RESTRICT);
    SAME(ac_fail_step(&s, &user, at(1), &t, AC_FAIL_WRONG), AC_FAIL_RESTRICT);
    SAME(ac_fail_migrate(&s, &user, at(2), &t, 5), AC_FAIL_CONFLICT);
    ac_fail_target other = user;
#define CHANGED(field, value, result)                                                              \
    do {                                                                                           \
        other = user;                                                                              \
        other.field = value;                                                                       \
        SAME(ac_fail_step(&s, &other, at(2), &t, AC_FAIL_WRONG), result);                          \
    } while (0)
    CHANGED(owner.domain.root, 1, AC_FAIL_CONFLICT);
    CHANGED(owner.domain.id, 1, AC_FAIL_CONFLICT);
    CHANGED(owner.serial, 1, AC_FAIL_CONFLICT);
    CHANGED(owner.domain.ns, 0, AC_FAIL_ARGUMENT);
    CHANGED(owner.domain.id, 0, AC_FAIL_ARGUMENT);
    CHANGED(owner.serial, 0, AC_FAIL_ARGUMENT);
    CHANGED(uid, UINT32_MAX, AC_FAIL_ARGUMENT);
    CHANGED(uid, 0, AC_FAIL_CONFLICT);
    CHANGED(uid, 12, AC_FAIL_CONFLICT);
    CHANGED(config, 5, AC_FAIL_CONFLICT);
    CHANGED(binding, 0, AC_FAIL_ARGUMENT);
    CHANGED(credential, 0, AC_FAIL_ARGUMENT);
    CHANGED(marked, 2, AC_FAIL_ARGUMENT);
    CHANGED(disabled, 2, AC_FAIL_ARGUMENT);
    CHANGED(expired, 2, AC_FAIL_ARGUMENT);
    CHANGED(marked, 1, AC_FAIL_CONFLICT);
    CHANGED(disabled, 1, AC_FAIL_CONFLICT);
    CHANGED(expired, 1, AC_FAIL_CONFLICT);
#undef CHANGED
    other = user;
    other.expired = 1;
    t.target = other;
    SAME(ac_fail_step(&s, &other, at(2), &t, AC_FAIL_WRONG), AC_FAIL_LOCKED);
    other.expired = 0;
    other.disabled = 1;
    t.target = other;
    SAME(ac_fail_step(&s, &other, at(2), &t, AC_FAIL_WRONG), AC_FAIL_LOCKED);
    t = issue(&s, user, 0);
    SAME(ac_fail_step(&s, &user, at(2), &t, AC_FAIL_WRONG), AC_FAIL_ARGUMENT);
    t.request = 1;
    t.source = 0;
    SAME(ac_fail_step(&s, &user, at(2), &t, AC_FAIL_WRONG), AC_FAIL_ARGUMENT);
    t.source = 1;
    t.revision = 0;
    SAME(ac_fail_step(&s, &user, at(2), &t, AC_FAIL_WRONG), AC_FAIL_ARGUMENT);
    t.revision = 1;
    WARD_CHECK(!ac_fail_step(&s, &user, at(2), &t, AC_FAIL_WRONG));
    s.revision = UINT64_MAX;
    SAME(ac_fail_checkpoint(&s, at(302)), AC_FAIL_LIMIT);
    return 0;
}

static int rejects(void)
{
    ac_fail_state s = {0};
    ac_fail_policy p = policy;
    ac_fail_view v;
    p.deny = 0;
    SAME(ac_fail_init(&s, &user, &p, at(1)), AC_FAIL_ARGUMENT);
    p.deny = AC_FAIL_CAP + 1;
    SAME(ac_fail_init(&s, &user, &p, at(1)), AC_FAIL_ARGUMENT);
    p = policy;
    p.max_wait = 0;
    SAME(ac_fail_init(&s, &user, &p, at(1)), AC_FAIL_ARGUMENT);
    SAME(ac_fail_init(&s, &user, &policy, offline(0, 0)), AC_FAIL_ARGUMENT);
    SAME(ac_fail_query(&s, &user, at(1), &v), AC_FAIL_CORRUPT);
    SAME(ac_fail_query(&s, &user, at(1), NULL), AC_FAIL_ARGUMENT);
    WARD_CHECK(!ac_fail_init(&s, &user, &policy, at(0)));
    SAME(ac_fail_init(&s, &user, &policy, at(0)), AC_FAIL_CONFLICT);
    ac_fail_ticket a = issue(&s, user, 1);
    SAME(ac_fail_step(&s, &user, at(1), NULL, AC_FAIL_WRONG), AC_FAIL_ARGUMENT);
    SAME(ac_fail_step(&s, &user, at(1), &a, AC_FAIL_INVALID), AC_FAIL_ARGUMENT);
    ac_fail_target t = user;
    ++t.credential;
    SAME(ac_fail_step(&s, &t, at(1), &a, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
    t = user;
    t.binding++;
    SAME(ac_fail_step(&s, &t, at(1), &a, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
    t = user;
    ++t.owner.domain.ns;
    SAME(ac_fail_query(&s, &t, at(1), &v), AC_FAIL_CONFLICT);
    t = user;
    t.config = 0;
    SAME(ac_fail_query(&s, &t, at(1), &v), AC_FAIL_ARGUMENT);
    a.revision++;
    SAME(ac_fail_step(&s, &user, at(1), &a, AC_FAIL_WRONG), AC_FAIL_CONFLICT);
    a.revision = s.revision = UINT64_MAX;
    SAME(ac_fail_step(&s, &user, at(1), &a, AC_FAIL_WRONG), AC_FAIL_LIMIT);
    SAME(ac_fail_checkpoint(&s, offline(2, 0)), AC_FAIL_LIMIT);
    a.revision = s.revision = 1;
    WARD_CHECK(!ac_fail_step(&s, &user, at(1), &a, AC_FAIL_WRONG));
    ac_fail_state good = s;
    for (unsigned i = 0; i < 12; ++i) {
        s = good;
        switch (i) {
        case 0:
            s.count = AC_FAIL_CAP + 1;
            break;
        case 1:
            s.entries[0].request = 2;
            break;
        case 2:
            s.entries[0].age = policy.interval;
            break;
        case 3:
            s.remaining = 1;
            break;
        case 4:
            s.entries[1] = s.entries[0];
            ++s.count;
            break;
        case 5:
            s.seen = 0;
            break;
        case 6:
            s.barrier = s.revision + 1;
            break;
        case 7:
            s.waited = 1;
            break;
        case 8:
            s.owner.account = 0;
            break;
        case 9:
            s.at.wall++;
            break;
        case 10:
            s.policy.deny = 1;
            break;
        default:
            s.unknown_boots = policy.max_boots;
            break;
        }
        SAME(ac_fail_query(&s, &user, at(1), &v), AC_FAIL_CORRUPT);
        SAME(ac_fail_checkpoint(&s, at(1)), AC_FAIL_CORRUPT);
        WARD_CHECK(!v.revision);
    }
    return 0;
}

int main(void)
{
    WARD_CHECK(!window());
    WARD_CHECK(!concurrency());
    WARD_CHECK(!threshold());
    WARD_CHECK(!clear_and_rebuild());
    WARD_CHECK(!modes_and_root());
    WARD_CHECK(!clock_edges());
    WARD_CHECK(!clock_limits());
    WARD_CHECK(!late_checkpoint());
    WARD_CHECK(!neutral_validation());
    WARD_CHECK(!boundaries());
    WARD_CHECK(!rejects());
    return 0;
}
