#include "failure.h"

#include <string.h>

static int same_owner(ac_owner a, ac_owner b)
{
    return a.domain.root == b.domain.root && a.domain.ns == b.domain.ns &&
           a.domain.id == b.domain.id && a.account == b.account && a.serial == b.serial;
}

static int valid_owner(ac_owner a)
{
    return a.domain.root && a.domain.ns && a.domain.id && a.account && a.serial;
}

static int valid_target(const ac_fail_target *t)
{
    return t && valid_owner(t->owner) && t->config && t->binding && t->credential &&
           t->uid < UINT32_MAX && t->disabled <= 1 && t->marked <= 1 && t->expired <= 1;
}

static int same_target(const ac_fail_target *a, const ac_fail_target *b)
{
    return same_owner(a->owner, b->owner) && a->config == b->config &&
           a->credential == b->credential && a->binding == b->binding && a->uid == b->uid &&
           a->disabled == b->disabled && a->marked == b->marked && a->expired == b->expired;
}

static int valid_policy(const ac_fail_policy *p)
{
    return p && p->deny && p->deny <= AC_FAIL_CAP && p->interval && p->max_boots && p->max_wait &&
           p->persistent <= 1 && p->even_deny_root <= 1 && p->root_override <= 1 &&
           (p->root_override || !p->root_duration);
}

static int valid_time(ac_fail_time t)
{
    return t.boot &&
           (t.quality == AC_TIME_UNKNOWN
                ? !t.wall
                : (t.quality == AC_TIME_TRUSTED || t.quality == AC_TIME_RESTORED) && t.wall);
}

static uint64_t duration(const ac_fail_state *s)
{
    return s->root && s->policy.root_override ? s->policy.root_duration : s->policy.duration;
}

static uint8_t exempt(const ac_fail_state *s)
{
    return s->root && !s->policy.even_deny_root;
}

static uint8_t locked(const ac_fail_state *s)
{
    return s->count == s->policy.deny;
}

/* IDs come from one durable per-owner issuer. A gap outside the replay
 * horizon is rejected, never treated as a fresh finalization. */
static ac_fail_rc replay(const ac_fail_state *s, uint64_t id)
{
    if (id > s->highest)
        return AC_FAIL_OK;
    uint64_t distance = s->highest - id;
    if (distance >= 64)
        return AC_FAIL_STALE;
    return s->seen & (UINT64_C(1) << distance) ? AC_FAIL_REPEAT : AC_FAIL_OK;
}

static void remember(ac_fail_state *s, uint64_t id)
{
    if (id > s->highest) {
        uint64_t shift = id - s->highest;
        s->seen = shift < 64 ? s->seen << shift : 0;
        s->highest = id;
    }
    s->seen |= UINT64_C(1) << (s->highest - id);
}

static int valid_state(const ac_fail_state *s)
{
    if (!valid_owner(s->owner) || !valid_policy(&s->policy) || !s->config || !valid_time(s->at) ||
        s->at.quality == AC_TIME_RESTORED || (s->at.wall && s->at.wall != s->last_wall) ||
        !s->barrier || s->barrier > s->revision || s->count > s->policy.deny || s->root > 1 ||
        s->fallback > 1 || s->restricted > 1 || (exempt(s) && s->count) ||
        (s->highest ? !(s->seen & 1) : s->seen != 0))
        return 0;
    if (locked(s)) {
        if (s->remaining > duration(s) || (!!s->remaining != !!duration(s)) ||
            (s->fallback && !s->remaining))
            return 0;
    } else if (s->remaining || s->fallback) {
        return 0;
    }
    if ((!s->unknown_boots && s->waited) ||
        (s->unknown_boots && (!s->count || !s->policy.persistent)) ||
        (!s->restricted &&
         (s->waited >= s->policy.max_wait || s->unknown_boots >= s->policy.max_boots)))
        return 0;
    for (uint32_t i = 0; i < s->count; ++i) {
        const ac_fail_entry *e = &s->entries[i];
        if (!e->request || !e->source || !e->boot || e->boot > s->at.boot ||
            e->wall > s->last_wall || replay(s, e->request) == AC_FAIL_OK ||
            (!locked(s) && e->age >= s->policy.interval))
            return 0;
        for (uint32_t j = 0; j < i; ++j)
            if (e->request == s->entries[j].request)
                return 0;
    }
    return 1;
}

static ac_fail_rc validate(const ac_fail_state *s, const ac_fail_target *current, ac_fail_time now)
{
    if (!s || !valid_target(current) || !valid_time(now))
        return AC_FAIL_ARGUMENT;
    if (!valid_state(s))
        return AC_FAIL_CORRUPT;
    if (!same_owner(s->owner, current->owner) || s->config != current->config ||
        s->root != (current->uid == 0) || now.boot != s->at.boot)
        return AC_FAIL_CONFLICT;
    return AC_FAIL_OK;
}

static uint64_t add_age(uint64_t age, uint64_t delta)
{
    return delta > UINT64_MAX - age ? UINT64_MAX : age + delta;
}

static void forget_failures(ac_fail_state *s)
{
    memset(s->entries, 0, sizeof(s->entries));
    s->count = 0;
    s->remaining = 0;
    s->fallback = 0;
    s->unknown_boots = 0;
    s->waited = 0;
}

/* Use the paired samples to detect jumps. A subsequent ordinary sample
 * cannot silently promote a frozen wall clock back to trusted. */
static int trusted(const ac_fail_state *s, ac_fail_time now)
{
    if (!now.wall || now.wall < s->last_wall)
        return 0;
    if (s->at.boot != now.boot && s->last_wall) {
        uint64_t wall = now.wall - s->last_wall;
        if (wall < now.mono && now.mono - wall > s->policy.tolerance)
            return 0;
    }
    if (now.quality == AC_TIME_RESTORED)
        return 1;
    if (!s->at.wall)
        return 0;
    if (s->at.boot != now.boot)
        return 1;
    uint64_t change = now.wall - s->at.wall;
    uint64_t elapsed = now.mono - s->at.mono;
    return (change > elapsed ? change - elapsed : elapsed - change) <= s->policy.tolerance;
}

/* Old events are retained under a live lock, even past the counting window.
 * When UTC becomes usable, reconcile only previous boots; in-boot time is
 * always monotonic. A lower bound never decreases. */
static void age_entries(ac_fail_state *s, ac_fail_time now, uint64_t delta)
{
    uint32_t kept = 0;
    for (uint32_t i = 0; i < s->count; ++i) {
        ac_fail_entry e = s->entries[i];
        e.age = add_age(e.age, delta);
        if (now.wall && e.wall && e.boot != now.boot && (s->at.boot != now.boot || !s->at.wall) &&
            now.wall - e.wall > e.age)
            e.age = now.wall - e.wall;
        if (locked(s) || e.age < s->policy.interval)
            s->entries[kept++] = e;
    }
    if (kept < s->count)
        memset(s->entries + kept, 0, (s->count - kept) * sizeof(s->entries[0]));
    s->count = kept;
}

static ac_fail_rc advance_lock(ac_fail_state *s, ac_fail_time now, uint64_t delta, int reboot)
{
    if (!s->remaining)
        return AC_FAIL_OK;
    if (reboot && !s->fallback) {
        if (!now.wall || !s->at.wall) {
            s->fallback = 1;
            s->remaining = duration(s);
            return AC_FAIL_OK;
        }
        uint64_t wall_delta = now.wall - s->at.wall;
        if (wall_delta > delta)
            delta = wall_delta;
    }
    if (delta < s->remaining) {
        s->remaining -= delta;
    } else {
        if (s->revision == UINT64_MAX)
            return AC_FAIL_LIMIT;
        forget_failures(s);
        s->barrier = ++s->revision;
    }
    return AC_FAIL_OK;
}

/* Account for limits before pruning. The last surviving event determines
 * when a below-threshold state resolves. Even a late first checkpoint must
 * observe an earlier limit crossing. At the exact instant of expiry nothing
 * remains pending. An unmeasurable lock starts its full wait at discovery. */
static void limits(ac_fail_state *s, uint64_t delta, int reboot)
{
    if (!s->policy.persistent || !s->count || (locked(s) && !s->remaining))
        return;
    if (reboot)
        s->unknown_boots = add_age(s->unknown_boots, 1);
    if (!s->unknown_boots)
        return;
    uint64_t left = s->remaining;
    if (!locked(s)) {
        for (uint32_t i = 0; i < s->count; ++i) {
            uint64_t until = s->policy.interval - s->entries[i].age;
            if (until > left)
                left = until;
        }
    }
    int full_wait = locked(s) && reboot && !s->fallback;
    uint64_t before = s->waited;
    s->waited = add_age(before, delta);
    if (s->unknown_boots >= s->policy.max_boots ||
        (s->waited >= s->policy.max_wait &&
         (full_wait || before >= s->policy.max_wait || s->policy.max_wait - before < left)))
        s->restricted = 1;
}

static ac_fail_rc advance(ac_fail_state *s, ac_fail_time now, int checkpoint)
{
    int reboot = now.boot != s->at.boot;
    if (now.boot < s->at.boot || (!reboot && now.mono < s->at.mono))
        return AC_FAIL_RESTRICT;
    uint64_t delta = reboot ? now.mono : now.mono - s->at.mono;
    int restored = now.quality == AC_TIME_RESTORED;
    if (trusted(s, now)) {
        now.quality = AC_TIME_TRUSTED;
        s->last_wall = now.wall;
    } else {
        now.quality = AC_TIME_UNKNOWN;
        now.wall = 0;
    }
    if (reboot) {
        if (s->revision == UINT64_MAX)
            return AC_FAIL_LIMIT;
        s->barrier = ++s->revision;
        if (!s->policy.persistent) {
            forget_failures(s);
            s->seen = s->highest = 0;
        }
    }
    if (!now.wall)
        limits(s, delta, reboot);
    uint64_t elapsed = delta;
    if (reboot && now.wall && s->at.wall && now.wall - s->at.wall > elapsed)
        elapsed = now.wall - s->at.wall;
    age_entries(s, now, elapsed);
    ac_fail_rc rc = advance_lock(s, now, delta, reboot);
    if (rc != AC_FAIL_OK)
        return rc;
    if (checkpoint && restored && now.wall)
        s->restricted = 0;

    if (!s->count || !s->policy.persistent || now.wall || (locked(s) && !s->remaining))
        s->unknown_boots = s->waited = 0;
    s->at = now;
    return AC_FAIL_OK;
}

/* Check every member, not padding bytes with indeterminate values. */
static int empty(const ac_fail_state *s)
{
    const ac_fail_policy *p = &s->policy;
    uint64_t used = s->owner.domain.root | s->owner.domain.ns | s->owner.domain.id |
                    s->owner.serial | s->owner.account | p->deny | p->persistent |
                    p->even_deny_root | p->root_override | p->interval | p->duration |
                    p->root_duration | p->max_boots | p->max_wait | p->tolerance | s->at.boot |
                    s->at.mono | s->at.wall | (uint64_t)s->at.quality | s->config | s->revision |
                    s->barrier | s->highest | s->seen | s->remaining | s->last_wall |
                    s->unknown_boots | s->waited | s->root | s->fallback | s->restricted | s->count;
    for (uint32_t i = 0; i < AC_FAIL_CAP; ++i) {
        const ac_fail_entry *e = &s->entries[i];
        used |= e->request | e->source | e->boot | e->age | e->wall;
    }
    return !used;
}

ac_fail_rc ac_fail_init(ac_fail_state *s, const ac_fail_target *target,
                        const ac_fail_policy *policy, ac_fail_time now)
{
    if (!s || !valid_target(target) || !valid_policy(policy) || !valid_time(now))
        return AC_FAIL_ARGUMENT;
    if (!empty(s))
        return AC_FAIL_CONFLICT;
    if (now.quality == AC_TIME_RESTORED)
        now.quality = AC_TIME_TRUSTED;
    *s = (ac_fail_state){.owner = target->owner,
                         .policy = *policy,
                         .at = now,
                         .config = target->config,
                         .revision = 1,
                         .barrier = 1,
                         .root = target->uid == 0,
                         .last_wall = now.wall};
    return AC_FAIL_OK;
}

ac_fail_rc ac_fail_checkpoint(ac_fail_state *s, ac_fail_time now)
{
    if (!s || !valid_time(now))
        return AC_FAIL_ARGUMENT;
    if (!valid_state(s))
        return AC_FAIL_CORRUPT;
    ac_fail_state next = *s;
    ac_fail_rc result = advance(&next, now, 1);
    if (result == AC_FAIL_OK)
        *s = next;
    return result;
}

ac_fail_rc ac_fail_query(const ac_fail_state *s, const ac_fail_target *current, ac_fail_time now,
                         ac_fail_view *view)
{
    if (!view)
        return AC_FAIL_ARGUMENT;
    *view = (ac_fail_view){0};
    ac_fail_rc result = validate(s, current, now);
    if (result != AC_FAIL_OK)
        return result;
    ac_fail_state next = *s;
    result = advance(&next, now, 0);
    if (result != AC_FAIL_OK)
        return result;
    *view = (ac_fail_view){.revision = next.revision,
                           .remaining = next.remaining,
                           .count = next.count,
                           .locked = locked(&next),
                           .permanent = locked(&next) && !next.remaining,
                           .exempt = exempt(&next),
                           .disabled = current->disabled,
                           .marked = current->marked,
                           .expired = current->expired,
                           .clock_alert = !next.at.wall || next.fallback || next.restricted,
                           .restricted = next.restricted};
    return AC_FAIL_OK;
}

static ac_fail_rc prepare(ac_fail_state *next, const ac_fail_state *s, const ac_fail_target *target,
                          ac_fail_time now, const ac_fail_ticket *ticket, ac_fail_scope scope,
                          int allow_merge)
{
    ac_fail_rc rc = validate(s, target, now);
    if (rc != AC_FAIL_OK)
        return rc;
    if (!ticket || !ticket->request || !ticket->source || !ticket->revision)
        return AC_FAIL_ARGUMENT;
    if (ticket->scope != scope || ticket->boot != now.boot || !same_target(target, &ticket->target))
        return AC_FAIL_CONFLICT;
    rc = replay(s, ticket->request);
    if (rc != AC_FAIL_OK)
        return rc;
    *next = *s;
    rc = advance(next, now, 0);
    if (rc != AC_FAIL_OK)
        return rc;
    if (next->restricted)
        return AC_FAIL_RESTRICT;
    if (ticket->revision > next->revision || ticket->revision < next->barrier ||
        (!allow_merge && ticket->revision != next->revision))
        return AC_FAIL_CONFLICT;
    if (next->revision == UINT64_MAX)
        return AC_FAIL_LIMIT;
    ++next->revision;
    remember(next, ticket->request);
    return AC_FAIL_OK;
}

ac_fail_rc ac_fail_step(ac_fail_state *s, const ac_fail_target *current, ac_fail_time now,
                        const ac_fail_ticket *ticket, ac_fail_outcome outcome)
{
    if (outcome != AC_FAIL_WRONG && outcome != AC_FAIL_SUCCESS && outcome != AC_FAIL_NEUTRAL)
        return AC_FAIL_ARGUMENT;
    ac_fail_state next;
    ac_fail_rc rc =
        prepare(&next, s, current, now, ticket, AC_FINAL_RESULT, outcome == AC_FAIL_WRONG);
    if (rc != AC_FAIL_OK)
        return rc;
    if (outcome == AC_FAIL_NEUTRAL)
        return AC_FAIL_IGNORED;
    if (locked(&next) || current->marked || current->disabled || current->expired)
        return AC_FAIL_LOCKED;
    if (outcome == AC_FAIL_SUCCESS) {
        forget_failures(&next);
        next.barrier = next.revision;
    } else if (!exempt(&next)) {
        next.entries[next.count++] = (ac_fail_entry){.request = ticket->request,
                                                     .source = ticket->source,
                                                     .boot = now.boot,
                                                     .wall = next.at.wall};
        if (locked(&next))
            next.remaining = duration(&next);
    }
    *s = next;
    return AC_FAIL_OK;
}

ac_fail_rc ac_fail_clear(ac_fail_state *s, const ac_fail_target *current, ac_fail_time now,
                         const ac_fail_ticket *ticket)
{
    ac_fail_state next;
    ac_fail_rc rc = prepare(&next, s, current, now, ticket, AC_RESET_FAILURE, 0);
    if (rc != AC_FAIL_OK)
        return rc;
    forget_failures(&next);
    next.barrier = next.revision;
    *s = next;
    return AC_FAIL_OK;
}

ac_fail_rc ac_fail_migrate(ac_fail_state *s, const ac_fail_target *current, ac_fail_time now,
                           const ac_fail_ticket *ticket, uint64_t next_config)
{
    ac_fail_state next;
    ac_fail_rc rc = prepare(&next, s, current, now, ticket, AC_CHANGE_MODE, 0);
    if (rc != AC_FAIL_OK)
        return rc;
    if (next_config <= next.config)
        return AC_FAIL_CONFLICT;
    next.config = next_config;
    next.policy.persistent = !next.policy.persistent;
    next.unknown_boots = next.waited = 0;
    next.barrier = next.revision;
    *s = next;
    return AC_FAIL_OK;
}
