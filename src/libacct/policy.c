#include "policy.h"
#include "text.h"

#include <string.h>

static ac_policy_result valid_age(const ac_age *a)
{
    if (a->marked > 1 || a->password_disabled > 1)
        return AC_POLICY_ARGUMENT;
    if (a->last < AC_DAY_NONE || a->minimum < AC_DAY_NONE || a->maximum < AC_DAY_NONE ||
        a->warning < AC_DAY_NONE || a->inactive < AC_DAY_NONE || a->expire < AC_DAY_NONE)
        return AC_POLICY_DATE;
    if (a->maximum >= 0 && a->minimum > a->maximum)
        return AC_POLICY_RANGE;
    /* Empty and zero last are not anchors for a computed calendar date. */
    if (a->last > 0) {
        int64_t room = INT64_MAX - a->last;
        if (a->minimum > room || a->maximum > room ||
            (a->maximum >= 0 && a->inactive > room - a->maximum))
            return AC_POLICY_OVERFLOW;
    }
    return AC_POLICY_OK;
}

static int64_t day(const ac_record *row, size_t i)
{
    return row->fields[i].size ? (int64_t)row->number[i] : AC_DAY_NONE;
}

ac_policy_result ac_age_read(ac_span shadow, ac_span name, ac_age *out)
{
    if (!out)
        return AC_POLICY_ARGUMENT;
    *out = (ac_age){0};
    if (name.size > AC_ID_NAME_MAX || !ac_name_valid(name))
        return AC_POLICY_ARGUMENT;
    /* ac_parse accepts one unterminated record; the line parameter is a
     * diagnostic coordinate, not a row count. Enforce that boundary here. */
    if (!shadow.data || !shadow.size || shadow.size > AC_LINE_BYTES ||
        memchr(shadow.data, '\n', shadow.size) || memchr(shadow.data, '\r', shadow.size))
        return AC_POLICY_RECORD;
    ac_record row = {0};
    if (ac_parse(AC_SHADOW, shadow, 1, &row).error != AC_OK || !row.fields[0].data ||
        !row.fields[0].size)
        return AC_POLICY_RECORD;
    if (row.fields[0].size != name.size || memcmp(row.fields[0].data, name.data, name.size))
        return AC_POLICY_STALE;
    ac_span field = row.fields[1];
    size_t prefix = 0;
    while (prefix < field.size && field.data[prefix] == '!')
        ++prefix;
    ac_age a = {
        day(&row, 2), day(&row, 3), day(&row, 4), day(&row, 5),
        day(&row, 6), day(&row, 7), prefix != 0,  prefix < field.size && field.data[prefix] == '*'};
    ac_policy_result rc = valid_age(&a);
    if (rc == AC_POLICY_OK)
        *out = a;
    return rc;
}

static unsigned age_reasons(const ac_age *age, int64_t today)
{
    unsigned reasons = 0;
    if (age->expire >= 0 && today >= age->expire)
        reasons |= AC_REASON_ACCOUNT_END;
    if (age->expire == 0)
        reasons |= AC_REASON_ZERO_END; /* Ambiguous legacy value: report for migration. */
    if (age->last == AC_DAY_NONE)
        return reasons;
    if (!age->last)
        return reasons | AC_REASON_FIRST;
    int64_t elapsed = today - age->last;
    if (elapsed < age->minimum)
        reasons |= AC_REASON_MINIMUM;
    if (age->maximum >= 0) {
        if (elapsed > age->maximum) {
            reasons |= AC_REASON_MAXIMUM;
            if (age->inactive >= 0 && elapsed - age->maximum > age->inactive)
                reasons |= AC_REASON_INACTIVE;
        } else if (age->maximum - elapsed <= age->warning) {
            reasons |= AC_REASON_WARNING;
        }
    }
    return reasons;
}

ac_policy_result ac_lifecycle(const ac_age *age, int64_t today, unsigned disabled,
                              unsigned failure_locked, ac_life *out)
{
    if (!out)
        return AC_POLICY_ARGUMENT;
    *out = (ac_life){0};
    if (!age || disabled > 1 || failure_locked > 1)
        return AC_POLICY_ARGUMENT;
    ac_policy_result rc = valid_age(age);
    if (rc != AC_POLICY_OK)
        return rc;
    if (today < 0)
        return AC_POLICY_DATE;
    if (age->last > today)
        return AC_POLICY_FUTURE;
    unsigned reasons = age_reasons(age, today);
    if (disabled)
        reasons |= AC_REASON_ADMIN;
    if (age->marked)
        reasons |= AC_REASON_MARKER;
    if (age->password_disabled)
        reasons |= AC_REASON_PASSWORD_DISABLED;
    if (failure_locked)
        reasons |= AC_REASON_FAILURE;
    ac_life_state state = AC_LIFE_NORMAL;
    if (reasons & AC_REASON_ACCOUNT_END)
        state = AC_LIFE_INVALID;
    else if (reasons &
             (AC_REASON_ADMIN | AC_REASON_MARKER | AC_REASON_FAILURE | AC_REASON_PASSWORD_DISABLED))
        state = AC_LIFE_LOCKED;
    else if (reasons & AC_REASON_INACTIVE)
        state = AC_LIFE_EXPIRED;
    else if (reasons & (AC_REASON_FIRST | AC_REASON_MAXIMUM))
        state = AC_LIFE_CHANGE;
    else if (reasons & AC_REASON_WARNING)
        state = AC_LIFE_WARNING;
    unsigned account = reasons & (AC_REASON_ADMIN | AC_REASON_ACCOUNT_END | AC_REASON_ZERO_END);
    *out = (ac_life){state, reasons, account};
    return AC_POLICY_OK;
}

static int same_domain(ac_domain a, ac_domain b)
{
    return a.root == b.root && a.ns == b.ns && a.id == b.id;
}

static int same_owner(ac_owner a, ac_owner b)
{
    return same_domain(a.domain, b.domain) && a.serial == b.serial && a.account == b.account;
}

static int valid_rule(ac_rule rule, ac_rule_value v)
{
    if (!v.source)
        return 0;
    switch (rule) {
    case AC_HISTORY_LOCATION:
    case AC_HISTORY_TRIM:
    case AC_LOCK_LOCATION:
    case AC_LOCK_CLOCK:
        return v.value != 0;
    case AC_LOCK_PERSIST:
    case AC_LOCK_ROOT_EXEMPT:
    case AC_LOCK_ROOT_OVERRIDE:
        return v.value <= 1;
    case AC_LOCK_THRESHOLD:
        return v.value && v.value <= UINT32_MAX;
    case AC_HISTORY_COUNT:
        return v.value <= UINT32_MAX;
    case AC_LOCK_INTERVAL:
    case AC_LOCK_DURATION:
    case AC_LOCK_ROOT_DURATION:
    case AC_LOCK_BOOT_LIMIT:
    case AC_LOCK_WAIT_LIMIT:
    case AC_LOCK_TOLERANCE:
        return v.value <= INT64_MAX;
    default:
        return 0;
    }
}

ac_policy_result ac_policy_resolve(const ac_service_policy *services, size_t count,
                                   uint64_t service, ac_service_policy *out,
                                   ac_policy_conflict *conflict)
{
    if (conflict)
        *conflict = (ac_policy_conflict){0};
    if (!out)
        return AC_POLICY_ARGUMENT;
    *out = (ac_service_policy){0};
    if (!service || (!services && count))
        return AC_POLICY_ARGUMENT;
    if (!count)
        return AC_POLICY_CONFIG;
    if (count > AC_ROWS)
        return AC_POLICY_LIMIT;
    const ac_service_policy *selected = NULL;
    for (size_t i = 0; i < count; ++i) {
        const ac_service_policy *s = &services[i];
        if (!s->domain.root || !s->domain.ns || !s->domain.id || !s->config || !s->service)
            return AC_POLICY_CONFIG;
        if (!same_domain(s->domain, services->domain) || s->config != services->config)
            return AC_POLICY_STALE;
        for (size_t j = 0; j < i; ++j)
            if (services[j].service == s->service)
                return AC_POLICY_CONFIG;
        for (size_t k = 0; k < AC_RULES; ++k) {
            ac_rule_value a = services->rules[k], b = s->rules[k];
            if (!valid_rule((ac_rule)k, b))
                return AC_POLICY_CONFIG;
            if (b.value != a.value) {
                if (conflict)
                    *conflict =
                        (ac_policy_conflict){(ac_rule)k, services->service, s->service, a, b};
                return AC_POLICY_CONFLICT;
            }
        }
        if (s->service == service)
            selected = s;
    }
    if (!selected)
        return AC_POLICY_CONFIG;
    *out = *selected;
    return AC_POLICY_OK;
}

static ac_policy_result channel_cap(const ac_channel_map *map, ac_input_cap *out)
{
    if (!map->required || map->required >= (1u << AC_CHANNELS) ||
        (map->required & (1u << AC_IPMI)) || !map->maxlen || map->maxlen > WARD_INPUT_MAX ||
        (map->measure != AC_CODEPOINTS && map->measure != AC_BYTES))
        return AC_POLICY_CONFIG;
    ac_input_cap cap = {WARD_INPUT_MAX, AC_UTF8};
    for (size_t i = 0; i < AC_CHANNELS; ++i) {
        if (!(map->required & (1u << i)))
            continue;
        ac_channel slot = map->slots[i];
        if (!slot.bytes || slot.charset < AC_UTF8 || slot.charset > AC_PRINTABLE)
            return AC_POLICY_CONFIG;
        if (i == AC_OWN_PAM && cap.bytes > 512)
            cap.bytes = 512;
        if (slot.bytes < cap.bytes)
            cap.bytes = slot.bytes;
        if (slot.charset > cap.charset)
            cap.charset = slot.charset;
    }
    *out = cap;
    return AC_POLICY_OK;
}

ac_policy_result ac_policy_input(const ac_channel_map *channels, ac_span value, ac_input_cap *out)
{
    if (!out)
        return AC_POLICY_ARGUMENT;
    *out = (ac_input_cap){0};
    if (!channels || !value.data || !value.size)
        return AC_POLICY_ARGUMENT;
    ac_input_cap cap;
    ac_policy_result rc = channel_cap(channels, &cap);
    if (rc != AC_POLICY_OK)
        return rc;
    if (value.size > cap.bytes)
        return AC_POLICY_LIMIT;
    size_t points;
    if (ward_text_validate((ward_text_t){value.data, value.size}, cap.bytes, &points) != WARD_OK)
        return AC_POLICY_ENCODING;
    if ((channels->measure == AC_BYTES ? value.size : points) > channels->maxlen)
        return AC_POLICY_LIMIT;
    if (cap.charset != AC_UTF8)
        for (size_t i = 0; i < value.size; ++i) {
            unsigned char c = (unsigned char)value.data[i];
            if (c > 127 || (cap.charset == AC_PRINTABLE && (c < 32 || c > 126)))
                return AC_POLICY_CHARSET;
        }
    *out = cap;
    return AC_POLICY_OK;
}

static int same_target(const ac_id_snapshot *a, const ac_id_snapshot *b)
{
    const ac_subject *x = &a->target, *y = &b->target;
    return same_domain(a->version.domain, b->version.domain) &&
           a->version.epoch == b->version.epoch && a->version.issued == b->version.issued &&
           a->version.config == b->version.config && same_owner(x->owner, y->owner) &&
           x->credential == y->credential && x->runtime == y->runtime && x->uid == y->uid &&
           x->disabled == y->disabled && x->marked == y->marked && x->size == y->size &&
           !memcmp(x->name, y->name, x->size);
}

static ac_policy_result eligible(ac_policy_action action, ac_life life)
{
    if (life.state == AC_LIFE_INVALID || life.state == AC_LIFE_LOCKED)
        return AC_POLICY_DENIED;
    if (action == AC_FORCED)
        return life.state == AC_LIFE_CHANGE ? AC_POLICY_OK : AC_POLICY_DENIED;
    if (action == AC_SELF) {
        if (life.state == AC_LIFE_CHANGE || life.state == AC_LIFE_EXPIRED)
            return AC_POLICY_DENIED;
        if (life.reasons & AC_REASON_MINIMUM)
            return AC_POLICY_TOO_SOON;
    }
    return AC_POLICY_OK;
}

static ac_policy_result inspect(const ac_policy_view *v, ac_policy_plan *p)
{
    if (!v || !v->ids || !v->grant || !v->channels || v->writable > 1 || v->failure_locked > 1)
        return AC_POLICY_ARGUMENT;
    if (!v->writable)
        return AC_POLICY_READ_ONLY;
    const ac_policy_grant *g = v->grant;
    if (!g->actor || !g->session || !g->service || !g->operation || !g->boot ||
        g->boot != v->boot || g->actor != v->actor || g->session != v->session ||
        g->operation != v->operation || g->service != v->service || g->change != v->change ||
        g->change < AC_SELF || g->change > AC_BATCH || v->now < g->issued || v->now >= g->expires)
        return AC_POLICY_DENIED;
    ac_id_snapshot actual;
    if (ac_id_read(v->ids, v->name, &actual) != AC_ID_OK || !same_target(&g->target, &actual))
        return AC_POLICY_STALE;
    ac_policy_result rc =
        ac_policy_resolve(v->services, v->service_count, g->service, &p->policy, NULL);
    if (rc != AC_POLICY_OK)
        return rc;
    if (!same_domain(actual.version.domain, p->policy.domain) ||
        actual.version.config != p->policy.config ||
        !same_owner(v->channels->owner, actual.target.owner) ||
        actual.version.config != v->channels->config)
        return AC_POLICY_STALE;
    rc = ac_age_read(v->shadow, v->name, &p->age);
    if (rc != AC_POLICY_OK)
        return rc;
    p->age.marked |= actual.target.marked;
    rc = ac_lifecycle(&p->age, v->today, actual.target.disabled, v->failure_locked, &p->life);
    if (rc != AC_POLICY_OK)
        return rc;
    rc = eligible(g->change, p->life);
    if (rc != AC_POLICY_OK)
        return rc;
    p->grant = *g;
    p->channels = *v->channels;
    p->day = v->today;
    p->tick = v->now;
    return AC_POLICY_OK;
}

ac_policy_result ac_policy_prepare(const ac_policy_view *view, ac_span value, ac_policy_plan *out)
{
    if (!out)
        return AC_POLICY_ARGUMENT;
    *out = (ac_policy_plan){0};
    ac_policy_plan p = {0};
    ac_policy_result rc = inspect(view, &p);
    if (rc != AC_POLICY_OK)
        return rc;
    ac_input_cap cap;
    rc = ac_policy_input(&p.channels, value, &cap);
    if (rc == AC_POLICY_OK)
        *out = p;
    return rc;
}

static int same_grant(const ac_policy_grant *a, const ac_policy_grant *b)
{
    return same_target(&a->target, &b->target) && a->actor == b->actor &&
           a->session == b->session && a->operation == b->operation && a->service == b->service &&
           a->boot == b->boot && a->issued == b->issued && a->expires == b->expires &&
           a->change == b->change;
}

static int same_age(ac_age a, ac_age b)
{
    return a.last == b.last && a.minimum == b.minimum && a.maximum == b.maximum &&
           a.warning == b.warning && a.inactive == b.inactive && a.expire == b.expire &&
           a.marked == b.marked && a.password_disabled == b.password_disabled;
}

static int same_channels(const ac_channel_map *a, const ac_channel_map *b)
{
    if (a->required != b->required || a->maxlen != b->maxlen || a->measure != b->measure ||
        a->config != b->config || !same_owner(a->owner, b->owner))
        return 0;
    for (size_t i = 0; i < AC_CHANNELS; ++i) {
        if ((a->required & (1u << i)) &&
            (a->slots[i].bytes != b->slots[i].bytes || a->slots[i].charset != b->slots[i].charset))
            return 0;
    }
    return 1;
}

ac_policy_result ac_policy_recheck(const ac_policy_plan *plan, const ac_policy_view *current)
{
    if (!plan)
        return AC_POLICY_ARGUMENT;
    ac_policy_plan p = {0};
    ac_policy_result rc = inspect(current, &p);
    if (rc != AC_POLICY_OK)
        return rc;
    ac_input_cap cap;
    rc = channel_cap(&p.channels, &cap);
    if (rc != AC_POLICY_OK)
        return rc;
    if (p.tick < plan->tick || p.day < plan->day || !same_grant(&plan->grant, &p.grant) ||
        plan->policy.service != p.policy.service || plan->policy.config != p.policy.config ||
        !same_domain(plan->policy.domain, p.policy.domain) ||
        !same_channels(&plan->channels, &p.channels) || !same_age(plan->age, p.age))
        return AC_POLICY_STALE;
    for (size_t i = 0; i < AC_RULES; ++i)
        if (plan->policy.rules[i].value != p.policy.rules[i].value ||
            plan->policy.rules[i].source != p.policy.rules[i].source)
            return AC_POLICY_STALE;
    return AC_POLICY_OK;
}
