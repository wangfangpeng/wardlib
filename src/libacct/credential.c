#include "credential.h"

#include <stdlib.h>
#include <string.h>

struct ac_credential {
    ac_policy_plan policy;
    ward_ctx_t *quality;
    uint64_t generation;
    ac_provider provider;
    ac_encoded prior;
    char gecos[WARD_INPUT_MAX];
    size_t gecos_size;
    int has_gecos;
    char history[AC_HISTORY_BYTES];
    size_t length;
    ac_replacement replacement;
};

void ac_replacement_clear(ac_replacement *r)
{
    if (r)
        (void)ward_memzero(r, sizeof(*r));
}

void ac_cred_drop(ac_credential **plan)
{
    if (plan && *plan) {
        ward_block_t b = {*plan, sizeof(**plan)};
        (void)ward_free_zero(&b);
        *plan = NULL;
    }
}

static int supported(const ac_provider *p)
{
    return p && p->replace && p->generation &&
           (p->scheme == AC_SCHEME_SM3 || p->scheme == AC_SCHEME_SHA256 ||
            p->scheme == AC_SCHEME_SHA512) &&
           p->rounds >= 1000 && p->rounds <= 999999999;
}

static ac_cred_rc prior_field(ac_span row, ac_span *out)
{
    ac_record r;
    if (ac_parse(AC_SHADOW, row, 1, &r).error)
        return AC_CRED_RECORD;
    *out = r.fields[1];
    ac_format f = ac_classify(*out);
    if (f.category == AC_UNSUPPORTED)
        return AC_CRED_UNSUPPORTED;
    if (f.category == AC_EMPTY_VALUE || f.category == AC_RECOGNIZED)
        return AC_CRED_OK;
    return f.category == AC_DAMAGED ? AC_CRED_RECORD : AC_CRED_DENIED;
}

static ac_cred_rc evaluate(const ac_credential_source *s, ac_credential *p, ac_span old,
                           ac_span value, ac_span field, const ac_history *h)
{
    ward_input_t input = {.value = {value.data, value.size},
                          .old = {old.data, old.size},
                          .user = {s->view.name.data, s->view.name.size},
                          .gecos = {s->gecos.data, s->gecos.size},
                          .flags = old.size ? 0u : WARD_IN_NO_OLD_PW_CONTEXT};
    ward_result_t result;
    if (ward_check(s->quality, &input, &result) != WARD_OK)
        return AC_CRED_INTERNAL;
    if (!result.passed)
        return AC_CRED_QUALITY;
    p->has_gecos = s->gecos.data != NULL;
    p->gecos_size = s->gecos.size;
    if (p->gecos_size)
        memcpy(p->gecos, s->gecos.data, p->gecos_size);
    p->quality = s->quality;
    p->generation = result.generation;
    p->replacement.old_skipped = old.size ? 0u : 1u;
    p->provider = *s->provider;
    ac_encoded *e = &p->replacement.next;
    ac_cred_rc rc = p->provider.replace(p->provider.ctx, &p->policy, field, h, old, value,
                                        p->provider.scheme, p->provider.rounds, e);
    if (rc != AC_CRED_OK)
        return rc == AC_CRED_MISMATCH && !old.size ? AC_CRED_INTERNAL : rc;
    if (!e->length || e->length > sizeof(e->data))
        return AC_CRED_INTERNAL;
    ac_format f = ac_classify((ac_span){e->data, e->length});
    if (f.category != AC_RECOGNIZED || f.scheme != p->provider.scheme ||
        f.rounds != p->provider.rounds || f.salt_length != 16)
        return AC_CRED_INTERNAL;
    (void)ward_memzero(e->data + e->length, sizeof(e->data) - e->length);
    return AC_CRED_OK;
}

static ac_cred_rc build(const ac_credential_source *s, ac_credential *p, ac_span old, ac_span value)
{
    if (ac_policy_prepare(&s->view, value, &p->policy) != AC_POLICY_OK)
        return AC_CRED_DENIED;
    if (!supported(s->provider))
        return AC_CRED_UNSUPPORTED;
    if (s->gecos.size > sizeof(p->gecos) || (!s->gecos.data && s->gecos.size))
        return AC_CRED_ARGUMENT;
    if ((old.data != NULL) != (old.size != 0) || old.size > WARD_INPUT_MAX)
        return AC_CRED_ARGUMENT;
    ac_span field;
    ac_cred_rc rc = prior_field(s->view.shadow, &field);
    if (rc)
        return rc;
    if (((s->view.change == AC_SELF || s->view.change == AC_FORCED) && !old.size) ||
        (s->view.change == AC_INITIAL && field.size) || (!field.size && old.size))
        return AC_CRED_DENIED;
    uint64_t keep = p->policy.policy.rules[AC_HISTORY_COUNT].value;
    if (keep > AC_HISTORY_MAX || s->history.size > sizeof(p->history) ||
        field.size > sizeof(p->prior.data))
        return AC_CRED_UNSUPPORTED;
    ac_history h;
    const ac_subject *target = &p->policy.grant.target.target;
    if (ac_history_read(s->history, target, s->history_owner, &h) != AC_ID_OK)
        return AC_CRED_RECORD;
    rc = evaluate(s, p, old, value, field, &h);
    if (rc)
        return rc;
    p->prior.length = field.size;
    if (field.size)
        memcpy(p->prior.data, field.data, field.size);
    p->length = s->history.size;
    memcpy(p->history, s->history.data, p->length);
    size_t extra = field.size && keep ? 1u : 0u;
    size_t limit = (size_t)keep - extra;
    if (h.count > limit) {
        if (limit)
            memmove(h.entries, h.entries + h.count - limit, limit * sizeof(ac_span));
        h.count = limit;
    }
    if (extra)
        h.entries[h.count++] = field;
    ac_replacement *r = &p->replacement;
    if (ac_history_write(target, &h, r->row, sizeof(r->row), &r->length) != AC_ID_OK)
        return AC_CRED_RECORD;
    return AC_CRED_OK;
}

ac_cred_rc ac_cred_prepare(const ac_credential_source *s, ac_span old, ac_span value,
                           ac_credential **out)
{
    if (!out)
        return AC_CRED_ARGUMENT;
    *out = NULL;
    if (!s || !s->quality)
        return AC_CRED_ARGUMENT;
    ac_credential *p = calloc(1, sizeof(*p));
    if (!p)
        return AC_CRED_INTERNAL;
    ac_cred_rc rc = build(s, p, old, value);
    if (rc)
        ac_cred_drop(&p);
    *out = p;
    return rc;
}

static int unchanged(const ac_credential *p, const ac_credential_source *s)
{
    const ac_provider *b = s->provider;
    if (s->gecos.size != p->gecos_size || p->has_gecos != (s->gecos.data != NULL) ||
        (p->gecos_size && (!s->gecos.data || memcmp(p->gecos, s->gecos.data, p->gecos_size))) ||
        p->quality != s->quality || !supported(b) || b->generation != p->provider.generation ||
        b->replace != p->provider.replace || b->ctx != p->provider.ctx ||
        b->scheme != p->provider.scheme || b->rounds != p->provider.rounds ||
        ac_policy_recheck(&p->policy, &s->view) != AC_POLICY_OK)
        return 0;
    ac_span field;
    ac_history h;
    if (prior_field(s->view.shadow, &field) || field.size != p->prior.length ||
        (field.size && memcmp(field.data, p->prior.data, field.size)) ||
        s->history.size != p->length ||
        ac_history_read(s->history, &p->policy.grant.target.target, s->history_owner, &h) ||
        memcmp(s->history.data, p->history, p->length))
        return 0;
    const ward_snapshot_t *snap;
    if (ward_snapshot_acquire(s->quality, &snap) != WARD_OK)
        return 0;
    int ok = p->generation == ward_snapshot_generation(snap);
    ward_snapshot_release(snap);
    return ok;
}

ac_cred_rc ac_cred_take(ac_credential **plan, const ac_credential_source *now, ac_replacement *out)
{
    ac_replacement_clear(out);
    if (!plan || !*plan)
        return AC_CRED_ARGUMENT;
    ac_cred_rc rc = AC_CRED_ARGUMENT;
    if (now && out) {
        if (unchanged(*plan, now)) {
            *out = (*plan)->replacement;
            rc = AC_CRED_OK;
        } else
            rc = AC_CRED_CONFLICT;
    }
    ac_cred_drop(plan);
    return rc;
}

int ac_cred_same_policy(const ac_credential *a, const ac_credential *b)
{
    if (!a || !b)
        return 0;
    const ac_service_policy *x = &a->policy.policy, *y = &b->policy.policy;
    if (x->domain.id != y->domain.id || x->domain.root != y->domain.root ||
        x->domain.ns != y->domain.ns || x->config != y->config || x->service != y->service ||
        a->policy.grant.boot != b->policy.grant.boot || a->policy.day != b->policy.day ||
        a->provider.scheme != b->provider.scheme || a->provider.rounds != b->provider.rounds ||
        a->provider.generation != b->provider.generation || a->quality != b->quality ||
        a->generation != b->generation || a->provider.replace != b->provider.replace ||
        a->provider.ctx != b->provider.ctx)
        return 0;
    for (size_t i = 0; i < AC_RULES; ++i)
        if (x->rules[i].value != y->rules[i].value || x->rules[i].source != y->rules[i].source)
            return 0;
    return 1;
}
