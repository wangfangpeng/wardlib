#include "api_disk.h"
#include "ward_common.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void ac_api_store_close(ac_api_store **store)
{
    if (!store || !*store)
        return;
    ac_api_store *s = *store;
    *store = NULL;
    if (s->dir >= 0)
        close(s->dir);
    (void)ward_memzero(s, sizeof(*s));
    free(s);
}

acct_rc ac_api_store_init(int fd, int gshadow)
{
    ac_api_store *s = NULL;
    acct_rc rc = ad_attach(fd, 1, gshadow, &s);
    if (!rc)
        rc = ad_leave(s, ad_bootstrap(s));
    ac_api_store_close(&s);
    return rc;
}

acct_rc ac_api_store_open(const acct_config *cfg, ac_api_store **out)
{
    acct_rc rc = ad_attach(cfg->fd, 0, cfg->gshadow, out);
    if (!rc) {
        (*out)->retention = cfg->retention;
        (*out)->recipients = cfg->recipients;
        (*out)->member = cfg->member;
        rc = ad_leave(*out, ACCT_OK);
        if (rc)
            ac_api_store_close(out);
    }
    return rc;
}

static acct_rc read_locked(ac_api_store *s, ac_image *out, uint64_t *epoch, ad_sources *sources,
                           size_t *rows)
{
    acct_rc rc = ad_load(s, 0);
    if (!rc && sources)
        rc = ad_sources_read(s->dir, sources);
    if (!rc) {
        *out = s->active;
        if (rows)
            *rows = s->physical_rows;
        *epoch = s->active.ids.version.epoch;
    }
    return ad_leave(s, rc);
}

acct_rc ac_api_store_readonly(int fd, ac_image *out, uint64_t *epoch, size_t *rows)
{
    ac_api_store *s = NULL;
    acct_rc rc = ad_attach(fd, 0, -1, &s);
    if (!rc)
        rc = read_locked(s, out, epoch, NULL, rows);
    ac_api_store_close(&s);
    return rc;
}

acct_rc ac_api_store_load(ac_api_store *s, ac_image *out, uint64_t *epoch, ad_sources *sources,
                          size_t *rows)
{
    acct_rc rc = ad_enter(s, 0);
    return rc ? rc : read_locked(s, out, epoch, sources, rows);
}

static acct_rc begin(ac_api_store *s, int write)
{
    acct_rc rc = ad_enter(s, write);
    if (rc)
        return rc;
    rc = ad_load(s, write);
    return rc ? ad_leave(s, rc) : ACCT_OK;
}

static uint64_t deadline(const ac_api_store *s, uint64_t now)
{
    return s->retention > UINT64_MAX - now ? UINT64_MAX : now + s->retention;
}

static int owned(const ad_receipt *r, const acct_actor *a)
{
    return r->grant == a->grant && r->session == a->session && r->service == a->service &&
           r->allowed == a->allowed;
}

static acct_id label(const ac_api_store *s, const ad_receipt *r)
{
    acct_id id;
    ad_pack(id.bytes, s->key.id);
    ad_pack(id.bytes + 8, r->number);
    return id;
}

static int expired(const ad_receipt *r, const acct_actor *a)
{
    return r->keep_until != UINT64_MAX && a->now >= r->keep_until;
}

static ad_receipt *find(ac_api_store *s, const acct_id *id)
{
    uint64_t number = ad_unpack(id->bytes + 8);
    if (!number || ad_unpack(id->bytes) != s->key.id)
        return NULL;
    for (size_t i = 0; i < AD_SLOTS; ++i)
        if (s->slots[i].number == number)
            return &s->slots[i];
    return NULL;
}

static int member_matches(const ac_member_grant *p, const ad_receipt *r)
{
    return r->scope.mask == p->mask && r->scope.request == p->request &&
           r->scope.until == p->until && r->epoch - (r->phase == ACCT_NEW) == p->epoch &&
           ad_member_same(&p->stamp, &r->member);
}

static acct_rc bound(ac_api_store *s, const acct_actor *a, const acct_id *id, ad_receipt **out)
{
    ad_receipt *r = find(s, id);
    if (!r || expired(r, a) || (r->keep_until != UINT64_MAX && s->watermark >= r->keep_until) ||
        !owned(r, a) || (ac_member_mask(r->allowed) && !member_matches(&s->member, r)))
        return ACCT_UNKNOWN;
    *out = r;
    return ACCT_OK;
}

/* A failure event can change the ledger without changing the account epoch.
 * Pin the bounded wire image as a separate drift check for reset-all. */
static acct_rc failure_basis(ac_api_store *s, uint64_t *value)
{
    size_t length = 0;
    acct_rc rc = ac_api_fail_encode(&s->failures, s->wire, sizeof(s->wire), &length);
    if (!rc)
        *value = ad_checksum(s->wire, length);
    return rc;
}

acct_rc ac_api_store_reserve(ac_api_store *s, const acct_actor *a, const acct_scope *scope,
                             acct_id *out)
{
    acct_rc rc = begin(s, 1);
    if (rc)
        return rc;
    if (a->now < s->watermark)
        return ad_leave(s, ACCT_CONFLICT);
    int member = ac_member_mask(scope->mask);
    if (member &&
        (a->role != ACCT_GROUP_ADMIN || a->allowed != scope->mask ||
         s->member.mask != scope->mask || s->member.request != scope->request ||
         s->member.until != scope->until || s->member.epoch != s->active.ids.version.epoch))
        return ad_leave(s, ACCT_CONFLICT);
    if (member) {
        ad_sources *live = malloc(sizeof(*live));
        if (!live)
            return ad_leave(s, ACCT_LIMIT);
        rc = ad_sources_read(s->dir, live);
        if (!rc && live->generation != s->member.stamp.generation)
            rc = ACCT_CONFLICT;
        (void)ward_memzero(live, sizeof(*live));
        free(live);
        if (rc)
            return ad_leave(s, rc);
    }
    ad_receipt *slot = NULL;
    for (size_t i = 0; i < AD_SLOTS; ++i) {
        ad_receipt *r = &s->slots[i];
        int stale = expired(r, a);
        if (r->number && r->scope.request == scope->request && member &&
            ac_member_mask(r->allowed) && r->grant == a->grant && r->session == a->session &&
            r->service == a->service &&
            (!member_matches(&s->member, r) || r->phase != ACCT_RESERVED))
            return ad_leave(s, ACCT_CONFLICT);
        if (r->number && r->scope.request == scope->request && owned(r, a)) {
            if (stale)
                return ad_leave(s, ACCT_UNKNOWN);
            if (r->scope.mask != scope->mask || r->scope.until != scope->until)
                return ad_leave(s, ACCT_CONFLICT);
            *out = label(s, r);
            return ad_leave(s, ACCT_OK);
        }
        if (!slot && (!r->number || (stale && !r->outstanding)))
            slot = r;
    }
    if (!slot || s->serial == INT64_MAX)
        return ad_leave(s, ACCT_LIMIT);
    *slot = (ad_receipt){.number = ++s->serial,
                         .grant = a->grant,
                         .session = a->session,
                         .service = a->service,
                         .allowed = a->allowed,
                         .scope = *scope,
                         .epoch = s->active.ids.version.epoch,
                         .keep_until = deadline(s, scope->until),
                         .phase = ACCT_RESERVED};
    if (member)
        slot->member = s->member.stamp;
    if (scope->mask == AC_API_RESET_ALL) {
        rc = failure_basis(s, &slot->failure_basis);
        if (rc)
            return ad_leave(s, rc);
    }
    s->watermark = a->now;
    rc = ad_save(s);
    if (!rc)
        *out = label(s, slot);
    return ad_leave(s, rc);
}

acct_rc ac_api_store_lookup(ac_api_store *s, const acct_actor *a, const acct_id *id,
                            acct_result *out, acct_scope *reserved)
{
    acct_rc rc = begin(s, 0);
    if (rc)
        return rc;
    ad_receipt *r = NULL;
    rc = bound(s, a, id, &r);
    if (!rc) {
        acct_phase phase = r->phase;
        if (phase == ACCT_RESERVED && (a->now >= r->scope.until || s->watermark >= r->scope.until))
            phase = ACCT_OLD;
        if (phase == ACCT_RESERVED && reserved)
            *reserved = r->scope;
        *out = (acct_result){*id, r->epoch, phase};
    }
    return ad_leave(s, rc);
}

/* One metadata replacement carries all effective failure changes, the
 * operation receipt and one notification. Account tables and administrative
 * restrictions are not rewritten. A replay returns the existing receipt. */
acct_rc ad_reset_failures(ac_api_store *s, const acct_actor *a, const ac_fail_policy *policy,
                          ac_fail_time now, ac_api_fail_call *call)
{
    if (a->role != ACCT_FAIL_RESET || a->allowed != AC_API_RESET_ALL)
        return ACCT_DENIED;
    ad_receipt *r = NULL;
    const acct_id *id = &call->event.id;
    acct_rc rc = bound(s, a, id, &r);
    if (rc)
        return rc;
    if (r->scope.mask != AC_API_RESET_ALL)
        return ACCT_DENIED;
    if (r->phase == ACCT_RESERVED) {
        if (a->now >= r->scope.until)
            r->phase = ACCT_OLD;
        else {
            uint64_t digest;
            rc = failure_basis(s, &digest);
            if (rc)
                return rc;
            if (r->epoch != s->active.ids.version.epoch || digest != r->failure_basis)
                return ACCT_CONFLICT;
            ac_api_fail_report report = {0};
            rc = ad_failure_rows(s, a, policy, now, &report, 1);
            size_t count = report.count;
            (void)ward_memzero(&report, sizeof(report));
            if (rc)
                return rc;
            r->phase = ACCT_OLD;
            if (count) {
                if (s->active.ids.version.epoch == UINT64_MAX)
                    return ACCT_LIMIT;
                r->epoch = ++s->active.ids.version.epoch;
                r->phase = ACCT_NEW;
                r->changes = count;
                r->tables = AD_FAILURES;
                r->outstanding =
                    s->recipients == 64 ? UINT64_MAX : (UINT64_C(1) << s->recipients) - 1;
            }
        }
        r->keep_until = deadline(s, a->now);
        if (r->keep_until < r->scope.until)
            r->keep_until = r->scope.until;
        rc = ad_save(s);
        if (rc)
            return rc;
    }
    call->result = (acct_result){*id, r->epoch, r->phase};
    return ACCT_OK;
}

static acct_rc settle(ac_api_store *s, const acct_actor *a, const acct_id *id, uint64_t expected,
                      const ac_image *candidate, unsigned tables, size_t changes, acct_result *out,
                      const ac_api_home *home, const ad_config *cfg)
{
    acct_rc rc = begin(s, 1);
    if (rc)
        return rc;
    ad_receipt *r = NULL;
    rc = bound(s, a, id, &r);
    if (rc)
        return ad_leave(s, rc);
    if (r->phase != ACCT_RESERVED) {
        *out = (acct_result){*id, r->epoch, r->phase};
        return ad_leave(s, ACCT_OK);
    }
    uint64_t epoch = s->active.ids.version.epoch;
    if (a->now < s->watermark)
        return ad_leave(s, ACCT_CONFLICT);
    if (candidate && (!cfg || !ad_sources_current(s->dir, cfg->pinned) || expected != epoch ||
                      r->epoch != epoch))
        return ad_leave(s, ACCT_CONFLICT);
    s->watermark = a->now;
    r->keep_until = deadline(s, a->now);
    if (r->keep_until < r->scope.until)
        r->keep_until = r->scope.until;
    if (candidate && !tables && (r->scope.mask & AC_API_MOVE) &&
        (!home || !home->account || !ad_managed_layout(s->dir, home, 1, 0)))
        return ad_leave(s, ACCT_CONFLICT);
    if (!candidate || !tables || a->now >= r->scope.until) {
        r->phase = ACCT_OLD;
        rc = ad_save(s);
        if (!rc)
            *out = (acct_result){*id, r->epoch, ACCT_OLD};
    } else {
        ac_domain key = candidate->ids.version.domain;
        if (candidate->gshadow != s->gshadow || candidate->split || key.id != s->key.id ||
            key.root != s->key.root || key.ns != s->key.ns ||
            candidate->ids.version.epoch <= epoch || !changes || changes > AC_API_BATCH ||
            (tables > 31 && tables != AD_DEFAULTS) ||
            ((tables == AD_DEFAULTS) != (r->scope.mask == AC_API_DEFAULTS)) ||
            ((tables == AD_DEFAULTS) != !!cfg->next) ||
            ac_api_validate(candidate, candidate->ids.version.epoch, NULL, NULL) != ACCT_OK)
            return ad_leave(s, ACCT_FORMAT);
        r->phase = ACCT_NEW;
        r->epoch = candidate->ids.version.epoch;
        r->outstanding = s->recipients == 64 ? UINT64_MAX : (UINT64_C(1) << s->recipients) - 1;
        r->changes = changes;
        r->tables = tables;
        /* A policy edit alone must never rewrite a previously committed layout. */
        if (tables & (1u << AC_GROUP))
            s->group_limit = cfg->group_limit;
        uint64_t next = r->epoch;
        if (!!(r->scope.mask & AC_API_DIRECTORIES) != !!(home && home->account))
            return ad_leave(s, ACCT_DENIED);
        rc = ad_publish(s, candidate, r->number, home, cfg);
        if (!rc)
            *out = (acct_result){*id, next, ACCT_NEW};
    }
    return ad_leave(s, rc);
}

acct_rc ac_api_store_cancel(ac_api_store *s, const acct_actor *a, const acct_id *id,
                            acct_result *out)
{
    return settle(s, a, id, 0, NULL, 0, 0, out, NULL, NULL);
}

acct_rc ac_api_store_commit(ac_api_store *s, const acct_actor *a, const acct_id *id,
                            uint64_t expected, const ac_image *candidate, unsigned tables,
                            size_t changes, acct_result *out, const ac_api_home *home,
                            const ad_config *cfg)
{
    return settle(s, a, id, expected, candidate, tables, changes, out, home, cfg);
}

acct_rc ac_api_store_recover(ac_api_store *s, const acct_actor *a, acct_result *out)
{
    (void)a;
    acct_rc rc = begin(s, 1);
    if (rc)
        return rc;
    out->epoch = s->active.ids.version.epoch;
    out->phase = ACCT_PHASE_NONE; /* Stable storage alone proves no individual request. */
    return ad_leave(s, ACCT_OK);
}

acct_rc ac_api_store_notify_next(ac_api_store *s, const acct_actor *a, acct_event *out)
{
    if (!a->recipient || a->recipient > s->recipients)
        return ACCT_DENIED;
    acct_rc rc = begin(s, 0);
    if (rc)
        return rc;
    uint64_t bit = UINT64_C(1) << (a->recipient - 1);
    const ad_receipt *first = NULL;
    for (size_t i = 0; i < AD_SLOTS; ++i) {
        const ad_receipt *r = &s->slots[i];
        if ((r->outstanding & bit) && (!first || r->epoch < first->epoch))
            first = r;
    }
    if (!first)
        return ad_leave(s, ACCT_NOT_FOUND);
    out->id = (acct_event_id){label(s, first), first->epoch, a->recipient};
    out->changed_tables = (unsigned)first->tables;
    out->changes = (size_t)first->changes;
    return ad_leave(s, ACCT_OK);
}

acct_rc ac_api_store_notify_ack(ac_api_store *s, const acct_actor *a, const acct_event_id *id)
{
    if (!a->recipient || a->recipient > s->recipients || a->recipient != id->recipient)
        return ACCT_DENIED;
    acct_rc rc = begin(s, 1);
    if (rc)
        return rc;
    ad_receipt *r = find(s, &id->id);
    if (!r || r->phase != ACCT_NEW || id->epoch != r->epoch)
        return ad_leave(s, ACCT_NOT_FOUND);
    uint64_t bit = UINT64_C(1) << (a->recipient - 1);
    if (r->outstanding & bit) {
        if (a->now < s->watermark)
            return ad_leave(s, ACCT_CONFLICT);
        s->watermark = a->now;
        r->outstanding &= ~bit;
        rc = ad_save(s);
    }
    return ad_leave(s, rc);
}
