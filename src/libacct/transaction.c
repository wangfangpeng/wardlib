#include "transaction.h"

static int domain_equal(ac_domain a, ac_domain b)
{
    return a.id == b.id && a.root == b.root && a.ns == b.ns;
}

static int id_equal(ac_tx_id a, ac_tx_id b)
{
    return a.domain == b.domain && a.number == b.number;
}

static int bound(ac_tx_request a, ac_tx_request b)
{
    return domain_equal(a.domain, b.domain) && a.request == b.request && a.actor == b.actor &&
           a.scope == b.scope;
}

static int valid_owner(ac_domain domain, ac_tx_request owner)
{
    return domain_equal(domain, owner.domain) && owner.request && owner.actor && owner.scope;
}

static uint32_t bit(size_t pos)
{
    return UINT32_C(1) << pos;
}

static int valid_plan(const ac_tx_plan *p)
{
    if (!p || !p->epoch || p->epoch == UINT64_MAX || !p->manifest || !p->count ||
        p->count > AC_TX_LIMIT_ITEMS)
        return 0;
    uint32_t seen = 0;
    for (size_t i = 0; i < p->count; ++i) {
        const ac_tx_item *item = &p->items[i];
        ac_tx_target t = item->target;
        if (t < AC_TX_PASSWD || t >= AC_TX_END || (i && p->items[i - 1].target >= t) ||
            !item->mount || item->before == item->after ||
            ((t == AC_TX_META || t == AC_TX_AUDIT || t == AC_TX_OUTBOX) && !item->after))
            return 0;
        seen |= bit((size_t)t);
    }
    for (size_t i = 0; i < 4; ++i)
        if (!!(seen & bit(AC_TX_PASSWD + i)) != !!(seen & bit(AC_TX_PASSWD_BACKUP + i)))
            return 0;
    return (seen & bit(AC_TX_META)) && (seen & bit(AC_TX_AUDIT)) &&
           !!(seen & bit(AC_TX_OUTBOX)) == !!p->recipients;
}

static size_t find(const ac_tx_state *s, ac_tx_id id)
{
    for (size_t i = 0; i < AC_TX_SLOTS; i++)
        if (s->slots[i].result.outcome != AC_TX_EMPTY && id_equal(s->slots[i].result.id, id))
            return i;
    return AC_TX_SLOTS;
}

static int valid_slots(const ac_tx_state *s)
{
    if (s->issued > s->last_request || (!s->issued && s->last_request))
        return 0;
    int high_water_found = !s->issued;
    for (size_t i = 0; i < AC_TX_SLOTS; i++) {
        const ac_tx_slot *slot = &s->slots[i];
        const ac_tx_result *r = &slot->result;
        if (r->outcome == AC_TX_EMPTY) {
            if (r->id.number || r->id.domain || r->epoch || r->pending || slot->recipients ||
                slot->until || slot->owner.request || slot->owner.actor || slot->owner.scope)
                return 0;
            continue;
        }
        if (!slot->until || !valid_owner(s->domain, slot->owner) ||
            slot->owner.request > s->last_request || !r->id.number || r->id.number > s->issued ||
            r->id.domain != s->domain.id || (r->pending & ~slot->recipients) ||
            (r->outcome != AC_TX_NEW && slot->recipients))
            return 0;
        if (r->id.number == s->issued && slot->owner.request == s->last_request)
            high_water_found = 1;
        if (r->outcome == AC_TX_RESERVED) {
            if (r->epoch)
                return 0;
        } else if ((r->outcome != AC_TX_OLD && r->outcome != AC_TX_NEW) || !r->epoch ||
                   r->epoch > s->epoch)
            return 0;
        for (size_t j = 0; j < i; ++j) {
            const ac_tx_slot *other = &s->slots[j];
            if (other->result.id.number == r->id.number ||
                other->owner.request == slot->owner.request)
                return 0;
        }
    }
    return high_water_found;
}

/* Every visible image is either the proven old one or this operation's new
 * one. A missing mount is temporary, a different mounted object is not. */
static ac_tx_rc check_images(const ac_tx_state *s, size_t *first_old)
{
    const ac_tx_log *log = &s->log;
    const ac_tx_plan *p = &log->plan;
    *first_old = p->count;
    for (size_t i = 0; i < p->count; i++) {
        const ac_tx_item *item = &p->items[i];
        ac_tx_image image = s->images[item->target];
        if (!image.mount)
            return AC_TX_RESTRICT;
        if (image.mount != item->mount)
            return AC_TX_MAINTENANCE;
        /* Absence alone cannot prove a deletion. Keep the authenticated
         * tombstone until the receipt and stable page permit G. */
        if (!item->after && log->marker != AC_TX_NONE && !(log->staged & bit(i)) &&
            (log->area != AC_TX_RETIRED || !s->page))
            return AC_TX_MAINTENANCE;
        if (image.version == item->before) {
            if (*first_old == p->count)
                *first_old = i;
            if (log->marker != AC_TX_NONE && !(log->staged & bit(i)))
                return AC_TX_MAINTENANCE;
        } else if (image.version != item->after || *first_old != p->count)
            return AC_TX_MAINTENANCE;
    }
    return AC_TX_OK;
}

static ac_tx_rc evidence(const ac_tx_store *store, const ac_tx_state *s, size_t *first_old)
{
    const ac_tx_log *log = &s->log;
    const ac_tx_plan *p = &log->plan;
    if (!domain_equal(store->domain, s->domain) || !s->epoch || !valid_slots(s) ||
        (s->needs_sync != 0 && s->needs_sync != 1) || (s->page && s->page != s->epoch))
        return AC_TX_MAINTENANCE;
    if (log->area == AC_TX_IDLE) {
        if (!s->page || log->id.number || log->id.domain || log->owner.request || log->ready ||
            log->marker != AC_TX_NONE || log->staged || p->count || p->manifest || p->epoch)
            return AC_TX_MAINTENANCE;
        return AC_TX_OK;
    }
    size_t k = find(s, log->id);
    if ((log->area != AC_TX_ACTIVE && log->area != AC_TX_RETIRED) ||
        (log->marker != AC_TX_NONE && log->marker != AC_TX_PUBLISHED &&
         log->marker != AC_TX_DURABLE) ||
        k == AC_TX_SLOTS || !bound(s->slots[k].owner, log->owner) || !valid_plan(p) ||
        !id_equal(p->id, log->id) || !bound(p->owner, log->owner) ||
        (log->ready != 0 && log->ready != 1) || log->staged >= bit(p->count))
        return AC_TX_MAINTENANCE;

    const ac_tx_slot *slot = &s->slots[k];
    ac_tx_outcome result = slot->result.outcome;
    int cleaning = log->area == AC_TX_RETIRED && s->page;
    if ((!s->page && !log->ready) || (log->area == AC_TX_RETIRED && result == AC_TX_RESERVED) ||
        (log->marker != AC_TX_NONE && !cleaning && (!log->ready || s->page)) ||
        (result == AC_TX_OLD && log->marker != AC_TX_NONE) ||
        (result == AC_TX_NEW &&
         (slot->recipients != p->recipients || log->marker == AC_TX_PUBLISHED ||
          (log->marker == AC_TX_NONE && (log->ready || log->staged)) ||
          (!cleaning && log->marker != AC_TX_DURABLE))))
        return AC_TX_MAINTENANCE;

    if (result != AC_TX_RESERVED) {
        uint64_t recorded = p->epoch + (uint64_t)(result == AC_TX_NEW);
        if (slot->result.epoch != recorded)
            return AC_TX_MAINTENANCE;
        if (s->epoch > recorded) {
            if (!cleaning || !store->successor)
                return AC_TX_MAINTENANCE;
            ac_tx_rc rc = store->successor(store->context, s);
            return rc == AC_TX_OK || rc == AC_TX_RESTRICT ? rc : AC_TX_MAINTENANCE;
        }
        if (s->epoch != recorded)
            return AC_TX_MAINTENANCE;
    }

    ac_tx_rc rc = check_images(s, first_old);
    if (rc != AC_TX_OK)
        return rc;
    if (result == AC_TX_NEW)
        return *first_old == p->count ? AC_TX_OK : AC_TX_MAINTENANCE;
    if (log->marker != AC_TX_DURABLE) {
        if (*first_old || s->epoch != p->epoch ||
            (!cleaning && log->ready && log->staged != bit(p->count) - 1u))
            return AC_TX_MAINTENANCE;
    } else if (s->epoch != p->epoch && (s->epoch != p->epoch + 1 || *first_old != p->count))
        return AC_TX_MAINTENANCE;
    return AC_TX_OK;
}

static ac_tx_rc read_state(const ac_tx_store *store, ac_tx_state *s, size_t *first_old)
{
    if (!store || !store->read || !store->domain.id || !store->domain.root || !store->domain.ns ||
        !store->retention || store->now == UINT64_MAX)
        return AC_TX_INVALID;
    *s = (ac_tx_state){0};
    *first_old = 0;
    ac_tx_rc rc = store->read(store->context, s);
    if (rc != AC_TX_OK)
        return rc == AC_TX_MAINTENANCE || rc == AC_TX_BUSY ? rc : AC_TX_RESTRICT;
    if (s->checkpoint > store->now)
        return AC_TX_RESTRICT;
    return evidence(store, s, first_old);
}

static ac_tx_rc save(const ac_tx_store *store, ac_tx_state *s, ac_tx_step step, size_t index)
{
    if (!store->persist || !store->retention)
        return AC_TX_INVALID;
    s->checkpoint = store->now;
    ac_tx_rc rc = store->persist(store->context, step, index, s);
    return rc == AC_TX_OK || rc == AC_TX_MAINTENANCE ? rc : AC_TX_RESTRICT;
}

static uint64_t retention_end(uint64_t at, uint64_t age)
{
    return UINT64_MAX - at < age ? UINT64_MAX : at + age;
}

static ac_tx_rc receipt(const ac_tx_store *store, ac_tx_state *s, size_t k, ac_tx_outcome outcome)
{
    ac_tx_slot *slot = &s->slots[k];
    slot->result.outcome = outcome;
    slot->result.epoch = s->epoch;
    /* Delayed housekeeping must not grant a fresh lifetime to idle reservations.
     * Once P started, however, the receipt ages from the actual resolution. */
    uint64_t at = s->log.area == AC_TX_IDLE && slot->until <= store->now ? slot->until : store->now;
    slot->until = retention_end(at, store->retention);
    if (outcome == AC_TX_NEW)
        slot->result.pending = slot->recipients = s->log.plan.recipients;
    return save(store, s, AC_TX_RECEIPT, k);
}

static ac_tx_rc prepare(const ac_tx_store *store, ac_tx_state *s, size_t k)
{
    ac_tx_log *log = &s->log;
    for (size_t i = 0; i < log->plan.count; i++) {
        if (!(log->staged & bit(i))) {
            log->staged |= bit(i);
            return save(store, s, AC_TX_STAGE, i);
        }
    }
    if (!log->ready) {
        log->ready = 1;
        return save(store, s, AC_TX_PREPARE, k);
    }
    if (s->page) {
        s->page = 0;
        return save(store, s, AC_TX_BUSY_PAGE, k);
    }
    log->marker = AC_TX_PUBLISHED;
    return save(store, s, AC_TX_PUBLISH, k);
}

static ac_tx_rc finish(const ac_tx_store *store, ac_tx_state *s, size_t k)
{
    ac_tx_log *log = &s->log;
    ac_tx_step step;
    if (log->area == AC_TX_ACTIVE) {
        log->area = AC_TX_RETIRED;
        step = AC_TX_RETIRE;
    } else if (!s->page) {
        s->page = s->epoch;
        step = AC_TX_STABLE_PAGE;
    } else if (log->staged) {
        log->staged = 0;
        step = AC_TX_CLEAN_STAGE;
    } else if (log->ready) {
        log->ready = 0;
        step = AC_TX_CLEAN_PREPARE;
    } else if (log->marker != AC_TX_NONE) {
        log->marker = AC_TX_NONE;
        step = AC_TX_CLEAN_MARKER;
    } else {
        *log = (ac_tx_log){0};
        step = AC_TX_CLEAN_DIR;
    }
    return save(store, s, step, k);
}

static ac_tx_rc advance(const ac_tx_store *store, ac_tx_state *s, size_t first_old, ac_tx_id fresh)
{
    ac_tx_log *log = &s->log;
    size_t k = find(s, log->id);
    if (s->slots[k].result.outcome != AC_TX_RESERVED)
        return finish(store, s, k);
    /* Only the uninterrupted owner of BEGIN may issue a new decision. */
    if (log->marker == AC_TX_NONE)
        return id_equal(fresh, log->id) ? prepare(store, s, k) : receipt(store, s, k, AC_TX_OLD);
    if (log->marker == AC_TX_PUBLISHED) {
        log->marker = AC_TX_DURABLE;
        return save(store, s, AC_TX_SYNC, k);
    }
    if (first_old < log->plan.count) {
        const ac_tx_item *item = &log->plan.items[first_old];
        s->images[item->target].version = item->after;
        return save(store, s, AC_TX_REPLACE, first_old);
    }
    if (s->epoch == log->plan.epoch) {
        ++s->epoch;
        return save(store, s, AC_TX_EPOCH, k);
    }
    return receipt(store, s, k, AC_TX_NEW);
}

static ac_tx_rc drive(const ac_tx_store *store, ac_tx_id fresh)
{
    /* One stage and replacement per participant plus bounded control steps.
     * Re-read after each durable operation, including after an interrupted G. */
    for (size_t i = 0; i < 2 * AC_TX_LIMIT_ITEMS + AC_TX_SLOTS + 20; i++) {
        ac_tx_state s;
        size_t first_old;
        ac_tx_rc rc = read_state(store, &s, &first_old);
        if (rc != AC_TX_OK)
            return rc;
        if (s.needs_sync) {
            s.needs_sync = 0;
            rc = save(store, &s, AC_TX_RESYNC, AC_TX_SLOTS);
        } else if (s.log.area != AC_TX_IDLE) {
            if (fresh.number && !id_equal(s.log.id, fresh))
                return AC_TX_MAINTENANCE;
            rc = advance(store, &s, first_old, fresh);
        } else {
            size_t k = 0;
            while (k < AC_TX_SLOTS &&
                   (s.slots[k].result.outcome != AC_TX_RESERVED || s.slots[k].until > store->now))
                ++k;
            if (k == AC_TX_SLOTS)
                return AC_TX_OK;
            rc = receipt(store, &s, k, AC_TX_OLD);
        }
        if (rc != AC_TX_OK)
            return rc;
    }
    return AC_TX_RESTRICT;
}

ac_tx_rc ac_tx_recover(const ac_tx_store *store)
{
    return drive(store, (ac_tx_id){0});
}

static int available(const ac_tx_store *store, const ac_tx_slot *slot)
{
    return slot->result.outcome == AC_TX_EMPTY ||
           (slot->result.outcome != AC_TX_RESERVED && !slot->result.pending &&
            slot->until <= store->now);
}

ac_tx_rc ac_tx_reserve(const ac_tx_store *store, ac_tx_request owner, uint64_t until,
                       ac_tx_result *out)
{
    return ac_tx_reserve_pinned(store, owner, until, (ac_tx_id){0}, out);
}

ac_tx_rc ac_tx_reserve_pinned(const ac_tx_store *store, ac_tx_request owner, uint64_t until,
                              ac_tx_id pin, ac_tx_result *out)
{
    if (!out)
        return AC_TX_INVALID;
    *out = (ac_tx_result){0};
    if (!store || !valid_owner(store->domain, owner) || until <= store->now)
        return AC_TX_INVALID;
    ac_tx_rc rc = ac_tx_recover(store);
    if (rc != AC_TX_OK)
        return rc;
    ac_tx_state s;
    size_t first_old;
    rc = read_state(store, &s, &first_old);
    if (rc != AC_TX_OK)
        return rc;
    size_t k = AC_TX_SLOTS;
    for (size_t i = 0; i < AC_TX_SLOTS; i++) {
        const ac_tx_slot *slot = &s.slots[i];
        if (slot->owner.request == owner.request) {
            if (!bound(slot->owner, owner) || slot->until <= store->now)
                return AC_TX_UNKNOWN;
            *out = slot->result;
            return AC_TX_OK;
        }
        if (k == AC_TX_SLOTS && (!pin.number || !id_equal(pin, slot->result.id)) &&
            available(store, slot))
            k = i;
    }
    if (pin.number && find(&s, pin) == AC_TX_SLOTS)
        return AC_TX_CONFLICT;
    if (owner.request <= s.last_request)
        return AC_TX_UNKNOWN;
    if (k == AC_TX_SLOTS || s.issued == UINT64_MAX)
        return AC_TX_LIMIT;
    s.last_request = owner.request;
    ac_tx_id id = {s.domain.id, ++s.issued};
    s.slots[k] = (ac_tx_slot){owner, {id, AC_TX_RESERVED, 0, 0}, until, 0};
    rc = save(store, &s, AC_TX_RESERVE, k);
    if (rc == AC_TX_OK)
        *out = s.slots[k].result;
    return rc;
}

static ac_tx_rc locate(const ac_tx_store *store, ac_tx_request owner, ac_tx_id id, ac_tx_state *s,
                       size_t *k)
{
    if (!store || !valid_owner(store->domain, owner) || id.domain != owner.domain.id || !id.number)
        return AC_TX_UNKNOWN;
    size_t first_old;
    ac_tx_rc rc = read_state(store, s, &first_old);
    if (rc != AC_TX_OK)
        return rc;
    *k = find(s, id);
    if (*k == AC_TX_SLOTS || !bound(s->slots[*k].owner, owner))
        return AC_TX_UNKNOWN;
    const ac_tx_slot *slot = &s->slots[*k];
    if (slot->until <= store->now &&
        (slot->result.outcome != AC_TX_RESERVED ||
         (!id_equal(s->log.id, id) && retention_end(slot->until, store->retention) <= store->now)))
        return AC_TX_UNKNOWN;
    return AC_TX_OK;
}

ac_tx_rc ac_tx_lookup(const ac_tx_store *store, ac_tx_request owner, ac_tx_id id, ac_tx_result *out)
{
    if (!out)
        return AC_TX_INVALID;
    *out = (ac_tx_result){0};
    ac_tx_state s;
    size_t k;
    ac_tx_rc rc = locate(store, owner, id, &s, &k);
    if (rc == AC_TX_OK) {
        if (s.needs_sync)
            return AC_TX_RESTRICT;
        if ((id_equal(s.log.id, id) && (s.log.area == AC_TX_ACTIVE || !s.page)) ||
            (s.slots[k].result.outcome == AC_TX_RESERVED && s.slots[k].until <= store->now))
            *out = (ac_tx_result){id, AC_TX_PENDING, 0, 0};
        else
            *out = s.slots[k].result;
    }
    return rc;
}

static ac_tx_rc begin_or_cancel(const ac_tx_store *store, ac_tx_request owner, ac_tx_id id,
                                const ac_tx_plan *plan, ac_tx_result *out)
{
    if (!out)
        return AC_TX_INVALID;
    *out = (ac_tx_result){0};
    ac_tx_state s;
    size_t k;
    if (!store || !valid_owner(store->domain, owner) || id.domain != owner.domain.id || !id.number)
        return AC_TX_UNKNOWN;
    ac_tx_rc rc = ac_tx_recover(store);
    if (rc != AC_TX_OK)
        return rc;
    rc = locate(store, owner, id, &s, &k);
    if (rc != AC_TX_OK)
        return rc;
    if (plan && (!id_equal(plan->id, id) || !bound(plan->owner, owner)))
        return AC_TX_CONFLICT;
    if (s.slots[k].result.outcome != AC_TX_RESERVED) {
        *out = s.slots[k].result;
        return AC_TX_OK;
    }
    if (!plan) {
        rc = receipt(store, &s, k, AC_TX_OLD);
        if (rc == AC_TX_OK)
            *out = s.slots[k].result;
        return rc;
    }
    if (!valid_plan(plan))
        return AC_TX_INVALID;
    if (s.epoch != plan->epoch)
        return AC_TX_CONFLICT;
    for (size_t i = 0; i < plan->count; i++) {
        const ac_tx_item *item = &plan->items[i];
        ac_tx_image current = s.images[item->target];
        if (!current.mount)
            return AC_TX_RESTRICT;
        if (current.mount != item->mount || current.version != item->before)
            return AC_TX_CONFLICT;
    }
    s.log = (ac_tx_log){.area = AC_TX_ACTIVE, .id = id, .owner = owner, .plan = *plan};
    rc = save(store, &s, AC_TX_BEGIN, k);
    if (rc == AC_TX_OK)
        rc = drive(store, id);
    if (rc == AC_TX_OK)
        rc = ac_tx_lookup(store, owner, id, out);
    return rc;
}

ac_tx_rc ac_tx_apply(const ac_tx_store *store, ac_tx_request owner, ac_tx_id id,
                     const ac_tx_plan *plan, ac_tx_result *out)
{
    if (!plan) {
        if (out)
            *out = (ac_tx_result){0};
        return AC_TX_INVALID;
    }
    return begin_or_cancel(store, owner, id, plan, out);
}

ac_tx_rc ac_tx_cancel(const ac_tx_store *store, ac_tx_request owner, ac_tx_id id, ac_tx_result *out)
{
    return begin_or_cancel(store, owner, id, NULL, out);
}

ac_tx_rc ac_tx_visible(const ac_tx_store *store, uint64_t *epoch)
{
    if (!epoch)
        return AC_TX_INVALID;
    *epoch = 0;
    ac_tx_state s;
    size_t first_old;
    ac_tx_rc rc = read_state(store, &s, &first_old);
    if (rc != AC_TX_OK)
        return rc;
    if (s.needs_sync || !s.page || s.log.area == AC_TX_ACTIVE)
        return AC_TX_RESTRICT;
    *epoch = s.epoch;
    return AC_TX_OK;
}

static int one_recipient(uint64_t recipient)
{
    return recipient && !(recipient & (recipient - 1));
}

ac_tx_rc ac_tx_next(const ac_tx_store *store, uint64_t recipient, ac_tx_id *id)
{
    if (!id)
        return AC_TX_INVALID;
    *id = (ac_tx_id){0};
    if (!one_recipient(recipient))
        return AC_TX_INVALID;
    ac_tx_state s;
    size_t first_old;
    ac_tx_rc rc = read_state(store, &s, &first_old);
    if (rc != AC_TX_OK)
        return rc;
    if (s.needs_sync || !s.page || s.log.area == AC_TX_ACTIVE)
        return AC_TX_RESTRICT;
    for (size_t i = 0; i < AC_TX_SLOTS; i++) {
        const ac_tx_result *r = &s.slots[i].result;
        if ((r->pending & recipient) && (!id->number || r->id.number < id->number))
            *id = r->id;
    }
    return id->number ? AC_TX_OK : AC_TX_UNKNOWN;
}

ac_tx_rc ac_tx_ack(const ac_tx_store *store, uint64_t recipient, ac_tx_id id)
{
    if (!one_recipient(recipient))
        return AC_TX_INVALID;
    ac_tx_rc rc = ac_tx_recover(store);
    if (rc != AC_TX_OK)
        return rc;
    ac_tx_state s;
    size_t first_old;
    rc = read_state(store, &s, &first_old);
    if (rc != AC_TX_OK)
        return rc;
    size_t k = find(&s, id);
    if (k == AC_TX_SLOTS || !(s.slots[k].recipients & recipient))
        return AC_TX_UNKNOWN;
    if (!(s.slots[k].result.pending & recipient))
        return AC_TX_OK;
    s.slots[k].result.pending &= ~recipient;
    return save(store, &s, AC_TX_ACK, k);
}
