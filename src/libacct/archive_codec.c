#include "archive_codec.h"
#include "home_stage.h"
#include <limits.h>
#include <string.h>

/* Scalar and counted field codec, shared by encode and decode. All fields
 * have fixed order, all lengths and enums are checked before narrowing. */
typedef struct {
    unsigned char *data;
    size_t size, pos;
    int reading;
} wire;

static int scalar(wire *w, uint64_t *value)
{
    ward_err_t rc = w->reading ? ward_load_le(w->data, w->size, w->pos, 8, value)
                               : ward_store_le(w->data, w->size, w->pos, 8, *value);
    if (rc)
        return 0;
    w->pos += 8;
    return 1;
}

static int constant(wire *w, uint64_t expected)
{
    uint64_t x = expected;
    return scalar(w, &x) && x == expected;
}

static int bytes(wire *w, char *data, size_t n)
{
    if (n > w->size - w->pos)
        return 0;
    if (w->reading)
        memcpy(data, w->data + w->pos, n);
    else
        memcpy(w->data + w->pos, data, n);
    w->pos += n;
    return 1;
}

#define NUMBER(field, type, maximum)                                                               \
    do {                                                                                           \
        uint64_t encoded_value = w->reading ? 0 : (uint64_t)(field);                               \
        if (!scalar(w, &encoded_value) || encoded_value > (maximum))                               \
            return 0;                                                                              \
        if (w->reading)                                                                            \
            (field) = (type)encoded_value;                                                         \
    } while (0)
#define U64(field) NUMBER(field, uint64_t, UINT64_MAX)

static int header(wire *w, uint64_t magic, const acct_config *cfg)
{
    return constant(w, magic) && constant(w, 1) && constant(w, cfg->key.root) &&
           constant(w, cfg->key.ns) && constant(w, cfg->key.id) &&
           constant(w, (uint64_t)cfg->gshadow) && constant(w, (uint64_t)cfg->split) &&
           constant(w, cfg->retention) && constant(w, cfg->recipients);
}

/* The ID clock counts individual edits, the transaction clock counts
 * committed batches. A rename or a new UID does not change the owner. */
static int identity(wire *w, const acct_config *cfg, uint64_t epoch, uint64_t operation_id,
                    ac_id_map *map)
{
    if (!header(w, UINT64_C(0x31474d4943434141), cfg) || !constant(w, epoch) ||
        !constant(w, operation_id))
        return 0;
    if (w->reading)
        map->version.domain = cfg->key;
    U64(map->version.epoch);
    U64(map->version.issued);
    U64(map->version.config);
    NUMBER(map->count, size_t, AC_ROWS);
    for (size_t i = 0; i < map->count; i++) {
        ac_subject *s = &map->rows[i];
        if (w->reading)
            s->owner.domain = cfg->key;
        U64(s->owner.serial);
        U64(s->owner.account);
        U64(s->credential);
        U64(s->runtime);
        NUMBER(s->uid, uint32_t, UINT32_MAX - 1u);
        NUMBER(s->disabled, uint8_t, 1);
        NUMBER(s->marked, uint8_t, 1);
        NUMBER(s->size, uint8_t, AC_ID_NAME_MAX);
        if (!bytes(w, s->name, s->size))
            return 0;
    }
    return 1;
}

static int payload(wire *w, ac_image *image, const acct_config *cfg, uint64_t epoch,
                   uint64_t operation_id)
{
    if (!identity(w, cfg, epoch, operation_id, &image->ids))
        return 0;
    if (w->reading) {
        image->split = cfg->split;
        image->gshadow = cfg->gshadow;
    }
    for (size_t i = 0; i < AC_TABLES; i++) {
        ac_table *table = &image->tables[i];
        NUMBER(table->length, size_t, AC_TABLE_BYTES);
        if (!bytes(w, table->bytes, table->length))
            return 0;
    }
    for (size_t i = 0; i < image->ids.count; i++) {
        ac_history_row *row = &image->history[i];
        if (w->reading)
            row->owner.domain = cfg->key;
        U64(row->owner.serial);
        U64(row->owner.account);
        NUMBER(row->length, size_t, AC_HISTORY_BYTES);
        if (!bytes(w, row->data, row->length))
            return 0;
    }
    return 1;
}

/* Only the authenticated participant version selects this extension. A
 * truncated extension must never be mistaken for an empty v1 snapshot. */
static int failure_section(wire *w, ac_archive_book *book, const ac_id_map *map, uint64_t epoch,
                           const unsigned char *copy)
{
    if (!book)
        return 1;
    if (book->version == 1)
        return ac_book_valid(book, map, epoch);
    if (!constant(w, UINT64_C(0x314b4f4f42464341)) || !constant(w, book->version) ||
        !constant(w, map->count))
        return 0;
    NUMBER(book->used, size_t, AC_BOOK_RECEIPTS);
    for (size_t i = 0; i < map->count; ++i) {
        ac_book_row *r = &book->rows[i];
        U64(r->anchor.generation);
        if (r->anchor.generation) {
            if (!bytes(w, (char *)r->image.data, AC_LEDGER_BYTES))
                return 0;
            if (w->reading)
                memcpy(r->anchor.image.data, copy + w->pos - AC_LEDGER_BYTES, AC_LEDGER_BYTES);
        }
    }
    for (size_t i = 0; i < book->used; ++i) {
        ac_book_entry *e = &book->entries[i];
        U64(e->epoch);
        U64(e->operation_id);
        U64(e->request);
        if (!bytes(w, (char *)e->key.data, AC_LEDGER_KEY))
            return 0;
    }
    return ac_book_valid(book, map, epoch);
}

int ac_archive_encode(ac_image *image, const acct_config *cfg, uint64_t epoch,
                      uint64_t operation_id, ac_archive_book *book, unsigned char *buf,
                      size_t *length)
{
    wire body = {buf, AC_ARCHIVE_LIMIT, 0, 0};
    const ac_domain key = image->ids.version.domain;
    if (key.root != cfg->key.root || key.ns != cfg->key.ns || key.id != cfg->key.id ||
        cfg->split != image->split || cfg->gshadow != image->gshadow ||
        !payload(&body, image, cfg, epoch, operation_id) ||
        !failure_section(&body, book, &image->ids, epoch, NULL))
        return 0;
    *length = body.pos;
    return 1;
}

int ac_archive_decode(ac_image *image, ac_id_map *expected, const acct_config *cfg, uint64_t epoch,
                      uint64_t operation_id, ac_archive_book *book, unsigned char *primary,
                      unsigned char *copy, size_t length)
{
    wire body = {primary, length, 0, 1}, checkpoint = {copy, length, 0, 1};
    int equal = 0;
    if (!length || length > AC_ARCHIVE_LIMIT || ward_ct_memcmp(primary, copy, length, &equal) ||
        !equal || !identity(&checkpoint, cfg, epoch, operation_id, expected) ||
        !payload(&body, image, cfg, epoch, operation_id) ||
        !failure_section(&body, book, &image->ids, epoch, copy) || body.pos != length)
        return 0;
    ac_scratch scratch;
    ac_id_result rc = ac_image_check(image, expected, &scratch);
    (void)ward_memzero(&scratch, sizeof(scratch));
    return rc == AC_ID_OK;
}

static int issuer(wire *w, acct_execution *a)
{
    U64(a->grant);
    U64(a->session);
    U64(a->service);
    U64(a->now);
    U64(a->expires);
    NUMBER(a->real_uid, uint32_t, UINT32_MAX - 1u);
    NUMBER(a->effective_uid, uint32_t, UINT32_MAX - 1u);
    NUMBER(a->real_gid, uint32_t, UINT32_MAX - 1u);
    NUMBER(a->effective_gid, uint32_t, UINT32_MAX - 1u);
    NUMBER(a->role, acct_role, ACCT_MIGRATE);
    return a->grant && a->session && a->service && a->expires > a->now && !a->real_uid &&
           !a->effective_uid && a->role == ACCT_ADMIN;
}

/* Dedicated tags cannot alias a plain old_skipped count. Keep the v1
 * page width while independently binding the import reason and counts. */
static int admin_audit(wire *w, uint64_t scope, operation *op)
{
    acct_audit_record *entry = &op->audit;
    size_t n = op->event.changes;
    if (!w->reading && (entry->kind != acct_marker_audit(scope) || entry->changes != n))
        return 0;
    if (acct_import_scope(scope)) {
        const uint64_t tag = UINT64_C(0x31504d4900000000) | scope | (n << 8u) | (n << 16u);
        uint64_t value = tag;
        if (!w->reading) {
            if (entry->old_skipped != n || entry->unverified != n || entry->exceptions > n)
                return 0;
            value |= (uint64_t)entry->exceptions << 24u;
        }
        if (!scalar(w, &value) || (value & ~UINT64_C(0xff000000)) != tag)
            return 0;
        if (w->reading) {
            entry->old_skipped = entry->unverified = n;
            entry->exceptions = (size_t)((value >> 24u) & 255u);
        }
    } else if (entry->old_skipped || entry->unverified || entry->exceptions ||
               !constant(w, UINT64_C(0x31524b4d00000000) + scope)) {
        return 0;
    }
    return acct_marker_shape(scope, op->event.changed_tables, n, entry->exceptions);
}

/* Preserve the original issuer on R. Bind notification and audit metadata
 * to the in-flight or committed operation, never to a cancelled candidate. */
static int reservation(wire *w, const acct_config *cfg, ac_tx_state *s, size_t index, operation *op)
{
    ac_tx_slot *slot = &s->slots[index];
    ac_tx_result *r = &slot->result;
    NUMBER(r->outcome, ac_tx_outcome, AC_TX_NEW);
    if (r->outcome == AC_TX_EMPTY)
        return 1;
    U64(r->id.number);
    U64(r->epoch);
    U64(r->pending);
    U64(slot->owner.request);
    U64(slot->owner.actor);
    U64(slot->owner.scope);
    U64(slot->until);
    U64(slot->recipients);
    if (w->reading) {
        r->id.domain = cfg->key.id;
        slot->owner.domain = cfg->key;
    }
    /* Bit 1 marks a path-bound reservation. Only its synchronous driver
     * may use it. Once terminal, the original 0/1 encoding is sufficient. */
    if (!w->reading && ((unsigned)op->prepared > 1u || (unsigned)op->selected > 1u))
        return 0;
    unsigned flags = w->reading ? 0u : (unsigned)op->prepared | ((unsigned)op->selected << 1);
    NUMBER(flags, unsigned, 3);
    if (w->reading) {
        op->prepared = (int)(flags & 1u);
        op->selected = (int)(flags >> 1);
    }
    if (op->selected && (r->outcome != AC_TX_RESERVED || slot->owner.scope > ACCT_MIXED))
        return 0;
    NUMBER(op->unchanged, int, 1);
    if (!issuer(w, &op->issuer) || op->issuer.grant != slot->owner.actor ||
        op->issuer.now > s->checkpoint || slot->owner.scope < ACCT_ACCOUNTS ||
        slot->owner.scope >= ACCT_SCOPE_END ||
        (acct_group_marker(slot->owner.scope) && !cfg->gshadow) ||
        (r->outcome == AC_TX_RESERVED && slot->until > op->issuer.expires) ||
        (op->unchanged &&
         (op->prepared || r->outcome != AC_TX_OLD || slot->owner.scope != ACCT_GROUPS)))
        return 0;
    int committed = r->outcome == AC_TX_NEW;
    int active = s->log.area != AC_TX_IDLE && s->log.id.number == r->id.number;
    if (!committed && (!active || r->outcome == AC_TX_OLD))
        return 1;
    uint64_t epoch = committed ? r->epoch : s->log.plan.epoch + 1;
    if (!op->prepared || (committed && slot->recipients != cfg->recipients))
        return 0;
    if (w->reading) {
        op->event.key = cfg->key;
        op->event.epoch = op->audit.epoch = epoch;
        op->event.operation = op->audit.operation = r->id.number;
    }
    NUMBER(op->event.changed_tables, unsigned, ((AC_MOVE_COPY + 1u) << ACCT_HOME_SHIFT) - 1u);
    NUMBER(op->event.changes, size_t, ACCT_BATCH_MAX);
    int marker = acct_marker_scope(slot->owner.scope);
    if (marker) {
        if (!admin_audit(w, slot->owner.scope, op))
            return 0;
    } else {
        if (op->audit.unverified || op->audit.exceptions)
            return 0;
        NUMBER(op->audit.old_skipped, size_t, op->event.changes);
    }
    unsigned transfer = op->event.changed_tables >> ACCT_HOME_SHIFT;
    if ((transfer && !(op->event.changed_tables & ACCT_HOME_BIT)) ||
        (op->selected && (op->event.changed_tables & ACCT_HOME_BIT)))
        return 0;
    int release = slot->owner.scope == ACCT_HOME_RELEASE;
    if (release) {
        U64(op->ticket);
        if (!op->ticket || op->event.changed_tables != ACCT_HOME_BIT || op->event.changes != 1 ||
            op->audit.old_skipped)
            return 0;
    } else if (op->event.changed_tables & ACCT_HOME_BIT) {
        U64(op->ticket);
        U64(op->attempt);
        U64(op->completion);
        if (transfer) {
            U64(op->source.previous);
            U64(op->source.serial);
            U64(op->source.account);
            U64(op->source.parent);
            U64(op->source.inode);
            U64(op->source.uid);
            U64(op->source.gid);
            if (!op->source.serial || !op->source.account || !op->source.parent ||
                !op->source.inode || op->source.inode == op->source.parent ||
                op->source.previous == op->ticket || op->source.uid >= UINT32_MAX ||
                op->source.gid >= UINT32_MAX)
                return 0;
        }
        if (!op->ticket || (op->attempt && !committed) ||
            (op->completion && op->completion != op->attempt) ||
            (slot->owner.scope != ACCT_ACCOUNTS && slot->owner.scope != ACCT_MIXED) ||
            !(op->event.changed_tables & (1u << AC_PASSWD)) ||
            (transfer == AC_MOVE_COPY &&
             (op->attempt > 2 || (op->completion && op->completion != 2))) ||
            ((transfer != AC_MOVE && transfer != AC_MOVE_COPY) !=
             !!(op->event.changed_tables & (1u << AC_SHADOW))))
            return 0;
    }
    int failure = slot->owner.scope == ACCT_FAILURES;
    if (!op->event.changes || (failure && (op->event.changed_tables != ACCT_FAILURE_BIT ||
                                           op->event.changes != 1 || op->audit.old_skipped)))
        return 0;
    if (w->reading) {
        op->audit.changes = op->event.changes;
        op->audit.kind = marker                  ? acct_marker_audit(slot->owner.scope)
                         : release               ? ACCT_AUDIT_HOME_RELEASE
                         : failure               ? ACCT_AUDIT_FAILURE
                         : op->audit.old_skipped ? ACCT_AUDIT_ADMIN_NO_OLD
                                                 : ACCT_AUDIT_EDIT;
    }
    return 1;
}

static int manifest(wire *w, ac_tx_log *log, const acct_config *cfg)
{
    NUMBER(log->area, ac_tx_area, AC_TX_RETIRED);
    if (log->area == AC_TX_IDLE)
        return 1;
    NUMBER(log->marker, ac_tx_marker, AC_TX_DURABLE);
    U64(log->id.number);
    U64(log->owner.request);
    U64(log->owner.actor);
    U64(log->owner.scope);
    NUMBER(log->staged, uint32_t, UINT32_MAX);
    NUMBER(log->ready, int, 1);
    ac_tx_plan *p = &log->plan;
    U64(p->epoch);
    NUMBER(p->count, size_t, AC_TX_LIMIT_ITEMS);
    if (!p->epoch || p->epoch == UINT64_MAX || !log->id.number)
        return 0;
    if (w->reading) {
        log->id.domain = cfg->key.id;
        log->owner.domain = cfg->key;
        p->owner = log->owner;
        p->id = log->id;
        p->recipients = cfg->recipients;
        p->manifest = log->id.number;
    }
    for (size_t i = 0; i < p->count; i++) {
        ac_tx_item *item = &p->items[i];
        NUMBER(item->target, ac_tx_target, AC_TX_END - 1);
        U64(item->before);
        if (!item->before || item->before > p->epoch)
            return 0;
        if (w->reading) {
            item->mount = cfg->key.root;
            item->after = p->epoch + 1;
        }
    }
    return 1;
}

/* Each physical binding is retired by a new account decision. The
 * history lives in both the selected checkpoint and generation, independent
 * of the normal receipt slots. Legacy images end before this extension. */
static const uint64_t release_magic = UINT64_C(0x314c455243434141);

static int release_fields(wire *w, ac_release_record *r, ac_domain key)
{
    if (w->reading) {
        r->original.key = r->id.key = r->owner.domain = key;
        r->original.number.domain = r->id.number.domain = key.id;
        r->id.scope = ACCT_HOME_RELEASE;
    }
    U64(r->original.number.number);
    U64(r->original.request);
    NUMBER(r->original.scope, acct_scope, ACCT_MIXED);
    U64(r->id.number.number);
    U64(r->id.request);
    U64(r->owner.serial);
    U64(r->owner.account);
    U64(r->ticket);
    U64(r->completion);
    U64(r->epoch);
    U64(r->actor);
    U64(r->session);
    U64(r->service);
    return r->original.number.number && r->original.number.number < r->id.number.number &&
           r->original.request && r->original.request < r->id.request &&
           (r->original.scope == ACCT_ACCOUNTS || r->original.scope == ACCT_MIXED) &&
           r->owner.serial && r->owner.account && r->ticket && r->completion && r->epoch >= 3 &&
           r->actor && r->session && r->service;
}

/* 17 common words, 15 image versions, at most 42 manifest words,
 * 34 words per retained slot, a bounded release section, retirement bitmap
 * and an optional OLD section with at most three 16-word records. */
_Static_assert((18 + AC_TX_END - 1 + 10 + 2 * AC_TX_LIMIT_ITEMS + 34 * AC_TX_SLOTS + 2 +
                16 * AC_OLD_LIMIT) *
                           8 +
                       AC_RELEASE_LIMIT <=
                   AC_ARCHIVE_PAGE,
               "complete journal frame");
typedef struct {
    size_t count;
    ac_release_record records[AC_HOME_HISTORY];
} timeline;

static int collect(timeline *t, const acct_domain *d, uint64_t epoch, int publishing)
{
    for (size_t i = 0; i < acct_releases(d); i++) {
        const ac_release_record *r = acct_released(d, i);
        if (r->epoch <= epoch)
            t->records[t->count++] = *r;
    }
    if (publishing && d->releasing && d->releasing->epoch <= epoch &&
        d->releasing->epoch != d->released.epoch) {
        if (t->count == AC_HOME_HISTORY)
            return 0;
        t->records[t->count++] = *d->releasing;
    }
    return 1;
}

static int releases(wire *w, timeline *t, ac_domain key)
{
    const uint64_t multiple = UINT64_C(0x324c455243434141);
    uint64_t marker = !t->count                                               ? 0
                      : t->count == 1 && t->records[0].transfer == AC_INSTALL ? release_magic
                                                                              : multiple;
    if (!scalar(w, &marker))
        return 0;
    if (!marker)
        return 1;
    if (marker == release_magic) {
        t->count = 1;
        return release_fields(w, &t->records[0], key);
    }
    if (marker != multiple)
        return 0;
    NUMBER(t->count, size_t, AC_HOME_HISTORY);
    if (!t->count)
        return 0;
    for (size_t i = 0; i < t->count; i++) {
        ac_release_record *r = &t->records[i];
        if (!release_fields(w, r, key))
            return 0;
        NUMBER(r->transfer, ac_transfer, AC_MOVE_COPY);
        if (r->transfer == AC_MOVE_COPY && r->completion != 2)
            return 0;
        if (i) {
            const ac_release_record *prior = &t->records[i - 1];
            if (prior->epoch >= r->epoch - 1 || prior->id.request >= r->original.request ||
                prior->id.number.number >= r->original.number.number)
                return 0;
            if (prior->transfer == AC_MOVE_COPY)
                return 0;
            int removed = ac_transfer_removes(prior->transfer);
            int same =
                prior->owner.serial == r->owner.serial && prior->owner.account == r->owner.account;
            if (removed ? (r->transfer != AC_INSTALL || same)
                        : (!same || (prior->transfer == AC_MOVE
                                         ? r->transfer != AC_REMOVE_MOVED
                                         : (r->transfer != AC_MOVE && r->transfer != AC_MOVE_COPY &&
                                            r->transfer != AC_REMOVE_HOME))))
                return 0;
        } else if (r->transfer == AC_REMOVE_MOVED)
            return 0;
        for (size_t k = 0; k < i; k++)
            if (t->records[k].ticket == r->ticket)
                return 0;
    }
    return t->count > 1 || t->records[0].transfer != AC_INSTALL;
}

int ac_archive_release_image(const acct_domain *d, uint64_t epoch, unsigned char *data,
                             const unsigned char *copy, size_t *length)
{
    timeline t = {0};
    if (!collect(&t, d, epoch, 1))
        return 0;
    if (!t.count)
        return 1;
    unsigned char bytes[AC_RELEASE_LIMIT];
    wire w = {bytes, sizeof(bytes), 0, 0};
    if (!releases(&w, &t, d->cfg.key))
        return 0;
    if (copy) {
        if (*length < w.pos)
            return 0;
        *length -= w.pos;
        return !memcmp(data + *length, bytes, w.pos) && !memcmp(copy + *length, bytes, w.pos);
    }
    if (*length > AC_ARCHIVE_LIMIT)
        return 0;
    memcpy(data + *length, bytes, w.pos);
    *length += w.pos;
    return 1;
}

static int release_binding(const acct_domain *d, const ac_tx_state *s, const ac_release_record *h,
                           uint64_t current, int publishing)
{
    if (h->id.request > s->last_request || h->id.number.number > s->issued ||
        (h->epoch > s->epoch && (!publishing || current != h->original.number.number)) ||
        (h->epoch == s->epoch && current != h->id.number.number) ||
        (h->epoch < s->epoch &&
         (current == h->id.number.number || current == h->original.number.number)))
        return 0;
    int original = 0, release = 0;
    for (size_t i = 0; i < AC_TX_SLOTS; i++) {
        const ac_tx_slot *slot = &s->slots[i];
        const ac_tx_result *r = &slot->result;
        const operation *op = &d->ops[i];
        if (r->id.number == h->original.number.number ||
            slot->owner.request == h->original.request ||
            (r->outcome == AC_TX_NEW && r->epoch == h->epoch - 1)) {
            if (r->outcome != AC_TX_NEW || !(op->event.changed_tables & ACCT_HOME_BIT) ||
                r->id.number != h->original.number.number ||
                slot->owner.request != h->original.request ||
                slot->owner.scope != h->original.scope || r->epoch != h->epoch - 1 ||
                op->ticket != h->ticket || op->completion != h->completion ||
                op->event.changed_tables >> ACCT_HOME_SHIFT != (unsigned)h->transfer)
                return 0;
            original = 1;
        } else if (r->id.number == h->id.number.number || slot->owner.request == h->id.request ||
                   (r->outcome == AC_TX_NEW && r->epoch == h->epoch)) {
            if (r->id.number != h->id.number.number || slot->owner.request != h->id.request ||
                slot->owner.scope != ACCT_HOME_RELEASE || op->ticket != h->ticket ||
                slot->owner.actor != h->actor || op->issuer.service != h->service ||
                op->issuer.session != h->session ||
                (r->outcome == AC_TX_NEW ? r->epoch != h->epoch
                                         : r->outcome != AC_TX_RESERVED || !publishing))
                return 0;
            release = 1;
        }
    }
    return (original && release) || (!publishing && s->issued > h->id.number.number);
}

static int bindings(const acct_domain *d, const ac_tx_state *s, const timeline *t, uint64_t current)
{
    int releasing = s->log.area != AC_TX_IDLE && s->log.owner.scope == ACCT_HOME_RELEASE;
    int publishing = releasing && s->log.marker != AC_TX_NONE;
    const ac_release_record *last = t->count ? &t->records[t->count - 1] : NULL;
    if (publishing && (!last || last->epoch != s->log.plan.epoch + 1 ||
                       last->id.number.number != s->log.id.number))
        return 0;
    for (size_t i = 0; i < t->count; i++)
        if (!release_binding(d, s, &t->records[i], current, publishing && i + 1 == t->count))
            return 0;
    uint64_t held_ticket = 0;
    for (size_t i = 0; i < AC_TX_SLOTS; i++) {
        const ac_tx_slot *slot = &s->slots[i];
        const ac_tx_result *r = &slot->result;
        const operation *op = &d->ops[i];
        if (r->outcome == AC_TX_RESERVED && s->log.area != AC_TX_IDLE &&
            s->log.id.number == r->id.number && (op->event.changed_tables >> ACCT_HOME_SHIFT) &&
            op->source.previous != (last ? last->ticket : 0))
            return 0;
        if (r->outcome != AC_TX_NEW || !(op->event.changed_tables & ACCT_HOME_BIT))
            continue;
        size_t k = 0;
        while (k < t->count && t->records[k].ticket != op->ticket)
            ++k;
        if ((op->event.changed_tables >> ACCT_HOME_SHIFT) &&
            op->source.previous != (k ? t->records[k - 1].ticket : 0))
            return 0;
        if (k < t->count) {
            const ac_release_record *record = &t->records[k];
            if (r->id.number != record->id.number.number &&
                r->id.number != record->original.number.number)
                return 0;
        } else {
            if (slot->owner.scope == ACCT_HOME_RELEASE || r->epoch != s->epoch ||
                r->id.number != current || t->count == AC_HOME_HISTORY)
                return 0;
            if (op->completion)
                held_ticket = op->ticket;
        }
    }
    if (releasing && !publishing && (!last || last->id.number.number != s->log.id.number)) {
        for (size_t i = 0; i < AC_TX_SLOTS; i++)
            if (s->slots[i].result.id.number == s->log.id.number)
                return held_ticket &&
                       (s->slots[i].result.outcome == AC_TX_OLD || d->ops[i].ticket == held_ticket);
        return 0;
    }
    return 1;
}

static int old_fields(wire *w, ac_old_record *r, ac_domain key)
{
    if (w->reading) {
        r->original.key = r->owner.domain = key;
        r->original.number.domain = key.id;
    }
    U64(r->original.number.number);
    U64(r->original.request);
    NUMBER(r->original.scope, acct_scope, ACCT_MIXED);
    U64(r->owner.serial);
    U64(r->owner.account);
    U64(r->actor);
    U64(r->epoch);
    U64(r->ticket);
    U64(r->config);
    U64(r->device);
    U64(r->parent);
    U64(r->inode);
    NUMBER(r->location, uint64_t, AC_PARENT_COUNT - 1);
    NUMBER(r->entries, uint64_t, AC_STAGE_ENTRIES);
    U64(r->clock);
    NUMBER(r->phase, ac_old_phase, AC_OLD_DONE);
    return r->original.number.number && r->original.request &&
           (r->original.scope == ACCT_ACCOUNTS || r->original.scope == ACCT_MIXED) &&
           r->owner.account && r->owner.serial >= r->owner.account && r->actor && r->epoch &&
           r->epoch < UINT64_MAX && r->ticket && r->config && r->parent && r->inode &&
           r->parent != r->inode && r->phase >= AC_OLD_TEMP &&
           (r->phase < AC_OLD_MUTATING || (!r->entries && r->clock));
}

static int old_binding(const acct_domain *d, const ac_tx_state *s, const timeline *t,
                       const ac_old_record *r, uint64_t current)
{
    uint64_t id = r->original.number.number;
    int temp = r->phase == AC_OLD_TEMP;
    if (id == current || id > s->issued || r->original.request > s->last_request ||
        r->clock > s->checkpoint || r->epoch > s->epoch ||
        (temp && (s->log.area != AC_TX_ACTIVE || s->log.marker != AC_TX_NONE ||
                  s->log.id.number != id || r->epoch != s->epoch)))
        return 0;
    for (size_t i = 0; i < t->count; i++) {
        const ac_release_record *h = &t->records[i];
        if (h->ticket == r->ticket)
            return 0;
        if (h->id.number.number < id) {
            if (h->id.request >= r->original.request || h->epoch > r->epoch)
                return 0;
        } else if (h->original.number.number <= id || h->original.request <= r->original.request ||
                   h->epoch - 1 <= r->epoch || r->phase != AC_OLD_DONE)
            return 0;
    }
    int matched = 0;
    for (size_t i = 0; i < AC_TX_SLOTS; i++) {
        const ac_tx_slot *slot = &s->slots[i];
        const operation *op = &d->ops[i];
        if (slot->result.id.number == id || slot->owner.request == r->original.request) {
            if (slot->result.id.number != id || slot->owner.request != r->original.request ||
                slot->owner.actor != r->actor || slot->owner.scope != r->original.scope ||
                !op->prepared || op->issuer.now > r->clock)
                return 0;
            if (temp) {
                if (slot->result.outcome != AC_TX_RESERVED || op->ticket != r->ticket ||
                    !(op->event.changed_tables & ACCT_HOME_BIT) ||
                    (op->event.changed_tables >> ACCT_HOME_SHIFT))
                    return 0;
            } else if (slot->result.outcome != AC_TX_OLD || slot->result.epoch != r->epoch)
                return 0;
            matched = 1;
        } else if ((slot->result.outcome == AC_TX_NEW || slot->result.outcome == AC_TX_RESERVED) &&
                   op->ticket) {
            /* Ordinary older reservations can commit later. Only physical
             * operations are issued and completed in strict ticket order. */
            if (op->ticket == r->ticket)
                return 0;
            if (slot->result.id.number > id) {
                if (r->phase != AC_OLD_DONE || slot->owner.request <= r->original.request ||
                    op->event.epoch <= r->epoch)
                    return 0;
            } else {
                size_t k = 0;
                while (k < t->count && t->records[k].ticket != op->ticket)
                    k++;
                if (k == t->count)
                    return 0;
            }
        }
    }
    return matched || (!temp && id < s->issued);
}

static int old_records(wire *w, acct_domain *d, const ac_tx_state *s, const timeline *t,
                       uint64_t current)
{
    const uint64_t tag = UINT64_C(0x31444c4f43434141);
    uint64_t marker = d->old_count ? tag : 0;
    if (!scalar(w, &marker))
        return 0;
    if (!marker) {
        if (w->reading)
            d->old_count = 0;
        return 1;
    }
    if (marker != tag)
        return 0;
    NUMBER(d->old_count, size_t, AC_OLD_LIMIT);
    if (!d->old_count || d->old_count + t->count > AC_HOME_HISTORY)
        return 0;
    for (size_t i = 0; i < d->old_count; i++) {
        ac_old_record *r = &d->old[i];
        if (!old_fields(w, r, d->cfg.key) || !old_binding(d, s, t, r, current))
            return 0;
        for (size_t j = 0; j < i; j++) {
            const ac_old_record *a = &d->old[j];
            if (a->phase != AC_OLD_DONE || a->ticket == r->ticket ||
                a->original.number.number >= r->original.number.number ||
                a->original.request >= r->original.request || a->epoch > r->epoch ||
                a->clock > r->clock)
                return 0;
        }
    }
    return 1;
}

static int history(wire *w, acct_domain *d, const ac_tx_state *s, uint64_t current)
{
    timeline t = {0};
    if (!w->reading && !collect(&t, d, UINT64_MAX, s->log.marker != AC_TX_NONE))
        return 0;
    if (!releases(w, &t, d->cfg.key) || !bindings(d, s, &t, current))
        return 0;
    /* Zero is the old all-zero tail. Every set bit must refer to a
     * completed removal and release that the chosen account epoch knows. */
    const uint64_t tag = UINT64_C(0x3154524343414100);
    uint64_t allowed = 0;
    for (size_t i = 0; i < t.count; i++)
        if (ac_transfer_quarantines(t.records[i].transfer) && t.records[i].epoch <= s->epoch &&
            !(s->log.area != AC_TX_IDLE && s->log.owner.scope == ACCT_HOME_RELEASE &&
              s->log.id.number == t.records[i].id.number.number))
            allowed |= UINT64_C(1) << i;
    uint64_t mask = w->reading ? 0 : d->retire_mask;
    uint64_t word = mask ? tag | mask : 0;
    if ((mask & ~allowed) || !scalar(w, &word) ||
        (word && ((word & ~allowed) != tag || !(word & allowed))))
        return 0;
    if (w->reading)
        d->retire_mask = word & allowed;
    if (!old_records(w, d, s, &t, current))
        return 0;
    if (w->reading && t.count) {
        d->retired = t.count - 1;
        d->released = t.records[d->retired];
        memcpy(d->prior, t.records, d->retired * sizeof(*d->prior));
    }
    return 1;
}

static const uint64_t journal_magic = UINT64_C(0x31584e5443434141);

static int journal(wire *w, acct_domain *d, ac_tx_state *s, uint64_t *operation_id,
                   uint64_t *sequence)
{
    if (!constant(w, journal_magic) || !scalar(w, sequence) || !header(w, journal_magic, &d->cfg) ||
        !scalar(w, operation_id))
        return 0;
    if (w->reading)
        s->domain = d->cfg.key;
    U64(s->epoch);
    U64(s->page);
    U64(s->issued);
    U64(s->last_request);
    U64(s->checkpoint);
    if (!s->epoch || (*operation_id == 0) != (s->epoch == 1) || *operation_id > s->issued ||
        !manifest(w, &s->log, &d->cfg))
        return 0;
    uint64_t limit = s->log.area == AC_TX_IDLE ? s->epoch : s->log.plan.epoch + 1;
    if (s->log.area != AC_TX_IDLE && s->epoch == limit && *operation_id != s->log.id.number)
        return 0;
    for (size_t i = 1; i < AC_TX_END; i++) {
        U64(s->images[i].version);
        if (!s->images[i].version || s->images[i].version > limit)
            return 0;
        if (w->reading)
            s->images[i].mount = d->cfg.key.root;
    }
    for (size_t i = 0; i < AC_TX_SLOTS; i++)
        if (!reservation(w, &d->cfg, s, i, &d->ops[i]))
            return 0;
    if (!history(w, d, s, *operation_id))
        return 0;
    if (s->log.area == AC_TX_IDLE &&
        (s->images[AC_TX_META].version != s->epoch || s->images[AC_TX_AUDIT].version != s->epoch ||
         (d->cfg.recipients && s->images[AC_TX_OUTBOX].version != s->epoch)))
        return 0;
    return 1;
}

int ac_archive_pack(acct_domain *d, const ac_tx_state *next, uint64_t operation_id,
                    uint64_t sequence, unsigned char frame[AC_ARCHIVE_FRAME])
{
    ac_tx_state state = *next;
    memset(frame, 0, AC_ARCHIVE_FRAME);
    wire out = {frame, AC_ARCHIVE_PAGE, 0, 0};
    if (!journal(&out, d, &state, &operation_id, &sequence))
        return 0;
    for (size_t i = 0; i < AC_ARCHIVE_PAGE; i++)
        frame[i + AC_ARCHIVE_PAGE] = (unsigned char)~frame[i];
    return 1;
}

static int frame_sequence(unsigned char *frame, const acct_config *cfg, uint64_t *sequence)
{
    for (size_t i = 0; i < AC_ARCHIVE_PAGE; i++)
        if ((unsigned)frame[i] + frame[i + AC_ARCHIVE_PAGE] != UCHAR_MAX)
            return 0;
    wire in = {frame, AC_ARCHIVE_PAGE, 0, 1};
    return constant(&in, journal_magic) && scalar(&in, sequence) && header(&in, journal_magic, cfg);
}

int ac_archive_unpack(acct_domain *d, uint64_t *operation_id, uint64_t *sequence,
                      unsigned char pair[2 * AC_ARCHIVE_FRAME])
{
    uint64_t a = 0, b = 0;
    if (!frame_sequence(pair, &d->cfg, &a) ||
        !frame_sequence(pair + AC_ARCHIVE_FRAME, &d->cfg, &b) || (a & 1u) || !(b & 1u) ||
        (a > b ? a - b : b - a) != 1)
        return 0;
    uint64_t latest = a > b ? a : b;
    wire in = {pair + ((latest & 1u) ? AC_ARCHIVE_FRAME : 0), AC_ARCHIVE_PAGE, 0, 1};
    d->tx = (ac_tx_state){0};
    d->released = (ac_release_record){0};
    d->retired = 0;
    (void)ward_memzero(d->ops, sizeof(d->ops));
    if (!journal(&in, d, &d->tx, operation_id, sequence) || *sequence != latest)
        return 0;
    while (in.pos < in.size)
        if (in.data[in.pos++])
            return 0;
    return 1;
}
