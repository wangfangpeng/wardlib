#include "archive_codec.h"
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
    NUMBER(op->prepared, int, 1);
    NUMBER(op->unchanged, int, 1);
    if (!issuer(w, &op->issuer) || op->issuer.grant != slot->owner.actor ||
        op->issuer.now > s->checkpoint || slot->owner.scope < ACCT_ACCOUNTS ||
        slot->owner.scope >= ACCT_SCOPE_END ||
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
    NUMBER(op->event.changed_tables, unsigned, (ACCT_HOME_BIT << 1) - 1u);
    NUMBER(op->event.changes, size_t, ACCT_BATCH_MAX);
    NUMBER(op->audit.old_skipped, size_t, op->event.changes);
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
        if (!op->ticket || (op->attempt && !committed) ||
            (op->completion && op->completion != op->attempt) ||
            (slot->owner.scope != ACCT_ACCOUNTS && slot->owner.scope != ACCT_MIXED) ||
            !(op->event.changed_tables & (1u << AC_PASSWD)) ||
            !(op->event.changed_tables & (1u << AC_SHADOW)))
            return 0;
    }
    int failure = slot->owner.scope == ACCT_FAILURES;
    if (!op->event.changes || (failure && (op->event.changed_tables != ACCT_FAILURE_BIT ||
                                           op->event.changes != 1 || op->audit.old_skipped)))
        return 0;
    if (w->reading) {
        op->audit.changes = op->event.changes;
        op->audit.kind = release                 ? ACCT_AUDIT_HOME_RELEASE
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

/* A single private binding is retired by a new account decision. The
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

int ac_archive_release_image(const acct_domain *d, uint64_t epoch, unsigned char *data,
                             const unsigned char *copy, size_t *length)
{
    ac_release_record record = d->releasing ? *d->releasing : d->released;
    if (!record.epoch || epoch < record.epoch)
        return 1;
    unsigned char bytes[AC_RELEASE_BYTES];
    wire w = {bytes, sizeof(bytes), 0, 0};
    if (!constant(&w, release_magic) || !release_fields(&w, &record, d->cfg.key) ||
        w.pos != sizeof(bytes))
        return 0;
    if (copy) {
        if (*length < sizeof(bytes))
            return 0;
        *length -= sizeof(bytes);
        return !memcmp(data + *length, bytes, sizeof(bytes)) &&
               !memcmp(copy + *length, bytes, sizeof(bytes));
    }
    if (*length > AC_ARCHIVE_LIMIT)
        return 0;
    memcpy(data + *length, bytes, sizeof(bytes));
    *length += sizeof(bytes);
    return 1;
}

static int release_binding(const acct_domain *d, const ac_tx_state *s, const ac_release_record *h,
                           uint64_t current)
{
    int publishing = s->log.area != AC_TX_IDLE && s->log.marker != AC_TX_NONE &&
                     s->log.owner.scope == ACCT_HOME_RELEASE;
    if (publishing &&
        (!h->epoch || h->epoch != s->log.plan.epoch + 1 || h->id.number.number != s->log.id.number))
        return 0;
    if (h->epoch &&
        (h->id.request > s->last_request || h->id.number.number > s->issued ||
         (h->epoch > s->epoch && (!publishing || current != h->original.number.number)) ||
         (h->epoch == s->epoch && current != h->id.number.number) ||
         (h->epoch < s->epoch &&
          (current == h->id.number.number || current == h->original.number.number))))
        return 0;
    int original = 0, release = 0;
    uint64_t held_ticket = 0;
    for (size_t i = 0; i < AC_TX_SLOTS; i++) {
        const ac_tx_slot *slot = &s->slots[i];
        const ac_tx_result *r = &slot->result;
        const operation *op = &d->ops[i];
        int home = r->outcome == AC_TX_NEW && (op->event.changed_tables & ACCT_HOME_BIT);
        if (!h->epoch) {
            if (home) {
                if (slot->owner.scope == ACCT_HOME_RELEASE || r->epoch != s->epoch ||
                    r->id.number != current)
                    return 0;
                if (op->completion)
                    held_ticket = op->ticket;
            }
            continue;
        }
        if (r->id.number == h->original.number.number ||
            slot->owner.request == h->original.request ||
            (r->outcome == AC_TX_NEW && r->epoch == h->epoch - 1)) {
            if (!home || r->id.number != h->original.number.number ||
                slot->owner.request != h->original.request ||
                slot->owner.scope != h->original.scope || r->epoch != h->epoch - 1 ||
                op->ticket != h->ticket || op->completion != h->completion)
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
        } else if (home)
            return 0;
    }
    if (!h->epoch && s->log.area != AC_TX_IDLE && s->log.owner.scope == ACCT_HOME_RELEASE) {
        for (size_t i = 0; i < AC_TX_SLOTS; ++i)
            if (s->slots[i].result.id.number == s->log.id.number)
                return held_ticket &&
                       (s->slots[i].result.outcome == AC_TX_OLD || d->ops[i].ticket == held_ticket);
        return 0;
    }
    return !h->epoch || (original && release) || (!publishing && s->issued > h->id.number.number);
}

static int history(wire *w, acct_domain *d, const ac_tx_state *s, uint64_t current)
{
    ac_release_record record = d->released;
    if (!w->reading && d->releasing && s->log.marker != AC_TX_NONE)
        record = *d->releasing;
    uint64_t marker = record.epoch ? release_magic : 0;
    if (!scalar(w, &marker) || (marker && marker != release_magic))
        return 0;
    if (marker && !release_fields(w, &record, d->cfg.key))
        return 0;
    if (!release_binding(d, s, &record, current))
        return 0;
    if (w->reading)
        d->released = record;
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
    (void)ward_memzero(d->ops, sizeof(d->ops));
    if (!journal(&in, d, &d->tx, operation_id, sequence) || *sequence != latest)
        return 0;
    while (in.pos < in.size)
        if (in.data[in.pos++])
            return 0;
    return 1;
}
