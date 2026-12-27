#include "archive_book.h"
#include "ward_common.h"

#include <string.h>

ac_fail_target ac_book_target(const ac_subject *subject, ac_id_version version)
{
    return (ac_fail_target){.owner = subject->owner,
                            .binding = version.epoch,
                            .credential = subject->credential,
                            .config = version.config,
                            .uid = subject->uid,
                            .disabled = subject->disabled,
                            .marked = subject->marked};
}

acct_rc ac_book_capture(const acct_domain *d, ac_fail_state states[AC_ROWS])
{
    const ac_archive_book *book = &ac_archive_books(d)[d->tx.epoch & 1u];
    const ac_id_map *ids = &d->current->ids;
    for (size_t i = 0; i < ids->count; ++i) {
        const ac_book_row *row = &book->rows[i];
        ac_fail_target t = ac_book_target(&ids->rows[i], ids->version);
        if (row->anchor.generation &&
            (memcmp(row->image.data, row->anchor.image.data, AC_LEDGER_BYTES) ||
             !ac_ledger_inspect(&row->anchor, &t, &states[i])))
            return ACCT_RECOVERY;
    }
    return ACCT_OK;
}

/* Project by immutable owner only. Neither the old row number, spelling,
 * UID, credential version nor the edit order identifies a successor. */
unsigned ac_book_project(acct_domain *d, const ac_image *candidate)
{
    ac_archive_book *books = ac_archive_books(d);
    const ac_archive_book *old = &books[d->tx.epoch & 1u];
    ac_archive_book *next = &books[1u - (d->tx.epoch & 1u)];
    unsigned changed = 0;
    *next = *old;
    memset(next->rows, 0, sizeof(next->rows));
    for (size_t i = 0; i < d->current->ids.count; ++i) {
        if (!old->rows[i].anchor.generation)
            continue;
        ac_owner before = d->current->ids.rows[i].owner;
        size_t k = 0;
        for (; k < candidate->ids.count; ++k) {
            ac_owner after = candidate->ids.rows[k].owner;
            if (before.serial == after.serial && before.account == after.account) {
                next->rows[k] = old->rows[i];
                break;
            }
        }
        if (k == candidate->ids.count)
            changed = ACCT_FAILURE_BIT;
    }
    if (changed)
        next->version = d->tx.epoch + 1;
    return changed;
}

/* Index only the canonical key emitted by ledger.c. No caller-supplied
 * identity is accepted in place of the full equality test during replay. */
static uint64_t word(const ac_book_entry *entry, size_t index)
{
    uint64_t result = 0;
    (void)ward_load_le(entry->key.data, AC_LEDGER_KEY, index * 8, 8, &result);
    return result;
}

const ac_book_entry *ac_book_lookup(const ac_archive_book *book, ac_owner owner, uint64_t boot,
                                    uint64_t request, uint64_t operation_id)
{
    for (size_t i = 0; i < book->used; ++i) {
        const ac_book_entry *e = &book->entries[i];
        if (word(e, 6) == owner.serial && word(e, 7) == owner.account && word(e, 17) == boot &&
            (word(e, 0) == request || word(e, 1) == operation_id))
            return e;
    }
    return NULL;
}

/* A retained issue slot is independent evidence for the ledger's original
 * domain ID. A candidate can be one epoch ahead only while completing the
 * same published decision. Recycled slots do not shorten ticket retention. */
int ac_book_bound(const ac_archive_book *book, const acct_domain *d, uint64_t epoch,
                  uint64_t operation_id)
{
    const ac_tx_state *s = &d->tx;
    for (size_t i = 0; i < book->used; ++i) {
        const ac_book_entry *e = &book->entries[i];
        if (e->request > s->last_request || e->operation_id > s->issued ||
            (e->epoch == epoch) != (e->operation_id == operation_id))
            return 0;
        for (size_t j = 0; j < AC_TX_SLOTS; ++j) {
            const ac_tx_slot *slot = &s->slots[j];
            const ac_tx_result *r = &slot->result;
            if (r->id.number != e->operation_id && slot->owner.request != e->request &&
                !(r->outcome == AC_TX_NEW && r->epoch == e->epoch))
                continue;
            const acct_execution *issuer = &d->ops[j].issuer;
            if (slot->owner.scope != ACCT_FAILURES || slot->owner.request != e->request ||
                r->id.number != e->operation_id || slot->owner.actor != word(e, 22) ||
                issuer->session != word(e, 14) || issuer->service != word(e, 13))
                return 0;
            if (r->outcome == AC_TX_NEW) {
                if (r->epoch != e->epoch)
                    return 0;
            } else if (r->outcome != AC_TX_RESERVED || s->log.marker == AC_TX_NONE ||
                       s->log.id.number != e->operation_id || s->log.plan.epoch + 1 != e->epoch)
                return 0;
        }
    }
    return 1;
}

static int valid_receipt(const ac_book_entry *e, ac_id_version version)
{
    for (size_t i = 0; i <= 25; ++i) {
        if (i == 15 || i == 16 || i == 21) {
            if (word(e, i) >= UINT32_MAX)
                return 0;
        } else if (!word(e, i))
            return 0;
    }
    if (word(e, 3) != version.domain.root || word(e, 4) != version.domain.ns ||
        word(e, 5) != version.domain.id || word(e, 6) > version.epoch ||
        word(e, 7) > version.issued || word(e, 6) < word(e, 7) || word(e, 18) != version.config ||
        word(e, 23) >= word(e, 24))
        return 0;
    if (word(e, 2) == AC_EXEC_ADMIN_CLEAR)
        return word(e, 26) == AC_FAIL_NEUTRAL && word(e, 27) <= 7;
    return word(e, 2) == AC_EXEC_LOCAL_FINAL && !word(e, 27) &&
           (word(e, 26) == AC_FAIL_WRONG || word(e, 26) == AC_FAIL_SUCCESS);
}

/* All finalized attempts in the reducer's live window must have receipts.
 * Persistent replay windows span boots. Temporary windows start afresh
 * only on an explicitly confirmed new boot. */
static int consistent(const ac_archive_book *book, const ac_fail_state *s)
{
    uint64_t seen = 0;
    for (size_t k = 0; k < book->used; ++k) {
        const ac_book_entry *e = &book->entries[k];
        if (word(e, 7) != s->owner.account)
            continue;
        uint64_t boot = word(e, 17);
        if (boot > s->at.boot || word(e, 25) >= s->revision)
            return 0;
        if (boot != s->at.boot && !s->policy.persistent)
            continue;
        uint64_t id = word(e, 0);
        if (id > s->highest)
            return 0;
        if (s->highest - id < 64)
            seen |= UINT64_C(1) << (s->highest - id);
    }
    if (seen != s->seen)
        return 0;
    for (size_t k = 0; k < s->count; ++k) {
        const ac_fail_entry *failure = &s->entries[k];
        const ac_book_entry *e = ac_book_lookup(book, s->owner, failure->boot, failure->request, 0);
        if (!e || word(e, 26) != AC_FAIL_WRONG || word(e, 13) != failure->source)
            return 0;
    }
    return 1;
}

int ac_book_valid(const ac_archive_book *book, const ac_id_map *map, uint64_t epoch)
{
    if (!book->version || book->version > epoch || book->used > AC_BOOK_RECEIPTS)
        return 0;
    uint64_t last = 1, request = 0, operation_id = 0;
    for (size_t i = 0; i < book->used; ++i) {
        const ac_book_entry *e = &book->entries[i];
        if (e->epoch <= last || e->epoch > book->version || e->request <= request ||
            e->operation_id <= operation_id || e->request < e->operation_id ||
            !valid_receipt(e, map->version))
            return 0;
        ac_owner owner = {map->version.domain, word(e, 6), word(e, 7)};
        if (ac_book_lookup(book, owner, word(e, 17), word(e, 0), word(e, 1)) != e)
            return 0;
        for (size_t j = 0; j < map->count; ++j) {
            ac_owner active = map->rows[j].owner;
            if (active.account == owner.account &&
                (active.serial != owner.serial || !book->rows[j].anchor.generation))
                return 0;
        }
        last = e->epoch;
        request = e->request;
        operation_id = e->operation_id;
    }
    for (size_t i = 0; i < map->count; ++i) {
        const ac_book_row *row = &book->rows[i];
        if (!row->anchor.generation)
            continue;
        ac_fail_target target = ac_book_target(&map->rows[i], map->version);
        ac_fail_state state;
        if (row->anchor.generation >= book->version ||
            memcmp(row->anchor.image.data, row->image.data, AC_LEDGER_BYTES) ||
            !ac_ledger_inspect(&row->anchor, &target, &state) || !consistent(book, &state))
            return 0;
    }
    return 1;
}
