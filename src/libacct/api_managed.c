#include "api_managed.h"
#include "api_state.h"
#include "api_disk.h"
#include "ward_common.h"

#include <string.h>

/* The enclosing frame supplies the domain key and checksum. Each entry keeps
 * the original creation number even after an ordinary receipt slot expires.
 * An old frame without this extension confers no ownership. */
#define HOMES_MAGIC UINT64_C(0x3153454d4f484441)
enum { CLAIM_BYTES = 15 * 8 + AC_ID_NAME_MAX + 1 };
_Static_assert(16 + AD_MANAGED * CLAIM_BYTES <= AD_HOMES_BYTES, "managed home frame");

static void encode_row(unsigned char *p, const ad_home_claim *r)
{
    const uint64_t words[] = {r->serial,        r->account,     r->origin,     r->number,
                              r->epoch,         r->device,      r->parent,     r->root,
                              r->mode,          r->action,      r->tree.count, r->tree.bytes,
                              r->tree.contents, r->tree.source, r->tree.copy};
    _Static_assert(sizeof(words) + sizeof(r->leaf) == CLAIM_BYTES, "ownership fields");
    for (size_t i = 0; i < sizeof(words) / sizeof(*words); ++i)
        ad_pack(p + 8 * i, words[i]);
    memcpy(p + sizeof(words), r->leaf, sizeof(r->leaf));
}

static void decode_row(const unsigned char *p, ad_home_claim *r)
{
    uint64_t *words[] = {&r->serial,        &r->account,     &r->origin,     &r->number,
                         &r->epoch,         &r->device,      &r->parent,     &r->root,
                         &r->mode,          &r->action,      &r->tree.count, &r->tree.bytes,
                         &r->tree.contents, &r->tree.source, &r->tree.copy};
    for (size_t i = 0; i < sizeof(words) / sizeof(*words); ++i)
        *words[i] = ad_unpack(p + 8 * i);
    memcpy(r->leaf, p + CLAIM_BYTES - sizeof(r->leaf), sizeof(r->leaf));
}

static int equal_tree(ad_tree a, ad_tree b)
{
    return a.count == b.count && a.bytes == b.bytes && a.contents == b.contents &&
           a.source == b.source && a.copy == b.copy;
}

static const ac_subject *subject(const ac_image *img, uint64_t account)
{
    for (size_t i = 0; i < img->ids.count; ++i)
        if (img->ids.rows[i].owner.account == account)
            return &img->ids.rows[i];
    return NULL;
}

static int field(const ac_image *img, const ac_subject *user, ac_span *home)
{
    ac_record row;
    if (ac_image_find(img, AC_PASSWD, (ac_span){user->name, user->size}, &row, NULL))
        return 0;
    *home = row.fields[5];
    return 1;
}

/* A path edit without the physical operation relinquishes this claim.
 * A second identity must never obtain it by rewriting its own path. */
static int paths(const ac_image *img, ac_span *names)
{
    for (size_t i = 0; i < img->ids.count; ++i)
        if (!field(img, &img->ids.rows[i], &names[i]))
            return 0;
    return 1;
}

static int binding(const ac_image *img, const ac_span *names, const ad_home_claim *r)
{
    int present = 0;
    for (size_t i = 0; i < img->ids.count; ++i) {
        const ac_subject *u = &img->ids.rows[i];
        ac_span path = names[i];
        if (u->owner.account == r->account) {
            if (u->owner.serial != r->serial || !u->uid)
                return -1;
            present = ad_home_exact(path, r->leaf);
        } else if (ad_home_overlap(path, r->leaf))
            return -1;
    }
    return present;
}

static int references(const ac_api_store *s, const ad_home_claim *r)
{
    uint64_t bit = r->action == AD_HOME_CREATE ? AC_API_HOME
                   : r->action == AD_HOME_MOVE ? AC_API_MOVE
                                               : AC_API_REMOVE;
    for (size_t i = 0; i < AD_SLOTS; ++i) {
        const ad_receipt *slot = &s->slots[i];
        if (!slot->number)
            continue;
        if (slot->number == r->origin &&
            (slot->phase != ACCT_NEW || !(slot->scope.mask & AC_API_HOME) ||
             slot->epoch < r->serial || (r->number != r->origin && slot->epoch >= r->epoch)))
            return 0;
        if ((slot->number == r->number || (slot->phase == ACCT_NEW && slot->epoch == r->epoch)) &&
            (slot->number != r->number || slot->epoch != r->epoch || slot->phase != ACCT_NEW ||
             !(slot->scope.mask & bit)))
            return 0;
    }
    return 1;
}

static int valid(const ac_api_store *s, const ac_image *img)
{
    const ad_home_book *b = &s->homes;
    size_t retired = 0;
    if (b->count > AD_MANAGED)
        return 0;
    ac_span names[AC_ROWS];
    if (b->count && !paths(img, names))
        return 0;
    for (size_t i = 0; i < b->count; ++i) {
        const ad_home_claim *r = &b->rows[i];
        if (r->account <= 1 || r->account > img->ids.version.issued || r->serial < r->account ||
            r->serial > r->epoch || r->epoch > img->ids.version.epoch || !r->origin ||
            r->number < r->origin || r->number > s->serial || !r->parent || !r->root ||
            r->root == r->parent || !ad_home_fixed(r->leaf) || r->mode > 0777 ||
            (r->mode & 0722) != 0700 || r->action < AD_HOME_CREATE || r->action > AD_HOME_REMOVE ||
            ((r->origin == r->number) != (r->action == AD_HOME_CREATE)) ||
            r->tree.count > AD_TREE_ENTRIES || r->tree.bytes > AD_TREE_BYTES ||
            (!r->tree.count && r->tree.bytes) || !references(s, r))
            return 0;
        if (r->action == AD_HOME_REMOVE) {
            if (++retired > AD_RETIRED || subject(img, r->account))
                return 0;
        } else if (binding(img, names, r) != 1)
            return 0;
        for (size_t j = 0; j < i; ++j) {
            const ad_home_claim *other = &b->rows[j];
            if (other->serial == r->serial || other->account == r->account ||
                other->origin == r->origin || other->origin == r->number ||
                other->number == r->number || other->number == r->origin ||
                other->epoch == r->epoch || (other->device == r->device && other->root == r->root))
                return 0;
        }
    }
    return b->count - retired <= AC_ROWS;
}

acct_rc ad_homes_encode(const ac_api_store *s, unsigned char *bytes, size_t cap, size_t *used)
{
    *used = 0;
    if (!valid(s, &s->active))
        return ACCT_RECOVERY;
    const ad_home_book *b = &s->homes;
    size_t n = 16 + b->count * CLAIM_BYTES;
    if (n > cap)
        return ACCT_LIMIT;
    ad_pack(bytes, HOMES_MAGIC);
    ad_pack(bytes + 8, b->count);
    for (size_t i = 0; i < b->count; ++i)
        encode_row(bytes + 16 + i * CLAIM_BYTES, &b->rows[i]);
    *used = n;
    return ACCT_OK;
}

acct_rc ad_homes_decode(ac_api_store *s, const unsigned char *bytes, size_t length, size_t *used)
{
    *used = 0;
    ad_home_book *b = &s->homes;
    memset(b, 0, sizeof(*b));
    /* Legacy stream starts directly with the failure ledger. The parent
     * decoder still requires that entire ledger to be well formed. */
    if (length < 8 || ad_unpack(bytes) != HOMES_MAGIC)
        return ACCT_OK;
    if (length < 16 || ad_unpack(bytes + 8) > AD_MANAGED)
        return ACCT_RECOVERY;
    size_t count = (size_t)ad_unpack(bytes + 8), n = 16 + count * CLAIM_BYTES;
    if (n > length)
        return ACCT_RECOVERY;
    for (size_t i = 0; i < count; ++i)
        decode_row(bytes + 16 + i * CLAIM_BYTES, &b->rows[i]);
    b->count = count;
    if (!valid(s, &s->active)) {
        memset(b, 0, sizeof(*b));
        return ACCT_RECOVERY;
    }
    *used = n;
    return ACCT_OK;
}

static int same_root(const ad_home_claim *r, const ac_api_home *h)
{
    return r->account == h->account && r->serial == h->serial && r->device == h->device &&
           r->parent == h->parent && r->root == h->staged && r->mode == h->mode &&
           equal_tree(r->tree, h->tree);
}

static size_t removed(const ad_home_book *b)
{
    size_t count = 0;
    for (size_t i = 0; i < b->count; ++i)
        if (b->rows[i].action == AD_HOME_REMOVE)
            ++count;
    return count;
}

acct_rc ad_homes_project(ac_api_store *s, const ac_image *candidate, uint64_t number,
                         const unsigned char *home_bytes)
{
    ac_api_home h;
    if (!ad_home_decode(home_bytes, &h) || (h.account && h.number != number))
        return ACCT_CONFLICT;
    ad_home_book *b = &s->homes;
    if (h.action == AD_HOME_REMOVE && removed(b) >= AD_RETIRED)
        return ACCT_LIMIT;
    ac_span names[AC_ROWS];
    if (b->count && !paths(candidate, names))
        return ACCT_FORMAT;
    size_t count = 0;
    int updated = 0;
    for (size_t i = 0; i < b->count; ++i) {
        ad_home_claim r = b->rows[i];
        if (r.action != AD_HOME_REMOVE) {
            if (h.account == r.account) {
                if ((h.action != AD_HOME_MOVE && h.action != AD_HOME_REMOVE) ||
                    r.number != h.previous || !same_root(&r, &h) || strcmp(r.leaf, h.template_name))
                    return ACCT_CONFLICT;
                r.number = number;
                r.epoch = candidate->ids.version.epoch;
                r.action = h.action;
                memcpy(r.leaf, h.name, sizeof(r.leaf));
                updated = 1;
            } else {
                int keep = binding(candidate, names, &r);
                if (keep < 0)
                    return ACCT_DENIED;
                if (!keep)
                    continue;
            }
        }
        b->rows[count++] = r;
    }
    if (h.action == AD_HOME_CREATE) {
        if (count == AD_MANAGED)
            return ACCT_LIMIT;
        ad_home_claim *r = &b->rows[count++];
        *r = (ad_home_claim){.account = h.account,
                             .serial = h.serial,
                             .origin = number,
                             .number = number,
                             .epoch = candidate->ids.version.epoch,
                             .device = h.device,
                             .parent = h.parent,
                             .root = h.staged,
                             .mode = h.mode,
                             .action = h.action,
                             .tree = h.tree};
        memcpy(r->leaf, h.name, sizeof(r->leaf));
        updated = 1;
    }
    b->count = count;
    return updated == !!h.account && valid(s, candidate) ? ACCT_OK : ACCT_DENIED;
}

int ad_homes_bound(const ac_api_store *s, uint64_t number, const unsigned char *bytes)
{
    ac_api_home h;
    if (!ad_home_decode(bytes, &h))
        return 0;
    /* Empty and V1/V2 decisions lack a linked managed record. No recovery
     * step grants ownership to a tree delivered by an older version. */
    if (!h.action)
        return 1;
    if (h.number != number)
        return 0;
    for (size_t i = 0; i < s->homes.count; ++i) {
        const ad_home_claim *r = &s->homes.rows[i];
        if (r->number == number)
            return r->action == h.action && r->epoch == s->active.ids.version.epoch &&
                   same_root(r, &h) && !strcmp(r->leaf, h.name);
    }
    return 0;
}

static int same_span(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || !memcmp(a.data, b.data, a.size));
}

/* An optional private group may be removed only with its own user, never
 * to expand the request into arbitrary group edits. Normal image validation
 * also rejects a surviving primary GID reference. */
static int private_group(const ac_image *img, const ac_change *steps)
{
    ac_span name = steps[0].name;
    ac_record user, group, restricted;
    if (steps[1].kind != AC_GROUP_DROP || !same_span(name, steps[1].name) ||
        ac_image_find(img, AC_PASSWD, name, &user, NULL) ||
        ac_image_find(img, AC_GROUP, name, &group, NULL) || user.number[3] != group.number[2] ||
        !group.number[2] || (group.fields[3].size && !same_span(group.fields[3], name)))
        return 0;
    if (img->gshadow && (ac_image_find(img, AC_GSHADOW, name, &restricted, NULL) ||
                         (restricted.fields[2].size && !same_span(restricted.fields[2], name)) ||
                         (restricted.fields[3].size && !same_span(restricted.fields[3], name))))
        return 0;
    return 1;
}

static acct_rc managed_locked(ac_api_store *s, const acct_view *v, const ac_image *after,
                              const acct_intent *intent, ac_api_home *out)
{
    const ad_home_book *book = &s->homes;
    int remove = !!(v->scope.mask & AC_API_REMOVE);
    int move = !!(v->scope.mask & AC_API_MOVE);
    if (!remove && !move) {
        if (!book->count)
            return ACCT_OK;
        ac_span names[AC_ROWS];
        if (!paths(after, names))
            return ACCT_FORMAT;
        for (size_t j = 0; j < book->count; ++j) {
            const ad_home_claim *claim = &book->rows[j];
            if (claim->action != AD_HOME_REMOVE && binding(after, names, claim) < 0)
                return ACCT_DENIED;
        }
        return ACCT_OK;
    }
    const ac_change *step = intent->changes;
    if (remove) {
        if (intent->count > 2 || step->kind != AC_USER_DROP ||
            ((intent->count == 2) != !!(v->scope.mask & AC_API_BIT(AC_GROUP_DROP))) ||
            (intent->count == 2 && !private_group(v->image, step)))
            return ACCT_DENIED;
    } else if (intent->count != 1 || step->kind != AC_USER_HOME ||
               !ac_api_home_path(step->value, 0))
        return ACCT_DENIED;
    ac_id_snapshot snap;
    if (ac_id_read(&v->image->ids, step->name, &snap) != AC_ID_OK || snap.target.uid < 1000 ||
        snap.target.uid > 60000)
        return ACCT_DENIED;
    const ad_home_claim *r = NULL;
    for (size_t i = 0; i < book->count; ++i) {
        const ad_home_claim *claim = &book->rows[i];
        if (claim->action != AD_HOME_REMOVE && claim->account == snap.target.owner.account &&
            claim->serial == snap.target.owner.serial)
            r = claim;
    }
    if (!r)
        return ACCT_DENIED;
    if (remove && removed(book) >= AD_RETIRED)
        return ACCT_LIMIT;
    ac_api_home h = {.action = remove ? AD_HOME_REMOVE : AD_HOME_MOVE,
                     .device = r->device,
                     .parent = r->parent,
                     .account = r->account,
                     .serial = r->serial,
                     .staged = r->root,
                     .mode = (unsigned)r->mode,
                     .tree = r->tree,
                     .number = ad_unpack(v->id.bytes + 8),
                     .previous = r->number};
    memcpy(h.template_name, r->leaf, sizeof(r->leaf));
    if (remove) {
        memcpy(h.name, r->leaf, sizeof(r->leaf));
        if (subject(after, h.account))
            return ACCT_CONFLICT;
    } else {
        memcpy(h.name, step->value.data + 6, step->value.size - 6);
        ad_home_claim next = *r;
        memcpy(next.leaf, h.name, sizeof(h.name));
        ac_span names[AC_ROWS];
        if (!paths(after, names) || binding(after, names, &next) != 1)
            return ACCT_DENIED;
        if (strcmp(h.name, r->leaf) && ad_home_overlap(step->value, r->leaf))
            return ACCT_DENIED;
    }
    if (!ad_managed_layout(s->dir, &h, 1, 0))
        return ACCT_DENIED;
    *out = h;
    return ACCT_OK;
}

acct_rc ac_api_managed_plan(ac_api_store *s, const acct_view *v, const ac_image *after,
                            const acct_intent *intent, ac_api_home *out)
{
    int relevant = !!(v->scope.mask & (AC_API_MOVE | AC_API_REMOVE));
    for (size_t i = 0; i < intent->count && !relevant; ++i) {
        ac_change_kind k = intent->changes[i].kind;
        relevant = k == AC_USER_HOME || k == AC_USER_DROP || k == AC_USER_CREATE;
    }
    if (!relevant)
        return ACCT_OK;
    /* A completed store call wipes its working set. Reload under the shared
     * lock and discard it again before returning the fully owned request. */
    acct_rc rc = ad_enter(s, 0);
    if (rc)
        return rc;
    rc = ad_load(s, 0);
    if (!rc && v->summary.epoch != s->active.ids.version.epoch)
        rc = ACCT_CONFLICT;
    if (!rc)
        rc = managed_locked(s, v, after, intent, out);
    return ad_leave(s, rc);
}
