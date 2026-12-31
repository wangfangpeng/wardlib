#include "api_disk.h"
#include "api_groups.h"

#include <string.h>

/* Frame header and digest, bounded identity rows, every receipt slot and
 * both home and failure extensions must fit simultaneously before publication. */
_Static_assert(256 + AC_ROWS * (9 * 8 + AC_ID_NAME_MAX + AC_HISTORY_BYTES) + AD_SLOTS * 21 * 8 +
                       AD_HOMES_BYTES + AC_API_FAIL_BYTES <=
                   AD_WIRE,
               "metadata frame capacity");

static int duplicate(const ad_receipt *slots, size_t at)
{
    const ad_receipt *r = &slots[at];
    for (size_t i = 0; i < at; ++i) {
        const ad_receipt *prior = &slots[i];
        if (r->number == prior->number ||
            (r->phase == ACCT_NEW && prior->phase == ACCT_NEW && r->epoch == prior->epoch) ||
            (r->grant == prior->grant && r->session == prior->session &&
             r->service == prior->service &&
             (r->allowed == prior->allowed ||
              (ac_member_mask(r->allowed) && ac_member_mask(prior->allowed))) &&
             r->scope.request == prior->scope.request))
            return 1;
    }
    return 0;
}

uint64_t ad_checksum(const void *bytes, size_t length)
{
    const unsigned char *p = bytes;
    uint64_t n = UINT64_C(14695981039346656037);
    while (length--)
        n = (n ^ *p++) * UINT64_C(1099511628211);
    return n;
}

void ad_pack(unsigned char *out, uint64_t n)
{
    for (size_t i = 0; i < 8; ++i) {
        out[i] = (unsigned char)n;
        n >>= 8;
    }
}

uint64_t ad_unpack(const unsigned char *in)
{
    uint64_t n = 0;
    for (size_t i = 8; i; --i)
        n = (n << 8) | in[i - 1];
    return n;
}

/* One field sequence for both directions. Never persist C layout, unused
 * capacity, actor pointers, full requests or padding from the application. */
typedef struct {
    unsigned char *bytes;
    size_t size, pos;
    int read, bad;
} wire;

static void block(wire *w, void *buf, size_t n)
{
    if (w->bad || n > w->size - w->pos) {
        w->bad = 1;
        return;
    }
    if (w->read)
        memcpy(buf, w->bytes + w->pos, n);
    else
        memcpy(w->bytes + w->pos, buf, n);
    w->pos += n;
}

static uint64_t word(wire *w, uint64_t n)
{
    unsigned char buf[8];
    ad_pack(buf, n);
    block(w, buf, sizeof(buf));
    return ad_unpack(buf);
}

static void fixed(wire *w, uint64_t value)
{
    if (word(w, value) != value)
        w->bad = 1;
}

static uint64_t limited(wire *w, uint64_t value, uint64_t max)
{
    uint64_t n = word(w, value);
    if (n > max || w->bad) {
        w->bad = 1;
        return 0;
    }
    return n;
}

#define FIELD(x)                                                                                   \
    do {                                                                                           \
        (x) = word(w, (x));                                                                        \
    } while (0)
static void records(wire *w, ac_api_store *s, ac_image *image)
{
    /* Unsplit domains retain their byte-exact v2 encoding. V3 binds the
     * physical width and checksums the committed bytes before unfolding. */
    const uint64_t v2 = UINT64_C(0x324154454d434341), v3 = UINT64_C(0x334154454d434341);
    uint64_t tag = word(w, s->group_limit ? v3 : v2);
    if (tag == v3) {
        s->group_limit = (unsigned)limited(w, s->group_limit, AC_MEMBERS);
        if (!s->group_limit)
            w->bad = 1;
    } else if (tag == v2)
        s->group_limit = 0;
    else
        w->bad = 1;
    fixed(w, s->key.root);
    fixed(w, s->key.ns);
    fixed(w, s->key.id);
    fixed(w, (uint64_t)s->gshadow);
    image->gshadow = s->gshadow;
    image->split = 0;
    for (size_t i = 0; i < AC_TABLES; ++i) {
        ac_span field = ac_image_table(image, (ac_kind)i);
        if (!w->read && s->group_limit && i == AC_GROUP)
            field = (ac_span){s->packed_groups.bytes, s->packed_groups.length};
        fixed(w, field.size);
        fixed(w, ad_checksum(field.data, field.size));
    }
    ac_id_map *ids = &image->ids;
    ids->version.domain = s->key;
    FIELD(ids->version.epoch);
    FIELD(ids->version.issued);
    FIELD(ids->version.config);
    ids->count = (size_t)limited(w, ids->count, AC_ROWS);
    for (size_t i = 0; i < ids->count && !w->bad; ++i) {
        ac_subject *r = &ids->rows[i];
        r->owner.domain = s->key;
        FIELD(r->owner.serial);
        FIELD(r->owner.account);
        FIELD(r->credential);
        FIELD(r->runtime);
        r->uid = (uint32_t)limited(w, r->uid, UINT32_MAX);
        r->disabled = (uint8_t)limited(w, r->disabled, 1);
        r->marked = (uint8_t)limited(w, r->marked, 1);
        r->size = (uint8_t)limited(w, r->size, AC_ID_NAME_MAX);
        block(w, r->name, r->size);
        ac_history_row *history = &image->history[i];
        history->owner = r->owner;
        history->length = (size_t)limited(w, history->length, sizeof(history->data));
        block(w, history->data, history->length);
    }
    s->serial = limited(w, s->serial, INT64_MAX);
    FIELD(s->watermark);
    uint64_t recipients = word(w, s->recipients);
    uint64_t retention = word(w, s->retention);
    if (recipients > 64 || (!!retention != !!recipients) || (!recipients && s->serial) ||
        (recipients && s->recipients && (recipients != s->recipients || retention != s->retention)))
        w->bad = 1;
    uint64_t count = 0;
    if (!w->read)
        for (size_t i = 0; i < AD_SLOTS; ++i)
            count += s->slots[i].number != 0;
    count = limited(w, count, AD_SLOTS);
    uint64_t delivery = recipients >= 64 ? UINT64_MAX : (UINT64_C(1) << recipients) - 1;
    size_t at = 0;
    for (size_t i = 0; i < count && !w->bad; ++i) {
        if (!w->read)
            while (at < AD_SLOTS && !s->slots[at].number)
                ++at;
        if (at == AD_SLOTS) {
            w->bad = 1;
            return;
        }
        ad_receipt *r = &s->slots[at++];
        FIELD(r->number);
        FIELD(r->grant);
        FIELD(r->session);
        FIELD(r->service);
        FIELD(r->allowed);
        FIELD(r->scope.request);
        FIELD(r->scope.until);
        FIELD(r->scope.mask);
        FIELD(r->epoch);
        FIELD(r->keep_until);
        FIELD(r->outstanding);
        FIELD(r->changes);
        FIELD(r->tables);
        int all = r->scope.mask == AC_API_RESET_ALL;
        int force = r->scope.mask == AC_API_SYSTEM_FORCE;
        int member = ac_member_mask(r->scope.mask);
        uint64_t users = (1u << AC_PASSWD) | (1u << AC_SHADOW);
        uint64_t groups = (1u << AC_GROUP) | (s->gshadow ? (1u << AC_GSHADOW) : 0u);
        if (all)
            FIELD(r->failure_basis);
        if (member) {
            FIELD(r->member.admin);
            FIELD(r->member.admin_serial);
            FIELD(r->member.member);
            FIELD(r->member.member_serial);
            FIELD(r->member.gid);
            FIELD(r->member.generation);
            uint64_t uids = word(w, ((uint64_t)r->member.real_uid << 32) | r->member.member_uid);
            r->member.real_uid = (uint32_t)(uids >> 32);
            r->member.member_uid = (uint32_t)uids;
        }
        r->phase = (acct_phase)limited(w, (uint64_t)r->phase, ACCT_NEW);
        if (!r->number || r->number > s->serial || !r->grant || !r->session || !r->service ||
            !r->scope.request || !r->scope.until || !r->scope.mask ||
            (r->scope.mask & r->allowed) != r->scope.mask || r->epoch > ids->version.epoch ||
            !r->epoch ||
            (r->phase != ACCT_RESERVED && r->phase != ACCT_OLD && r->phase != ACCT_NEW) ||
            (r->phase != ACCT_NEW && (r->outstanding || r->changes || r->tables)) ||
            (r->phase == ACCT_NEW && (!r->changes || !r->tables)) || (r->outstanding & ~delivery) ||
            r->keep_until < r->scope.until || !ac_api_allowed_valid(r->allowed) ||
            !ac_api_scope_valid(r->scope.mask) || r->changes > (all ? AC_ROWS : AC_API_BATCH) ||
            ((r->tables == AD_FAILURES) != (all && r->phase == ACCT_NEW)) ||
            (force && r->phase == ACCT_NEW && (r->changes > 2 || r->tables != groups)) ||
            (member && (!s->gshadow || r->allowed != r->scope.mask ||
                        !ad_member_valid(&r->member, r->epoch - (r->phase == ACCT_NEW),
                                         ids->version.issued) ||
                        (r->phase == ACCT_NEW && (r->changes != 1 || r->tables != groups)))) ||
            ((r->scope.mask & AC_API_NO_LOG) && r->phase == ACCT_NEW &&
             (r->tables & users) != users) ||
            (r->tables > AD_DEFAULTS && r->tables != AD_FAILURES) ||
            ((r->tables == AD_DEFAULTS) !=
             (r->phase == ACCT_NEW && r->scope.mask == AC_API_DEFAULTS)) ||
            (w->read && duplicate(s->slots, at - 1)))
            w->bad = 1;
    }
}
#undef FIELD

size_t ad_encode(ac_api_store *s, const ac_image *image)
{
    /* Only the occupied part of each table participates in verification.
     * The serializer normalizes metadata in a private copy, never the plan. */
    ac_image *copy = &s->active;
    if (image != copy) {
        if (ac_api_fail_project(&s->failures, &copy->ids, &image->ids) != ACCT_OK)
            return 0;
        *copy = *image;
    }
    if (s->group_limit && ad_groups_pack(&copy->tables[AC_GROUP], s->group_limit, &s->packed_groups,
                                         &s->physical_rows) != ACCT_OK)
        return 0;
    wire cursor = {s->wire, AD_WIRE - 8, 0, 0, 0};
    records(&cursor, s, copy);
    size_t homes = 0;
    if (cursor.bad ||
        ad_homes_encode(s, s->wire + cursor.pos, cursor.size - cursor.pos, &homes) != ACCT_OK ||
        homes > cursor.size - cursor.pos)
        return 0;
    cursor.pos += homes;
    size_t extra = 0;
    if (ac_api_fail_encode(&s->failures, s->wire + cursor.pos, cursor.size - cursor.pos, &extra) !=
            ACCT_OK ||
        extra > cursor.size - cursor.pos)
        return 0;
    cursor.pos += extra;
    ad_pack(s->wire + cursor.pos, ad_checksum(s->wire, cursor.pos));
    return cursor.pos + 8;
}

int ad_decode(ac_api_store *s, size_t length)
{
    memset(&s->failures, 0, sizeof(s->failures));
    if (length < 8 || length > AD_WIRE ||
        ad_unpack(s->wire + length - 8) != ad_checksum(s->wire, length - 8))
        return 0;
    wire cursor = {s->wire, length - 8, 0, 1, 0};
    memset(s->slots, 0, sizeof(s->slots));
    records(&cursor, s, &s->active);
    s->physical_rows = 0;
    if (cursor.bad || cursor.pos > cursor.size ||
        (s->group_limit && ad_groups_unpack(&s->active, s->group_limit, &s->packed_groups,
                                            &s->physical_rows) != ACCT_OK) ||
        ac_api_validate(&s->active, s->active.ids.version.epoch, NULL, NULL) != ACCT_OK)
        return 0;
    size_t homes = 0;
    if (ad_homes_decode(s, s->wire + cursor.pos, cursor.size - cursor.pos, &homes) != ACCT_OK ||
        homes > cursor.size - cursor.pos)
        return 0;
    cursor.pos += homes;
    return cursor.pos < cursor.size &&
           ac_api_fail_decode(&s->failures, s->wire + cursor.pos, cursor.size - cursor.pos,
                              &s->active.ids) == ACCT_OK;
}
