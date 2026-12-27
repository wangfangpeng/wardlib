#include "identity.h"

#include <string.h>

static int same_domain(ac_domain a, ac_domain b)
{
    return a.root == b.root && a.ns == b.ns && a.id == b.id;
}

static int active_domain(ac_domain d)
{
    return d.root && d.ns && d.id;
}

static int same_version(ac_id_version a, ac_id_version b)
{
    return same_domain(a.domain, b.domain) && a.config == b.config && a.epoch == b.epoch &&
           a.issued == b.issued;
}

static int same_owner(ac_owner a, ac_owner b)
{
    return same_domain(a.domain, b.domain) && a.serial == b.serial && a.account == b.account;
}

static ac_span name_of(const ac_subject *s)
{
    return (ac_span){s->name, s->size};
}

static int named(const ac_subject *s, ac_span name)
{
    return s->size == name.size && !memcmp(s->name, name.data, name.size);
}

static int same_subject(const ac_subject *a, const ac_subject *b)
{
    return named(a, name_of(b)) && same_owner(a->owner, b->owner) && a->uid == b->uid &&
           a->credential == b->credential && a->runtime == b->runtime &&
           a->disabled == b->disabled && a->marked == b->marked;
}

static int root_name(ac_span name)
{
    return name.size == 4 && !memcmp(name.data, "root", 4);
}

static size_t lookup(const ac_id_map *map, ac_span name)
{
    for (size_t i = 0; i < map->count; ++i)
        if (named(&map->rows[i], name))
            return i;
    return AC_ROWS;
}

static int available(const ac_id_map *map, ac_span name, uint64_t uid)
{
    for (size_t i = 0; i < map->count; ++i)
        if (map->rows[i].uid == uid || named(&map->rows[i], name))
            return 0;
    return 1;
}

static int valid_subject(const ac_subject *r, ac_id_version v)
{
    ac_owner key = r->owner;
    if (!same_domain(key.domain, v.domain) || !key.account || key.account > v.issued ||
        key.serial < key.account || key.serial > v.epoch)
        return 0;
    /* No more than one creation per model step. A deletion cannot free an ID. */
    if (v.issued - key.account > v.epoch - key.serial)
        return 0;
    uint64_t steps = v.epoch - key.serial - (v.issued - key.account);
    if (!r->credential || r->credential - 1 > steps || !r->runtime ||
        (unsigned)r->disabled + r->marked > steps - (r->credential - 1))
        return 0;
    return r->disabled <= 1 && r->marked <= 1 && r->uid != UINT32_MAX &&
           ac_name_valid(name_of(r)) && (r->uid == 0) == root_name(name_of(r));
}

/* In-memory consistency only. A caller must retain a separate trusted checkpoint
 * to detect rollback of an otherwise coherent fileset and directory. */
static ac_id_result check_map(const ac_id_map *map)
{
    if (!map)
        return AC_ID_ARGUMENT;
    ac_id_version v = map->version;
    if (!map->count || map->count > AC_ROWS || !active_domain(v.domain) || v.issued < map->count ||
        v.epoch < v.issued || !v.config || v.config - 1 > v.epoch - v.issued ||
        v.epoch - v.issued - (v.config - 1) < v.issued - map->count)
        return AC_ID_INVALID;
    /* Each committed step can pay for only one change. Subtract confirmed
     * creations, deletions and configuration changes before counting edits. */
    uint64_t budget = v.epoch - v.issued - (v.config - 1) - (v.issued - map->count);
    int root = 0;
    for (size_t i = 0; i < map->count; ++i) {
        const ac_subject *row = &map->rows[i];
        if (!valid_subject(row, v) || row->credential - 1 > budget)
            return AC_ID_INVALID;
        budget -= row->credential - 1;
        unsigned flags = (unsigned)row->disabled + row->marked;
        if (flags > budget)
            return AC_ID_INVALID;
        budget -= flags;
        root |= row->uid == 0;
        for (size_t j = 0; j < i; ++j) {
            const ac_subject *other = &map->rows[j];
            if (row->uid == other->uid || named(other, name_of(row)) ||
                other->owner.account >= row->owner.account ||
                other->owner.serial >= row->owner.serial ||
                row->owner.account - other->owner.account > row->owner.serial - other->owner.serial)
                return AC_ID_INVALID;
        }
    }
    return root ? AC_ID_OK : AC_ID_INVALID;
}

static void set_name(ac_subject *s, ac_span name)
{
    memset(s->name, 0, sizeof(s->name));
    memcpy(s->name, name.data, name.size);
    s->size = (uint8_t)name.size;
}

/* Each seed row consumes one serial and generation in an unpublished domain.
 * Later inserts are one per committed transition, so serials may have gaps. */
static void append(ac_id_map *map, ac_span name, uint64_t uid)
{
    ac_subject *row = &map->rows[map->count++];
    *row = (ac_subject){.owner = {map->version.domain, ++map->version.epoch, ++map->version.issued},
                        .credential = 1,
                        .runtime = 1,
                        .uid = (uint32_t)uid};
    set_name(row, name);
}

static ac_id_result index_input(const ac_span *files, int gshadow, int split, ac_scratch *scratch)
{
    ac_issue result = ac_index_files(files, gshadow, split, scratch);
    if (result.error == AC_ARGUMENT)
        return AC_ID_ARGUMENT;
    if (result.error)
        return result.error == AC_LIMIT ? AC_ID_LIMIT : AC_ID_INVALID;
    for (size_t i = 0; i < scratch->used[AC_PASSWD]; ++i) {
        if (scratch->rows[AC_PASSWD][i].name.size > AC_ID_NAME_MAX) {
            memset(scratch, 0, sizeof(*scratch));
            return AC_ID_LIMIT;
        }
    }
    return AC_ID_OK;
}

ac_id_result ac_id_seed(ac_id_map *map, ac_domain domain, const ac_span files[AC_TABLES],
                        int gshadow, int split, ac_scratch *scratch)
{
    if (!scratch)
        return AC_ID_ARGUMENT;
    memset(scratch, 0, sizeof(*scratch));
    if (!map || !active_domain(domain))
        return AC_ID_ARGUMENT;
    if (map->count || !same_domain(map->version.domain, (ac_domain){0}) || map->version.epoch ||
        map->version.issued || map->version.config)
        return AC_ID_CONFLICT;
    /* Inspect the name bytes as well as their length, but never struct padding. */
    static const char empty_name[AC_ID_NAME_MAX] = {0};
    for (size_t i = 0; i < AC_ROWS; ++i) {
        const ac_subject *r = &map->rows[i];
        if (!same_owner(r->owner, (ac_owner){0}) || r->uid || r->size || r->credential ||
            r->runtime || r->marked || r->disabled || memcmp(r->name, empty_name, sizeof(r->name)))
            return AC_ID_CONFLICT;
    }
    ac_id_result result = index_input(files, gshadow, split, scratch);
    if (result != AC_ID_OK)
        return result;
    /* All fallible checks precede publication to the caller's empty map. */
    map->version.domain = domain;
    map->version.config = 1;
    for (size_t i = 0; i < scratch->used[AC_PASSWD]; ++i) {
        const ac_ref *ref = &scratch->rows[AC_PASSWD][i];
        append(map, ref->name, ref->id);
    }
    memset(scratch, 0, sizeof(*scratch));
    return AC_ID_OK;
}

ac_id_result ac_id_verify(const ac_id_map *map, const ac_id_map *expected,
                          const ac_span files[AC_TABLES], int gshadow, int split,
                          ac_scratch *scratch)
{
    if (!scratch)
        return AC_ID_ARGUMENT;
    memset(scratch, 0, sizeof(*scratch));
    ac_id_result result = check_map(map);
    if (result != AC_ID_OK)
        return result;
    if (map == expected)
        return AC_ID_ARGUMENT;
    result = check_map(expected);
    if (result != AC_ID_OK)
        return result;
    if (!same_version(map->version, expected->version) || map->count != expected->count)
        return AC_ID_CONFLICT;
    for (size_t i = 0; i < map->count; ++i)
        if (!same_subject(&map->rows[i], &expected->rows[i]))
            return AC_ID_CONFLICT;
    result = index_input(files, gshadow, split, scratch);
    if (result != AC_ID_OK)
        return result;
    result = ac_id_projection(map, scratch);
    memset(scratch, 0, sizeof(*scratch));
    return result;
}

ac_id_result ac_id_projection(const ac_id_map *map, const ac_scratch *scratch)
{
    if (!scratch)
        return AC_ID_ARGUMENT;
    ac_id_result result = check_map(map);
    if (result != AC_ID_OK)
        return result;
    if (map->count != scratch->used[AC_PASSWD])
        return AC_ID_CONFLICT;
    for (size_t i = 0; i < map->count; ++i) {
        const ac_ref *ref = &scratch->rows[AC_PASSWD][i];
        if (!ref->name.data || ref->name.size > AC_ID_NAME_MAX)
            return AC_ID_INVALID;
        size_t pos = lookup(map, ref->name);
        if (pos == AC_ROWS || map->rows[pos].uid != ref->id)
            return AC_ID_CONFLICT;
    }
    return AC_ID_OK;
}

static ac_id_result check_name(ac_span name)
{
    if (!name.data)
        return AC_ID_ARGUMENT;
    if (name.size > AC_ID_NAME_MAX)
        return AC_ID_LIMIT;
    return ac_name_valid(name) ? AC_ID_OK : AC_ID_ARGUMENT;
}

ac_id_result ac_id_read(const ac_id_map *map, ac_span name, ac_id_snapshot *out)
{
    if (!out)
        return AC_ID_ARGUMENT;
    *out = (ac_id_snapshot){0};
    ac_id_result result = check_name(name);
    if (result != AC_ID_OK)
        return result;
    result = check_map(map);
    if (result != AC_ID_OK)
        return result;
    size_t pos = lookup(map, name);
    if (pos == AC_ROWS)
        return AC_ID_MISSING;
    out->version = map->version;
    out->target = map->rows[pos];
    return AC_ID_OK;
}

ac_id_result ac_id_bound(const ac_id_map *map, ac_owner owner)
{
    ac_id_result result = check_map(map);
    if (result != AC_ID_OK)
        return result;
    for (size_t i = 0; i < map->count; ++i)
        if (same_owner(owner, map->rows[i].owner))
            return AC_ID_OK;
    return AC_ID_CONFLICT;
}

ac_id_result ac_id_reconfigure(ac_id_map *map, ac_id_version expected)
{
    ac_id_result result = check_map(map);
    if (result != AC_ID_OK)
        return result;
    if (!same_version(map->version, expected))
        return AC_ID_CONFLICT;
    if (expected.epoch == UINT64_MAX)
        return AC_ID_LIMIT;
    ++map->version.config;
    ++map->version.epoch;
    return AC_ID_OK;
}

ac_id_result ac_id_add(ac_id_map *map, ac_id_version expected, ac_span name, uint64_t uid)
{
    ac_id_result result = check_map(map);
    if (result != AC_ID_OK)
        return result;
    if (!same_version(map->version, expected))
        return AC_ID_CONFLICT;
    result = check_name(name);
    if (result != AC_ID_OK)
        return result;
    /* check_map proves issued <= epoch, so this guards both increments. */
    if (map->count == AC_ROWS || expected.epoch == UINT64_MAX)
        return AC_ID_LIMIT;
    if (uid >= UINT32_MAX)
        return AC_ID_ARGUMENT;
    if (!uid || root_name(name))
        return AC_ID_PROTECTED;
    if (!available(map, name, uid))
        return AC_ID_DUPLICATE;
    append(map, name, uid);
    return AC_ID_OK;
}

ac_id_result ac_id_apply(ac_id_map *map, const ac_id_snapshot *expected, ac_id_edit edit)
{
    if (!expected || edit.op == AC_NO_EDIT || (unsigned)edit.op >= AC_EDIT_END ||
        (edit.op != AC_RENAME && (edit.name.data || edit.name.size)) ||
        (edit.op != AC_RENUMBER && edit.uid))
        return AC_ID_ARGUMENT;
    ac_id_result result = check_map(map);
    if (result != AC_ID_OK)
        return result;
    if (!same_version(map->version, expected->version))
        return AC_ID_CONFLICT;
    const ac_subject *before = &expected->target;
    size_t pos = lookup(map, name_of(before));
    if (pos == AC_ROWS)
        return AC_ID_CONFLICT;
    ac_subject *row = &map->rows[pos];
    if (!same_subject(row, before))
        return AC_ID_CONFLICT;
    if (edit.op == AC_RUNTIME) {
        if (row->runtime == UINT64_MAX)
            return AC_ID_LIMIT;
        ++row->runtime;
        return AC_ID_OK;
    }
    if (map->version.epoch == UINT64_MAX)
        return AC_ID_LIMIT;
    if (!row->uid && (edit.op == AC_REMOVE || edit.op == AC_RENAME || edit.op == AC_RENUMBER))
        return AC_ID_PROTECTED;
    switch (edit.op) {
    case AC_RENAME:
        result = check_name(edit.name);
        if (result != AC_ID_OK)
            return result;
        if (root_name(edit.name))
            return AC_ID_PROTECTED;
        if (lookup(map, edit.name) != AC_ROWS)
            return AC_ID_DUPLICATE;
        set_name(row, edit.name);
        break;
    case AC_RENUMBER:
        if (edit.uid >= UINT32_MAX)
            return AC_ID_ARGUMENT;
        if (!edit.uid)
            return AC_ID_PROTECTED;
        for (size_t i = 0; i < map->count; ++i)
            if (map->rows[i].uid == edit.uid)
                return AC_ID_DUPLICATE;
        row->uid = (uint32_t)edit.uid;
        break;
    case AC_CREDENTIAL:
        /* valid_subject bounds credential by epoch, already checked above. */
        ++row->credential;
        break;
    case AC_DISABLE:
    case AC_ENABLE:
        if (row->disabled == (edit.op == AC_DISABLE))
            return AC_ID_DUPLICATE;
        row->disabled = edit.op == AC_DISABLE;
        break;
    case AC_MARK:
    case AC_UNMARK:
        if (row->marked == (edit.op == AC_MARK))
            return AC_ID_DUPLICATE;
        row->marked = edit.op == AC_MARK;
        break;
    case AC_REMOVE:
        --map->count;
        if (pos < map->count)
            memmove(row, row + 1, (map->count - pos) * sizeof(*row));
        map->rows[map->count] = (ac_subject){0};
        break;
    default:
        return AC_ID_ARGUMENT;
    }
    ++map->version.epoch;
    return AC_ID_OK;
}
