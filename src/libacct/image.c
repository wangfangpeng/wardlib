#include "image.h"
#include "ward_common.h"

#include <string.h>

#define LITERAL(x) ((ac_span){(x), sizeof(x) - 1})

void ac_image_clear(ac_image *image)
{
    if (image)
        (void)ward_memzero(image, sizeof(*image));
}

ac_span ac_image_table(const ac_image *image, ac_kind kind)
{
    if (!image || (unsigned)kind >= AC_TABLES || image->tables[kind].length > AC_TABLE_BYTES)
        return (ac_span){0};
    return (ac_span){image->tables[kind].bytes, image->tables[kind].length};
}

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || !memcmp(a.data, b.data, a.size));
}

static ac_id_result write_bytes(ac_table *dest, ac_span s)
{
    if (s.size > sizeof(dest->bytes) - dest->length)
        return AC_ID_LIMIT;
    if (s.size) {
        memcpy(dest->bytes + dest->length, s.data, s.size);
        dest->length += s.size;
    }
    return AC_ID_OK;
}

static ac_span decimal_text(uint64_t n, char buffer[20])
{
    size_t start = 20;
    do {
        buffer[--start] = (char)('0' + n % 10);
        n /= 10;
    } while (n);
    return (ac_span){buffer + start, 20 - start};
}

static ac_id_result members(ac_table *dest, ac_span list, const ac_change *op, int reorder)
{
    int comma = 0, append = 0;
    for (size_t i = 0; i < list.size;) {
        size_t end = i;
        while (end < list.size && list.data[end] != ',')
            ++end;
        ac_span name = {list.data + i, end - i};
        i = end + 1;
        if (same(name, op->name)) {
            if (op->kind == AC_USER_DROP)
                continue;
            if (reorder) {
                append = 1;
                continue;
            }
            name = op->value;
        }
        if ((comma && write_bytes(dest, LITERAL(","))) || write_bytes(dest, name))
            return AC_ID_LIMIT;
        comma = 1;
    }
    if (append && ((comma && write_bytes(dest, LITERAL(","))) || write_bytes(dest, op->value)))
        return AC_ID_LIMIT;
    return AC_ID_OK;
}

/* Preserve the independent ordering of group and gshadow membership lists.
 * Administrator membership is a separate relation and is never inferred. */
static ac_id_result edit_member(ac_table *dest, ac_span field, const ac_change *op)
{
    int add = op->kind == AC_GROUP_ADD_MEMBER;
    int found = 0;
    size_t written = 0;
    for (size_t start = 0; start < field.size;) {
        size_t end = start;
        while (end < field.size && field.data[end] != ',')
            ++end;
        ac_span item = {field.data + start, end - start};
        start = end + 1;
        if (same(item, op->value)) {
            if (add)
                return AC_ID_DUPLICATE;
            found = 1;
            continue;
        }
        if ((written && write_bytes(dest, LITERAL(","))) || write_bytes(dest, item))
            return AC_ID_LIMIT;
        ++written;
    }
    if (!add)
        return found ? AC_ID_OK : AC_ID_MISSING;
    if (written >= AC_MEMBERS || (written && write_bytes(dest, LITERAL(","))))
        return AC_ID_LIMIT;
    return write_bytes(dest, op->value);
}

static int in_list(ac_span list, ac_span key)
{
    for (size_t start = 0; start < list.size;) {
        size_t end = start;
        while (end < list.size && list.data[end] != ',')
            ++end;
        if (same(key, (ac_span){list.data + start, end - start}))
            return 1;
        start = end + 1;
    }
    return 0;
}

static int supplementary(ac_change_kind kind)
{
    return kind == AC_USER_GROUPS || kind == AC_USER_APPEND_GROUPS || kind == AC_USER_REMOVE_GROUPS;
}

static ac_id_result check_selection(const ac_scratch *scratch, const ac_change *op)
{
    ac_kind table = op->kind == AC_GROUP_APPEND_MEMBERS ? AC_PASSWD : AC_GROUP;
    size_t limit = table == AC_PASSWD ? AC_MEMBERS : AC_ROWS;
    ac_span list = op->value;
    if (!list.size && op->kind != AC_USER_GROUPS)
        return AC_ID_ARGUMENT;
    if (list.size && list.data[list.size - 1] == ',')
        return AC_ID_ARGUMENT;
    size_t count = 0;
    for (size_t start = 0; start < list.size;) {
        size_t end = start;
        while (end < list.size && list.data[end] != ',')
            ++end;
        ac_span key = {list.data + start, end - start};
        if (++count > limit || key.size > AC_ID_NAME_MAX)
            return AC_ID_LIMIT;
        if (!ac_name_valid(key))
            return AC_ID_ARGUMENT;
        if (in_list((ac_span){list.data, start}, key))
            return AC_ID_DUPLICATE;
        size_t i = 0;
        while (i < scratch->used[table] && !same(scratch->rows[table][i].name, key))
            ++i;
        if (i == scratch->used[table])
            return AC_ID_MISSING;
        if (table == AC_PASSWD && (!scratch->rows[table][i].id || same(key, LITERAL("root"))))
            return AC_ID_PROTECTED;
        start = end + 1;
    }
    if (table == AC_PASSWD)
        return AC_ID_OK;
    for (size_t i = 0; i < scratch->used[AC_GROUP]; ++i) {
        const ac_ref *row = &scratch->rows[AC_GROUP][i];
        if (op->kind != AC_USER_GROUPS && !in_list(list, row->name))
            continue;
        for (size_t j = 0; j < i; ++j)
            if (same(row->name, scratch->rows[AC_GROUP][j].name))
                return AC_ID_CONFLICT;
    }
    /* A split group's physical line layout is deliberately not inferred.
     * The same policy applies with or without a companion gshadow. */
    return AC_ID_OK;
}

/* Both tables have the same member set, but may have different orders.
 * Keep the original bytes, then add each new name once in request order.
 * All names have a unique passwd row. The complete merged row is checked
 * again against AC_MEMBERS in index_source before the image can be used. */
static ac_id_result append_members(ac_table *dest, ac_span field, ac_span list)
{
    if (write_bytes(dest, field))
        return AC_ID_LIMIT;
    int comma = field.size != 0;
    for (size_t start = 0; start < list.size;) {
        size_t end = start;
        while (end < list.size && list.data[end] != ',')
            ++end;
        ac_span name = {list.data + start, end - start};
        start = end + 1;
        if (in_list(field, name))
            continue;
        if ((comma && write_bytes(dest, LITERAL(","))) || write_bytes(dest, name))
            return AC_ID_LIMIT;
        comma = 1;
    }
    return AC_ID_OK;
}

static ac_id_result adjust_groups(ac_table *dest, ac_kind kind, const ac_record *row,
                                  const ac_change *op)
{
    ac_span name = row->fields[0], current = row->fields[3];
    int selected = in_list(op->value, name);
    int present = in_list(current, op->name);
    int needed = op->kind == AC_USER_GROUPS          ? selected
                 : op->kind == AC_USER_APPEND_GROUPS ? (present || selected)
                                                     : (present && !selected);
    if (needed == present)
        return write_bytes(dest, current);
    if (same(name, LITERAL("root")) || (kind == AC_GROUP && !row->number[2]))
        return AC_ID_PROTECTED;
    ac_change item = {.kind = needed ? AC_GROUP_ADD_MEMBER : AC_GROUP_REMOVE_MEMBER,
                      .value = op->name};
    return edit_member(dest, current, &item);
}

static ac_id_result emit(ac_table *dest, ac_kind kind, const ac_record *row, const ac_change *op,
                         int reorder)
{
    static const unsigned widths[AC_TABLES] = {7, 9, 4, 4};
    size_t start = dest->length;
    for (unsigned i = 0; i < widths[kind]; ++i) {
        if (i && write_bytes(dest, LITERAL(":")))
            return AC_ID_LIMIT;
        ac_span field = row->fields[i];
        int list = (kind == AC_GROUP && i == 3) || (kind == AC_GSHADOW && i >= 2);
        if (list && i == 3 && supplementary(op->kind)) {
            ac_id_result rc = adjust_groups(dest, kind, row, op);
            if (rc)
                return rc;
        } else if (list && i == 3 && op->kind == AC_GROUP_APPEND_MEMBERS &&
                   same(row->fields[0], op->name)) {
            ac_id_result rc = append_members(dest, field, op->value);
            if (rc)
                return rc;
        } else if (list && i == 3 &&
                   (op->kind == AC_GROUP_ADD_MEMBER || op->kind == AC_GROUP_REMOVE_MEMBER) &&
                   same(row->fields[0], op->name)) {
            ac_id_result rc = edit_member(dest, field, op);
            if (rc)
                return rc;
        } else if (list && (op->kind == AC_USER_DROP || op->kind == AC_USER_NAME)) {
            if (members(dest, field, op, reorder))
                return AC_ID_LIMIT;
        } else if (write_bytes(dest, field))
            return AC_ID_LIMIT;
    }
    return dest->length - start > AC_LINE_BYTES ? AC_ID_LIMIT : AC_ID_OK;
}

static int group_op(ac_change_kind k)
{
    return k >= AC_GROUP_CREATE;
}

static ac_id_result append_new(ac_table *dest, ac_kind kind, const ac_change *op)
{
    char id[20], primary[20];
    ac_record row = {0};
    row.fields[0] = op->name;
    if (kind == AC_PASSWD || kind == AC_GROUP) {
        row.fields[1] = LITERAL("x");
        row.fields[2] = decimal_text(op->id, id);
        if (kind == AC_PASSWD)
            row.fields[3] = decimal_text(op->primary, primary);
    } else {
        row.fields[1] = LITERAL("!");
    }
    ac_id_result rc = emit(dest, kind, &row, op, 0);
    return rc ? rc : write_bytes(dest, LITERAL("\n"));
}

static ac_id_result transform(const ac_image *src, ac_kind kind, const ac_change *op,
                              ac_table *dest, uint64_t old_gid, int reorder)
{
    ac_record deferred = {0};
    ac_span table = ac_image_table(src, kind);
    int applies = group_op(op->kind) == (kind == AC_GROUP || kind == AC_GSHADOW);
    int create = op->kind == AC_USER_CREATE || op->kind == AC_GROUP_CREATE;
    unsigned matches = 0;
    size_t line = 0;
    for (size_t i = 0; i < table.size;) {
        size_t end = i;
        while (end < table.size && table.data[end] != '\n')
            ++end;
        ac_span input = {table.data + i, end - i};
        ac_record row;
        if (ac_parse(kind, input, ++line, &row).error)
            return AC_ID_INVALID;
        i = end + 1;
        char digits[20];
        if (applies && same(row.fields[0], op->name)) {
            ++matches;
            if (create)
                return AC_ID_DUPLICATE;
            if (op->kind == AC_USER_DROP || op->kind == AC_GROUP_DROP)
                continue;
            if (op->kind == AC_USER_NAME || op->kind == AC_GROUP_NAME) {
                row.fields[0] = op->value;
                /* A logical record borrows only the immutable source and
                 * the new name. Keep all unrelated rows in source order. */
                if (reorder) {
                    if (matches > 1)
                        return AC_ID_CONFLICT;
                    deferred = row;
                    continue;
                }
            }
            if ((kind == AC_PASSWD && op->kind == AC_USER_ID) ||
                (kind == AC_GROUP && op->kind == AC_GROUP_ID))
                row.fields[2] = decimal_text(op->id, digits);
            if (kind == AC_PASSWD && op->kind == AC_USER_PRIMARY)
                row.fields[3] = decimal_text(op->id, digits);
            if (kind == AC_PASSWD && op->kind == AC_USER_HOME)
                row.fields[5] = op->value;
            if (kind == AC_PASSWD && op->kind == AC_USER_SHELL)
                row.fields[6] = op->value;
            if (kind == AC_PASSWD && op->kind == AC_USER_COMMENT)
                row.fields[4] = op->value;
            if (kind == AC_SHADOW && op->kind == AC_USER_AGE)
                row.fields[op->field - 1] = op->value;
            if (op->kind == AC_GROUP_MEMBERS) {
                /* Per-fragment limits are not inferred from the previous layout. */
                if (matches > 1)
                    return AC_ID_CONFLICT;
                row.fields[3] = op->value;
            }
            if (op->kind == AC_GROUP_ADMINS && kind == AC_GSHADOW)
                row.fields[2] = op->value;
        }
        if (op->kind == AC_GROUP_ID && kind == AC_PASSWD && row.number[3] == old_gid)
            row.fields[3] = decimal_text(op->id, digits);
        ac_id_result result = emit(dest, kind, &row, op, reorder);
        if (result != AC_ID_OK)
            return result;
        /* Do not manufacture a write (or overflow a full unchanged table)
         * solely because its last record had no LF. A genuinely edited
         * table remains LF-terminated, including the separator on append. */
        if (end == table.size && !(applies && create) &&
            same((ac_span){dest->bytes, dest->length}, table))
            continue;
        if (write_bytes(dest, LITERAL("\n")))
            return AC_ID_LIMIT;
    }
    if (applies && reorder && matches) {
        ac_id_result rc = emit(dest, kind, &deferred, op, reorder);
        return rc ? rc : write_bytes(dest, LITERAL("\n"));
    }
    if (applies && create)
        return append_new(dest, kind, op);
    return applies && !matches ? AC_ID_MISSING : AC_ID_OK;
}

static ac_id_result validate(const ac_change *c)
{
    if (!c || c->kind < AC_USER_CREATE || c->kind >= AC_EDIT_BOUND)
        return AC_ID_ARGUMENT;
    if (c->name.size > AC_ID_NAME_MAX || c->value.size > AC_LINE_BYTES)
        return AC_ID_LIMIT;
    if (!ac_name_valid(c->name) || (!c->value.data && c->value.size))
        return AC_ID_ARGUMENT;
    if (c->id >= UINT32_MAX || c->primary >= UINT32_MAX)
        return AC_ID_ARGUMENT;
    if ((c->kind != AC_USER_CREATE && c->primary) ||
        (c->kind != AC_USER_CREATE && c->kind != AC_GROUP_CREATE && c->kind != AC_USER_ID &&
         c->kind != AC_USER_PRIMARY && c->kind != AC_GROUP_ID && c->id))
        return AC_ID_ARGUMENT;
    if (c->kind == AC_USER_AGE) {
        if (c->field < 3 || c->field > 8)
            return AC_ID_ARGUMENT;
    } else if (c->field)
        return AC_ID_ARGUMENT;
    if (c->kind == AC_USER_NAME || c->kind == AC_GROUP_NAME || c->kind == AC_GROUP_ADD_MEMBER ||
        c->kind == AC_GROUP_REMOVE_MEMBER) {
        if (c->value.size > AC_ID_NAME_MAX)
            return AC_ID_LIMIT;
        if (!ac_name_valid(c->value))
            return AC_ID_ARGUMENT;
    } else if (c->kind == AC_USER_HOME || c->kind == AC_USER_SHELL) {
        if (!ac_account_path(c->value))
            return AC_ID_ARGUMENT;
    } else if (c->kind != AC_USER_AGE && c->kind != AC_USER_COMMENT && !supplementary(c->kind) &&
               c->kind != AC_GROUP_MEMBERS && c->kind != AC_GROUP_ADMINS &&
               c->kind != AC_GROUP_APPEND_MEMBERS && (c->value.data || c->value.size))
        return AC_ID_ARGUMENT;
    /* Validate each untrusted field before constructing a line. Never allow
     * a separator to turn a field update into a second record or column. */
    for (size_t i = 0; i < c->value.size; ++i) {
        unsigned char b = (unsigned char)c->value.data[i];
        if (b < 32 || b == 127 || b == ':')
            return AC_ID_ARGUMENT;
    }
    return AC_ID_OK;
}

ac_id_result ac_image_find(const ac_image *image, ac_kind kind, ac_span name, ac_record *out,
                           ac_span *line)
{
    if (line)
        *line = (ac_span){0};
    if (!out)
        return AC_ID_ARGUMENT;
    *out = (ac_record){0};
    ac_span s = ac_image_table(image, kind);
    if (!s.data || name.size > AC_ID_NAME_MAX || !ac_name_valid(name))
        return AC_ID_ARGUMENT;
    for (size_t start = 0, i = 1; start < s.size; ++i) {
        size_t end = start;
        while (end < s.size && s.data[end] != '\n')
            ++end;
        ac_span row = {s.data + start, end - start};
        ac_record record;
        if (ac_parse(kind, row, i, &record).error)
            return AC_ID_INVALID;
        if (same(record.fields[0], name)) {
            *out = record;
            if (line)
                *line = row;
            return AC_ID_OK;
        }
        start = end + 1;
    }
    return AC_ID_MISSING;
}

static ac_id_result history_at(const ac_image *src, size_t i, ac_history *h)
{
    const ac_history_row *row = &src->history[i];
    if (!row->length || row->length > sizeof(row->data) || row->data[row->length - 1] != '\n')
        return AC_ID_INVALID;
    return ac_history_read((ac_span){row->data, row->length - 1}, &src->ids.rows[i], row->owner, h);
}

static ac_id_result check_history(const ac_image *src)
{
    if (src->ids.count > AC_ROWS)
        return AC_ID_LIMIT;
    for (size_t i = 0; i < src->ids.count; ++i) {
        ac_history h;
        ac_id_result rc = history_at(src, i, &h);
        if (rc)
            return rc;
    }
    for (size_t i = src->ids.count; i < AC_ROWS; ++i)
        if (src->history[i].length)
            return AC_ID_INVALID;
    return AC_ID_OK;
}

/* Stable account allocation, never spelling or UID, selects retained history. */
static ac_id_result project_history(const ac_image *src, ac_image *out)
{
    for (size_t i = 0; i < out->ids.count; ++i) {
        const ac_subject *subject = &out->ids.rows[i];
        ac_history_row *row = &out->history[i];
        ac_history h = {.owner = subject->owner};
        if (src) {
            size_t j = 0;
            while (j < src->ids.count && src->ids.rows[j].owner.account != subject->owner.account)
                ++j;
            if (j < src->ids.count) {
                ac_id_result rc = history_at(src, j, &h);
                if (rc)
                    return rc;
            } else if (subject->owner.account <= src->ids.version.issued)
                return AC_ID_CONFLICT;
        }
        row->owner = h.owner;
        ac_id_result rc = ac_history_write(subject, &h, row->data, sizeof(row->data), &row->length);
        if (rc)
            return rc;
    }
    return AC_ID_OK;
}

static ac_id_result index_source(const ac_image *src, ac_scratch *scratch, ac_issue *failure)
{
    ac_span tables[AC_TABLES];
    for (int k = 0; k < AC_TABLES; ++k) {
        tables[k] = ac_image_table(src, (ac_kind)k);
        if (!tables[k].data)
            return AC_ID_INVALID;
    }
    ac_issue issue = ac_index_files(tables, src->gshadow, src->split, scratch);
    if (failure)
        *failure = issue;
    if (issue.error)
        return issue.error == AC_LIMIT ? AC_ID_LIMIT : AC_ID_INVALID;
    ac_id_result rc = ac_id_projection(&src->ids, scratch);
    return rc ? rc : check_history(src);
}

static ac_id_result prepare_group(const ac_scratch *s, const ac_change *op, uint64_t *old_gid,
                                  ac_group_error *error)
{
    int create = op->kind == AC_GROUP_CREATE;
    int newid = create || op->kind == AC_GROUP_ID;
    size_t gid_hits = 0, name_hits = 0;
    if ((op->kind == AC_GROUP_ADD_MEMBER || op->kind == AC_GROUP_REMOVE_MEMBER) &&
        same(op->value, LITERAL("root")))
        return AC_ID_PROTECTED;
    if (op->kind == AC_GROUP_MEMBERS || op->kind == AC_GROUP_ADMINS) {
        ac_kind table = op->kind == AC_GROUP_MEMBERS ? AC_GROUP : AC_GSHADOW;
        uint64_t prior = 0;
        for (size_t i = 0; i < s->used[table]; ++i) {
            const ac_ref *row = &s->rows[table][i];
            if (same(row->name, op->name))
                prior |= table == AC_GROUP ? row->member_bits : row->admin_bits;
        }
        for (size_t i = 0; i < s->used[AC_PASSWD]; ++i)
            if (!s->rows[AC_PASSWD][i].id &&
                !!(prior & (UINT64_C(1) << i)) != in_list(op->value, LITERAL("root")))
                return AC_ID_PROTECTED;
    }
    if ((newid && !op->id) || (create && same(op->name, LITERAL("root"))) ||
        (op->kind == AC_GROUP_NAME && same(op->value, LITERAL("root"))))
        return AC_ID_PROTECTED;
    for (size_t i = 0; i < s->used[AC_GROUP]; ++i) {
        const ac_ref *r = &s->rows[AC_GROUP][i];
        if (op->kind == AC_GROUP_ID && r->id == op->id)
            ++gid_hits;
        if (create && r->id == op->id) {
            *error = AC_GERR_GID_TAKEN;
            return AC_ID_DUPLICATE;
        }
        if (create && same(op->name, r->name)) {
            *error = AC_GERR_NAME_TAKEN;
            return AC_ID_DUPLICATE;
        }
        if (op->kind == AC_GROUP_NAME && same(op->value, r->name))
            ++name_hits;
        if (same(r->name, op->name)) {
            if (*old_gid != UINT64_MAX &&
                (op->kind == AC_GROUP_ADD_MEMBER || op->kind == AC_GROUP_REMOVE_MEMBER ||
                 op->kind == AC_GROUP_APPEND_MEMBERS))
                return AC_ID_CONFLICT;
            *old_gid = r->id;
        }
    }
    if (!create && *old_gid == UINT64_MAX) {
        *error = AC_GERR_MISSING_GROUP;
        return AC_ID_MISSING;
    }
    if (!*old_gid || (!create && same(op->name, LITERAL("root"))))
        return AC_ID_PROTECTED;
    /* Resolve the named target first. A unique group may retain its own
     * GID, but a different owner or multiple rows are not a self-match. */
    if (name_hits && (name_hits != 1 || !same(op->name, op->value))) {
        if (!same(op->name, op->value))
            *error = AC_GERR_NAME_TAKEN;
        return AC_ID_DUPLICATE;
    }
    if (gid_hits && (gid_hits != 1 || *old_gid != op->id)) {
        if (*old_gid != op->id)
            *error = AC_GERR_GID_TAKEN;
        return AC_ID_DUPLICATE;
    }
    if (op->kind == AC_GROUP_DROP)
        for (size_t i = 0; i < s->used[AC_PASSWD]; ++i)
            if (s->rows[AC_PASSWD][i].primary == *old_gid) {
                *error = AC_GERR_PRIMARY;
                return AC_ID_CONFLICT;
            }
    return AC_ID_OK;
}

static ac_id_result update_ids(ac_id_map *ids, const ac_change *c)
{
    if (c->kind == AC_USER_CREATE)
        return ac_id_add(ids, ids->version, c->name, c->id);
    if (!group_op(c->kind)) {
        ac_id_snapshot s;
        ac_id_result rc = ac_id_read(ids, c->name, &s);
        if (rc != AC_ID_OK)
            return rc;
        if (c->kind == AC_USER_DROP)
            return ac_id_apply(ids, &s, (ac_id_edit){.op = AC_REMOVE});
        if (c->kind == AC_USER_NAME)
            return ac_id_apply(ids, &s, (ac_id_edit){.op = AC_RENAME, .name = c->value});
        if (c->kind == AC_USER_ID)
            return ac_id_apply(ids, &s, (ac_id_edit){.op = AC_RENUMBER, .uid = c->id});
        if (!s.target.uid && (c->kind == AC_USER_PRIMARY || c->kind == AC_USER_HOME ||
                              c->kind == AC_USER_SHELL || supplementary(c->kind)))
            return AC_ID_PROTECTED;
    }
    if (ids->version.epoch == UINT64_MAX)
        return AC_ID_LIMIT;
    ++ids->version.epoch;
    return AC_ID_OK;
}

ac_id_result ac_image_check(const ac_image *image, const ac_id_map *checkpoint, ac_scratch *scratch)
{
    if (!image || !scratch)
        return AC_ID_ARGUMENT;
    ac_span tables[AC_TABLES];
    for (int i = 0; i < AC_TABLES; ++i) {
        tables[i] = ac_image_table(image, (ac_kind)i);
        if (!tables[i].data)
            return AC_ID_INVALID;
    }
    ac_id_result rc =
        ac_id_verify(&image->ids, checkpoint, tables, image->gshadow, image->split, scratch);
    return rc ? rc : check_history(image);
}

ac_id_result ac_image_import(ac_image *out, ac_domain key, const ac_span files[AC_TABLES],
                             int gshadow, int split, ac_scratch *scratch)
{
    if (!out)
        return AC_ID_ARGUMENT;
    ac_image_clear(out);
    if (!files || !scratch)
        return AC_ID_ARGUMENT;
    for (size_t i = 0; i < AC_TABLES; ++i)
        if (files[i].size > AC_TABLE_BYTES)
            return AC_ID_LIMIT;
    ac_id_result result = ac_id_seed(&out->ids, key, files, gshadow, split, scratch);
    if (result != AC_ID_OK) {
        ac_image_clear(out);
        return result;
    }
    result = project_history(NULL, out);
    if (result) {
        ac_image_clear(out);
        return result;
    }
    out->gshadow = gshadow;
    out->split = split;
    for (size_t i = 0; i < AC_TABLES; ++i)
        (void)write_bytes(&out->tables[i], files[i]);
    return AC_ID_OK;
}

ac_id_result ac_image_rewrite(const ac_image *src, const ac_change *change, ac_image *out,
                              ac_scratch *scratch)
{
    return ac_image_rewrite_detail(src, change, out, scratch, NULL);
}

static ac_id_result rewrite_image(const ac_image *src, const ac_change *change, ac_image *out,
                                  ac_scratch *scratch, ac_group_error *error, int preview)
{
    ac_group_error ignored;
    if (!error)
        error = &ignored;
    *error = AC_GERR_NONE;
    if (!out || src == out)
        return AC_ID_ARGUMENT;
    ac_image_clear(out);
    if (!src || !scratch)
        return AC_ID_ARGUMENT;
    ac_id_result rc = validate(change);
    if (rc != AC_ID_OK)
        return rc;
    if (change->kind == AC_GROUP_ADMINS && !src->gshadow)
        return AC_ID_INVALID;
    uint64_t old_gid = UINT64_MAX;
    rc = index_source(src, scratch, NULL);
    /* Check the target and its protection before diagnosing a member. */
    if (!rc && group_op(change->kind))
        rc = prepare_group(scratch, change, &old_gid, error);
    if (!rc && (supplementary(change->kind) || change->kind == AC_GROUP_APPEND_MEMBERS)) {
        rc = check_selection(scratch, change);
        if (rc == AC_ID_MISSING && change->kind == AC_GROUP_APPEND_MEMBERS)
            *error = AC_GERR_MISSING_MEMBER;
    }
    memset(scratch, 0, sizeof(*scratch));
    if (rc)
        return rc;
    out->ids = src->ids;
    out->gshadow = src->gshadow;
    out->split = src->split;
    rc = update_ids(&out->ids, change);
    if (!rc)
        rc = project_history(src, out);
    int reorder = preview && (change->kind == AC_USER_NAME || change->kind == AC_GROUP_NAME) &&
                  !same(change->name, change->value);
    int count = src->gshadow ? AC_TABLES : AC_GSHADOW;
    for (int k = 0; !rc && k < count; ++k)
        rc = transform(src, (ac_kind)k, change, &out->tables[k], old_gid, reorder);
    if (!rc) {
        ac_issue failure = {0};
        rc = index_source(out, scratch, &failure);
        /* Only a new unresolved member in column four of the candidate
         * group table denotes a missing user. Source errors stay private. */
        if (change->kind == AC_GROUP_MEMBERS && failure.error == AC_REFERENCE &&
            failure.table == AC_GROUP && failure.field == 4)
            *error = AC_GERR_MISSING_MEMBER;
    }
    memset(scratch, 0, sizeof(*scratch));
    if (rc)
        ac_image_clear(out);
    return rc;
}

ac_id_result ac_image_rewrite_detail(const ac_image *src, const ac_change *change, ac_image *out,
                                     ac_scratch *scratch, ac_group_error *error)
{
    return rewrite_image(src, change, out, scratch, error, 0);
}

ac_id_result ac_image_rewrite_preview(const ac_image *src, const ac_change *change, ac_image *out,
                                      ac_scratch *scratch)
{
    return rewrite_image(src, change, out, scratch, NULL, 1);
}
