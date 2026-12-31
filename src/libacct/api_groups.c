#include "api_groups.h"

#include <string.h>

typedef struct {
    ac_table *output;
    const ac_table *expected;
    size_t used;
} sink;

static int equal(ac_span a, ac_span b)
{
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
}

/* Reuse the writer in comparison mode on reads. This checks every byte,
 * including the spelling of the GID and the optional final newline,
 * without allocating a second table under the store lock. */
static acct_rc put(sink *dest, ac_span part)
{
    if (part.size > AC_TABLE_BYTES - dest->used)
        return ACCT_LIMIT;
    if (dest->expected) {
        if (part.size > dest->expected->length - dest->used ||
            memcmp(dest->expected->bytes + dest->used, part.data, part.size))
            return ACCT_FORMAT;
    } else {
        memcpy(dest->output->bytes + dest->used, part.data, part.size);
    }
    dest->used += part.size;
    return ACCT_OK;
}

static acct_rc next(const ac_table *table, size_t *pos, size_t line, ac_record *row)
{
    if (line > AC_ROWS)
        return ACCT_LIMIT;
    const char *start = table->bytes + *pos;
    size_t left = table->length - *pos;
    const char *lf = memchr(start, '\n', left);
    size_t length = lf ? (size_t)(lf - start) : left;
    ac_issue issue = ac_parse(AC_GROUP, (ac_span){start, length}, line, row);
    if (issue.error)
        return issue.error == AC_LIMIT ? ACCT_LIMIT : ACCT_FORMAT;
    *pos += length + (lf ? 1u : 0u);
    return ACCT_OK;
}

/* ac_parse already validates the lexical list. Check uniqueness across
 * the whole logical row before ever splitting it into pages. */
static acct_rc project_row(sink *dest, const ac_record *row, unsigned limit, size_t *lines)
{
    ac_span field = row->fields[3], names[AC_MEMBERS];
    ac_span prefix = {row->fields[0].data, (size_t)(field.data - row->fields[0].data)};
    size_t count = 0;
    for (size_t start = 0; start < field.size;) {
        const char *name = field.data + start;
        const char *comma = memchr(name, ',', field.size - start);
        ac_span member = {name, comma ? (size_t)(comma - name) : field.size - start};
        if (count == AC_MEMBERS)
            return ACCT_LIMIT;
        for (size_t i = 0; i < count; ++i)
            if (equal(member, names[i]))
                return ACCT_FORMAT;
        names[count++] = member;
        start += member.size + 1;
    }
    if (limit && count > limit && !equal(row->fields[1], (ac_span){"x", 1}))
        return ACCT_FORMAT;
    if (!limit)
        limit = AC_MEMBERS;
    size_t first = 0;
    do {
        if (*lines >= AC_ROWS)
            return ACCT_LIMIT;
        size_t last = first + limit;
        if (last > count)
            last = count;
        const char *start = count ? names[first].data : field.data;
        const char *end = last < count ? names[last].data - 1 : field.data + field.size;
        acct_rc rc = put(dest, prefix);
        if (!rc)
            rc = put(dest, (ac_span){start, (size_t)(end - start)});
        if (!rc && last < count)
            rc = put(dest, (ac_span){"\n", 1});
        if (rc)
            return rc;
        ++*lines;
        first = last;
    } while (first < count);
    return ACCT_OK;
}

static acct_rc project(const ac_table *logical, unsigned limit, sink *dest, size_t *lines)
{
    ac_span groups[AC_ROWS];
    uint64_t gid[AC_ROWS];
    size_t count = 0;
    if (!logical->length)
        return ACCT_FORMAT;
    if (logical->length > AC_TABLE_BYTES)
        return ACCT_LIMIT;
    for (size_t pos = 0; pos < logical->length;) {
        ac_record row;
        acct_rc rc = next(logical, &pos, count + 1, &row);
        if (rc)
            return rc;
        for (size_t i = 0; i < count; ++i)
            if (equal(groups[i], row.fields[0]) || gid[i] == row.number[2])
                return ACCT_FORMAT;
        groups[count] = row.fields[0];
        gid[count++] = row.number[2];
        rc = project_row(dest, &row, limit, lines);
        if (!rc && logical->bytes[pos - 1] == '\n')
            rc = put(dest, (ac_span){"\n", 1});
        if (rc)
            return rc;
    }
    if (dest->expected && dest->used != dest->expected->length)
        return ACCT_FORMAT;
    return ACCT_OK;
}

acct_rc ad_groups_pack(const ac_table *logical, unsigned limit, ac_table *physical, size_t *rows)
{
    if (rows)
        *rows = 0;
    if (!physical || logical == physical)
        return ACCT_INVALID;
    memset(physical, 0, sizeof(*physical));
    if (!logical || limit > AC_MEMBERS)
        return ACCT_INVALID;
    size_t lines = 0;
    sink dest = {.output = physical};
    acct_rc rc = project(logical, limit, &dest, &lines);
    if (rc) {
        memset(physical->bytes, 0, dest.used);
        return rc;
    }
    physical->length = dest.used;
    if (rows)
        *rows = lines;
    return ACCT_OK;
}

/* Join only contiguous rows with an identical prefix. Noncontiguous
 * duplicates fail the logical checks. Reprojection then rejects short
 * non-final pages, oversized pages or a split under a different limit. */
static acct_rc collapse(const ac_table *physical, ac_table *logical)
{
    if (!physical->length)
        return ACCT_FORMAT;
    sink dest = {.output = logical};
    ac_span previous = {0};
    size_t count = 0;
    for (size_t pos = 0; pos < physical->length;) {
        ac_record row;
        acct_rc rc = next(physical, &pos, ++count, &row);
        if (rc)
            return rc;
        ac_span field = row.fields[3];
        ac_span prefix = {row.fields[0].data, (size_t)(field.data - row.fields[0].data)};
        if (previous.size && equal(prefix, previous)) {
            if (!field.size || logical->bytes[dest.used - 1] == ':')
                return ACCT_FORMAT;
            rc = put(&dest, (ac_span){",", 1});
        } else {
            if (previous.size)
                rc = put(&dest, (ac_span){"\n", 1});
            if (!rc)
                rc = put(&dest, prefix);
        }
        if (!rc)
            rc = put(&dest, field);
        if (rc)
            return rc;
        previous = prefix;
    }
    if (physical->bytes[physical->length - 1] == '\n') {
        acct_rc rc = put(&dest, (ac_span){"\n", 1});
        if (rc)
            return rc;
    }
    logical->length = dest.used;
    return ACCT_OK;
}

acct_rc ad_groups_unpack(ac_image *image, unsigned limit, ac_table *scratch, size_t *rows)
{
    if (rows)
        *rows = 0;
    if (!image || !scratch || limit > AC_MEMBERS)
        return ACCT_INVALID;
    ac_span files[AC_TABLES];
    for (size_t i = 0; i < AC_TABLES; ++i) {
        const ac_table *t = &image->tables[i];
        if (t == scratch)
            return ACCT_INVALID;
        if (t->length > AC_TABLE_BYTES)
            return ACCT_LIMIT;
        files[i] = (ac_span){t->bytes, t->length};
    }
    ac_table *physical = &image->tables[AC_GROUP];
    sink dest = {.expected = physical};
    size_t lines = 0;
    memset(scratch, 0, sizeof(*scratch));
    acct_rc rc = collapse(physical, scratch);
    if (!rc)
        rc = project(scratch, limit, &dest, &lines);
    if (!rc) {
        files[AC_GROUP] = (ac_span){scratch->bytes, scratch->length};
        ac_scratch joins;
        ac_issue issue = ac_check_files(files, image->gshadow, 0, &joins);
        if (issue.error)
            rc = issue.error == AC_LIMIT ? ACCT_LIMIT : ACCT_FORMAT;
    }
    if (!rc) {
        *physical = *scratch;
        image->split = 0;
        if (rows)
            *rows = lines;
    }
    memset(scratch, 0, sizeof(*scratch));
    return rc;
}
