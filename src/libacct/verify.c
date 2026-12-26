#include "records.h"

#include <string.h>

_Static_assert(AC_ROWS <= 64, "one membership bit per account");

static int same(ac_span left, ac_span right)
{
    return left.size == right.size && memcmp(left.data, right.data, left.size) == 0;
}

static size_t find(const ac_scratch *s, ac_kind table, ac_span name)
{
    for (size_t i = 0; i < s->used[table]; ++i)
        if (same(s->rows[table][i].name, name))
            return i;
    return AC_ROWS;
}

static ac_error resolve(const ac_scratch *s, ac_span names, uint64_t *bits)
{
    *bits = 0;
    size_t start = 0;
    while (start < names.size) {
        size_t end = start;
        while (end < names.size && names.data[end] != ',')
            ++end;
        size_t pos = find(s, AC_PASSWD, (ac_span){names.data + start, end - start});
        if (pos == AC_ROWS)
            return AC_REFERENCE;
        uint64_t bit = UINT64_C(1) << pos;
        if (*bits & bit)
            return AC_DUPLICATE;
        *bits |= bit;
        start = end + 1;
    }
    return AC_OK;
}

static ac_issue add(ac_scratch *s, ac_kind table, const ac_record *r, size_t line, int split)
{
    ac_ref ref = {.name = r->fields[0]};
    size_t previous = find(s, table, ref.name);
    if (previous != AC_ROWS && !(table == AC_GROUP && split))
        return (ac_issue){AC_DUPLICATE, table, line, 1};

    if (table == AC_PASSWD || table == AC_GROUP) {
        ref.id = r->number[2];
        if (table == AC_PASSWD) {
            ref.primary = r->number[3];
            if ((ref.id == 0) != same(ref.name, (ac_span){"root", 4}))
                return (ac_issue){AC_ROOT, table, line, 3};
        }
        for (size_t i = 0; i < s->used[table]; ++i) {
            if (ref.id == s->rows[table][i].id && !same(ref.name, s->rows[table][i].name))
                return (ac_issue){AC_DUPLICATE, table, line, 3};
        }
    }
    if (table == AC_SHADOW && find(s, AC_PASSWD, ref.name) == AC_ROWS)
        return (ac_issue){AC_REFERENCE, table, line, 1};
    if (table == AC_GROUP || table == AC_GSHADOW) {
        ac_error error = resolve(s, r->fields[3], &ref.member_bits);
        if (error)
            return (ac_issue){error, table, line, 4};
        if (table == AC_GROUP) {
            ref.split_marker = same(r->fields[1], (ac_span){"x", 1});
            if (previous != AC_ROWS) {
                ac_ref *first = &s->rows[table][previous];
                if (first->id != ref.id)
                    return (ac_issue){AC_REFERENCE, table, line, 3};
                if (!first->split_marker || !ref.split_marker)
                    return (ac_issue){AC_REFERENCE, table, line, 2};
                if (first->member_bits & ref.member_bits)
                    return (ac_issue){AC_DUPLICATE, table, line, 4};
                first->member_bits |= ref.member_bits;
            }
        } else {
            uint64_t admins;
            error = resolve(s, r->fields[2], &admins);
            if (error)
                return (ac_issue){error, table, line, 3};
            size_t group = find(s, AC_GROUP, ref.name);
            if (group == AC_ROWS)
                return (ac_issue){AC_REFERENCE, table, line, 1};
            if (s->rows[AC_GROUP][group].member_bits != ref.member_bits)
                return (ac_issue){AC_REFERENCE, table, line, 4};
        }
    }
    s->rows[table][s->used[table]++] = ref;
    return (ac_issue){AC_OK, table, line, 0};
}

static ac_issue scan(ac_scratch *s, ac_kind table, ac_span file, int split)
{
    if (!file.size)
        return (ac_issue){AC_EMPTY, table, 0, 0};
    if (!file.data)
        return (ac_issue){AC_ARGUMENT, table, 0, 0};
    size_t start = 0;
    while (start < file.size) {
        size_t line = s->used[table] + 1;
        if (line > AC_ROWS)
            return (ac_issue){AC_LIMIT, table, line, 0};
        size_t end = start;
        while (end < file.size && file.data[end] != '\n') {
            if (end - start == AC_LINE_BYTES)
                return (ac_issue){AC_LIMIT, table, line, 0};
            ++end;
        }
        ac_record row;
        ac_issue issue = ac_parse(table, (ac_span){file.data + start, end - start}, line, &row);
        if (issue.error)
            return issue;
        issue = add(s, table, &row, line, split);
        if (issue.error)
            return issue;
        start = end + 1;
    }
    return (ac_issue){AC_OK, table, 0, 0};
}

static ac_issue verify(const ac_span *files, int gshadow, int split, ac_scratch *s)
{
    if (!files || (gshadow != 0 && gshadow != 1) || (split != 0 && split != 1))
        return (ac_issue){AC_ARGUMENT, AC_TABLES, 0, 0};
    if (!gshadow && files[AC_GSHADOW].size)
        return (ac_issue){AC_DISABLED, AC_GSHADOW, 0, 0};
    for (int i = AC_PASSWD; i <= (gshadow ? AC_GSHADOW : AC_GROUP); ++i) {
        ac_issue issue = scan(s, (ac_kind)i, files[i], split);
        if (issue.error)
            return issue;
    }
    if (find(s, AC_PASSWD, (ac_span){"root", 4}) == AC_ROWS)
        return (ac_issue){AC_ROOT, AC_PASSWD, 0, 1};
    for (size_t i = 0; i < s->used[AC_PASSWD]; ++i) {
        const ac_ref *user = &s->rows[AC_PASSWD][i];
        if (find(s, AC_SHADOW, user->name) == AC_ROWS)
            return (ac_issue){AC_REFERENCE, AC_PASSWD, i + 1, 1};
        size_t j = 0;
        while (j < s->used[AC_GROUP] && user->primary != s->rows[AC_GROUP][j].id)
            ++j;
        if (j == s->used[AC_GROUP])
            return (ac_issue){AC_REFERENCE, AC_PASSWD, i + 1, 4};
    }
    if (gshadow) {
        for (size_t i = 0; i < s->used[AC_GROUP]; ++i)
            if (find(s, AC_GSHADOW, s->rows[AC_GROUP][i].name) == AC_ROWS)
                return (ac_issue){AC_REFERENCE, AC_GROUP, i + 1, 1};
    }
    return (ac_issue){AC_OK, AC_TABLES, 0, 0};
}

ac_issue ac_index_files(const ac_span files[AC_TABLES], int gshadow, int split, ac_scratch *scratch)
{
    if (!scratch)
        return (ac_issue){AC_ARGUMENT, AC_TABLES, 0, 0};
    memset(scratch, 0, sizeof(*scratch));
    ac_issue result = verify(files, gshadow, split, scratch);
    if (result.error)
        memset(scratch, 0, sizeof(*scratch));
    return result;
}

ac_issue ac_check_files(const ac_span files[AC_TABLES], int gshadow, int split, ac_scratch *scratch)
{
    ac_issue result = ac_index_files(files, gshadow, split, scratch);
    if (!result.error)
        memset(scratch, 0, sizeof(*scratch));
    return result;
}
