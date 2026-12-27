#include "diagnose.h"

#include <string.h>

_Static_assert(AC_ROWS <= 64, "one bit per user");
enum { FILE_LIMIT = AC_ROWS * (AC_LINE_BYTES + 1) };

typedef struct {
    acct_issues *out;
    size_t capacity;
    ac_scratch index;
    size_t lines[AC_TABLES][AC_ROWS];
    ac_span bad_fragments[AC_ROWS]; /* borrowed names only, never output */
    size_t bad_count;
    unsigned char incomplete[AC_TABLES], unknown_members[AC_ROWS];
} report;

void ac_issues_reset(acct_issues *out)
{
    if (out)
        memset(out, 0, sizeof(*out));
}

/* Coalesce multiple bad references at one (table, line, field, reason).
 * In particular the second pass never duplicates the authoritative first. */
static void note(report *r, ac_error error, ac_kind kind, size_t line, size_t field)
{
    acct_issues *out = r->out;
    for (size_t i = 0; i < out->count; ++i) {
        const ac_issue *issue = &out->items[i];
        if (issue->error == error && issue->table == kind && issue->line == line &&
            issue->field == field)
            return;
    }
    if (out->count == r->capacity) {
        out->truncated = 1;
        return;
    }
    out->items[out->count++] = (ac_issue){error, kind, line, field};
}

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
}

static size_t by_name(const report *r, ac_kind kind, ac_span name)
{
    for (size_t i = 0; i < r->index.used[kind]; ++i)
        if (same(name, r->index.rows[kind][i].name))
            return i;
    return AC_ROWS;
}

/* Only called after ac_parse has validated the complete member list.
 * Unresolved names cannot be represented in the bitset. Do not compare
 * incomplete sets or diagnose absence in an unscanned table suffix. */
static int members(report *r, ac_kind table, size_t line, size_t field, ac_span list,
                   uint64_t *bits)
{
    *bits = 0;
    int known = 1;
    size_t start = 0;
    while (start < list.size) {
        size_t end = start;
        while (end < list.size && list.data[end] != ',')
            ++end;
        ac_span name = {list.data + start, end - start};
        size_t i = by_name(r, AC_PASSWD, name);
        if (i == AC_ROWS) {
            if (!r->incomplete[AC_PASSWD])
                note(r, AC_REFERENCE, table, line, field);
            known = 0;
        } else {
            uint64_t bit = UINT64_C(1) << i;
            if (*bits & bit)
                note(r, AC_DUPLICATE, table, line, field);
            *bits |= bit;
        }
        start = end + 1;
    }
    return known;
}

static void group(report *r, const ac_record *row, size_t line, size_t previous, size_t pos,
                  ac_ref *ref, int split)
{
    ref->split_marker = same(row->fields[1], (ac_span){"x", 1});
    int known = members(r, AC_GROUP, line, 4, row->fields[3], &ref->member_bits);
    if (!known)
        r->unknown_members[pos] = 1;
    if (previous == AC_ROWS)
        return;
    ac_ref *first = &r->index.rows[AC_GROUP][previous];
    if (!split) {
        r->unknown_members[previous] = 1;
        return;
    }
    if (first->id != ref->id)
        note(r, AC_REFERENCE, AC_GROUP, line, 3);
    if (!first->split_marker || !ref->split_marker)
        note(r, AC_REFERENCE, AC_GROUP, line, 2);
    if (first->member_bits & ref->member_bits)
        note(r, AC_DUPLICATE, AC_GROUP, line, 4);
    if (!known || first->id != ref->id || !first->split_marker || !ref->split_marker)
        r->unknown_members[previous] = 1;
    first->member_bits |= ref->member_bits;
}

/* A broken fragment may occur before or after all valid fragments. Never
 * compare a partial union. A parsed name here only suppresses an inference,
 * it cannot create a row, resolve a reference or clear the parse error. */
static int incomplete_group(const report *r, ac_span name)
{
    for (size_t i = 0; i < r->bad_count; ++i)
        if (same(r->bad_fragments[i], name))
            return 1;
    return 0;
}

static void protected_group(report *r, const ac_record *row, size_t line, ac_ref *ref)
{
    uint64_t admins;
    int known = members(r, AC_GSHADOW, line, 4, row->fields[3], &ref->member_bits);
    (void)members(r, AC_GSHADOW, line, 3, row->fields[2], &admins);
    size_t i = by_name(r, AC_GROUP, ref->name);
    if (r->incomplete[AC_GROUP] || incomplete_group(r, ref->name))
        return;
    if (i == AC_ROWS)
        note(r, AC_REFERENCE, AC_GSHADOW, line, 1);
    else if (known && !r->unknown_members[i] &&
             ref->member_bits != r->index.rows[AC_GROUP][i].member_bits)
        note(r, AC_MEMBER_MISMATCH, AC_GSHADOW, line, 4);
}

/* Valid rows retain physical line numbers, including across corrupt gaps.
 * This temporary index is never accepted as a usable account snapshot. */
static void record(report *r, ac_kind kind, size_t line, const ac_record *row, int split)
{
    size_t pos = r->index.used[kind];
    ac_ref ref = {.name = row->fields[0]};
    size_t prior = by_name(r, kind, ref.name);
    if (prior != AC_ROWS && !(kind == AC_GROUP && split))
        note(r, AC_DUPLICATE, kind, line, 1);
    if (kind == AC_PASSWD || kind == AC_GROUP) {
        ref.id = row->number[2];
        if (kind == AC_PASSWD)
            ref.primary = row->number[3];
        if (kind == AC_PASSWD && (ref.id == 0) != same(ref.name, (ac_span){"root", 4}))
            note(r, AC_ROOT, kind, line, 3);
        for (size_t i = 0; i < pos; ++i) {
            const ac_ref *p = &r->index.rows[kind][i];
            if (p->id == ref.id && !same(p->name, ref.name)) {
                note(r, AC_DUPLICATE, kind, line, 3);
                break;
            }
        }
    }
    if (kind == AC_SHADOW && !r->incomplete[AC_PASSWD] &&
        by_name(r, AC_PASSWD, ref.name) == AC_ROWS)
        note(r, AC_REFERENCE, kind, line, 1);
    if (kind == AC_GROUP)
        group(r, row, line, prior, pos, &ref, split);
    if (kind == AC_GSHADOW)
        protected_group(r, row, line, &ref);
    r->lines[kind][pos] = line;
    r->index.rows[kind][pos] = ref;
    r->index.used[kind] = pos + 1;
}

static void scan(report *r, ac_kind table, ac_span file, int split)
{
    if (!file.size || !file.data) {
        note(r, file.size ? AC_ARGUMENT : AC_EMPTY, table, 0, 0);
        if (file.size)
            r->incomplete[table] = 1;
        return;
    }
    size_t bound = file.size < FILE_LIMIT ? file.size : FILE_LIMIT;
    size_t start = 0;
    for (size_t line = 1; start < file.size; ++line) {
        if (line > AC_ROWS || start >= bound) {
            note(r, AC_LIMIT, table, line, 0);
            r->incomplete[table] = 1;
            r->out->truncated = 1;
            return;
        }
        size_t end = start;
        while (end < bound && file.data[end] != '\n')
            ++end;
        if (end == bound && bound < file.size) {
            note(r, AC_LIMIT, table, line, 0);
            r->incomplete[table] = 1;
            r->out->truncated = 1;
            return;
        }
        ac_record row;
        ac_issue issue = ac_parse(table, (ac_span){file.data + start, end - start}, line, &row);
        if (issue.error) {
            note(r, issue.error, issue.table, issue.line, issue.field);
            if (table == AC_GROUP && split && r->bad_count < AC_ROWS) {
                size_t stop = start;
                while (stop < end && file.data[stop] != ':')
                    ++stop;
                /* At most one entry per bounded physical line. */
                r->bad_fragments[r->bad_count++] = (ac_span){file.data + start, stop - start};
            }
        } else
            record(r, table, line, &row, split);
        start = end + 1;
    }
}

static void reverse_joins(report *r, int gshadow)
{
    if (!r->incomplete[AC_PASSWD] && by_name(r, AC_PASSWD, (ac_span){"root", 4}) == AC_ROWS)
        note(r, AC_ROOT, AC_PASSWD, 0, 1);
    for (size_t i = 0; i < r->index.used[AC_PASSWD]; ++i) {
        const ac_ref *user = &r->index.rows[AC_PASSWD][i];
        size_t line = r->lines[AC_PASSWD][i];
        if (!r->incomplete[AC_SHADOW] && by_name(r, AC_SHADOW, user->name) == AC_ROWS)
            note(r, AC_REFERENCE, AC_PASSWD, line, 1);
        size_t j = 0;
        while (j < r->index.used[AC_GROUP] && r->index.rows[AC_GROUP][j].id != user->primary)
            ++j;
        if (!r->incomplete[AC_GROUP] && j == r->index.used[AC_GROUP])
            note(r, AC_REFERENCE, AC_PASSWD, line, 4);
    }
    if (gshadow && !r->incomplete[AC_GSHADOW]) {
        for (size_t i = 0; i < r->index.used[AC_GROUP]; ++i)
            if (by_name(r, AC_GSHADOW, r->index.rows[AC_GROUP][i].name) == AC_ROWS)
                note(r, AC_REFERENCE, AC_GROUP, r->lines[AC_GROUP][i], 1);
    }
}

ac_issue ac_diagnose_files(const ac_span files[AC_TABLES], int gshadow, int split, size_t capacity,
                           acct_issues *out)
{
    ac_issues_reset(out);
    if (!out || capacity > AC_ISSUE_CAP)
        return (ac_issue){AC_ARGUMENT, AC_TABLES, 0, 0};
    report r = {.out = out, .capacity = capacity};
    ac_issue first = ac_check_files(files, gshadow, split, &r.index);
    if (first.error == AC_OK || first.error == AC_ARGUMENT)
        return first;
    note(&r, first.error, first.table, first.line, first.field);
    if (!capacity)
        return first;
    for (int k = AC_PASSWD; k <= (gshadow ? AC_GSHADOW : AC_GROUP); ++k)
        scan(&r, (ac_kind)k, files[k], split);
    reverse_joins(&r, gshadow);
    return first;
}
