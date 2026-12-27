#include "sort.h"

#include <string.h>

static ac_id_result index_source(const ac_image *src, ac_scratch *index)
{
    ac_span files[AC_TABLES];
    for (int i = 0; i < AC_TABLES; ++i) {
        files[i] = ac_image_table(src, (ac_kind)i);
        if (!files[i].data)
            return AC_ID_INVALID;
    }
    ac_issue issue = ac_index_files(files, src->gshadow, src->split, index);
    if (issue.error)
        return issue.error == AC_LIMIT ? AC_ID_LIMIT : AC_ID_INVALID;
    ac_id_result rc = ac_id_projection(&src->ids, index);
    if (rc)
        return rc;

    /* One protected row cannot be paired unambiguously with fragments.
     * A domain merely permitting fragments may still have unique GIDs. */
    if (src->split) {
        const ac_ref *group = index->rows[AC_GROUP];
        for (size_t i = 1; i < index->used[AC_GROUP]; ++i)
            for (size_t j = 0; j < i; ++j)
                if (group[i].id == group[j].id)
                    return AC_ID_CONFLICT;
    }
    return AC_ID_OK;
}

/* Both names and numeric IDs are unique after the full index check. Sort
 * small, bounded arrays of row numbers only, by unsigned numeric comparison. */
static void by_id(const ac_ref *rows, size_t count, size_t order[AC_ROWS])
{
    for (size_t i = 0; i < count; ++i) {
        size_t pos = i;
        while (pos && rows[order[pos - 1]].id > rows[i].id) {
            order[pos] = order[pos - 1];
            --pos;
        }
        order[pos] = i;
    }
}

/* ac_index_files borrows each name from the first byte of its source row.
 * Preserve every field byte including leading zeroes and trailing empties.
 * Only the selected tables acquire a missing final line separator. */
static ac_id_result copy_line(const ac_table *src, ac_span name, ac_table *dst)
{
    const char *end = src->bytes + src->length;
    const char *lf = memchr(name.data, '\n', (size_t)(end - name.data));
    size_t size = (size_t)((lf ? lf : end) - name.data);
    if (size >= AC_TABLE_BYTES - dst->length)
        return AC_ID_LIMIT;
    memcpy(dst->bytes + dst->length, name.data, size);
    dst->length += size;
    dst->bytes[dst->length++] = '\n';
    return AC_ID_OK;
}

static ac_id_result paired(const ac_image *src, ac_kind table, ac_image *out,
                           const ac_scratch *index)
{
    ac_kind partner = table == AC_PASSWD ? AC_SHADOW : AC_GSHADOW;
    const ac_ref *primary = index->rows[table], *protected = index->rows[partner];
    const size_t n = index->used[table];
    size_t order[AC_ROWS];
    by_id(primary, n, order);
    for (size_t i = 0; i < n; ++i) {
        ac_span name = primary[order[i]].name;
        ac_id_result rc = copy_line(&src->tables[table], name, &out->tables[table]);
        if (rc)
            return rc;
        if (partner == AC_GSHADOW && !src->gshadow)
            continue;
        size_t j = 0;
        while (j < index->used[partner] && (name.size != protected[j].name.size ||
                                            memcmp(name.data, protected[j].name.data, name.size)))
            ++j;
        if (j == index->used[partner])
            return AC_ID_MISSING;
        rc = copy_line(&src->tables[partner], protected[j].name, &out->tables[partner]);
        if (rc)
            return rc;
    }
    return AC_ID_OK;
}

ac_id_result ac_sort_image(const ac_image *src, ac_kind table, ac_image *out, ac_scratch *scratch)
{
    if (scratch)
        memset(scratch, 0, sizeof(*scratch));
    if (!out || src == out)
        return AC_ID_ARGUMENT;
    ac_image_clear(out);
    if (!src || !scratch || (table != AC_PASSWD && table != AC_GROUP))
        return AC_ID_ARGUMENT;
    ac_id_result rc = index_source(src, scratch);
    if (!rc)
        rc = paired(src, table, out, scratch);
    if (!rc) {
        ac_kind other = table == AC_PASSWD ? AC_GROUP : AC_PASSWD;
        ac_kind other_pair = other == AC_PASSWD ? AC_SHADOW : AC_GSHADOW;
        out->tables[other] = src->tables[other];
        out->tables[other_pair] = src->tables[other_pair];
        out->ids = src->ids;
        out->gshadow = src->gshadow;
        out->split = src->split;
        memcpy(out->history, src->history, sizeof(out->history));
        /* Source identities are immutable and the history is copied in that
         * same order. Recheck the full projection and all history owners. */
        rc = ac_image_check(out, &src->ids, scratch);
    }
    memset(scratch, 0, sizeof(*scratch));
    if (rc)
        ac_image_clear(out);
    return rc;
}
