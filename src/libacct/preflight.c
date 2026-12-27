#include "preflight.h"
#include "domain_internal.h"
#include "ward_common.h"

#include <string.h>

static int equal(ac_span x, ac_span y)
{
    return x.size == y.size && !memcmp(x.data, y.data, x.size);
}

/* Candidate seed IDs reflect row order, not authority. Only the active,
 * independently verified checkpoint may identify the manifest's owner. */
static acct_rc review_row(const ac_migration_input *in, size_t index, ac_span row,
                          const ac_id_map *candidate, const ac_id_map *checkpoint,
                          ac_migration_report *r)
{
    ac_span name = in->expected[index];
    ac_owner owner = in->owners[index];
    ac_id_snapshot proposed, active;
    acct_rc rc = ACCT_FORMAT;
    if (ac_id_read(candidate, name, &proposed))
        goto done;
    if (ac_id_read(checkpoint, name, &active) || proposed.target.uid != active.target.uid ||
        active.target.owner.account != owner.account || ac_id_bound(checkpoint, owner)) {
        rc = ACCT_CONFLICT;
        goto done;
    }
    ac_history_stats stats;
    ac_id_result parsed = ac_history_review(row, &active.target, owner, in->supported, &stats);
    if (parsed) {
        rc = parsed == AC_ID_LIMIT ? ACCT_LIMIT : ACCT_FORMAT;
        goto done;
    }
    r->history_entries += stats.entries;
    r->unsupported_entries += stats.unsupported;
    r->unknown_entries += stats.unknown;
    rc = ACCT_OK;
done:
    (void)ward_memzero(&proposed, sizeof(proposed));
    (void)ward_memzero(&active, sizeof(active));
    return rc;
}

static acct_rc histories(const ac_migration_input *in, const ac_id_map *ids,
                         const ac_id_map *checkpoint, ac_migration_report *r)
{
    if (!in->manifest_known)
        return ACCT_FORMAT;
    if (in->history.size > AC_ROWS * AC_HISTORY_BYTES)
        return ACCT_LIMIT;
    for (size_t i = 0; i < in->histories; ++i) {
        ac_span name = in->expected[i];
        if (name.size > AC_ID_NAME_MAX || !ac_name_valid(name))
            return ACCT_FORMAT;
        for (size_t j = 0; j < i; ++j)
            if (equal(name, in->expected[j]))
                return ACCT_FORMAT;
    }
    unsigned char seen[AC_ROWS] = {0};
    for (size_t start = 0; start < in->history.size;) {
        r->first_bad_history = r->history_rows + 1;
        if (r->history_rows >= in->histories)
            return ACCT_FORMAT;
        size_t end = start;
        while (end < in->history.size && in->history.data[end] != '\n') {
            if (end - start >= AC_HISTORY_BYTES - 1)
                return ACCT_LIMIT;
            ++end;
        }
        ac_span row = {in->history.data + start, end - start};
        size_t n = 0;
        while (n < row.size && row.data[n] != ':')
            ++n;
        if (!n || n == row.size || n > AC_ID_NAME_MAX)
            return ACCT_FORMAT;
        ac_span name = {row.data, n};
        size_t i = 0;
        while (i < in->histories && !equal(in->expected[i], name))
            ++i;
        if (i == in->histories || seen[i])
            return ACCT_FORMAT;
        seen[i] = 1;
        acct_rc rc = review_row(in, i, row, ids, checkpoint, r);
        if (rc)
            return rc;
        ++r->history_rows;
        r->first_bad_history = 0;
        start = end + 1;
    }
    return r->history_rows == in->histories ? ACCT_OK : ACCT_FORMAT;
}

static acct_rc review(const ac_migration_input *in, const ac_id_map *checkpoint, size_t cap,
                      ac_migration_report *r)
{
    for (size_t i = 0; i < AC_TABLES; ++i)
        if (in->tables[i].size > AC_TABLE_BYTES)
            return ACCT_LIMIT;
    ac_issue first = ac_diagnose_files(in->tables, in->gshadow, in->split, cap, &r->issues);
    if (first.error || r->issues.truncated)
        return first.error == AC_LIMIT || r->issues.truncated ? ACCT_LIMIT : ACCT_FORMAT;
    ac_id_map ids = {0};
    ac_scratch scratch;
    ac_id_result status = ac_id_seed(&ids, in->key, in->tables, in->gshadow, in->split, &scratch);
    if (!status)
        status = ac_inventory_read(in->tables[AC_SHADOW], in->supported, &r->inventory);
    acct_rc rc = status ? ACCT_FORMAT : histories(in, &ids, checkpoint, r);
    if (status == AC_ID_LIMIT)
        rc = ACCT_LIMIT;
    (void)ward_memzero(&ids, sizeof(ids));
    (void)ward_memzero(&scratch, sizeof(scratch));
    if (!rc && !r->inventory.blocked_count && !r->unsupported_entries)
        r->blocked = 0;
    return rc;
}

acct_rc acct_preflight(const acct_view *view, const ac_migration_input *in, size_t capacity,
                       ac_migration_report *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_migration_report){.blocked = 1};
    if (!in || (unsigned)in->gshadow > 1 || (unsigned)in->split > 1 || capacity > AC_ISSUE_CAP ||
        (unsigned)in->manifest_known > 1 || (in->history.size && !in->history.data) ||
        in->supported >= (1u << AC_SCHEME_END) || (in->supported & 1u))
        return ACCT_INVALID;
    for (size_t i = 0; i < AC_TABLES; ++i)
        if (!in->tables[i].data && in->tables[i].size)
            return ACCT_INVALID;
    if (in->histories > AC_ROWS)
        return ACCT_LIMIT;
    for (size_t i = 0; i < in->histories; ++i)
        if (!in->expected[i].data && in->expected[i].size)
            return ACCT_INVALID;
    ac_id_map checkpoint;
    acct_rc rc = acct_migration_ids(view, in->key, &checkpoint);
    if (rc)
        return rc;
    ac_migration_report r = {.blocked = 1};
    rc = review(in, &checkpoint, capacity, &r);
    (void)ward_memzero(&checkpoint, sizeof(checkpoint));
    acct_rc check = acct_migration_check(view, in->key);
    if (check)
        return check;
    size_t locations = r.issues.count + r.inventory.blocked_count + (r.first_bad_history != 0);
    if (rc == ACCT_LIMIT || locations > capacity)
        return ACCT_LIMIT;
    *out = r;
    return rc;
}
