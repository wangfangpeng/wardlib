#ifndef WARD_ACCT_PREFLIGHT_H
#define WARD_ACCT_PREFLIGHT_H

#include "diagnose.h"
#include "domain.h"

/* Read-only review of a separately pinned migration source. This fixture is
 * never activated. A trusted monitor supplies the backend capability mask,
 * independently inventoried history names AND stable owners (one matching
 * pair per listed account, no duplicates). Owners must be authenticated by
 * the source, never inferred from the candidate or current name, UID or row
 * order. A count of zero with a known manifest is explicit
 * evidence of absence. No silent fallback for a missing history file. */
typedef struct {
    ac_domain key;
    ac_span tables[AC_TABLES];
    int gshadow, split, manifest_known;
    ac_span history;
    size_t histories;
    ac_span expected[AC_ROWS];
    ac_owner owners[AC_ROWS]; /* Paired by manifest index, not history line. */
    unsigned supported;
} ac_migration_input;

typedef struct {
    acct_issues issues;
    ac_inventory inventory;
    size_t history_rows, history_entries, unsupported_entries;
    size_t unknown_entries;   /* Subset of unsupported_entries with unknown methods. */
    size_t first_bad_history; /* one-based, zero if not attributable */
    int blocked;              /* true also for incomplete technical evidence */
} ac_migration_report;

/* OK describes completion of the review only. A blocked report is never
 * permission to proceed. Capacity covers the combined number of structural,
 * shadow and history locations. No partial report on capacity errors. No sensitive data or input
 * pointers are returned. */
acct_rc acct_preflight(const acct_view *view, const ac_migration_input *input, size_t capacity,
                       ac_migration_report *out);
#endif
