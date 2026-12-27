#ifndef WARD_ACCT_DIAGNOSE_H
#define WARD_ACCT_DIAGNOSE_H

#include "records.h"

/* Internal HOST output. No names, field contents, views or input pointers. */
enum { AC_ISSUE_CAP = 64 };
typedef struct acct_issues {
    size_t count;
    int truncated;
    ac_issue items[AC_ISSUE_CAP];
} acct_issues;

/* Reset BEFORE authorization. On denial, do not supply any input to the
 * diagnostic function. Only trusted callers can inspect issue locations. */
void ac_issues_reset(acct_issues *out);

/* Pure diagnostic, no authority or repair. Files are immutable and disjoint
 * from out. capacity may be 0..AC_ISSUE_CAP. The return value always retains
 * the original first failure, even with no room for its location in items.
 * Truncation does not turn failure into success. A malformed row contributes
 * its first parse error only. References are to syntactically valid records. */
ac_issue ac_diagnose_files(const ac_span files[AC_TABLES], int gshadow, int split, size_t capacity,
                           acct_issues *out);

#endif
