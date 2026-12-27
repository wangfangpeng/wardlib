#ifndef WARD_ACCT_ARCHIVE_IMPORT_H
#define WARD_ACCT_ARCHIVE_IMPORT_H
#include "archive_admin.h"

/* Private HOST controls. -p and -e can name only the inert @marker
 * fixture. The monitor attests the format and the strict intersection
 * of all selected rows' policies. Renew grant after any change to the
 * policy, source, target, provider slot or trusted UTC day. */
#define AC_IMPORT_CHPASSWD_TOOL (UINT32_C(1) << 31)
enum { AC_IMPORT_BYTES = ACCT_BATCH_MAX * (AC_ID_NAME_MAX + 9) };
typedef struct {
    size_t used;
    char bytes[AC_IMPORT_BYTES];
} ac_import_input;

typedef struct {
    ac_archive_admin_access access[ACCT_BATCH_MAX];
    size_t count;
    ac_span login; /* pinned login.defs for creation only */
    uint64_t login_source, day;
    uint32_t primary; /* expected GID for useradd */
    ac_scheme scheme;
    unsigned supported;
    unsigned allow_unverified, history_exception, plaintext_required, ipmi_managed;
} ac_archive_import_policy;

/* Synthetic, disjoint inputs only. Never supply actual account records,
 * command lines or credentials. Every non-null input is consumed and
 * cleared even on error. A delivered operation ID is never resubmitted. */
acct_rc ac_archive_import_run(const ac_dispatch_profile *profile,
                              const ac_archive_import_policy *policy, const ac_span *argv,
                              size_t argc, ac_import_input *input, uint64_t request, uint64_t until,
                              ac_archive_admin_result *out);
#endif
