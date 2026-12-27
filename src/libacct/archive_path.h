#ifndef WARD_ACCT_ARCHIVE_PATH_H
#define WARD_ACCT_ARCHIVE_PATH_H

#include "archive_home.h"
#include "archive_import.h"
#include "archive_peer.h"

/* Private HOST projection. The inner archive is already pinned. The outer
 * fixture has no account access of any kind, not even a lock. The trusted
 * monitor approves the entire request, including action, target and values,
 * independently of argv, and renews its grant if a binding changes.
 * Never supply live system paths, commands, credentials or account data. */
typedef enum { AC_PATH_NONE, AC_PATH_ROOT, AC_PATH_PREFIX } ac_path_mode;
typedef struct {
    ac_archive_peer roots; /* source = inner; auxiliary = outer */
    ac_domain outer_key;
    int outer_fd;
    ac_path_mode mode;
    ac_span directory, tool, subject;
    const ac_span *authorized;
    size_t count;
    uint64_t epoch, config, day;
    unsigned missing; /* independent monitor observation, confirmed at fixed witness */
    const ac_archive_home_setup *setup;            /* useradd, groupadd and userdel */
    const ac_archive_import_policy *import_policy; /* chpasswd -e only */
} ac_archive_path_access;

typedef struct {
    ac_dispatch_result edit;
    ac_span output, error, notice;
    int exit_code; /* -1 when the command outcome is not established */
} ac_archive_path_result;

/* One synthetic operation. Keep the domain, monitor and both roots alive
 * through return. Non-null input is disjoint and cleared on all exits.
 * If an operation was issued, query the original id in the inner archive. */
acct_rc ac_archive_path_run(const ac_dispatch_profile *profile,
                            const ac_archive_path_access *access, const ac_span *argv, size_t argc,
                            ac_import_input *input, uint64_t request, uint64_t until,
                            ac_archive_path_result *out);
#endif
