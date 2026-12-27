#ifndef WARD_ACCT_ARCHIVE_HOME_H
#define WARD_ACCT_ARCHIVE_HOME_H

#include "archive.h"
#include "dispatch.h"
#include "home_gate.h"

/* Trusted, serialized HOST setup. The logical home and template selectors
 * must match the pinned command projection. They never become syscall paths.
 * The two raw configuration buffers and argv must remain immutable. */
typedef struct {
    ac_span login, home, skel;
    uint64_t ticket, login_source;
    ac_home_parent parent;
    size_t max_entries, max_bytes;
} ac_archive_home_setup;

typedef struct {
    ac_dispatch_result edit;
    ac_home_issue issue;
    ac_home_stage_cause cause;
    size_t parent_level;
    int exit_code;
} ac_archive_home_result;

/* The profile supplies the same trusted creation monitor and user defaults
 * as an ordinary account edit. The setup adds explicit fixture bindings.
 * A non-creating request does not touch the template or stage. */
acct_rc ac_archive_useradd(const ac_dispatch_profile *profile, const ac_archive_home_setup *setup,
                           const ac_span *argv, size_t argc, uint64_t request, uint64_t until,
                           ac_archive_home_result *out);

/* Separate local, operation-bound authorities. The trusted monitor issues
 * these inputs independently of the command. Never use an application
 * argument, account password, path or name as a ticket or decision. */
typedef struct {
    acct_id id;
    uint64_t ticket, grant, service, session, boot, issued, expires;
    ac_home_use use;
} ac_archive_home_access;

ac_home_rc acct_archive_home_inspect(acct_domain *d, acct_id id,
                                     const ac_archive_home_access *access, ac_home_notice *notice);
ac_home_rc acct_archive_home_step(acct_domain *d, acct_id id, const ac_archive_home_access *access,
                                  ac_home_report *report);

typedef struct {
    acct_id id;
    ac_tx_result receipt;
    int repeated;
} ac_archive_release_result;

/* Separate, operation-bound authority. A completed delivery stays
 * restricted until a new account decision. Repeating the same request
 * under current authority returns the release number without reapplying.
 * In case of uncertainty retain any issued id and reopen before querying. */
acct_rc acct_archive_home_release(acct_domain *d, acct_id original,
                                  const ac_archive_home_access *access, uint64_t request,
                                  uint64_t until, ac_archive_release_result *out);
#endif
