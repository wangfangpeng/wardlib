#ifndef WARD_ACCT_DISPATCH_H
#define WARD_ACCT_DISPATCH_H

#include "command.h"
#include "age_display.h"
#include "failure.h"
#include "user_defaults.h"

/* Optional, pinned HOST creation policy. The monitor must issue a fresh
 * grant on any change to permissions, ranges, reservations or defaults.
 * Original limits and permissions never come from argv. Authorized -K
 * narrows only the per-call copy. Zero default_group requires explicit -g
 * unless a pinned file or private group supplies the selection. */
typedef struct {
    ac_defaults login;
    uint64_t grant;
    uint32_t default_group, ceiling;
    size_t row_limit, probe_limit;
    size_t uid_count, gid_count;
    uint32_t uids[AC_ROWS], gids[AC_ROWS];
    /* Optional second pinned source. When present this supplies GROUP
     * instead of default_group. Never pass an unpublished -D candidate. */
    ac_span file;
    uint64_t user_source;
    /* Separate, grant-bound permissions for -K, useradd -l and groupadd -f. */
    unsigned allow_narrow, allow_no_log_init, allow_group_force;
    unsigned allow_system_group_force; /* Independent opt-in for groupadd -r -f only. */
    unsigned mail_default; /* Validate the external value before converting to ac_user_mail. */
} ac_creation_policy;

/* Private, synthetic HOST dispatcher. No paths, argv from a process, user
 * credentials or command execution. The trusted executor provides the
 * immutable profile, fresh request numbers, deadlines and callback context.
 * All borrowed inputs, including the domain, must outlive the call. */
typedef struct {
    ac_cmd_kind kind;
    ac_span name;
    uint32_t uid;
    uint64_t epoch, request, until;
    acct_id *issued; /* archive reset only, borrowed until the call returns */
} ac_dispatch_failure;
typedef acct_rc (*ac_failure_handler)(void *ctx, const acct_view *view,
                                      const ac_dispatch_failure *call, ac_fail_view *out);

typedef struct {
    acct_domain *domain;
    const ac_creation_policy *creation;
    /* Writing requires the corresponding ac_cmd_tool bit in edit_tools and
     * ALL required ac_change_kind bits in edit_mask. A zero mask denies edits.
     * An unmodeled side effect on any change rejects the entire batch. */
    uint32_t edit_tools, edit_mask, side_effect_mask;
    /* Separate opt-in for a whole-table ordering transaction. Only
     * AC_TOOL_PWCK and AC_TOOL_GRPCK bits are permitted. */
    uint32_t sort_tools;
    void *context;
    /* Must deliver the issued number before preparation. No view or domain
     * lock is held. A recipient may query or cancel, never prepare or apply.
     * Failure cancels the unused reservation where possible. */
    acct_rc (*deliver)(void *ctx, acct_id id);
    /* ADMIN_QUERY and ADMIN_CLEAR only. Resolve the name against an
     * independent current owner and recheck the grant, domain, epoch, UID and
     * operation under the ledger lock. Own the audit and replay protection.
     * Neither the name nor view may be retained. */
    ac_failure_handler failure;
} ac_dispatch_profile;

typedef struct {
    ac_cmd_kind kind;
    ac_span help; /* Static text on AC_CMD_HELP only, no profile required. */
    int iso8601, quiet;
    acct_summary summary;
    int64_t days[6];
    size_t age_size;
    char age_text[AC_AGE_TEXT_CAP];
    ac_fail_view failure; /* Query only. Clear never attests a resulting state. */
    acct_id id;           /* Issued edit or archive reset, including uncertain outcomes. */
    ac_tx_result receipt; /* OLD or NEW is conclusive. Never replay on doubt. */
    int unchanged;        /* OLD explicitly confirmed an existing group. Never inferred from OLD. */
    acct_rc cause;        /* Original edit error if reconciliation is needed. */
    ac_group_error group_error; /* Immediate group command only. Never replayed by lookup. */
} ac_dispatch_result;

/* A known nonzero shadow group exit value, or -1 if no failure mapping
 * is established. Never treats an unclassified outcome as success. */
int ac_dispatch_group_exit(const ac_dispatch_result *out);

/* Nonzero request/until are required for edits and failure-ledger calls.
 * Read-only age and integrity queries do not reserve operation numbers.
 * Output may retain an edit ID and receipt on error, never an account name. */
acct_rc ac_dispatch_run(const ac_dispatch_profile *profile, const ac_span *argv, size_t argc,
                        uint64_t request, uint64_t until, ac_dispatch_result *out);

/* Read back an edit by its original ID, without attempting another write.
 * ACCT_OK means a terminal receipt is present; check OLD versus NEW. */
acct_rc ac_dispatch_lookup(const ac_dispatch_profile *profile, acct_id id, ac_dispatch_result *out);

#endif
