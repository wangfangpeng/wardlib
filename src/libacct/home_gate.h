#ifndef WARD_ACCT_HOME_GATE_H
#define WARD_ACCT_HOME_GATE_H

#include "home.h"
#include "home_plan.h"
#include "home_stage.h"
#include "journal.h"

/* Private HOST bridge. The trusted monitor selects one isolated fixture
 * under its exclusive lock. The per-operation, non-reusable ticket binds the
 * full request, logical names, mounts, and the task reservation. Use that
 * ticket as the manifest token in ac_journal_plan. Never derive
 * a fixture path from the command. plan is the authorized projection and
 * live is independently resolved from the current immutable snapshots. */
typedef struct {
    ac_tx_request owner;
    ac_home_stage_plan stage;
    uint64_t ticket;
    const ac_home_plan *plan;
} ac_home_route;

typedef struct ac_home_hold ac_home_hold;
typedef struct {
    ac_home_stage_state state;
    ac_home_stage_cause cause; /* Preparation only. Independent of review state. */
    size_t parent_level;
    ac_home_hold *hold;
} ac_home_gate;

/* Require a live reservation and a creation request. The caller handles
 * no-create without invoking this interface. The gate never applies,
 * cancels or allocates an account transaction. Fresh, disjoint output. */
ward_err_t ac_home_gate_prepare(ac_journal *j, const ac_home_route *route, const ac_home_plan *live,
                                ac_home_gate *out);
/* Recheck under the same lock just before the synthetic account decision.
 * An invalid route or missing input is INVALID. A changed live projection
 * (including no longer requesting creation) is CONCURRENT_MOD. */
ward_err_t ac_home_gate_check(ac_journal *j, const ac_home_route *route, const ac_home_plan *live,
                              const ac_home_gate *gate);

/* Dispatch, proven NO_EFFECT retry, and receipt-backed completion only.
 * The trusted provider independently authenticates the task, attempt result,
 * identities, seal, target binding, hold and authorization. It must compare
 * the full sample at save. The gate never moves or removes a directory.
 * Single-generation fixture: any later account commit invalidates the
 * evidence. Re-admission across generations requires a separate design. */
ac_home_rc ac_home_gate_step(ac_journal *j, const ac_home_gate *gate, const ac_home_store *store,
                             ac_home_report *out);
/* Read only. The monitor supplies an independently authorized INSPECT
 * grant under the same exclusive fixture lock. Never calls save. OK means
 * the account decision is known, not that directory delivery succeeded.
 * UNKNOWN exposes no account or operation. Only a confirmed AH-06 failure
 * supplies an exit code. This is private test data, not command output. */
enum { AC_HOME_NO_EXIT = -1, AC_HOME_EXIT_DIRECTORY = 12, AC_HOME_NOTICE_CAP = 192 };
typedef struct {
    ac_tx_id operation;
    ac_tx_id related; /* released archive only, original and release point to each other */
    uint64_t related_request;
    acct_scope related_scope;
    ac_tx_outcome account;
    ac_home_progress progress;
    int restricted, exit_code;
    size_t size;
    char diagnostic[AC_HOME_NOTICE_CAP];
} ac_home_notice;
int ac_home_failure_notice(ac_home_notice *out);
ac_home_rc ac_home_gate_inspect(ac_journal *journal, const ac_home_gate *gate,
                                const ac_home_store *store, ac_home_notice *out);
/* Release process-local evidence only. No implicit rollback or delivery. */
void ac_home_gate_drop(ac_home_gate *gate);

#endif
