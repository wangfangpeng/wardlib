#ifndef WARD_ACCT_LEDGER_INTERNAL_H
#define WARD_ACCT_LEDGER_INTERNAL_H

#include "ledger.h"

/* The archive owns a checked image and its independently loaded copy. Parse
 * the stored policy for structural validation only. A call still needs an
 * exact independent policy, live scope and an authorized observation. */
int ac_ledger_inspect(const ac_ledger_anchor *anchor, const ac_fail_target *owner,
                      ac_fail_state *out);

/* Single request against an already checkpointed generation. No automatic
 * clock checkpoint on read, retry or admission failure. New boots require
 * an explicit trusted checkpoint before this call can take effect. */
ac_ledger_rc ac_ledger_execute(const ac_ledger_config *cfg, const ac_ledger_image *image,
                               const ac_ledger_anchor *anchor, const ac_exec_intent *intent,
                               const ac_ledger_scope *scope, ac_fail_view *query);
#endif
