#ifndef WARD_ACCT_API_IMPORT_H
#define WARD_ACCT_API_IMPORT_H

#include "api_internal.h"

typedef struct {
    ac_span name, encoded;
} ac_api_seed;
/* Only an explicit migration policy may populate a fresh synthetic row.
 * A nonempty prior credential, a previous change, a history entry or a
 * managed lock never qualifies. No plaintext provider is inferred. */
acct_rc ac_api_seed_plan(const acct_view *v, const ac_api_seed *items, size_t count, size_t *failed,
                         acct_plan **out);
#endif
