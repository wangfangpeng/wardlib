#ifndef WARD_ACCT_CHPASSWD_H
#define WARD_ACCT_CHPASSWD_H

#include "batch.h"

/* Private HOST adapter for the non-PAM path. Synthetic fixtures only. Never
 * supply a command line, credentials from a real user, or an input stream.
 * Allocate this bounded, writable object off stack. A non-NULL input is
 * consumed and erased in full even when another argument is invalid. */
enum {
    AC_CHPASSWD_BYTES = ACCT_BATCH_MAX * (AC_ID_NAME_MAX + 1 + WARD_INPUT_MAX + 1),
    AC_CHPASSWD_ARGS = 5
};
typedef struct {
    size_t used;
    char bytes[AC_CHPASSWD_BYTES];
} ac_chpasswd_input;

typedef struct {
    acct_domain *domain;
    /* Pinned effective values from the trusted executor. CLI options can
     * request these values but must never modify or authorize the provider. */
    ac_scheme scheme;
    uint32_t rounds;
    ac_batch_monitor monitor;
    void *context;
    /* Deliver before the first snapshot. Never prepare or apply this ID. */
    acct_rc (*deliver)(void *context, acct_id id);
} ac_chpasswd_profile;

typedef struct {
    acct_id id;
    ac_span help;          /* Help alone accepts no input and does not open a domain. */
    ac_batch_result batch; /* failed is the one-based row, zero for global errors. */
    acct_rc cause;         /* First error retained even when the outcome is uncertain. */
} ac_chpasswd_result;

/* All arguments disjoint. argv contains only non-secret explicit-length
 * tokens starting with "chpasswd". The monitor and delivery contexts must be
 * trusted and live throughout the call. On a non-terminal receipt use
 * acct_lookup with the original ID. Never repeat a batch on uncertainty. */
acct_rc ac_chpasswd_run(const ac_chpasswd_profile *profile, const ac_span *argv, size_t argc,
                        ac_chpasswd_input *input, uint64_t request, uint64_t until,
                        ac_chpasswd_result *out);

#endif
