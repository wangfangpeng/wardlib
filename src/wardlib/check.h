#ifndef WARD_CHECK_H
#define WARD_CHECK_H
#include "dictionary.h"

enum { WARD_IN_NO_OLD_PW_CONTEXT = 1u, WARD_BADWORDS_MAX = 256 };
typedef struct {
    ward_text_t value, old, user, gecos;
    const ward_text_t *badwords;
    size_t badword_count;
    unsigned flags;
    ward_channel_t channel;
} ward_input_t;
typedef struct {
    int passed, old_skipped;
    ward_finding_t finding;
    const char *message;
    uint64_t generation;
    unsigned rule_version;
} ward_result_t;
typedef struct {
    size_t unique, derived, starts;
} ward_counts_t;
/* Views are borrowed through return. NULL + zero means missing. New value
 * must be present. The flag records absence of prior plaintext only, never
 * permission to skip account checks. Output must not alias inputs. Technical
 * failures clear result. Only OK and passed indicate policy acceptance.
 * Message is static and no input, matched word or object pointer escapes. */
ward_err_t ward_check(ward_ctx_t *ctx, const ward_input_t *input, ward_result_t *out);
/* Internal reuse by scoring/generation. Hold one view throughout the call.
 * Counts are for private verification only. */
ward_err_t ward_validate_context(const ward_policy_t *p, const ward_input_t *input);
ward_err_t ward_check_view(const ward_snapshot_t *view, const ward_input_t *input,
                           ward_result_t *out, ward_counts_t *counts);
ward_err_t ward_rule_dictionary(const ward_snapshot_t *view, ward_text_t value,
                                ward_counts_t *counts, ward_finding_t *finding);
#endif
