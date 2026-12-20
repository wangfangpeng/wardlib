#ifndef WARD_TEXT_H
#define WARD_TEXT_H
#include "engine.h"

typedef struct {
    const char *data;
    size_t length;
} ward_text_t;
typedef struct {
    size_t byte_limit;
    int printable_ascii;
} ward_channel_t;
enum { WARD_DIGIT, WARD_UPPER, WARD_LOWER, WARD_OTHER, WARD_CLASSES };

typedef enum {
    WARD_NONE,
    WARD_TOO_LONG,
    WARD_CHANNEL_LIMIT,
    WARD_TOO_SHORT,
    WARD_NEED_DIGIT,
    WARD_NEED_UPPER,
    WARD_NEED_LOWER,
    WARD_NEED_OTHER,
    WARD_MIN_CLASS,
    WARD_REPEAT,
    WARD_CLASS_REPEAT,
    WARD_SEQUENCE,
    WARD_PALINDROME,
    WARD_BAD_WORD,
    WARD_USER,
    WARD_GECOS,
    WARD_SAME,
    WARD_CASE_ONLY,
    WARD_ROTATED,
    WARD_TOO_SIMILAR,
    WARD_DICTIONARY,
    WARD_REASON_COUNT
} ward_reason_t;
typedef struct {
    ward_reason_t reason;
    size_t parameter; /* public configured threshold only */
} ward_finding_t;

/* Borrowed views, byte lengths. Empty text has non-NULL data. Decode does
 * not accept NUL. On failure consumes nothing and resets the scalar output. */
ward_err_t ward_utf8_next(ward_text_t *text, uint32_t *scalar);
ward_err_t ward_text_validate(ward_text_t text, size_t limit, size_t *points);
unsigned ward_class(uint32_t scalar);
uint32_t ward_fold(uint32_t scalar);
/* Basic stage only. Technical failures leave no finding. NONE on success
 * means continue to the next stage, never an authorization decision. */
ward_err_t ward_basic(const ward_policy_t *policy, ward_text_t text, ward_channel_t channel,
                      ward_finding_t *out);
/* Static text. Language 0 is English, 1 is simplified Chinese. */
const char *ward_reason_message(ward_reason_t reason, int language);
#endif
