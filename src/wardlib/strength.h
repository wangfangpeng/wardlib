#ifndef WARD_STRENGTH_H
#define WARD_STRENGTH_H
#include "check.h"

enum { WARD_GENERATE_TRIES = 64, WARD_DRAW_TRIES = 128 };
typedef struct {
    ward_result_t check;
    unsigned score, estimated_bits, model;
} ward_score_t;
/* Model 1 is a comparative heuristic only. No score on technical failure.
 * The check and score use the same request, policy and dictionary group. */
ward_err_t ward_score(ward_ctx_t *ctx, const ward_input_t *in, ward_score_t *out);
typedef struct {
    ward_input_t context; /* value must be absent, all other fields borrowed */
    ward_text_t alphabet; /* 2..95 distinct printable ASCII bytes */
    size_t length;        /* required payload, no terminator */
} ward_generation_t;
/* Exclusive, disjoint output and length. Capacity includes the trailing NUL.
 * On failure clear the entire supplied writable buffer and length. Caller
 * owns the successful output and wipes the entire buffer after use. */
ward_err_t ward_generate(ward_ctx_t *ctx, const ward_generation_t *request, char *out,
                         size_t capacity, size_t *length);
#endif
