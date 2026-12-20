#include "strength.h"

static unsigned penalty(ward_reason_t reason)
{
    switch (reason) {
    case WARD_REPEAT:
    case WARD_CLASS_REPEAT:
    case WARD_SEQUENCE:
    case WARD_PALINDROME:
        return 20;
    case WARD_BAD_WORD:
    case WARD_USER:
    case WARD_GECOS:
    case WARD_SAME:
    case WARD_CASE_ONLY:
    case WARD_ROTATED:
    case WARD_TOO_SIMILAR:
    case WARD_DICTIONARY:
        return 40;
    default:
        return 0;
    }
}

static ward_err_t measure(ward_text_t text, ward_score_t *result)
{
    /* floor(2^40 * log2(A)), indexed by the four-class bit mask. A is
     * the sum of selected sizes 10/26/26/32. Rounding verified for L<=4096. */
    static const uint64_t logs[16] = {0,
                                      3652498566964,
                                      5168188125756,
                                      5684392653815,
                                      5168188125756,
                                      5684392653815,
                                      6267699753532,
                                      6546708077331,
                                      5497558138880,
                                      5928915707004,
                                      6440918219433,
                                      6693236177609,
                                      6440918219433,
                                      6693236177609,
                                      7028427334780,
                                      7206846657710};
    static const unsigned bonus[] = {0, 6, 12, 18, 25};
    uint32_t seen[15] = {0};
    unsigned length = 0, classes = 0, mask = 0, distinct = 0;
    ward_err_t e = WARD_OK;
    while (text.length) {
        uint32_t cp;
        e = ward_utf8_next(&text, &cp);
        if (e)
            break;
        length++;
        unsigned bit = 1u << ward_class(cp);
        if (!(mask & bit)) {
            mask |= bit;
            classes++;
        }
        if (distinct < 15) {
            unsigned i = 0;
            while (i < distinct && seen[i] != cp)
                i++;
            if (i == distinct)
                seen[distinct++] = cp;
        }
    }
    if (ward_memzero(seen, sizeof(seen))) {
        volatile uint32_t *ptr = seen;
        for (unsigned i = 0; i < 15; i++)
            ptr[i] = 0;
        if (!e)
            e = WARD_INTERNAL;
    }
    if (e)
        return e;
    unsigned raw = (length < 15 ? length * 3 : 45) + bonus[classes] + 2 * distinct;
    unsigned cost = penalty(result->check.finding.reason);
    unsigned score = raw > cost ? raw - cost : 0;
    result->score = !result->check.passed && score > 30 ? 30 : score;
    result->estimated_bits = (unsigned)((logs[mask] * length) >> 40);
    result->model = 1;
    return WARD_OK;
}

ward_err_t ward_score(ward_ctx_t *ctx, const ward_input_t *in, ward_score_t *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ward_score_t){0};
    if (!ctx || !in)
        return WARD_INVALID;
    const ward_snapshot_t *view;
    ward_err_t e = ward_snapshot_acquire(ctx, &view);
    if (e)
        return e;
    ward_score_t scored = {0};
    ward_counts_t counts;
    e = ward_check_view(view, in, &scored.check, &counts);
    if (!e)
        e = measure(in->value, &scored);
    ward_snapshot_release(view);
    if (!e)
        *out = scored;
    return e;
}
