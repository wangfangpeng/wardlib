#include "quality.h"
#include "text.h"

/* Independent C-locale model inferred from 1.4.5 API observations.
 * Count distinct bytes, absolute changes between adjacent bytes, and
 * absolute changes between adjacent magnitudes. These are byte features,
 * independent of the Unicode-aware native model. */
static unsigned add(unsigned char set[32], unsigned byte)
{
    unsigned char bit = (unsigned char)(1u << (byte % 8));
    unsigned index = byte / 8;
    if (set[index] & bit)
        return 0;
    set[index] |= bit;
    return 1;
}

static unsigned gap(unsigned a, unsigned b)
{
    return a > b ? a - b : b - a;
}

int q_rating(const char *value, size_t n, int minimum, unsigned classes)
{
    if (!value || !n || n > WARD_INPUT_MAX || minimum < 6 || classes > WARD_CLASSES)
        return PWQ_ERROR_FATAL_FAILURE;
    unsigned char sets[3][32] = {{0}};
    unsigned previous = 0, change = 0, distinct = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned byte = (unsigned char)value[i];
        distinct += add(sets[0], byte);
        if (i) {
            unsigned current = gap(previous, byte);
            distinct += add(sets[1], current);
            if (i > 1)
                distinct += add(sets[2], gap(change, current));
            change = current;
        }
        previous = byte;
    }
    if (ward_memzero(sets, sizeof(sets)))
        return PWQ_ERROR_FATAL_FAILURE;
    /* Twice the numerator and denominator keep half units for odd minima.
     * The caller validated the byte length, minimum >= 6 and class count. */
    int64_t m = minimum;
    int64_t units = 4 * (int64_t)n + 4 * classes + 2 * distinct - 7 * m - 8;
    int64_t range = 6 * m + 16;
    return units <= 0 ? 0 : units >= range ? 100 : (int)(units * 100 / range);
}
