#include "quality.h"
#include <stdlib.h>
#include <string.h>

static void erase(void *buf, size_t size)
{
    if (ward_memzero(buf, size)) {
        volatile unsigned char *p = buf;
        for (size_t i = 0; i < size; i++)
            p[i] = 0;
    }
}

int pwquality_generate(pwquality_settings_t *s, int bits, char **result)
{
    if (!result)
        return PWQ_ERROR_FATAL_FAILURE;
    *result = NULL;
    if (!s)
        return PWQ_ERROR_FATAL_FAILURE;
    if (bits < PWQ_MIN_ENTROPY_BITS)
        bits = PWQ_MIN_ENTROPY_BITS;
    if (bits > PWQ_MAX_ENTROPY_BITS)
        bits = PWQ_MAX_ENTROPY_BITS;
    /* A power-of-two alphabet avoids reduction bias. Provision headroom
     * over the requested size. The policy also conditions accepted values. */
    static const char alphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!%";
    size_t n = ((size_t)bits + 4) / 5;
    unsigned char random[(PWQ_MAX_ENTROPY_BITS + 4) / 5];
    char *out = malloc(n + 1);
    if (!out)
        return PWQ_ERROR_MEM_ALLOC;
    int error = PWQ_ERROR_GENERATION_FAILED;
    unsigned dictionary_rejections = 0;
    for (unsigned tries = 0; tries < 64; tries++) {
        if (ward_rand_bytes(random, n)) {
            error = PWQ_ERROR_RNG;
            break;
        }
        for (size_t i = 0; i < n; i++)
            out[i] = alphabet[random[i] & 63u];
        out[n] = 0;
        int score = pwquality_check(s, out, NULL, NULL, NULL);
        if (score >= 0) {
            erase(random, sizeof(random));
            *result = out;
            return 0;
        }
        /* Do not expose a dictionary rejection as a check() result.
         * Bound repeated lookups, including an unavailable dictionary. */
        if (score == PWQ_ERROR_CRACKLIB_CHECK && ++dictionary_rejections == 3)
            break;
        if (score == PWQ_ERROR_FATAL_FAILURE || score == PWQ_ERROR_MEM_ALLOC) {
            error = score;
            break;
        }
    }
    erase(random, sizeof(random));
    erase(out, n + 1);
    free(out);
    return error;
}
