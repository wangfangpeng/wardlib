#include "pack.h"
#include <stdlib.h>
#include <string.h>

static int compare(const void *a, const void *b)
{
    const ward_text_t *x = a, *y = b;
    int k = ward_word_compare(*x, *y, 1);
    return k ? k : ward_word_compare(*x, *y, 0);
}

static unsigned bucket(ward_text_t w)
{
    return ward_fold((unsigned char)w.data[0]);
}

static ward_err_t collect(const ward_text_t *inputs, size_t count, size_t minimum,
                          ward_text_t **words, ward_pack_stats_t *stats)
{
    size_t remaining = PACK_INPUT_BYTES;
    for (size_t i = 0; i < count; i++) {
        ward_text_t in = inputs[i];
        if (!in.data)
            return WARD_INVALID;
        if (in.length > remaining)
            return WARD_RESOURCE_LIMIT;
        remaining -= in.length;
        for (size_t j = 0; j < in.length; j++)
            if (in.data[j] == '\n')
                stats->lines++;
        if (in.length && in.data[in.length - 1] != '\n')
            stats->lines++;
        if (stats->lines > PACK_LINES)
            return WARD_RESOURCE_LIMIT;
    }
    if (!stats->lines)
        return WARD_INVALID;
    ward_text_t *list = calloc(stats->lines, sizeof(*list));
    if (!list)
        return WARD_NOMEM;
    *words = list;
    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        ward_text_t in = inputs[i];
        while (in.length) {
            const char *lf = memchr(in.data, '\n', in.length);
            size_t n = lf ? (size_t)(lf - in.data) : in.length;
            ward_text_t word = {in.data, n};
            if (lf && n && word.data[n - 1] == '\r')
                word.length--;
            size_t consumed = n + (size_t)(lf != NULL);
            in.data += consumed;
            in.length -= consumed;
            size_t points;
            ward_err_t e = ward_text_validate(word, PACK_INPUT_BYTES, &points);
            if (e != WARD_OK)
                return e;
            if (word.length > WARD_WORD_BYTES)
                stats->long_words++;
            else if (points < minimum)
                stats->short_words++;
            else {
                if (used >= stats->lines)
                    return WARD_INTERNAL;
                list[used++] = word;
            }
        }
    }
    if (!used)
        return WARD_INVALID;
    qsort(list, used, sizeof(*list), compare);
    for (size_t i = 0; i < used; i++) {
        if (stats->words && !compare(&list[stats->words - 1], &list[i]))
            stats->duplicates++;
        else
            list[stats->words++] = list[i];
    }
    return WARD_OK;
}

static size_t shared(ward_text_t a, ward_text_t b)
{
    size_t n = 0;
    while (n < a.length && n < b.length && a.data[n] == b.data[n])
        n++;
    return n;
}

static size_t block_end(const ward_text_t *list, size_t n, size_t first)
{
    size_t end = first + 1;
    while (end < n && end - first < WARD_BLOCK_WORDS && bucket(list[first]) == bucket(list[end]))
        end++;
    return end;
}

static size_t aligned(size_t n)
{
    return (n + 7u) & ~(size_t)7u;
}

/* PACK_LINES and 128 bytes/word bound all intermediate offsets even at 32 bits.
 * Determine the exact layout before allocating the zero-filled output. */
static ward_err_t layout(const ward_text_t *list, ward_pack_stats_t *stats, size_t limit,
                         ward_block_t *out)
{
    size_t bytes = WARD_INDEX;
    for (size_t i = 0; i < stats->words;) {
        size_t stop = block_end(list, stats->words, i);
        stats->blocks++;
        bytes += WARD_STRIDE;
        for (size_t j = i; j < stop; j++)
            bytes += 2 + list[j].length - (j == i ? 0 : shared(list[j - 1], list[j]));
        bytes = aligned(bytes);
        if (bytes > limit)
            return WARD_RESOURCE_LIMIT;
        i = stop;
    }
    out->data = calloc(1, bytes);
    if (!out->data)
        return WARD_NOMEM;
    out->capacity = bytes;
    return WARD_OK;
}

static ward_err_t encode(const ward_text_t *list, size_t minimum, const ward_pack_stats_t *stats,
                         ward_block_t image)
{
    unsigned char *dst = image.data;
    size_t data = WARD_INDEX + WARD_STRIDE * stats->blocks;
#define PUT(at, w, v)                                                                              \
    do {                                                                                           \
        if (ward_store_le(dst, image.capacity, (at), (w), (v)))                                    \
            return WARD_INTERNAL;                                                                  \
    } while (0)
    memcpy(dst, "WDICT01", 8);
    PUT(8, 2, 1);
    PUT(10, 2, 1);
    PUT(12, 4, WARD_BLOCK_WORDS);
    PUT(16, 4, stats->words);
    PUT(20, 4, stats->blocks);
    PUT(24, 4, WARD_WORD_BYTES);
    PUT(28, 4, minimum);
    PUT(32, 8, WARD_HEADER);
    PUT(40, 8, WARD_INDEX);
    PUT(48, 8, data);
    size_t pos = data, block = 0, first = 0;
    for (size_t i = 0; i < stats->words;) {
        size_t stop = block_end(list, stats->words, i);
        size_t slot = WARD_HEADER + 8u * bucket(list[i]);
        if (!i || bucket(list[i]) != bucket(list[i - 1]))
            first = block;
        PUT(slot, 4, first);
        PUT(slot + 4, 4, block - first + 1);
        size_t at = WARD_INDEX + block * WARD_STRIDE, start = pos;
        PUT(at, 4, start - data);
        PUT(at + 8, 2, list[i].length);
        PUT(at + 10, 2, stop - i);
        for (size_t j = i; j < stop; j++) {
            size_t prefix = j == i ? 0 : shared(list[j - 1], list[j]);
            size_t suffix = list[j].length - prefix;
            if (!suffix || pos > image.capacity || 2 + suffix > image.capacity - pos)
                return WARD_INTERNAL;
            dst[pos++] = (unsigned char)prefix;
            dst[pos++] = (unsigned char)suffix;
            memcpy(dst + pos, list[j].data + prefix, suffix);
            pos += suffix;
        }
        PUT(at + 4, 4, pos - start);
        pos = aligned(pos);
        block++;
        i = stop;
    }
    if (pos != image.capacity)
        return WARD_INTERNAL;
    PUT(56, 4, ward_crc32(dst + WARD_HEADER, pos - WARD_HEADER));
    PUT(60, 4, ward_crc32(dst, 60));
#undef PUT
    ward_dictionary_t verified;
    return ward_dictionary_open(dst, pos, &verified);
}

ward_err_t ward_pack_build(const ward_text_t *sources, size_t count, size_t minimum, size_t limit,
                           ward_block_t *out, ward_pack_stats_t *stats)
{
    if (!out || !stats)
        return WARD_INVALID;
    *out = (ward_block_t){0};
    *stats = (ward_pack_stats_t){0};
    if (!sources || !count || !minimum || minimum > WARD_WORD_BYTES)
        return WARD_INVALID;
    if (count > PACK_SOURCES || limit > WARD_GROUP_BYTES)
        return WARD_RESOURCE_LIMIT;
    ward_text_t *list = NULL;
    ward_err_t e = collect(sources, count, minimum, &list, stats);
    ward_block_t image = {0};
    if (!e)
        e = layout(list, stats, limit, &image);
    if (!e)
        e = encode(list, minimum, stats, image);
    free(list);
    if (e)
        free(image.data);
    else
        *out = image;
    return e;
}
