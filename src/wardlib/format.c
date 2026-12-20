#include "dictionary.h"
#include <string.h>

uint32_t ward_crc32(const unsigned char *data, size_t length)
{
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for (unsigned b = 0; b < 8; b++)
            crc = (crc >> 1) ^ ((crc & 1u) ? UINT32_C(0xedb88320) : 0u);
    }
    return ~crc;
}

int ward_word_compare(ward_text_t a, ward_text_t b, int folded)
{
    size_t n = a.length < b.length ? a.length : b.length;
    for (size_t i = 0; i < n; i++) {
        uint32_t x = (unsigned char)a.data[i], y = (unsigned char)b.data[i];
        if (folded) {
            x = ward_fold(x);
            y = ward_fold(y);
        }
        if (x != y)
            return x < y ? -1 : 1;
    }
    return (a.length > b.length) - (a.length < b.length);
}

/* All directory/index reads follow validation of the containing region.
 * Offsets stay in 64 bits until bounded by the 32 MB cap. */
static uint64_t field(const ward_dictionary_t *d, size_t offset, size_t width)
{
    uint64_t result;
    if (ward_load_le(d->data, d->size, offset, width, &result) != WARD_OK)
        return UINT64_MAX;
    return result;
}

typedef struct {
    char data[WARD_WORD_BYTES];
    size_t length;
} word_t;
static ward_text_t view(const word_t *w)
{
    return (ward_text_t){w->data, w->length};
}

static int decode(const unsigned char *data, size_t *pos, size_t end, word_t *word)
{
    if (*pos > end || end - *pos < 2)
        return 0;
    size_t prefix = data[*pos], suffix = data[*pos + 1];
    *pos += 2;
    if (prefix > word->length || !suffix || suffix > WARD_WORD_BYTES - prefix ||
        suffix > end - *pos)
        return 0;
    memcpy(word->data + prefix, data + *pos, suffix);
    word->length = prefix + suffix;
    *pos += suffix;
    return 1;
}

typedef struct {
    size_t offset, words;
    word_t last;
} cursor_t;

static int check_block(const ward_dictionary_t *d, size_t index, unsigned bucket, cursor_t *cursor)
{
    size_t at = WARD_INDEX + WARD_STRIDE * index;
    uint64_t length = field(d, at + 4, 4), count = field(d, at + 10, 2);
    if (field(d, at, 4) != cursor->offset - d->data_offset || !count || count > WARD_BLOCK_WORDS ||
        field(d, at + 12, 4) != 0 || length > d->size - cursor->offset)
        return 0;
    size_t end = cursor->offset + (size_t)length;
    word_t word = {0};
    for (size_t i = 0; i < count; i++) {
        if (!decode(d->data, &cursor->offset, end, &word))
            return 0;
        if (!i && field(d, at + 8, 2) != word.length)
            return 0;
        size_t points;
        if (ward_fold((unsigned char)word.data[0]) != bucket ||
            ward_text_validate(view(&word), WARD_WORD_BYTES, &points) != WARD_OK ||
            points < d->minimum)
            return 0;
        int cmp = ward_word_compare(view(&cursor->last), view(&word), 1);
        if (cmp > 0 || (!cmp && ward_word_compare(view(&cursor->last), view(&word), 0) >= 0))
            return 0;
        cursor->last = word;
        cursor->words++;
    }
    if (cursor->offset != end)
        return 0;
    while (cursor->offset % 8) {
        if (cursor->offset >= d->size || d->data[cursor->offset++] != 0)
            return 0;
    }
    return 1;
}

ward_err_t ward_dictionary_open(const unsigned char *data, size_t length, ward_dictionary_t *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ward_dictionary_t){0};
    if (!data)
        return WARD_INVALID;
    if (length > WARD_GROUP_BYTES)
        return WARD_RESOURCE_LIMIT;
    if (length < WARD_INDEX || length % 8 || memcmp(data, "WDICT01", 8))
        return WARD_CORRUPT;
    ward_dictionary_t d = {.data = data, .size = length};
    uint64_t blocks = field(&d, 20, 4), minimum = field(&d, 28, 4);
    if (field(&d, 8, 2) != 1 || field(&d, 10, 2) != 1 || field(&d, 12, 4) != WARD_BLOCK_WORDS ||
        !blocks || blocks > (length - WARD_INDEX) / WARD_STRIDE ||
        field(&d, 24, 4) != WARD_WORD_BYTES || !minimum || minimum > WARD_WORD_BYTES ||
        field(&d, 32, 8) != WARD_HEADER || field(&d, 40, 8) != WARD_INDEX ||
        field(&d, 48, 8) != WARD_INDEX + blocks * WARD_STRIDE ||
        field(&d, 60, 4) != ward_crc32(data, 60) ||
        field(&d, 56, 4) != ward_crc32(data + WARD_HEADER, length - WARD_HEADER))
        return WARD_CORRUPT;
    d.minimum = (size_t)minimum;
    d.data_offset = WARD_INDEX + (size_t)blocks * WARD_STRIDE;
    cursor_t cursor = {.offset = d.data_offset};
    size_t next = 0;
    for (unsigned bucket = 0; bucket < 256; bucket++) {
        size_t at = WARD_HEADER + 8u * bucket;
        uint64_t first = field(&d, at, 4), span = field(&d, at + 4, 4);
        if (first != (span ? next : 0) || span > blocks - next)
            return WARD_CORRUPT;
        for (size_t i = 0; i < span; i++) {
            if (!check_block(&d, next++, bucket, &cursor))
                return WARD_CORRUPT;
        }
    }
    if (next != blocks || cursor.offset != length || field(&d, 16, 4) != cursor.words)
        return WARD_CORRUPT;
    *out = d;
    return WARD_OK;
}

static int compare_key(ward_text_t word, ward_text_t key, int folded, int prefix)
{
    if (prefix && word.length > key.length)
        word.length = key.length;
    return ward_word_compare(word, key, folded);
}

ward_err_t ward_dictionary_find(const ward_dictionary_t *d, ward_text_t key, int folded, int prefix,
                                int *found)
{
    if (!found)
        return WARD_INVALID;
    *found = 0;
    if (!d || !d->data || !key.length || (unsigned)folded > 1 || (unsigned)prefix > 1)
        return WARD_INVALID;
    size_t points;
    ward_err_t e = ward_text_validate(key, WARD_WORD_BYTES, &points);
    if (e != WARD_OK)
        return e;
    size_t bucket = WARD_HEADER + 8u * ward_fold((unsigned char)key.data[0]);
    size_t first = (size_t)field(d, bucket, 4), limit = first + (size_t)field(d, bucket + 4, 4);
    size_t low = first, high = limit;
    /* First block starting at or after the folded key. Its predecessor
     * may already contain the start of the equivalence class. */
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        size_t at = WARD_INDEX + mid * WARD_STRIDE;
        size_t pos = d->data_offset + (size_t)field(d, at, 4);
        word_t w = {0};
        if (!decode(d->data, &pos, d->size, &w))
            return WARD_CORRUPT;
        if (ward_word_compare(view(&w), key, 1) < 0)
            low = mid + 1;
        else
            high = mid;
    }
    if (low > first)
        low--;
    for (size_t i = low; i < limit; i++) {
        size_t at = WARD_INDEX + i * WARD_STRIDE;
        size_t pos = d->data_offset + (size_t)field(d, at, 4);
        size_t count = (size_t)field(d, at + 10, 2);
        word_t w = {0};
        for (size_t j = 0; j < count; j++) {
            if (!decode(d->data, &pos, d->size, &w))
                return WARD_CORRUPT;
            int cmp = compare_key(view(&w), key, 1, prefix);
            if (cmp > 0)
                return WARD_OK;
            if (!cmp && (folded || !compare_key(view(&w), key, 0, prefix))) {
                *found = 1;
                return WARD_OK;
            }
        }
    }
    return WARD_OK;
}
