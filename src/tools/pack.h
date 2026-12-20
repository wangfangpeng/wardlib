#ifndef WARD_PACK_H
#define WARD_PACK_H
#include "dictionary.h"

enum { PACK_SOURCES = 128, PACK_INPUT_BYTES = 64000000, PACK_LINES = 1000000 };
typedef struct {
    size_t lines, short_words, long_words, duplicates, words, blocks;
} ward_pack_stats_t;
/* Borrow UTF-8 source buffers. On success caller frees the exact-size image.
 * Invalid or oversized input never returns a partial image. */
ward_err_t ward_pack_build(const ward_text_t *sources, size_t count, size_t minimum, size_t limit,
                           ward_block_t *out, ward_pack_stats_t *stats);
#endif
