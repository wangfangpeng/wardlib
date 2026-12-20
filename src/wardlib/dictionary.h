#ifndef WARD_DICTIONARY_H
#define WARD_DICTIONARY_H
#include "text.h"

enum {
    WARD_WORD_BYTES = 128,
    WARD_BLOCK_WORDS = 64,
    WARD_HEADER = 64,
    WARD_INDEX = 2112,
    WARD_STRIDE = 16,
    WARD_DEFAULT_FILE = 4000000
};
typedef struct {
    const unsigned char *data;
    size_t size, minimum, data_offset;
} ward_dictionary_t;

uint32_t ward_crc32(const unsigned char *data, size_t length);
int ward_word_compare(ward_text_t a, ward_text_t b, int folded);
/* Validate the whole immutable buffer before exposing a borrowed view.
 * Caller keeps all bytes unchanged for the lifetime of that view. */
ward_err_t ward_dictionary_open(const unsigned char *data, size_t length, ward_dictionary_t *out);
/* Return a boolean existence result. Prefix means a word starts with the
 * supplied text. Query bytes are borrowed, nonempty UTF-8. */
ward_err_t ward_dictionary_find(const ward_dictionary_t *dict, ward_text_t key, int folded,
                                int prefix, int *found);
/* Internal loader for an immutable group, or under external publication
 * exclusion. The directory is borrowed for the whole finalize/reload call.
 * Never truncate or edit a published inode while mapped. */
ward_err_t ward_dictionary_load(void *dir, ward_leaf_t leaf, size_t available, size_t payload_limit,
                                ward_resource_t *out);
#endif
