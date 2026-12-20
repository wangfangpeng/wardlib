#include "pack.h"
#include "ward_test.h"
#include <stdlib.h>
#include <string.h>

static void seal(unsigned char *data, size_t n)
{
    ward_store_le(data, n, 56, 4, ward_crc32(data + 64, n - 64));
    ward_store_le(data, n, 60, 4, ward_crc32(data, 60));
}

static int invalid(void)
{
    ward_text_t a = {"abc", 3};
    ward_block_t block;
    ward_pack_stats_t stats;
    ward_dictionary_t d;
    WARD_CHECK(ward_crc32((const unsigned char *)"123456789", 9) == UINT32_C(0xcbf43926));
    WARD_CHECK(ward_pack_build(&a, 1, 3, 2135, &block, &stats) == WARD_RESOURCE_LIMIT &&
               !block.data);
    WARD_CHECK(!ward_pack_build(&a, 1, 3, 2136, &block, &stats) && block.capacity == 2136);
    unsigned char bytes[2144] = {0};
    WARD_CHECK(ward_dictionary_open(block.data, 2136, NULL) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_open(NULL, 0, &d) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_open(block.data, SIZE_MAX, &d) == WARD_RESOURCE_LIMIT);
    int found;
    WARD_CHECK(ward_dictionary_find(NULL, a, 0, 0, &found) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_find(&d, a, 0, 0, &found) == WARD_INVALID);
    WARD_CHECK(!ward_dictionary_open(block.data, 2136, &d));
    WARD_CHECK(ward_dictionary_find(&d, a, 0, 0, NULL) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_find(&d, a, 0, 2, &found) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_find(&d, a, 2, 0, &found) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_find(&d, (ward_text_t){"", 0}, 0, 0, &found) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_find(&d, (ward_text_t){"\xff", 1}, 0, 0, &found) ==
               WARD_INVALID_UTF8);
    const size_t bad[][2] = {{20, 0},   {28, 0},   {28, 4},   {2116, 1}, {2116, 4},
                             {2116, 6}, {2122, 0}, {2129, 0}, {2129, 4}, {2131, 0}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        memcpy(bytes, block.data, 2136);
        bytes[bad[i][0]] = (unsigned char)bad[i][1];
        seal(bytes, 2136);
        WARD_CHECK(ward_dictionary_open(bytes, 2136, &d) == WARD_CORRUPT);
    }
    memcpy(bytes, block.data, 2136);
    bytes[68 + 97 * 8] = 0;
    seal(bytes, 2136);
    WARD_CHECK(ward_dictionary_open(bytes, 2136, &d) == WARD_CORRUPT);
    for (size_t n = 0; n < 2136; n++)
        WARD_CHECK(ward_dictionary_open(block.data, n, &d) == WARD_CORRUPT && !d.data);
    memcpy(bytes, block.data, 2136);
    for (size_t i = 0; i < 2136; i++) {
        bytes[i] ^= 0x80;
        WARD_CHECK(ward_dictionary_open(bytes, 2136, &d) == WARD_CORRUPT && !d.data);
        bytes[i] ^= 0x80;
    }
    size_t offsets[] = {0,    8,    10,   12,   16,          20,          24,   28,   32,
                        40,   48,   55,   64,   64 + 97 * 8, 68 + 97 * 8, 2112, 2116, 2120,
                        2122, 2124, 2128, 2129, 2130,        2131,        2135};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        memcpy(bytes, block.data, 2136);
        bytes[offsets[i]] = 0xff;
        seal(bytes, 2136);
        WARD_CHECK(ward_dictionary_open(bytes, 2136, &d) == WARD_CORRUPT);
    }
    memcpy(bytes, block.data, 2136);
    seal(bytes, 2144);
    WARD_CHECK(ward_dictionary_open(bytes, 2144, &d) == WARD_CORRUPT);
    free(block.data);
    a = (ward_text_t){"abc\nabd", 7};
    WARD_CHECK(!ward_pack_build(&a, 1, 3, 3000, &block, &stats));
    unsigned char *p = block.data;
    p[2135] = 'b'; /* second record with two-byte prefix, now out of order */
    seal(p, block.capacity);
    WARD_CHECK(ward_dictionary_open(p, block.capacity, &d) == WARD_CORRUPT);
    p[2135] = 'c';
    seal(p, block.capacity);
    WARD_CHECK(ward_dictionary_open(p, block.capacity, &d) == WARD_CORRUPT);
    free(block.data);
    a = (ward_text_t){"\0", 1};
    WARD_CHECK(ward_pack_build(&a, 1, 3, 3000, &block, &stats) == WARD_EMBEDDED_NUL && !block.data);
    a = (ward_text_t){"\xff", 1};
    WARD_CHECK(ward_pack_build(&a, 1, 3, 3000, &block, &stats) == WARD_INVALID_UTF8);
    WARD_CHECK(ward_pack_build(&a, 1, 3, 3000, NULL, &stats) == WARD_INVALID);
    WARD_CHECK(ward_pack_build(&a, 1, 3, 3000, &block, NULL) == WARD_INVALID);
    WARD_CHECK(ward_pack_build(NULL, 1, 3, 3000, &block, &stats) == WARD_INVALID);
    WARD_CHECK(ward_pack_build(&a, 0, 3, 3000, &block, &stats) == WARD_INVALID);
    WARD_CHECK(ward_pack_build(&a, 1, 0, 3000, &block, &stats) == WARD_INVALID);
    WARD_CHECK(ward_pack_build(&a, 1, 129, 3000, &block, &stats) == WARD_INVALID);
    WARD_CHECK(ward_pack_build(&a, PACK_SOURCES + 1, 3, 3000, &block, &stats) ==
               WARD_RESOURCE_LIMIT);
    WARD_CHECK(ward_pack_build(&a, 1, 3, WARD_GROUP_BYTES + 1, &block, &stats) ==
               WARD_RESOURCE_LIMIT);
    a = (ward_text_t){0};
    WARD_CHECK(ward_pack_build(&a, 1, 3, 3000, &block, &stats) == WARD_INVALID);
    a = (ward_text_t){"", 0};
    WARD_CHECK(ward_pack_build(&a, 1, 3, 3000, &block, &stats) == WARD_INVALID);
    char *lines = malloc(PACK_LINES + 1);
    WARD_CHECK(lines);
    memset(lines, '\n', PACK_LINES + 1);
    a = (ward_text_t){lines, PACK_LINES + 1};
    WARD_CHECK(ward_pack_build(&a, 1, 3, 3000, &block, &stats) == WARD_RESOURCE_LIMIT);
    free(lines);
    a = (ward_text_t){"only", SIZE_MAX};
    WARD_CHECK(ward_pack_build(&a, 1, 3, 3000, &block, &stats) == WARD_RESOURCE_LIMIT);
    return 0;
}

static int match(const ward_dictionary_t *d, const char *s, int folded, int prefix, int expected)
{
    int found = -1;
    WARD_CHECK(!ward_dictionary_find(d, (ward_text_t){s, strlen(s)}, folded, prefix, &found));
    WARD_CHECK(found == expected);
    return 0;
}

int main(void)
{
    WARD_CHECK(!invalid());
    char variants[128][8];
    for (unsigned i = 0; i < 128; i++) {
        for (unsigned j = 0; j < 7; j++)
            variants[i][j] = (i & (1u << j)) ? 'A' : 'a';
        variants[i][7] = '\n';
    }
    char raw[260];
    memset(raw, 'z', sizeof(raw));
    raw[128] = '\n';
    const char more[] = "Abc\r\nAbc\nx\n  z\n中甲乙\n中甲丙\n";
    ward_text_t source[] = {
        {(const char *)variants, sizeof(variants)}, {more, sizeof(more) - 1}, {raw, sizeof(raw)}};
    ward_text_t reverse[] = {source[2], source[1], source[0]};
    ward_pack_stats_t stats;
    ward_block_t image, other;
    WARD_CHECK(!ward_pack_build(source, 3, 3, WARD_DEFAULT_FILE, &image, &stats));
    WARD_CHECK(stats.words == 133 && stats.short_words == 1 && stats.long_words == 1 &&
               stats.duplicates == 1);
    WARD_CHECK(!ward_pack_build(reverse, 3, 3, WARD_DEFAULT_FILE, &other, &stats));
    WARD_CHECK(image.capacity == other.capacity && !memcmp(image.data, other.data, image.capacity));
    ward_dictionary_t d;
    WARD_CHECK(!ward_dictionary_open(image.data, image.capacity, &d));
    for (unsigned i = 0; i < 128; i++) {
        variants[i][7] = 0;
        WARD_CHECK(!match(&d, variants[i], 0, 0, 1));
    }
    WARD_CHECK(!match(&d, "abc", 0, 0, 0) && !match(&d, "abc", 1, 0, 1));
    WARD_CHECK(!match(&d, "Ab", 0, 1, 1) && !match(&d, "ab", 0, 1, 0) && !match(&d, "ab", 1, 1, 1));
    WARD_CHECK(!match(&d, "中甲", 0, 1, 1) && !match(&d, "中甲乙", 0, 0, 1));
    WARD_CHECK(!match(&d, "  z", 0, 0, 1) && !match(&d, "z", 1, 0, 0));
    WARD_CHECK(!match(&d, "aaaaaaaZ", 1, 0, 0) && !match(&d, "X", 1, 1, 0));
    free(image.data);
    free(other.data);
    return 0;
}
