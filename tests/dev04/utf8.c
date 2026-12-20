#include "text.h"
#include "ward_test.h"
#include <string.h>

static size_t encode(uint32_t cp, unsigned char *s)
{
    size_t n = cp < 128 ? 1u : cp < 2048 ? 2u : cp < 65536 ? 3u : 4u;
    const unsigned char tag[] = {0, 0, 0xc0, 0xe0, 0xf0};
    for (size_t i = n - 1; i > 0; i--) {
        s[i] = (unsigned char)(0x80u | (cp % 64u));
        cp /= 64;
    }
    *s = (unsigned char)(tag[n] | cp);
    return n;
}

int main(void)
{
    uint32_t value;
    size_t n = 5;
    ward_text_t empty = {"", 0};
    WARD_CHECK(ward_utf8_next(NULL, &value) == WARD_INVALID && !value);
    WARD_CHECK(ward_utf8_next(&empty, NULL) == WARD_INVALID);
    WARD_CHECK(ward_text_validate(empty, 0, &n) == WARD_OK && !n);
    WARD_CHECK(ward_text_validate((ward_text_t){0}, 1, &n) == WARD_INVALID);
    WARD_CHECK(ward_text_validate((ward_text_t){"\xff\0", 2}, 2, &n) == WARD_EMBEDDED_NUL);
    WARD_CHECK(ward_text_validate((ward_text_t){"A", SIZE_MAX}, 4096, &n) == WARD_TOO_LARGE);
    for (uint32_t i = 0; i <= 0x110000; i++) {
        unsigned char bytes[4];
        size_t len = encode(i, bytes);
        ward_text_t text = {(const char *)bytes, len};
        ward_err_t e = ward_utf8_next(&text, &value);
        if (i == 0 || (i >= 0xd800 && i <= 0xdfff) || i > 0x10ffff) {
            WARD_CHECK(e == (i ? WARD_INVALID_UTF8 : WARD_EMBEDDED_NUL) && !value &&
                       text.length == len);
        } else {
            WARD_CHECK(!e && value == i && !text.length && text.data == (const char *)bytes + len);
            if (i >= 128)
                WARD_CHECK(ward_class(i) == WARD_OTHER && ward_fold(i) == i);
        }
    }
    const char *bad[] = {"\x80",         "\xc0\x80",         "\xc1\xbf",
                         "\xc2",         "\xdf\x7f",         "\xe0\x9f\xbf",
                         "\xe1\x80",     "\xe2\x80\xff",     "\xf0\x8f\xbf\xbf",
                         "\xf1\x80\x80", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80",
                         "\xff"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ward_text_t t = {bad[i], strlen(bad[i])};
        WARD_CHECK(ward_text_validate(t, 4096, &n) == WARD_INVALID_UTF8 && n == 0);
        WARD_CHECK(ward_utf8_next(&t, &value) == WARD_INVALID_UTF8 && t.data == bad[i] && !value);
    }
    const char multi[] = "e\xcc\x81中\xf0\x90\x80\x80";
    WARD_CHECK(ward_text_validate((ward_text_t){multi, sizeof(multi) - 1}, 4096, &n) == WARD_OK &&
               n == 4);
    return 0;
}
