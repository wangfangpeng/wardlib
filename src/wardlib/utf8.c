#include "text.h"
#include <string.h>

ward_err_t ward_utf8_next(ward_text_t *text, uint32_t *scalar)
{
    if (!scalar)
        return WARD_INVALID;
    *scalar = 0;
    if (!text || !text->data || !text->length)
        return WARD_INVALID;
    const unsigned char *s = (const unsigned char *)text->data;
    uint32_t cp = s[0];
    if (!cp)
        return WARD_EMBEDDED_NUL;
    size_t width = 1;
    if (cp >= 0x80) {
        if (cp < 0xc2 || cp > 0xf4)
            return WARD_INVALID_UTF8;
        width = cp < 0xe0 ? 2u : cp < 0xf0 ? 3u : 4u;
        if (width > text->length)
            return WARD_INVALID_UTF8;
        cp &= 0x7fu >> width;
        for (size_t i = 1; i < width; i++) {
            if ((s[i] & 0xc0u) != 0x80u)
                return WARD_INVALID_UTF8;
            cp = (cp << 6) | (s[i] & 0x3fu);
        }
        if ((width == 3 && cp < 0x800) || (width == 4 && cp < 0x10000) ||
            (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
            return WARD_INVALID_UTF8;
    }
    text->data += width;
    text->length -= width;
    *scalar = cp;
    return WARD_OK;
}

ward_err_t ward_text_validate(ward_text_t text, size_t limit, size_t *points)
{
    if (!points)
        return WARD_INVALID;
    *points = 0;
    if (!text.data)
        return WARD_INVALID;
    if (text.length > limit)
        return WARD_TOO_LARGE;
    if (memchr(text.data, 0, text.length))
        return WARD_EMBEDDED_NUL;
    size_t n = 0;
    while (text.length) {
        uint32_t cp;
        ward_err_t e = ward_utf8_next(&text, &cp);
        if (e != WARD_OK)
            return e;
        n++;
    }
    *points = n;
    return WARD_OK;
}

unsigned ward_class(uint32_t cp)
{
    if (cp >= '0' && cp <= '9')
        return WARD_DIGIT;
    if (cp >= 'A' && cp <= 'Z')
        return WARD_UPPER;
    if (cp >= 'a' && cp <= 'z')
        return WARD_LOWER;
    return WARD_OTHER;
}
uint32_t ward_fold(uint32_t cp)
{
    return ward_class(cp) == WARD_UPPER ? cp + ('a' - 'A') : cp;
}
