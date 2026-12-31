#ifndef WARD_ACCT_CLI_OUTPUT_H
#define WARD_ACCT_CLI_OUTPUT_H

#include <ward/acct.h>
#include <stdarg.h>
#include <stdio.h>

/* Only fixed format diagnostics and inventory lines. Do not emit a
 * truncated diagnostic if a future message exceeds the line bound. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 2, 3)))
#endif
static inline int cli_message(FILE *stream, const char *format, ...)
{
    char message[256];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= sizeof(message))
        return -1;
    return fwrite(message, 1, (size_t)n, stream) == (size_t)n ? n : -1;
}

static inline int cli_print_id(FILE *stream, const acct_id *id)
{
    static const char hex[] = "0123456789abcdef";
    char encoded[2 * sizeof(id->bytes)];
    for (size_t i = 0; i < sizeof(id->bytes); ++i) {
        encoded[2 * i] = hex[id->bytes[i] >> 4];
        encoded[2 * i + 1] = hex[id->bytes[i] & 15u];
    }
    return fwrite(encoded, 1, sizeof(encoded), stream) != sizeof(encoded);
}
#endif
