#ifndef WARD_CLI_AGE_ADAPTER_H
#define WARD_CLI_AGE_ADAPTER_H
#include <stddef.h>
#include <stdint.h>

enum { CLI_AGE_TEXT_CAP = 512 };
int cli_age_display(const int64_t days[6], int iso8601, char *destination, size_t capacity,
                    size_t *length);
int cli_age_validate(const int64_t days[6]);
#endif
