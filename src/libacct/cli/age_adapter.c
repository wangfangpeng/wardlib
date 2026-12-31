#include "age_adapter.h"
#include "age_display.h"

_Static_assert((int)CLI_AGE_TEXT_CAP == (int)AC_AGE_TEXT_CAP, "age output capacity");

int cli_age_display(const int64_t days[6], int iso8601, char *destination, size_t capacity,
                    size_t *length)
{
    return ac_age_display(days, iso8601, destination, capacity, length) != ACCT_OK;
}

int cli_age_validate(const int64_t days[6])
{
    return ac_age_validate(days) != ACCT_OK;
}
