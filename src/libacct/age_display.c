#include "age_display.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { LAST, MINIMUM, MAXIMUM, WARNING, INACTIVE, EXPIRE, COLUMNS };
enum { NEVER = -1, FORCE = -2, DATE_CAP = 13, CHAGE_HIDE_MAX = 10000 };

static unsigned leap_count(unsigned through)
{
    return through / 4 - through / 100 + through / 400;
}

/* January 1st as a UTC day. The search only considers 1970 through 10000. */
static unsigned year_start(unsigned year)
{
    return (year - 1970u) * 365u + leap_count(year - 1) - leap_count(1969);
}

static void digits(char *dest, size_t count, unsigned n)
{
    while (count) {
        dest[--count] = (char)('0' + n % 10);
        n /= 10;
    }
}

/* A prevalidated calendar day has exactly one year in [1970,10000).
 * Resolve it directly in days, independent of time_t and process timezone. */
static const char *date(int64_t day, int iso, char text[DATE_CAP])
{
    static const unsigned first[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    static const char months[][4] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    if (day == NEVER)
        return "never";
    if (day == FORCE)
        return "password must be changed";
    unsigned year = 1970, hi = 10000;
    while (hi - year > 1) {
        unsigned mid = year + (hi - year) / 2;
        if (year_start(mid) <= (unsigned)day)
            year = mid;
        else
            hi = mid;
    }
    unsigned offset = (unsigned)day - year_start(year);
    unsigned leap = leap_count(year) - leap_count(year - 1);
    unsigned month = 11;
    while (offset < first[month] + (month >= 2 ? leap : 0u))
        --month;
    unsigned dom = offset - first[month] - (month >= 2 ? leap : 0u) + 1;
    if (iso) {
        digits(text, 4, year);
        text[4] = '-';
        digits(text + 5, 2, month + 1);
        text[7] = '-';
        digits(text + 8, 2, dom);
        text[10] = 0;
    } else {
        memcpy(text, months[month], 3);
        text[3] = ' ';
        digits(text + 4, 2, dom);
        text[6] = ',';
        text[7] = ' ';
        digits(text + 8, 4, year);
        text[12] = 0;
    }
    return text;
}

static acct_rc dates(const int64_t d[6], int64_t calendar[4])
{
    for (size_t i = 0; i < COLUMNS; ++i)
        if (d[i] < NEVER)
            return ACCT_FORMAT;
    if (d[MAXIMUM] >= 0 && d[MINIMUM] > d[MAXIMUM])
        return ACCT_FORMAT;
    const int64_t limit = (int64_t)year_start(10000) - 1;
    if (d[LAST] > limit || d[EXPIRE] > limit)
        return ACCT_LIMIT;
    calendar[3] = d[EXPIRE];
    if (d[LAST] <= 0) {
        calendar[0] = calendar[1] = calendar[2] = d[LAST] == 0 ? FORCE : NEVER;
        return ACCT_OK;
    }
    calendar[0] = d[LAST];
    calendar[1] = calendar[2] = NEVER;
    if (d[MINIMUM] > INT64_MAX - d[LAST])
        return ACCT_LIMIT;
    if (d[MAXIMUM] == NEVER)
        return ACCT_OK;
    if (d[MAXIMUM] > limit - d[LAST])
        return ACCT_LIMIT;
    calendar[1] = d[LAST] + d[MAXIMUM];
    if (d[INACTIVE] != NEVER) {
        if (d[INACTIVE] > limit - calendar[1])
            return ACCT_LIMIT;
        calendar[2] = calendar[1] + d[INACTIVE];
    }
    return ACCT_OK;
}

acct_rc ac_age_validate(const int64_t days[6])
{
    int64_t calendar[4];
    return days ? dates(days, calendar) : ACCT_INVALID;
}

acct_rc ac_age_display(const int64_t days[6], int iso8601, char *destination, size_t capacity,
                       size_t *length)
{
    if (!length)
        return ACCT_INVALID;
    *length = 0;
    if (!days || !destination || (iso8601 != 0 && iso8601 != 1))
        return ACCT_INVALID;
    int64_t calendar[4];
    acct_rc rc = dates(days, calendar);
    if (rc)
        return rc;
    /* shadow 4.14.3 chage -l suppresses the two derived dates at
     * 10000 days. Keep forced change, validation and the raw maximum. */
    if (days[LAST] > 0 && days[MAXIMUM] >= CHAGE_HIDE_MAX)
        calendar[1] = calendar[2] = NEVER;
    char dates_text[4][DATE_CAP], candidate[AC_AGE_TEXT_CAP];
    int n = snprintf(
        candidate, sizeof(candidate),
        "Last password change\t\t\t\t\t: %s\n"
        "Password expires\t\t\t\t\t: %s\n"
        "Password inactive\t\t\t\t\t: %s\n"
        "Account expires\t\t\t\t\t\t: %s\n"
        "Minimum number of days between password change\t\t: %" PRId64 "\n"
        "Maximum number of days between password change\t\t: %" PRId64 "\n"
        "Number of days of warning before password expires\t: %" PRId64 "\n",
        date(calendar[0], iso8601, dates_text[0]), date(calendar[1], iso8601, dates_text[1]),
        date(calendar[2], iso8601, dates_text[2]), date(calendar[3], iso8601, dates_text[3]),
        days[MINIMUM], days[MAXIMUM], days[WARNING]);
    if (n < 0 || (size_t)n >= sizeof(candidate) || (size_t)n > capacity)
        return ACCT_LIMIT;
    memcpy(destination, candidate, (size_t)n);
    *length = (size_t)n;
    return ACCT_OK;
}
