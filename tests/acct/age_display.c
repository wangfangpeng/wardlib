#include "age_display.h"
#include "ward_test.h"
#ifdef ACCT_EXHAUSTIVE_DATES
#include "command.h"
#endif

#include <string.h>

#define D(...) ((int64_t[6]){__VA_ARGS__})
#define LAST_ROW "Last password change\t\t\t\t\t: "
#define END_ROW "Password expires\t\t\t\t\t: "
#define GRACE_ROW "Password inactive\t\t\t\t\t: "
#define ACCOUNT_ROW "Account expires\t\t\t\t\t\t: "
#define MIN_ROW "Minimum number of days between password change\t\t: "
#define MAX_ROW "Maximum number of days between password change\t\t: "
#define WARN_ROW "Number of days of warning before password expires\t: "

static int exact(const int64_t days[6], int iso, const char *expected)
{
    char output[AC_AGE_TEXT_CAP];
    memset(output, '!', sizeof(output));
    size_t expected_size = strlen(expected);
    int64_t copy[6];
    memcpy(copy, days, sizeof(copy));
    WARD_CHECK(!ac_age_validate(days) && !memcmp(copy, days, sizeof(copy)));
    size_t n = 1;
    WARD_CHECK(ac_age_display(days, iso, output, expected_size - 1, &n) == ACCT_LIMIT && !n);
    for (size_t i = 0; i < sizeof(output); ++i)
        WARD_CHECK(output[i] == '!');
    WARD_CHECK(!ac_age_display(days, iso, output, expected_size, &n) && n == expected_size &&
               !memcmp(output, expected, n) && output[n] == '!' &&
               !memcmp(copy, days, sizeof(copy)));
    return 0;
}

static int samples(void)
{
    WARD_CHECK(!exact(D(-1, -1, -1, -1, -1, -1), 1,
                      LAST_ROW "never\n" END_ROW "never\n" GRACE_ROW "never\n" ACCOUNT_ROW
                               "never\n" MIN_ROW "-1\n" MAX_ROW "-1\n" WARN_ROW "-1\n"));
    WARD_CHECK(!exact(D(0, 0, 90, 7, 10, 0), 1,
                      LAST_ROW
                      "password must be changed\n" END_ROW "password must be changed\n" GRACE_ROW
                      "password must be changed\n" ACCOUNT_ROW "1970-01-01\n" MIN_ROW "0\n" MAX_ROW
                      "90\n" WARN_ROW "7\n"));
    WARD_CHECK(!exact(D(11015, 1, 1, 0, 1, 11017), 1,
                      LAST_ROW "2000-02-28\n" END_ROW "2000-02-29\n" GRACE_ROW
                               "2000-03-01\n" ACCOUNT_ROW "2000-03-01\n" MIN_ROW "1\n" MAX_ROW
                               "1\n" WARN_ROW "0\n"));
    WARD_CHECK(!exact(D(11015, 1, 1, 0, 1, 11017), 0,
                      LAST_ROW "Feb 28, 2000\n" END_ROW "Feb 29, 2000\n" GRACE_ROW
                               "Mar 01, 2000\n" ACCOUNT_ROW "Mar 01, 2000\n" MIN_ROW "1\n" MAX_ROW
                               "1\n" WARN_ROW "0\n"));
    WARD_CHECK(!exact(D(1, 0, -1, 0, 7, -1), 0,
                      LAST_ROW "Jan 02, 1970\n" END_ROW "never\n" GRACE_ROW "never\n" ACCOUNT_ROW
                               "never\n" MIN_ROW "0\n" MAX_ROW "-1\n" WARN_ROW "0\n"));
    WARD_CHECK(!exact(D(19782, -1, 0, INT64_MAX, -1, 2932896), 1,
                      LAST_ROW "2024-02-29\n" END_ROW "2024-02-29\n" GRACE_ROW "never\n" ACCOUNT_ROW
                               "9999-12-31\n" MIN_ROW "-1\n" MAX_ROW "0\n" WARN_ROW
                               "9223372036854775807\n"));
    WARD_CHECK(!exact(D(2932895, 0, 1, 7, 0, 2932896), 1,
                      LAST_ROW "9999-12-30\n" END_ROW "9999-12-31\n" GRACE_ROW
                               "9999-12-31\n" ACCOUNT_ROW "9999-12-31\n" MIN_ROW "0\n" MAX_ROW
                               "1\n" WARN_ROW "7\n"));
    WARD_CHECK(!exact(D(19782, 0, 9999, 7, 3, -1), 0,
                      LAST_ROW "Feb 29, 2024\n" END_ROW "Jul 16, 2051\n" GRACE_ROW
                               "Jul 19, 2051\n" ACCOUNT_ROW "never\n" MIN_ROW "0\n" MAX_ROW
                               "9999\n" WARN_ROW "7\n"));
    WARD_CHECK(!exact(D(19782, 0, 10000, 7, 3, 1), 1,
                      LAST_ROW "2024-02-29\n" END_ROW "never\n" GRACE_ROW "never\n" ACCOUNT_ROW
                               "1970-01-02\n" MIN_ROW "0\n" MAX_ROW "10000\n" WARN_ROW "7\n"));
    WARD_CHECK(!exact(D(0, 0, 99999, 7, 3, 1), 1,
                      LAST_ROW
                      "password must be changed\n" END_ROW "password must be changed\n" GRACE_ROW
                      "password must be changed\n" ACCOUNT_ROW "1970-01-02\n" MIN_ROW "0\n" MAX_ROW
                      "99999\n" WARN_ROW "7\n"));
    WARD_CHECK(!exact(D(-1, INT64_MAX, INT64_MAX, INT64_MAX, INT64_MAX, 1), 1,
                      LAST_ROW "never\n" END_ROW "never\n" GRACE_ROW "never\n" ACCOUNT_ROW
                               "1970-01-02\n" MIN_ROW "9223372036854775807\n" MAX_ROW
                               "9223372036854775807\n" WARN_ROW "9223372036854775807\n"));
    return 0;
}

static int failures(void)
{
    int64_t days[] = {1, 0, 1, 7, 0, 1};
    const char before[AC_AGE_TEXT_CAP] = "unchanged";
    char out[AC_AGE_TEXT_CAP];
    memcpy(out, before, sizeof(out));
    size_t n;
#define REJECT(input, iso, expected)                                                               \
    do {                                                                                           \
        n = 1;                                                                                     \
        if ((iso) == 0 || (iso) == 1)                                                              \
            WARD_CHECK(ac_age_validate(input) == (expected));                                      \
        WARD_CHECK(ac_age_display((input), (iso), out, sizeof(out), &n) == (expected));            \
        WARD_CHECK(!n && !memcmp(out, before, sizeof(out)));                                       \
    } while (0)
    WARD_CHECK(ac_age_display(days, 1, out, sizeof(out), NULL) == ACCT_INVALID);
    WARD_CHECK(ac_age_display(days, 1, NULL, sizeof(out), &n) == ACCT_INVALID && !n);
    REJECT(NULL, 1, ACCT_INVALID);
    REJECT(days, -1, ACCT_INVALID);
    REJECT(days, 2, ACCT_INVALID);
    for (size_t i = 0; i < 6; ++i) {
        int64_t saved = days[i];
        days[i] = -2;
        REJECT(days, 1, ACCT_FORMAT);
        days[i] = INT64_MIN;
        REJECT(days, 0, ACCT_FORMAT);
        days[i] = saved;
    }
    REJECT(D(1, 2, 1, 0, 0, 0), 1, ACCT_FORMAT);
    REJECT(D(2932897, 0, 0, 0, 0, 1), 1, ACCT_LIMIT);
    REJECT(D(1, 0, 0, 0, 0, 2932897), 1, ACCT_LIMIT);
    REJECT(D(2932896, 0, 1, 0, 0, 0), 0, ACCT_LIMIT);
    REJECT(D(2932895, 0, 1, 0, 1, 0), 0, ACCT_LIMIT);
    REJECT(D(INT64_MAX, -1, -1, -1, -1, -1), 0, ACCT_LIMIT);
    REJECT(D(-1, -1, -1, -1, -1, INT64_MAX), 1, ACCT_LIMIT);
    REJECT(D(1, INT64_MAX, -1, 7, -1, -1), 1, ACCT_LIMIT);
    REJECT(D(1, 0, INT64_MAX, 7, -1, -1), 1, ACCT_LIMIT);
    REJECT(D(1, 0, 365, 7, INT64_MAX, -1), 1, ACCT_LIMIT);
    REJECT(D(1, 0, 10000, 7, INT64_MAX, -1), 1, ACCT_LIMIT);
    return 0;
}

/* Compute boundary dates by advancing month lengths, independently of the
 * formatter's year search. Account expiration includes UTC day zero. */
static int all_months(void)
{
    static const unsigned lengths[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int64_t days[] = {-1, -1, -1, -1, -1, 0};
    static const char prefix[] =
        LAST_ROW "never\n" END_ROW "never\n" GRACE_ROW "never\n" ACCOUNT_ROW;
    char output[AC_AGE_TEXT_CAP], expected[12];
    for (unsigned y = 1970; y <= 9999; ++y) {
        int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        for (unsigned m = 1; m <= 12; ++m) {
            unsigned count = lengths[m - 1] + (m == 2 && leap ? 1u : 0u);
            for (unsigned d = 1; d <= count; d += count - 1) {
                size_t n;
                WARD_CHECK(snprintf(expected, sizeof(expected), "%04u-%02u-%02u\n", y, m, d) == 11);
                WARD_CHECK(!ac_age_display(days, 1, output, sizeof(output), &n) &&
                           n >= sizeof(prefix) - 1 + 11 &&
                           !memcmp(output, prefix, sizeof(prefix) - 1) &&
                           !memcmp(output + sizeof(prefix) - 1, expected, 11));
                days[5] += d == 1 ? count - 1 : 1;
            }
        }
    }
    WARD_CHECK(days[5] == 2932897);
    return 0;
}

#ifdef ACCT_EXHAUSTIVE_DATES
/* Optional standalone cross-check against the separate chage -E parser.
 * Use account expiry because LAST treats the epoch itself as a sentinel. */
static int roundtrip(void)
{
    char output[AC_AGE_TEXT_CAP];
    int64_t days[6] = {-1, -1, -1, -1, -1, 0};
    for (; days[5] < 2932897; ++days[5]) {
        size_t n;
        WARD_CHECK(!ac_age_display(days, 1, output, sizeof(output), &n) && n < sizeof(output));
        output[n] = 0;
        const char *p = strstr(output, ACCOUNT_ROW);
        WARD_CHECK(p && strlen(p) >= sizeof(ACCOUNT_ROW) - 1 + 10);
        const ac_span argv[] = {
            {"chage", 5}, {"-E", 2}, {p + sizeof(ACCOUNT_ROW) - 1, 10}, {"example", 7}};
        ac_cmd_request result;
        WARD_CHECK(!ac_cmd_parse(argv, 4, &result));
        WARD_CHECK(result.count == 1 && result.changes[0].kind == AC_USER_AGE &&
                   result.changes[0].field == 8);
        ac_span s = result.changes[0].value;
        WARD_CHECK(s.size && s.size <= 7);
        int64_t recovered = 0;
        for (size_t i = 0; i < s.size; ++i) {
            WARD_CHECK(s.data[i] >= '0' && s.data[i] <= '9');
            recovered = recovered * 10 + s.data[i] - '0';
        }
        WARD_CHECK(days[5] == recovered);
    }
    return 0;
}
#endif

int main(void)
{
    WARD_CHECK(!samples() && !failures() && !all_months());
#ifdef ACCT_EXHAUSTIVE_DATES
    WARD_CHECK(!roundtrip());
#endif
    return 0;
}
