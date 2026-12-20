#include "text.h"
#include "ward_test.h"
#include <string.h>
#define CHECK(s, reason) WARD_CHECK(expect(&p, s, reason) == 0)
static int expect(const ward_policy_t *p, const char *s, ward_reason_t expected)
{
    ward_finding_t f;
    WARD_CHECK(!ward_basic(p, (ward_text_t){s, strlen(s)}, (ward_channel_t){0}, &f));
    WARD_CHECK(f.reason == expected);
    return 0;
}
int main(void)
{
    ward_policy_t p;
    ward_finding_t f = {WARD_REPEAT, 1};
    WARD_CHECK(!ward_policy_init_default(&p, 1, sizeof(p)));
    WARD_CHECK(ward_basic(&p, (ward_text_t){"\xed\xa0\x80", 3}, (ward_channel_t){0}, &f) ==
                   WARD_INVALID_UTF8 &&
               !f.reason && !f.parameter);
    WARD_CHECK(ward_basic(&p, (ward_text_t){"\0", 1}, (ward_channel_t){0}, &f) ==
               WARD_EMBEDDED_NUL);
    WARD_CHECK(ward_basic(&p, (ward_text_t){"", 0}, (ward_channel_t){0}, NULL) == WARD_INVALID);
    WARD_CHECK(ward_basic(&p, (ward_text_t){"", 0}, (ward_channel_t){1, 2}, &f) == WARD_INVALID);
    WARD_CHECK(ward_basic(NULL, (ward_text_t){"", 0}, (ward_channel_t){0}, &f) == WARD_INVALID);
    WARD_CHECK(!ward_basic(&p, (ward_text_t){"a", 1}, (ward_channel_t){0}, &f) &&
               f.reason == WARD_TOO_SHORT && f.parameter == 8);
    /* Deliberately exercise the unknown-reason fallback. */
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    WARD_CHECK(!strcmp(ward_reason_message((ward_reason_t)-1, 1), "原因未知"));
    CHECK("", WARD_TOO_SHORT);
    CHECK("aB!x4Z.", WARD_TOO_SHORT);
    p.dcredit = 1;
    CHECK("aB!x4Z.", WARD_NONE);
    p.maxlen = 8;
    CHECK("aB!x4Z.?", WARD_NONE);
    p.maxlen = 128;
    p.dcredit = 20;
    CHECK("aB!x4Z", WARD_TOO_SHORT);
    p.dcredit = -2;
    p.ucredit = -1;
    p.lcredit = -1;
    p.ocredit = -1;
    CHECK("aB!x4Z..", WARD_NEED_DIGIT);
    CHECK("ab!x42..", WARD_NEED_UPPER);
    CHECK("AB!X42..", WARD_NEED_LOWER);
    CHECK("ABzX42CC", WARD_NEED_OTHER);
    CHECK("aB!x42..", WARD_NONE);
    WARD_CHECK(!ward_policy_init_default(&p, 1, sizeof(p)));
    CHECK("aaaaaaaa", WARD_MIN_CLASS);
    p.minlen = 1;
    p.minclass = 0;
    p.difok = 0;
    p.maxlen = 3;
    CHECK("中a☀", WARD_NONE);
    p.byte_length = 1;
    CHECK("中a☀", WARD_TOO_LONG);
    p.byte_length = 0;
    WARD_CHECK(!ward_basic(&p, (ward_text_t){"中a", 4}, (ward_channel_t){3, 0}, &f) &&
               f.reason == WARD_CHANNEL_LIMIT && f.parameter == 3);
    WARD_CHECK(!ward_basic(&p, (ward_text_t){"中a", 4}, (ward_channel_t){20, 1}, &f) &&
               f.reason == WARD_CHANNEL_LIMIT);
    WARD_CHECK(!ward_basic(&p, (ward_text_t){" !~", 3}, (ward_channel_t){3, 1}, &f) && !f.reason);
    WARD_CHECK(!ward_basic(&p, (ward_text_t){"abcd", 4}, (ward_channel_t){3, 1}, &f) &&
               f.reason == WARD_TOO_LONG);
    WARD_CHECK(!ward_basic(&p, (ward_text_t){"\x1f", 1}, (ward_channel_t){0, 1}, &f) &&
               f.reason == WARD_CHANNEL_LIMIT);
    WARD_CHECK(!ward_basic(&p, (ward_text_t){"\x7f", 1}, (ward_channel_t){0, 1}, &f) &&
               f.reason == WARD_CHANNEL_LIMIT);
    p.maxlen = 4096;
    CHECK("AbA", WARD_PALINDROME);
    CHECK("中Aa中", WARD_PALINDROME);
    CHECK("Aa", WARD_NONE);
    p.palindrome = 0;
    p.maxclassrepeat = 3;
    p.maxsequence = 3;
    CHECK("中中中", WARD_NONE);
    CHECK("中中中中", WARD_REPEAT);
    CHECK("abcd", WARD_CLASS_REPEAT);
    CHECK("qWe", WARD_NONE);
    p.maxclassrepeat = 0;
    const char *runs[] = {"qWer", "DSaQ", "aSdF", "!@#$", "4321", "7890", "ZyXw", "m,./", "}{PO"};
    for (size_t i = 0; i < sizeof(runs) / sizeof(runs[0]); i++)
        WARD_CHECK(expect(&p, runs[i], i == 1 ? WARD_NONE : WARD_SEQUENCE) == 0);
    CHECK("~!@#", WARD_SEQUENCE);
    CHECK("`123", WARD_SEQUENCE);
    CHECK("aBcB", WARD_NONE);
    CHECK("12321", WARD_NONE);
    CHECK("abCDzzzz", WARD_REPEAT);
    p.maxsequence = 0;
    p.maxrepeat = 0;
    char buf[4097];
    memset(buf, 'r', sizeof(buf));
    WARD_CHECK(!ward_basic(&p, (ward_text_t){buf, 4096}, (ward_channel_t){0}, &f) && !f.reason);
    WARD_CHECK(ward_basic(&p, (ward_text_t){buf, sizeof(buf)}, (ward_channel_t){0}, &f) ==
               WARD_TOO_LARGE);
    for (int i = 0; i < WARD_REASON_COUNT; i++)
        WARD_CHECK(strcmp(ward_reason_message((ward_reason_t)i, 0),
                          ward_reason_message((ward_reason_t)i, 1)) != 0);
    /* Deliberately exercise the unknown-reason fallback. */
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    WARD_CHECK(!strcmp(ward_reason_message((ward_reason_t)-1, 0), "Unknown reason"));
    return 0;
}
