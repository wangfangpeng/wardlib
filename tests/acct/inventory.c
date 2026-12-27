#include "inventory.h"
#include "ward_test.h"

#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
#define FILL_10 "aaaaaaaaaa"
#define FILL_43 FILL_10 FILL_10 FILL_10 FILL_10 "aaa"
#define M5 "$1$x$" FILL_10 FILL_10 "aa"
#define MODERN "$sm3$rounds=5000$0123456789abcdef$" FILL_43
#define LEGACY "............."
static int classify(void)
{
    WARD_CHECK(ac_classify(S("Z./ABcucq7654")).scheme == AC_SCHEME_DES);
    WARD_CHECK(ac_classify(S("$other$unsupported")).category == AC_UNSUPPORTED);
    WARD_CHECK(ac_classify(S("$foo$ignored")).category == AC_UNSUPPORTED);
    WARD_CHECK(ac_classify(S("")).category == AC_EMPTY_VALUE);
    WARD_CHECK(ac_classify(S("!!")).category == AC_MARKED);
    WARD_CHECK(ac_classify(S("!*")).category == AC_MARKED);
    WARD_CHECK(ac_classify(S("*")).category == AC_PROHIBITED);
    WARD_CHECK(ac_classify(S("!" M5)).category == AC_MARKED);
    WARD_CHECK(ac_classify(S(M5)).scheme == AC_SCHEME_MD5);
    WARD_CHECK(ac_classify(S(LEGACY)).scheme == AC_SCHEME_DES);
    ac_format m = ac_classify(S(MODERN));
    WARD_CHECK(m.scheme == AC_SCHEME_SM3 && m.salt_length == 16 && m.rounds == 5000);
    WARD_CHECK(ac_classify(S("$5$s$" FILL_43)).scheme == AC_SCHEME_SHA256);
    WARD_CHECK(ac_classify(S("$6$s$" FILL_43 FILL_43)).scheme == AC_SCHEME_SHA512);
    WARD_CHECK(ac_classify(S("$sm3$rounds=1000$s$" FILL_43)).rounds == 1000);
    WARD_CHECK(ac_classify(S("$5$rounds=999999999$s$" FILL_43)).rounds == 999999999);
    WARD_CHECK(ac_classify(S("$y$unsupported")).category == AC_UNSUPPORTED);
    ac_span bad[] = {S("!x"),
                     S("*x"),
                     S("!*x"),
                     S("*$1$"),
                     S("$5$$" FILL_43),
                     S("$5$rounds=05000$s$" FILL_43),
                     S("$"),
                     S("$1$"),
                     S("$sm3$rounds=999$s$" FILL_43),
                     S("$5$rounds=1000000000$s$" FILL_43),
                     S("$5$rounds=z$s$" FILL_43),
                     S("$sm3$bad?x$" FILL_43),
                     S("$6$s$" FILL_43),
                     S("$5$" FILL_43 "$" FILL_43),
                     S("!\n"),
                     S("*,*"),
                     S("x:y"),
                     S("abc\0def"),
                     S("$$$$"),
                     {NULL, 2}};
    ac_span malformed[] = {S("$5$12345678"),
                           S("$6$rounds=0000"),
                           S("$1$abcdefghi$A"),
                           S("#############"),
                           S("\xff"),
                           S("$5$a$" FILL_10 FILL_10 FILL_10 FILL_10 "!!?"),
                           S("$5$rounds=$abc$" FILL_43),
                           S("$5$rounds=9999999999$a$" FILL_43)};
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i)
        WARD_CHECK(ac_classify(malformed[i]).category == AC_DAMAGED);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        WARD_CHECK(ac_classify(bad[i]).category == AC_DAMAGED);
    return 0;
}
static int stats(void)
{
    ac_span entries =
        S("r:!:::::::\na:" MODERN ":::::::\nb:*:::::::\nc:" M5 ":::::::\nd:bad:::::::\ne::::::::");
    ac_inventory r;
    WARD_CHECK(ac_inventory_read(entries, 1u << AC_SCHEME_SM3, &r) == AC_ID_OK);
    for (size_t i = 0; i < AC_CATEGORIES; ++i)
        WARD_CHECK(r.counts[i] == 1);
    WARD_CHECK(r.blocked_count == 3 && r.blocked_lines[0] == 4 && r.blocked_lines[2] == 6);
    WARD_CHECK(ac_inventory_read(S("a:!:::::::\nb:bad"), 0, &r) == AC_ID_INVALID);
    WARD_CHECK(!r.blocked_count && !r.counts[AC_MARKED]);
    WARD_CHECK(ac_inventory_read(entries, 1u << AC_SCHEME_END, &r) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_inventory_read(entries, 1u, &r) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_inventory_read(entries, 0, NULL) == AC_ID_ARGUMENT);
    return 0;
}
static int history(void)
{
    ac_subject a = {.name = "a", .size = 1, .uid = 1, .owner = {{1, 2, 3}, 4, 5}};
    ac_history h;
    char out[256];
    size_t len;
    ac_span input = S("a:1:2:" LEGACY "," MODERN);
    WARD_CHECK(ac_history_read(input, &a, a.owner, NULL) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_history_read(input, NULL, a.owner, &h) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_history_read((ac_span){0}, &a, a.owner, &h) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_history_read(S("a"), &a, a.owner, &h) == AC_ID_INVALID);
    WARD_CHECK(ac_history_read(S("a:1"), &a, a.owner, &h) == AC_ID_INVALID);
    WARD_CHECK(ac_history_read(S("ab:1:0:"), &a, a.owner, &h) == AC_ID_CONFLICT);
    WARD_CHECK(ac_history_read(S("b:1:0:"), &a, a.owner, &h) == AC_ID_CONFLICT);
    WARD_CHECK(ac_history_write(NULL, &h, out, sizeof(out), &len) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_history_write(&a, NULL, out, sizeof(out), &len) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_history_write(&a, &h, NULL, sizeof(out), &len) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_history_write(&a, &h, out, sizeof(out), NULL) == AC_ID_ARGUMENT);
    h = (ac_history){.owner = a.owner, .count = AC_HISTORY_MAX + 1};
    WARD_CHECK(ac_history_write(&a, &h, out, sizeof(out), &len) == AC_ID_LIMIT);
    h.count = 1;
    h.entries[0] = S("!");
    WARD_CHECK(ac_history_write(&a, &h, out, sizeof(out), &len) == AC_ID_INVALID);
    char too_long[AC_ENCODED_MAX + 1] = {0};
    h.entries[0] = (ac_span){too_long, sizeof(too_long)};
    WARD_CHECK(ac_history_write(&a, &h, out, sizeof(out), &len) == AC_ID_INVALID);
    WARD_CHECK(ac_history_read(input, &a, a.owner, &h) == AC_ID_OK && h.count == 2);
    WARD_CHECK(ac_history_write(&a, &h, out, sizeof(out), &len) == AC_ID_OK);
    WARD_CHECK(len == input.size + 1 && !memcmp(out, input.data, input.size) &&
               out[len - 1] == '\n');
    memset(out, 'x', sizeof(out));
    WARD_CHECK(ac_history_write(&a, &h, out, input.size, &len) == AC_ID_LIMIT && !len &&
               out[0] == 'x');
    a.name[0] = 'b';
    a.uid = 20;
    WARD_CHECK(ac_history_write(&a, &h, out, sizeof(out), &len) == AC_ID_OK &&
               !memcmp(out, "b:20:2:", 7));
    ++a.owner.account;
    WARD_CHECK(ac_history_write(&a, &h, out, sizeof(out), &len) == AC_ID_CONFLICT && !len);
    ac_owner old = h.owner;
    WARD_CHECK(ac_history_read(input, &a, old, &h) == AC_ID_CONFLICT && !h.count);
    WARD_CHECK(ac_history_read(input, &a, a.owner, &h) == AC_ID_CONFLICT);
    WARD_CHECK(ac_history_read(S("b:20:0:"), &a, a.owner, &h) == AC_ID_OK && !h.count);
    WARD_CHECK(ac_history_read(S("b:20:33:"), &a, a.owner, &h) == AC_ID_LIMIT);
    ac_span broken[] = {S("b:020:0:"), S("b:20:00:"),       S("b:20:0:x"),       S("b:20:1:"),
                        S("b:20:1:!"), S("b:20:1:" M5 ","), S("b:20:2:" M5),     S("b:20:2:," M5),
                        S("b:20:3"),   S("b:q:0:"),         S("b:4294967296:0:")};
    for (size_t i = 0; i < sizeof(broken) / sizeof(broken[0]); ++i)
        WARD_CHECK(ac_history_read(broken[i], &a, a.owner, &h) == AC_ID_INVALID && !h.count);
    return 0;
}
static int review(void)
{
    ac_subject a = {.name = "a", .size = 1, .uid = 1, .owner = {{1, 2, 3}, 4, 5}};
    const unsigned supported = 1u << AC_SCHEME_DES;
    ac_span mixed = S("a:1:3:" LEGACY ",$y$unknown," MODERN);
    ac_history_stats stats;
    WARD_CHECK(!ac_history_review(mixed, &a, a.owner, supported, &stats));
    WARD_CHECK(stats.entries == 3 && stats.unsupported == 2 && stats.unknown == 1);
    WARD_CHECK(ac_history_review(mixed, &a, a.owner, 1, &stats) == AC_ID_ARGUMENT);
    WARD_CHECK(!stats.entries && !stats.unknown && !stats.unsupported);
    WARD_CHECK(ac_history_review(mixed, &a, a.owner, 1u << AC_SCHEME_END, &stats) ==
               AC_ID_ARGUMENT);
    WARD_CHECK(ac_history_review(mixed, &a, a.owner, 0, NULL) == AC_ID_ARGUMENT);
    ac_owner stale = a.owner;
    ++stale.serial;
    WARD_CHECK(ac_history_review(mixed, &a, stale, supported, &stats) == AC_ID_CONFLICT);
    ac_span bad[] = {S("a:1:1:!$y$unknown"), S("a:1:1:$y$"), S("a:1:2:$y$unknown,"),
                     S("a:1:1:$y$unknown," LEGACY), S("a:1:2:$y$unknown,broken")};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        WARD_CHECK(ac_history_review(bad[i], &a, a.owner, supported, &stats) == AC_ID_INVALID);
        WARD_CHECK(!stats.entries && !stats.unknown && !stats.unsupported);
    }
    char large[sizeof("a:1:1:") + AC_ENCODED_MAX];
    memset(large, 'x', sizeof(large));
    memcpy(large, "a:1:1:", 6);
    ac_span oversize = {large, sizeof(large)};
    WARD_CHECK(ac_history_review(oversize, &a, a.owner, supported, &stats) == AC_ID_LIMIT);
    /* The review capability never enables reuse by the write path. */
    ac_history h;
    WARD_CHECK(ac_history_read(oversize, &a, a.owner, &h) == AC_ID_INVALID && !h.count);
    WARD_CHECK(ac_history_read(mixed, &a, a.owner, &h) == AC_ID_INVALID && !h.count);
    h = (ac_history){.owner = a.owner, .count = 1, .entries = {S("$y$unknown")}};
    char buf[80];
    size_t length;
    WARD_CHECK(ac_history_write(&a, &h, buf, sizeof(buf), &length) == AC_ID_INVALID && !length);
    return 0;
}
int main(void)
{
    WARD_CHECK(!classify());
    WARD_CHECK(!stats());
    WARD_CHECK(!history());
    WARD_CHECK(!review());
    return 0;
}
