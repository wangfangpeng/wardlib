#include "diagnose.h"
#include "ward_test.h"

#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
static const ac_span clean[AC_TABLES] = {S("root:x:0:0:::\na:x:1:2:::\nb:x:2:2:::"),
                                         S("root:!:::::::\na:!:::::::\nb:!:::::::"),
                                         S("root:x:0:\ng:x:2:a,b\n"), S("root:!::\ng:!:root:b,a")};

static int equal(ac_issue a, ac_issue b)
{
    return a.error == b.error && a.table == b.table && a.line == b.line && a.field == b.field;
}

static int contains(const acct_issues *list, ac_issue issue)
{
    for (size_t i = 0; i < list->count; ++i)
        if (equal(list->items[i], issue))
            return 1;
    return 0;
}

#define HAS(err, kind, row, col) contains(&list, (ac_issue){err, kind, row, col})

static int faults(void)
{
    const ac_span input[AC_TABLES] = {
        S("broken\nroot:x:0:11:::\na:x:5:1:::\nb:x:5:1:::\na:x:9:2:::\nc:x:0:1:::"),
        S("root:!:::::::\nroot:!:::::::\nmissing:!:::::::\nb:!:-1::::::"),
        S("g:x:1:a,z,z\ng:x:1:a,b\nh:x:1:c\ni:x:2:a,,b\nj:x:3:\n"),
        S("g:!:z:x\nh:!:a,a:b\nxx:!::\ng:!::b")};
    acct_issues list;
    ac_issue first = ac_diagnose_files(input, 1, 1, AC_ISSUE_CAP, &list);
    WARD_CHECK(first.error == AC_COLUMNS && first.line == 1 && first.field == 2);
    WARD_CHECK(equal(first, list.items[0]) && !list.truncated);
    WARD_CHECK(HAS(AC_REFERENCE, AC_PASSWD, 2, 4));
    WARD_CHECK(HAS(AC_REFERENCE, AC_PASSWD, 3, 1));
    WARD_CHECK(HAS(AC_DUPLICATE, AC_PASSWD, 4, 3));
    WARD_CHECK(HAS(AC_DUPLICATE, AC_PASSWD, 5, 1));
    WARD_CHECK(HAS(AC_ROOT, AC_PASSWD, 6, 3));
    WARD_CHECK(HAS(AC_DUPLICATE, AC_SHADOW, 2, 1));
    WARD_CHECK(HAS(AC_REFERENCE, AC_SHADOW, 3, 1));
    WARD_CHECK(HAS(AC_NUMBER, AC_SHADOW, 4, 3));
    WARD_CHECK(HAS(AC_REFERENCE, AC_GROUP, 1, 4));
    WARD_CHECK(HAS(AC_DUPLICATE, AC_GROUP, 2, 4));
    WARD_CHECK(HAS(AC_DUPLICATE, AC_GROUP, 3, 3));
    WARD_CHECK(HAS(AC_LIST, AC_GROUP, 4, 4));
    WARD_CHECK(HAS(AC_REFERENCE, AC_GROUP, 5, 1));
    WARD_CHECK(HAS(AC_REFERENCE, AC_GSHADOW, 1, 3));
    WARD_CHECK(HAS(AC_REFERENCE, AC_GSHADOW, 1, 4));
    WARD_CHECK(HAS(AC_DUPLICATE, AC_GSHADOW, 2, 3));
    WARD_CHECK(HAS(AC_MEMBER_MISMATCH, AC_GSHADOW, 2, 4));
    WARD_CHECK(HAS(AC_REFERENCE, AC_GSHADOW, 3, 1));
    WARD_CHECK(HAS(AC_DUPLICATE, AC_GSHADOW, 4, 1));
    for (size_t n = 0; n <= AC_ISSUE_CAP; ++n) {
        acct_issues small;
        memset(&small, 0x55, sizeof(small));
        WARD_CHECK(equal(first, ac_diagnose_files(input, 1, 1, n, &small)));
        WARD_CHECK(small.count == (n < list.count ? n : list.count) &&
                   small.truncated == (n < list.count));
        for (size_t i = 0; i < AC_ISSUE_CAP; ++i) {
            if (i < small.count)
                WARD_CHECK(equal(small.items[i], list.items[i]));
            else
                WARD_CHECK(equal(small.items[i], (ac_issue){0}));
        }
    }
    return 0;
}

static int joins(void)
{
    ac_span files[AC_TABLES];
    acct_issues list;
    memcpy(files, clean, sizeof(files));
    WARD_CHECK(!ac_diagnose_files(files, 1, 0, 0, &list).error && !list.count && !list.truncated);
    files[AC_GROUP] = S("root:x:0:\ng:x:2:a\ng:x:2:b");
    WARD_CHECK(!ac_diagnose_files(files, 1, 1, 64, &list).error && !list.count);
    WARD_CHECK(ac_diagnose_files(files, 1, 0, 64, &list).error == AC_DUPLICATE);
    WARD_CHECK(HAS(AC_DUPLICATE, AC_GROUP, 3, 1));
    files[AC_GROUP] = S("root:x:0:\ng:x:2:a\ng:!:3:a\ng:x:2:a");
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).error == AC_REFERENCE);
    WARD_CHECK(HAS(AC_REFERENCE, AC_GROUP, 3, 3));
    WARD_CHECK(HAS(AC_REFERENCE, AC_GROUP, 3, 2));
    WARD_CHECK(HAS(AC_DUPLICATE, AC_GROUP, 4, 4));
    WARD_CHECK(!HAS(AC_MEMBER_MISMATCH, AC_GSHADOW, 2, 4));
    files[AC_GROUP] = S("root:x:0:\ng:!:2:a\ng:x:2:b");
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).field == 2);
    files[AC_GROUP] = S("root:x:0:\ng:x:2:a\ng:!:2:b\ng:x:2:unknown");
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).field == 2);
    WARD_CHECK(HAS(AC_REFERENCE, AC_GROUP, 4, 4));
    WARD_CHECK(!HAS(AC_MEMBER_MISMATCH, AC_GSHADOW, 2, 4));
    files[AC_GROUP] = S("root:x:0:\ng:x:2:a,a");
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).error == AC_DUPLICATE);
    WARD_CHECK(HAS(AC_DUPLICATE, AC_GROUP, 2, 4));
    WARD_CHECK(HAS(AC_MEMBER_MISMATCH, AC_GSHADOW, 2, 4));
    files[AC_GROUP] = clean[AC_GROUP];
    files[AC_GSHADOW] = S("root:!::\ng:!:a,b:a,b");
    WARD_CHECK(!ac_diagnose_files(files, 1, 1, 64, &list).error);
    WARD_CHECK(ac_diagnose_files(files, 0, 0, 64, &list).error == AC_DISABLED && list.count == 1);
    files[AC_GSHADOW] = (ac_span){0};
    WARD_CHECK(!ac_diagnose_files(files, 0, 0, 64, &list).error);
    files[AC_PASSWD] = S("a:x:1:0:::\nb:x:2:2:::");
    files[AC_SHADOW] = S("a:!:::::::\nb:!:::::::");
    WARD_CHECK(ac_diagnose_files(files, 0, 0, 64, &list).error == AC_ROOT);
    WARD_CHECK(HAS(AC_ROOT, AC_PASSWD, 0, 1));
    files[AC_PASSWD] = S("root:x:0:0:::\n\na:x:1:88:::\nb:x:2:2:::");
    WARD_CHECK(ac_diagnose_files(files, 0, 0, 64, &list).error == AC_EMPTY);
    WARD_CHECK(HAS(AC_EMPTY, AC_PASSWD, 2, 0));
    WARD_CHECK(HAS(AC_REFERENCE, AC_PASSWD, 3, 4));
    files[AC_SHADOW] = S("r:!:\0::::::\nroot:!:\r::::::");
    WARD_CHECK(ac_diagnose_files(files, 0, 0, 64, &list).error == AC_EMPTY);
    WARD_CHECK(HAS(AC_SEPARATOR, AC_SHADOW, 1, 3));
    WARD_CHECK(HAS(AC_SEPARATOR, AC_SHADOW, 2, 3));
    return 0;
}

/* Compare the complete first location with the production model on every
 * one-byte substitution, including an embedded NUL and line boundary. */
static int member_diagnostics(void)
{
    ac_span files[AC_TABLES];
    acct_issues list;
    memcpy(files, clean, sizeof(files));
    files[AC_GSHADOW] = S("root:!::\ng:!:root:b");
    ac_issue mismatch = {AC_MEMBER_MISMATCH, AC_GSHADOW, 2, 4};
    WARD_CHECK(equal(mismatch, ac_diagnose_files(files, 1, 0, 1, &list)));
    WARD_CHECK(list.count == 1 && !list.truncated && equal(mismatch, list.items[0]));
    WARD_CHECK(equal(mismatch, ac_diagnose_files(files, 1, 0, 0, &list)));
    WARD_CHECK(!list.count && list.truncated);
    files[AC_GSHADOW] = S("root:!::\ng:!:root:b,missing");
    WARD_CHECK(ac_diagnose_files(files, 1, 0, 2, &list).error == AC_REFERENCE);
    WARD_CHECK(list.count == 1 && HAS(AC_REFERENCE, AC_GSHADOW, 2, 4));

    /* A skipped malformed fragment must not fabricate a member mismatch.
     * Still diagnose another complete group in the same snapshot. */
    const ac_span fragments[] = {S("root:x:0:\ng:x:2:a\ng:x:2:b,\nh:x:3:a"),
                                 S("root:x:0:\ng:x:2:b,\ng:x:2:a\nh:x:3:a")};
    files[AC_GSHADOW] = S("root:!::\ng:!::a,b\nh:!::b");
    for (size_t i = 0; i < 2; ++i) {
        files[AC_GROUP] = fragments[i];
        ac_issue first = ac_diagnose_files(files, 1, 1, 2, &list);
        WARD_CHECK(first.error == AC_LIST && first.line == 3 - i);
        WARD_CHECK(list.count == 2 && !list.truncated && equal(first, list.items[0]));
        WARD_CHECK(HAS(AC_MEMBER_MISMATCH, AC_GSHADOW, 3, 4));
        WARD_CHECK(!HAS(AC_MEMBER_MISMATCH, AC_GSHADOW, 2, 4));
    }
    return 0;
}

static int differential(void)
{
    const char mutations[] = {':', ',', '\0', '\n', '\r', '0', 'x', 127};
    for (int k = AC_PASSWD; k <= AC_GSHADOW; ++k) {
        ac_span files[AC_TABLES];
        memcpy(files, clean, sizeof(files));
        char buffer[128];
        WARD_CHECK(clean[k].size <= sizeof(buffer));
        files[k].data = buffer;
        memcpy(buffer, clean[k].data, clean[k].size);
        for (size_t i = 0; i < clean[k].size; ++i) {
            for (size_t j = 0; j < sizeof(mutations); ++j) {
                buffer[i] = mutations[j];
                ac_scratch scratch;
                ac_issue expected = ac_check_files(files, 1, 1, &scratch);
                acct_issues list;
                ac_issue result = ac_diagnose_files(files, 1, 1, 64, &list);
                WARD_CHECK(equal(expected, result) && !list.truncated);
                WARD_CHECK((result.error == AC_OK) == (list.count == 0));
                if (list.count)
                    WARD_CHECK(equal(result, list.items[0]));
                for (size_t m = 0; m < list.count; ++m)
                    for (size_t n = 0; n < m; ++n)
                        WARD_CHECK(!equal(list.items[m], list.items[n]));
            }
            buffer[i] = clean[k].data[i];
        }
    }
    return 0;
}

static int limits(void)
{
    ac_span files[AC_TABLES];
    memcpy(files, clean, sizeof(files));
    static char buffer[AC_ROWS * (AC_LINE_BYTES + 1) + 1];
    memset(buffer, 'x', sizeof(buffer));
    acct_issues list;
    files[AC_GROUP] = (ac_span){buffer, sizeof(buffer)};
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).error == AC_LIMIT && list.truncated);
    WARD_CHECK(!HAS(AC_REFERENCE, AC_PASSWD, 1, 4) && !HAS(AC_REFERENCE, AC_GSHADOW, 2, 1));
    buffer[sizeof(buffer) - 2] = '\n';
    files[AC_SHADOW] = files[AC_GSHADOW] = files[AC_GROUP];
    files[AC_GROUP] = clean[AC_GROUP];
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).error == AC_LIMIT && list.truncated);
    WARD_CHECK(HAS(AC_LIMIT, AC_SHADOW, 2, 0));
    WARD_CHECK(!HAS(AC_REFERENCE, AC_PASSWD, 1, 1) && !HAS(AC_REFERENCE, AC_GROUP, 2, 1));
    memcpy(files, clean, sizeof(files));
    files[AC_GROUP] = (ac_span){buffer, sizeof(buffer)};
    buffer[AC_LINE_BYTES + 1] = '\n';
    buffer[AC_LINE_BYTES + 2] = '\n';
    files[AC_GROUP].size = AC_LINE_BYTES + 3;
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).error == AC_LIMIT && !list.truncated);
    WARD_CHECK(HAS(AC_EMPTY, AC_GROUP, 2, 0));
    memset(buffer, '\n', AC_ROWS + 1);
    files[AC_GROUP] = (ac_span){buffer, AC_ROWS + 1};
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).error == AC_EMPTY);
    WARD_CHECK(list.count == AC_ISSUE_CAP && list.truncated);
    char users[2048], shadows[2048];
    size_t u = 0, s = 0;
    for (unsigned i = 0; i < AC_ROWS; ++i) {
        int written = i ? snprintf(users + u, sizeof(users) - u, "u%u:x:%u:0:::\n", i, i)
                        : snprintf(users + u, sizeof(users) - u, "root:x:0:0:::\n");
        WARD_CHECK(written > 0 && (size_t)written < sizeof(users) - u);
        u += (size_t)written;
        written = i ? snprintf(shadows + s, sizeof(shadows) - s, "u%u:!:::::::\n", i)
                    : snprintf(shadows + s, sizeof(shadows) - s, "root:!:::::::\n");
        WARD_CHECK(written > 0 && (size_t)written < sizeof(shadows) - s);
        s += (size_t)written;
    }
    files[AC_PASSWD] = (ac_span){users, u};
    files[AC_SHADOW] = (ac_span){shadows, s};
    files[AC_GROUP] = S("root:x:0:u63,u63");
    files[AC_GSHADOW] = S("root:!:u63:u63");
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).error == AC_DUPLICATE && list.count == 1);
    users[u++] = 'x';
    files[AC_PASSWD].size = u;
    files[AC_GROUP] = S("root:x:0:extra");
    WARD_CHECK(ac_diagnose_files(files, 1, 1, 64, &list).error == AC_LIMIT && list.truncated);
    WARD_CHECK(HAS(AC_LIMIT, AC_PASSWD, 65, 0));
    WARD_CHECK(!HAS(AC_REFERENCE, AC_GROUP, 1, 4));
    return 0;
}

static int invalid(void)
{
    acct_issues list;
    memset(&list, 0x5a, sizeof(list));
    ac_issues_reset(&list);
    const unsigned char *p = (const unsigned char *)&list;
    for (size_t i = 0; i < sizeof(list); ++i)
        WARD_CHECK(!p[i]);
    ac_issues_reset(NULL);
    WARD_CHECK(ac_diagnose_files(clean, 1, 1, 1, NULL).error == AC_ARGUMENT);
    WARD_CHECK(ac_diagnose_files(NULL, 1, 1, 1, &list).error == AC_ARGUMENT);
    WARD_CHECK(ac_diagnose_files(clean, 1, 1, 65, &list).error == AC_ARGUMENT);
    WARD_CHECK(ac_diagnose_files(clean, 2, 1, 1, &list).error == AC_ARGUMENT);
    WARD_CHECK(ac_diagnose_files(clean, 1, -1, 1, &list).error == AC_ARGUMENT);
    WARD_CHECK(!list.truncated && !list.count);
    ac_span files[AC_TABLES] = {S("bad"), {NULL, 3}, {NULL, 0}, S("g:!::")};
    WARD_CHECK(ac_diagnose_files(files, 1, 0, 64, &list).error == AC_COLUMNS);
    WARD_CHECK(HAS(AC_ARGUMENT, AC_SHADOW, 0, 0) && HAS(AC_EMPTY, AC_GROUP, 0, 0));
    WARD_CHECK(!HAS(AC_REFERENCE, AC_PASSWD, 1, 1));
    return 0;
}

int main(void)
{
    WARD_CHECK(!faults());
    WARD_CHECK(!joins());
    WARD_CHECK(!member_diagnostics());
    WARD_CHECK(!differential());
    WARD_CHECK(!limits());
    WARD_CHECK(!invalid());
    return 0;
}
