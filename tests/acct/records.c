#include "records.h"
#include "ward_test.h"

#include <string.h>

#define SPAN(s) ((ac_span){(s), sizeof(s) - 1U})

static int parse_examples(void)
{
    WARD_CHECK(!ac_name_valid((ac_span){NULL, 1}));
    WARD_CHECK(!ac_name_valid(SPAN("a:b")));
    ac_record row;
    ac_issue issue = ac_parse(AC_SHADOW, SPAN("alice:!:0::90:7:::"), 2, &row);
    WARD_CHECK(!issue.error && row.fields[2].size == 1 && row.number[2] == 0);
    WARD_CHECK(row.fields[3].size == 0 && row.number[4] == 90 && row.fields[8].size == 0);
    WARD_CHECK(!ac_parse(AC_PASSWD, SPAN("a::0001:4294967294:::"), 1, &row).error);
    WARD_CHECK(row.number[2] == 1 && row.number[3] == UINT32_MAX - 1);
    WARD_CHECK(
        !ac_parse(AC_SHADOW, SPAN("a::9223372036854775807::::::18446744073709551615"), 1, &row)
             .error);
    WARD_CHECK(row.number[2] == INT64_MAX && row.number[8] == UINT64_MAX);
    const struct {
        ac_kind table;
        ac_span line;
        ac_error error;
        unsigned field;
    } cases[] = {
        {AC_PASSWD, SPAN("a:x:1:1::"), AC_COLUMNS, 7},
        {AC_PASSWD, SPAN("a:x:1:1::::"), AC_COLUMNS, 8},
        {AC_PASSWD, SPAN("a:x:1:1:a\0b::"), AC_SEPARATOR, 5},
        {AC_PASSWD, SPAN("a:x:1:1:a\r::"), AC_SEPARATOR, 5},
        {AC_PASSWD, SPAN("a:x:1:1:a:\n:"), AC_SEPARATOR, 6},
        {AC_PASSWD, SPAN("a:x::1:::"), AC_NUMBER, 3},
        {AC_PASSWD, SPAN("a:x:+1:1:::"), AC_NUMBER, 3},
        {AC_PASSWD, SPAN("a:x:1:4294967295:::"), AC_NUMBER, 4},
        {AC_PASSWD, SPAN("a:x:1: 1:::"), AC_NUMBER, 4},
        {AC_GROUP, SPAN(":x:1:"), AC_NAME, 1},
        {AC_GROUP, SPAN("a\tb:x:1:"), AC_NAME, 1},
        {AC_GROUP, SPAN("a\177b:x:1:"), AC_NAME, 1},
        {AC_GROUP, SPAN("a,b:x:1:"), AC_NAME, 1},
        {AC_GROUP, SPAN("g:x:1x:"), AC_NUMBER, 3},
        {AC_GROUP, SPAN("+net:x:1:"), AC_NAME, 1},
        {AC_GROUP, SPAN("-net:x:1:"), AC_NAME, 1},
        {AC_GROUP, SPAN("grp:x:1:a,,b"), AC_LIST, 4},
        {AC_GROUP, SPAN("grp:x:1:a,"), AC_LIST, 4},
        {AC_GSHADOW, SPAN("grp:!:,a:b"), AC_LIST, 3},
        {AC_SHADOW, SPAN("a::9223372036854775808::::::"), AC_NUMBER, 3},
        {AC_SHADOW, SPAN("a::-1::::::"), AC_NUMBER, 3},
        {AC_SHADOW, SPAN("a::::::::18446744073709551616"), AC_NUMBER, 9},
        {AC_SHADOW, SPAN(""), AC_EMPTY, 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        issue = ac_parse(cases[i].table, cases[i].line, i + 1, &row);
        WARD_CHECK(issue.error == cases[i].error && issue.field == cases[i].field);
        WARD_CHECK(issue.table == cases[i].table && issue.line == i + 1);
        WARD_CHECK(!row.fields[0].data && !row.fields[1].size && !row.number[3]);
    }
    WARD_CHECK(ac_parse(AC_GROUP, (ac_span){NULL, 0}, 1, &row).error == AC_EMPTY);
    WARD_CHECK(ac_parse(AC_TABLES, SPAN("a"), 1, &row).error == AC_ARGUMENT);
    WARD_CHECK(ac_parse(AC_GROUP, (ac_span){NULL, 1}, 1, &row).error == AC_ARGUMENT);
    WARD_CHECK(ac_parse(AC_GROUP, SPAN("a"), 0, &row).error == AC_ARGUMENT);
    WARD_CHECK(ac_parse(AC_GROUP, SPAN("a"), 1, NULL).error == AC_ARGUMENT);
    static char edge[AC_LINE_BYTES + 1];
    memset(edge, 'a', sizeof(edge));
    memcpy(edge, "g:x:1:", 6);
    WARD_CHECK(!ac_parse(AC_GROUP, SPAN(edge), 1, &row).error);
    WARD_CHECK(row.fields[3].data == edge + 6 && row.fields[3].size == sizeof(edge) - 7);
    WARD_CHECK(ac_parse(AC_GROUP, (ac_span){edge, sizeof(edge)}, 1, &row).error == AC_LIMIT);
    for (size_t i = 0; i < AC_MEMBERS; ++i)
        edge[7 + 2 * i] = ',';
    WARD_CHECK(!ac_parse(AC_GROUP, (ac_span){edge, 6 + 2 * AC_MEMBERS - 1}, 1, &row).error);
    WARD_CHECK(ac_parse(AC_GROUP, (ac_span){edge, 6 + 2 * AC_MEMBERS + 1}, 1, &row).error ==
               AC_LIMIT);
    return 0;
}

static int joins(void)
{
    const ac_span good[] = {SPAN("root:x:0:0:::/bin/sh\nu:x:1:0:::"),
                            SPAN("u:!:0::::::\nroot:!:::::::\n"), SPAN("root:x:0:root,u\n"),
                            SPAN("root:!:root:u,root")};
    ac_scratch scratch;
    WARD_CHECK(!ac_check_files(good, 1, 0, &scratch).error);
    WARD_CHECK(ac_check_files(good, 0, 0, &scratch).error == AC_DISABLED);
    WARD_CHECK(ac_check_files(good, 1, 0, NULL).error == AC_ARGUMENT);
    WARD_CHECK(ac_check_files(NULL, 1, 0, &scratch).error == AC_ARGUMENT);
    WARD_CHECK(ac_check_files(good, 2, 0, &scratch).error == AC_ARGUMENT);
    WARD_CHECK(ac_check_files(good, 1, 2, &scratch).error == AC_ARGUMENT);
    ac_span files[AC_TABLES];
    static char oversized[AC_LINE_BYTES + 1];
    memset(oversized, 'v', sizeof(oversized));
    memcpy(files, good, sizeof(files));
    files[AC_PASSWD] = (ac_span){oversized, sizeof(oversized)};
    WARD_CHECK(ac_check_files(files, 1, 0, &scratch).error == AC_LIMIT);
    files[AC_PASSWD] = (ac_span){NULL, 1};
    WARD_CHECK(ac_check_files(files, 1, 0, &scratch).error == AC_ARGUMENT);
    memcpy(files, good, sizeof(files));
    files[AC_GSHADOW] = (ac_span){0};
    WARD_CHECK(!ac_check_files(files, 0, 0, &scratch).error);
    WARD_CHECK(ac_check_files(files, 1, 0, &scratch).error == AC_EMPTY);
    const struct {
        ac_kind table;
        ac_span file;
        ac_error error;
        int split;
    } cases[] = {
        {AC_PASSWD, SPAN("root:x:0:0:::\nu:x:0:0:::"), AC_ROOT, 0},
        {AC_PASSWD, SPAN("root:x:1:0:::"), AC_ROOT, 0},
        {AC_PASSWD, SPAN("root:x:0:0:::\nu:x:1:0:::\nv:x:1:0:::"), AC_DUPLICATE, 0},
        {AC_PASSWD, SPAN("root:x:0:0:::\nroot:x:0:0:::"), AC_DUPLICATE, 0},
        {AC_PASSWD, SPAN("root:x:0:0:::\nu:x:1:2:::"), AC_REFERENCE, 0},
        {AC_SHADOW, SPAN("root:!:::::::"), AC_REFERENCE, 0},
        {AC_SHADOW, SPAN("root:!:::::::\nroot:!:::::::"), AC_DUPLICATE, 0},
        {AC_SHADOW, SPAN("unknown:!:::::::"), AC_REFERENCE, 0},
        {AC_SHADOW, SPAN("root:!:::::::\n\n"), AC_EMPTY, 0},
        {AC_GROUP, SPAN("root:x:0:u,u"), AC_DUPLICATE, 0},
        {AC_GROUP, SPAN("root:x:0:unknown"), AC_REFERENCE, 0},
        {AC_GROUP, SPAN("root:x:0:u\nroot:x:0:root"), AC_DUPLICATE, 0},
        {AC_GROUP, SPAN("root:x:0:u\nroot:x:0:root"), AC_OK, 1},
        {AC_GROUP, SPAN("root:x:0:u\nroot:x:0:u"), AC_DUPLICATE, 1},
        {AC_GROUP, SPAN("root:x:0:u\nroot:x:1:root"), AC_REFERENCE, 1},
        {AC_GROUP, SPAN("root:x:0:u\nroot:!:0:root"), AC_REFERENCE, 1},
        {AC_GROUP, SPAN("root:!:0:u\nroot:x:0:root"), AC_REFERENCE, 1},
        {AC_GROUP, SPAN("root:x:0:u,root\nother:x:0:"), AC_DUPLICATE, 0},
        {AC_GROUP, SPAN("root:x:0:u,root\nother:x:2:"), AC_REFERENCE, 0},
        {AC_GSHADOW, SPAN("root:!:missing:u,root"), AC_REFERENCE, 0},
        {AC_GSHADOW, SPAN("root:!:root,root:u,root"), AC_DUPLICATE, 0},
        {AC_GSHADOW, SPAN("root:!::u"), AC_MEMBER_MISMATCH, 0},
        {AC_GSHADOW, SPAN("other:!::u,root"), AC_REFERENCE, 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        memcpy(files, good, sizeof(files));
        files[cases[i].table] = cases[i].file;
        ac_issue result = ac_check_files(files, 1, cases[i].split, &scratch);
        WARD_CHECK(result.error == cases[i].error);
        WARD_CHECK(!scratch.used[AC_PASSWD] && !scratch.rows[AC_PASSWD][0].name.data);
    }
    ac_span rootless[] = {SPAN("u:x:1:1:::"), SPAN("u:!:::::::"), SPAN("users:x:1:"), {0}};
    WARD_CHECK(ac_check_files(rootless, 0, 0, &scratch).error == AC_ROOT);
    return 0;
}

static int capacity(void)
{
    char users[2048] = "root:x:0:0:::\n";
    char shadows[2048] = "root:!:::::::\n";
    ac_scratch scratch;
    size_t p = strlen(users), q = strlen(shadows);
    for (size_t i = 1; i <= AC_ROWS; ++i) {
        int a = snprintf(users + p, sizeof(users) - p, "u%zu:x:%zu:0:::\n", i, i);
        int b = snprintf(shadows + q, sizeof(shadows) - q, "u%zu:!:::::::\n", i);
        WARD_CHECK(a > 0 && (size_t)a < sizeof(users) - p);
        WARD_CHECK(b > 0 && (size_t)b < sizeof(shadows) - q);
        p += (size_t)a;
        q += (size_t)b;
        if (i + 1 < AC_ROWS)
            continue;
        ac_span files[] = {{users, p}, {shadows, q}, SPAN("root:x:0:u63"), SPAN("root:!::u63")};
        ac_issue issue = ac_check_files(files, 1, 0, &scratch);
        if (i == AC_ROWS)
            WARD_CHECK(issue.error == AC_LIMIT && issue.table == AC_PASSWD && issue.line == 65);
        else
            WARD_CHECK(!issue.error);
    }
    return 0;
}

int main(void)
{
    WARD_CHECK(!parse_examples());
    WARD_CHECK(!joins());
    WARD_CHECK(!capacity());
    return 0;
}
