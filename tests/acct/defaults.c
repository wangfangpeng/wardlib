#include "defaults.h"
#include "ward_test.h"

#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define ERROR(text, why, row)                                                                      \
    do {                                                                                           \
        WARD_CHECK(ac_defaults_parse(S(text), 11, &d, &issue) == (why));                           \
        WARD_CHECK(!d.source && !d.values[AC_DEF_PASS_MAX].origin && issue.source == 11 &&         \
                   issue.line == (row));                                                           \
    } while (0)

static int parsing(void)
{
    ac_defaults d;
    ac_def_issue issue;
    WARD_CHECK(ac_defaults_parse(S(""), 1, NULL, NULL) == AC_DEF_ARGUMENT);
    WARD_CHECK(ac_defaults_parse(S(""), 0, &d, &issue) == AC_DEF_ARGUMENT);
    WARD_CHECK(ac_defaults_parse((ac_span){NULL, 1}, 1, &d, &issue) == AC_DEF_ARGUMENT);
    WARD_CHECK(ac_defaults_parse((ac_span){"x", SIZE_MAX}, 1, &d, &issue) == AC_DEF_LIMIT);
    WARD_CHECK(!ac_defaults_parse((ac_span){0}, 9, &d, &issue) && d.source == 9);
    WARD_CHECK(!d.warnings && !d.first_unknown && !d.values[AC_DEF_UID_MIN].origin);
    WARD_CHECK(d.values[AC_DEF_METHOD].value == AC_DEF_SM3 &&
               d.values[AC_DEF_METHOD].origin == AC_DEF_PRODUCT &&
               d.values[AC_DEF_SM3_ROUNDS].value == 5000 &&
               d.values[AC_DEF_SHA_MIN].value == 5000 && !d.values[AC_DEF_SHA_MAX].origin &&
               d.values[AC_DEF_PASS_MAX].value == 90 && d.values[AC_DEF_PASS_WARN].value == 7 &&
               !d.values[AC_DEF_PASS_MIN].value);
    ac_span file =
        S(" # fixture\r\n\nVENDOR_2 flag one\n\tUID_MIN\t10  # range\nUID_MAX 20\n"
          "GID_MIN 11\nGID_MAX 22\nSYS_UID_MIN 1\nSYS_UID_MAX 9\nSYS_GID_MIN 1\n"
          "SYS_GID_MAX 10\nPASS_MIN_DAYS 3\nPASS_MAX_DAYS 75\nPASS_WARN_AGE 2\n"
          "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 1000\nSHA_CRYPT_MAX_ROUNDS 999999999\n"
          "SM3_CRYPT_ROUNDS 1001\nUMASK 0022\nHOME_MODE 0700\nCREATE_HOME yes\n"
          "USERGROUPS_ENAB no\nMAX_MEMBERS_PER_GROUP 5\nVENDOR_FLAG 2");
    WARD_CHECK(!ac_defaults_parse(file, 8, &d, &issue));
    WARD_CHECK(!issue.source && d.source == 8 && d.warnings == 2 && d.first_unknown == 3);
    const uint64_t expected[AC_DEF_KEYS] = {
        10,   20,        11,   22,  1,    9, 1, 10, 3, 75, 2, AC_DEF_SHA512,
        1000, 999999999, 1001, 022, 0700, 1, 0, 5};
    for (size_t k = 0; k < AC_DEF_KEYS; ++k)
        WARD_CHECK(d.values[k].origin == AC_DEF_LOGIN && d.values[k].line == k + 4 &&
                   d.values[k].value == expected[k]);
    WARD_CHECK(!ac_defaults_parse(S("ENCRYPT_METHOD SHA256"), 1, &d, NULL) &&
               d.values[AC_DEF_METHOD].value == AC_DEF_SHA256);
    WARD_CHECK(!ac_defaults_parse(S("ENCRYPT_METHOD SM3\nPASS_MAX_DAYS 9223372036854775807"), 1, &d,
                                  NULL) &&
               d.values[AC_DEF_METHOD].value == AC_DEF_SM3 &&
               d.values[AC_DEF_PASS_MAX].value == INT64_MAX);
    ERROR("UID_MIN 20\nUID_MAX 10", AC_DEF_CONFLICT, 1);
    WARD_CHECK(issue.key == AC_DEF_UID_MIN && issue.other == AC_DEF_UID_MAX &&
               issue.other_line == 2);
    ERROR("UID_MIN 20\nUID_MIN 20\nUID_MAX 30", AC_DEF_DUPLICATE, 2);
    WARD_CHECK(issue.key == AC_DEF_UID_MIN && issue.other == issue.key && issue.other_line == 1);
    ERROR("SYS_GID_MIN 1", AC_DEF_MISSING, 1);
    ERROR("GID_MAX 5", AC_DEF_MISSING, 0);
    WARD_CHECK(issue.other == AC_DEF_GID_MAX && issue.other_line == 1);
    ERROR("UID_MIN 10\nUID_MAX 20\nSYS_UID_MIN 5\nSYS_UID_MAX 10", AC_DEF_CONFLICT, 1);
    ERROR("GID_MIN 10\nGID_MAX 20\nSYS_GID_MIN 15\nSYS_GID_MAX 25", AC_DEF_CONFLICT, 3);
    ERROR("PASS_MIN_DAYS 91", AC_DEF_CONFLICT, 1);
    WARD_CHECK(issue.other == AC_DEF_PASS_MAX && !issue.other_line);
    ERROR("SHA_CRYPT_MAX_ROUNDS 3000", AC_DEF_CONFLICT, 0);
    ERROR("SM3_CRYPT_ROUNDS 999", AC_DEF_RANGE, 1);
    ERROR("SM3_CRYPT_ROUNDS 1000000000", AC_DEF_RANGE, 1);
    ERROR("UID_MIN 0", AC_DEF_RANGE, 1);
    ERROR("GID_MAX 4294967295", AC_DEF_RANGE, 1);
    ERROR("PASS_MAX_DAYS 9223372036854775808", AC_DEF_RANGE, 1);
    ERROR("MAX_MEMBERS_PER_GROUP 65", AC_DEF_RANGE, 1);
    ERROR("UID_MIN 0100", AC_DEF_FORMAT, 1);
    ERROR("UID_MIN=1", AC_DEF_FORMAT, 1);
    ERROR("UID_MIN 1 2", AC_DEF_FORMAT, 1);
    ERROR("GID_MIN # absent", AC_DEF_FORMAT, 1);
    ERROR("GID_MAX", AC_DEF_FORMAT, 1);
    ERROR("SYS_UID_MAX -1", AC_DEF_FORMAT, 1);
    ERROR("UMASK 22", AC_DEF_FORMAT, 1);
    ERROR("UMASK 008", AC_DEF_FORMAT, 1);
    ERROR("HOME_MODE 00777", AC_DEF_FORMAT, 1);
    ERROR("CREATE_HOME true", AC_DEF_FORMAT, 1);
    ERROR("USERGROUPS_ENAB yes\0no", AC_DEF_FORMAT, 1);
    ERROR("USERGROUPS_ENAB yes\n# hi\rthere\n", AC_DEF_FORMAT, 2);
    ERROR("ENCRYPT_METHOD MD5", AC_DEF_UNSUPPORTED, 1);
    ERROR("PASS_MIN_DAYS 1\nUSERDEL_CMD ignored", AC_DEF_UNSUPPORTED, 2);
    ERROR("TCB_SYMLINK yes", AC_DEF_UNSUPPORTED, 1);
    return 0;
}

static ac_scratch index_data;

static int choose(void)
{
    const ac_span files[AC_TABLES] = {S("root:x:0:0:::\na:x:10:11:::\nb:x:13:12:::\nc:x:4:2:::"),
                                      S("root:!:::::::\na::::::::\nb::::::::\nc::::::::"),
                                      S("root:x:0:\ng:x:11:\nh:x:12:\nsys:x:2:"),
                                      {0}};
    WARD_CHECK(!ac_index_files(files, 0, 0, &index_data).error);
    ac_defaults d;
    ac_span ranges = S("UID_MIN 10\nUID_MAX 15\nGID_MIN 10\nGID_MAX 15\n"
                       "SYS_UID_MIN 1\nSYS_UID_MAX 4\nSYS_GID_MIN 1\nSYS_GID_MAX 4\n");
    WARD_CHECK(!ac_defaults_parse(ranges, 2, &d, NULL));
    const uint32_t reserved[] = {14, 15, 12, 11};
    const ac_alloc_request standard = {
        .table = AC_PASSWD, .id_ceiling = UINT32_MAX - 1, .row_limit = AC_ROWS, .probe_limit = 20};
    ac_alloc_request r = standard;
    uint32_t proposed = 0;
#define CHOOSE(code, id)                                                                           \
    do {                                                                                           \
        proposed = UINT32_MAX;                                                                     \
        WARD_CHECK(ac_defaults_allocate(&d, &index_data, &r, &proposed) == (code));                \
        WARD_CHECK(proposed == (id));                                                              \
    } while (0)
    CHOOSE(AC_DEF_OK, 14);
    r.reserved = reserved;
    r.reserved_count = 1;
    CHOOSE(AC_DEF_OK, 15);
    r.reserved_count = 2;
    CHOOSE(AC_DEF_OK, 11);
    r.probe_limit = 3;
    CHOOSE(AC_DEF_LIMIT, 0);
    r.probe_limit = 4;
    CHOOSE(AC_DEF_OK, 11);
    r.probe_limit = 20;
    r.reserved_count = 4;
    CHOOSE(AC_DEF_EXHAUSTED, 0);
    r.mode = AC_ALLOC_EXACT;
    r.candidate = 15;
    CHOOSE(AC_DEF_RESERVED, 0);
    r.candidate = 13;
    CHOOSE(AC_DEF_IN_USE, 0);
    r.candidate = 0;
    CHOOSE(AC_DEF_RESERVED, 0);
    r.candidate = UINT32_MAX;
    CHOOSE(AC_DEF_RESERVED, 0);
    r.candidate = 9;
    CHOOSE(AC_DEF_RANGE, 0);
    r.candidate = 16;
    CHOOSE(AC_DEF_RANGE, 0);
    r.candidate = 15;
    r.reserved_count = 0;
    CHOOSE(AC_DEF_OK, 15);
    r.mode = AC_ALLOC_HINT;
    r.candidate = 10;
    CHOOSE(AC_DEF_OK, 11);
    r.table = AC_GROUP;
    CHOOSE(AC_DEF_OK, 10); /* Occupied UID, free GID. */
    r.mode = AC_ALLOC_EXACT;
    r.candidate = 11;
    CHOOSE(AC_DEF_IN_USE, 0);
    r = standard;
    r.table = AC_GROUP;
    CHOOSE(AC_DEF_OK, 13);
    r.system = 1;
    CHOOSE(AC_DEF_OK, 4);
    r.table = AC_PASSWD;
    CHOOSE(AC_DEF_OK, 3);
    const uint32_t low[] = {1, 2};
    r.mode = AC_ALLOC_HINT;
    r.candidate = 1;
    r.reserved = low;
    r.reserved_count = 2;
    CHOOSE(AC_DEF_OK, 3);
    r = standard;
    r.row_limit = 4;
    CHOOSE(AC_DEF_LIMIT, 0);
    r.row_limit = 0;
    CHOOSE(AC_DEF_MISSING, 0);
    r = standard;
    r.probe_limit = 0;
    CHOOSE(AC_DEF_MISSING, 0);
    r = standard;
    r.id_ceiling = 14;
    CHOOSE(AC_DEF_RANGE, 0);
    r.id_ceiling = 0;
    CHOOSE(AC_DEF_MISSING, 0);
    r = standard;
    r.candidate = 11;
    CHOOSE(AC_DEF_ARGUMENT, 0);
    r = standard;
    r.system = 2;
    CHOOSE(AC_DEF_ARGUMENT, 0);
    r = standard;
    r.table = AC_SHADOW;
    CHOOSE(AC_DEF_ARGUMENT, 0);
    r = standard;
    r.reserved_count = 1;
    CHOOSE(AC_DEF_ARGUMENT, 0);
    r.reserved = low;
    r.reserved_count = AC_ROWS + 1;
    CHOOSE(AC_DEF_LIMIT, 0);
    r = standard;
    WARD_CHECK(!ac_defaults_parse(S("UID_MIN 4294967294\nUID_MAX 4294967294"), 7, &d, NULL));
    CHOOSE(AC_DEF_OK, UINT32_MAX - 1);
    const uint32_t high[] = {UINT32_MAX - 1};
    r.reserved = high;
    r.reserved_count = 1;
    CHOOSE(AC_DEF_EXHAUSTED, 0);
    WARD_CHECK(!ac_defaults_parse(S("UID_MIN 4294967293\nUID_MAX 4294967294"), 7, &d, NULL));
    r.mode = AC_ALLOC_HINT;
    r.candidate = UINT32_MAX - 1;
    CHOOSE(AC_DEF_OK, UINT32_MAX - 2);
    WARD_CHECK(!ac_defaults_parse(S("UID_MIN 10\nUID_MAX 13"), 8, &d, NULL));
    r = standard;
    CHOOSE(AC_DEF_OK, 11);
    WARD_CHECK(!ac_defaults_parse(S(""), 7, &d, NULL));
    CHOOSE(AC_DEF_MISSING, 0);
    WARD_CHECK(!ac_defaults_parse(ranges, 2, &d, NULL));
    WARD_CHECK(ac_defaults_allocate(&d, &index_data, &r, NULL) == AC_DEF_ARGUMENT);
    WARD_CHECK(ac_defaults_allocate(NULL, &index_data, &r, &proposed) == AC_DEF_ARGUMENT);
    WARD_CHECK(ac_defaults_allocate(&d, NULL, &r, &proposed) == AC_DEF_ARGUMENT);
    WARD_CHECK(ac_defaults_allocate(&d, &index_data, NULL, &proposed) == AC_DEF_ARGUMENT);
    d.values[AC_DEF_UID_MAX].value = 5;
    CHOOSE(AC_DEF_CONFLICT, 0);
    d.values[AC_DEF_UID_MAX].value = UINT32_MAX;
    CHOOSE(AC_DEF_RANGE, 0);
    d.values[AC_DEF_UID_MAX].value = 15;
    index_data.rows[AC_PASSWD][1].id = UINT32_MAX;
    CHOOSE(AC_DEF_RANGE, 0);
    index_data.used[AC_PASSWD] = AC_ROWS;
    CHOOSE(AC_DEF_LIMIT, 0);
    memset(&index_data, 0, sizeof(index_data));
    CHOOSE(AC_DEF_MISSING, 0);
#undef CHOOSE
    return 0;
}

int main(void)
{
    WARD_CHECK(!parsing() && !choose());
    return 0;
}
