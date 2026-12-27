#include "sort.h"
#include "ward_test.h"

#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})

static ac_image source, before, out, empty;
static ac_scratch index_data, zero;
static const ac_domain realm = {1, 2, 3};

static const ac_span input[AC_TABLES] = {
    S("bob:x:010:020:Bob:/b:/bin/z\nroot:x:0:0::/:/bin/sh\n"
      "upper:x:4294967294:4294967294:::\nalice:x:2:3:Alice::"),
    S("upper:!:::::::\nalice:!:01:2:40:3:0::\nbob:*:0::::::\nroot:!:::::::"),
    S("staff:x:020:alice,bob\nhigh:x:4294967294:\nusers:x:3:alice\nroot:x:0:"),
    S("users:!:bob:alice\nroot:!::\nstaff:!:bob,alice:bob,alice\nhigh:!::")};
static const ac_span ordered[AC_TABLES] = {
    S("root:x:0:0::/:/bin/sh\nalice:x:2:3:Alice::\nbob:x:010:020:Bob:/b:/bin/z\n"
      "upper:x:4294967294:4294967294:::\n"),
    S("root:!:::::::\nalice:!:01:2:40:3:0::\nbob:*:0::::::\nupper:!:::::::\n"),
    S("root:x:0:\nusers:x:3:alice\nstaff:x:020:alice,bob\nhigh:x:4294967294:\n"),
    S("root:!::\nusers:!:bob:alice\nstaff:!:bob,alice:bob,alice\nhigh:!::\n")};

static int start(void)
{
    WARD_CHECK(!ac_image_import(&source, realm, input, 1, 0, &index_data));
    ac_history_row *h = &source.history[0];
    ac_span sample = S("bob:10:1:.............\n");
    h->length = sample.size;
    memcpy(h->data, sample.data, sample.size);
    before = source;
    WARD_CHECK(!ac_image_check(&source, &before.ids, &index_data));
    return 0;
}

static int attempt(ac_kind kind, ac_id_result want)
{
    memcpy(&before, &source, sizeof(source));
    memset(&out, 0xa5, sizeof(out));
    memset(&index_data, 0xa5, sizeof(index_data));
    WARD_CHECK(ac_sort_image(&source, kind, &out, &index_data) == want);
    WARD_CHECK(!memcmp(&before, &source, sizeof(before)) &&
               !memcmp(&index_data, &zero, sizeof(zero)));
    if (want != AC_ID_OK) {
        WARD_CHECK(!memcmp(&out, &empty, sizeof(out)));
        return 0;
    }
    WARD_CHECK(!ac_image_check(&out, &before.ids, &index_data));
    WARD_CHECK(source.gshadow == out.gshadow && source.split == out.split &&
               !memcmp(source.history, out.history, sizeof(out.history)));
    ac_kind other = kind == AC_PASSWD ? AC_GROUP : AC_PASSWD;
    WARD_CHECK(!memcmp(&source.tables[other], &out.tables[other], sizeof(ac_table)) &&
               !memcmp(&source.tables[other + 1], &out.tables[other + 1], sizeof(ac_table)));
    return 0;
}

static int has(ac_kind kind, ac_span expected)
{
    ac_span actual = ac_image_table(&out, kind);
    return actual.size == expected.size && !memcmp(actual.data, expected.data, expected.size);
}

static int pairs(void)
{
    WARD_CHECK(!start());
    ac_owner owner = source.history[0].owner;
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_OK));
    WARD_CHECK(has(AC_PASSWD, ordered[AC_PASSWD]) && has(AC_SHADOW, ordered[AC_SHADOW]));
    WARD_CHECK(has(AC_GROUP, input[AC_GROUP]) && has(AC_GSHADOW, input[AC_GSHADOW]));
    WARD_CHECK(!ac_id_bound(&out.ids, owner) && out.ids.rows[0].uid == 10);
    source = out;
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_OK));
    WARD_CHECK(has(AC_PASSWD, ordered[AC_PASSWD]) && has(AC_SHADOW, ordered[AC_SHADOW]));
    source = out;
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_OK));
    for (int i = 0; i < AC_TABLES; ++i)
        WARD_CHECK(has((ac_kind)i, ordered[i]));
    WARD_CHECK(!start());
    source.split = 1;
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_OK));
    WARD_CHECK(has(AC_GROUP, ordered[AC_GROUP]) && has(AC_GSHADOW, ordered[AC_GSHADOW]));
    WARD_CHECK(has(AC_PASSWD, input[AC_PASSWD]) && has(AC_SHADOW, input[AC_SHADOW]));
    source = out;
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_OK));
    for (int i = 0; i < AC_TABLES; ++i)
        WARD_CHECK(has((ac_kind)i, ordered[i]));

    /* Further edits must locate the same owner despite the new file order. */
    ac_change rename = {.kind = AC_USER_NAME, .name = S("bob"), .value = S("renamed")};
    WARD_CHECK(!ac_image_rewrite(&out, &rename, &source, &index_data));
    ac_span moved = S("renamed:10:1:.............\n");
    WARD_CHECK(!ac_id_bound(&source.ids, owner) && source.history[0].length == moved.size &&
               !memcmp(source.history[0].data, moved.data, moved.size));
    WARD_CHECK(!start());
    source.gshadow = 0;
    source.tables[AC_GSHADOW] = (ac_table){0};
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_OK));
    WARD_CHECK(has(AC_GROUP, ordered[AC_GROUP]) && !out.tables[AC_GSHADOW].length);
    return 0;
}

static int invalid(void)
{
    WARD_CHECK(!start());
    WARD_CHECK(ac_sort_image(&source, AC_GROUP, NULL, &index_data) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_sort_image(&source, AC_GROUP, &source, &index_data) == AC_ID_ARGUMENT &&
               !memcmp(&source, &before, sizeof(source)));
    out = source;
    WARD_CHECK(ac_sort_image(NULL, AC_PASSWD, &out, &index_data) == AC_ID_ARGUMENT &&
               !memcmp(&out, &empty, sizeof(out)));
    out = source;
    WARD_CHECK(ac_sort_image(&source, AC_GROUP, &out, NULL) == AC_ID_ARGUMENT &&
               !memcmp(&out, &empty, sizeof(out)));
    WARD_CHECK(!attempt(AC_SHADOW, AC_ID_ARGUMENT));
    WARD_CHECK(!attempt(AC_GSHADOW, AC_ID_ARGUMENT));
    WARD_CHECK(!attempt(AC_TABLES, AC_ID_ARGUMENT));
    source.tables[AC_PASSWD].length = AC_TABLE_BYTES + 1;
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_INVALID));
    WARD_CHECK(!start());
    source.ids.rows[0].uid = 44;
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_CONFLICT));
    WARD_CHECK(!start());
    source.history[0].owner = source.history[1].owner;
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_CONFLICT));
    WARD_CHECK(!start());
    source.history[0].length = sizeof(source.history[0].data) + 1;
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_INVALID));
    WARD_CHECK(!start());
    source.history[4].length = 1;
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_INVALID));
    WARD_CHECK(!start());
    source.tables[AC_SHADOW].bytes[0] = 'z';
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_INVALID));
    WARD_CHECK(!start());
    source.tables[AC_GROUP].bytes[0] = 'z';
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_INVALID));
    WARD_CHECK(!start());
    source.gshadow = 0;
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_INVALID));
    WARD_CHECK(!start());
    memset(source.tables[AC_SHADOW].bytes, 'a', AC_LINE_BYTES + 1);
    source.tables[AC_SHADOW].length = AC_LINE_BYTES + 1;
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_LIMIT));

    ac_span split[] = {
        input[AC_PASSWD], input[AC_SHADOW],
        S("staff:x:020:bob\nhigh:x:4294967294:\nusers:x:3:alice\nroot:x:0:\nstaff:x:20:alice"),
        input[AC_GSHADOW]};
    WARD_CHECK(!ac_image_import(&source, realm, split, 1, 1, &index_data));
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_CONFLICT));
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_CONFLICT));
    source.split = 0;
    WARD_CHECK(!attempt(AC_GROUP, AC_ID_INVALID));
    return 0;
}

/* A valid file filling the entire table but lacking its last LF cannot be
 * rewritten in place. Check both the primary and partner capacity failure. */
static int full(ac_kind table)
{
    static char bytes[AC_TABLE_BYTES];
    ac_span files[] = {S("late:x:9:0:::\nroot:x:0:0:::\nmid:x:1:0:::"),
                       S("late:!:::::::\nroot:!:::::::\nmid:!:::::::"),
                       S("root:x:0:"),
                       {0}};
    ac_span first = table == AC_PASSWD ? S("late:x:9:0:") : S("late:");
    ac_span second = table == AC_PASSWD ? S("root:x:0:0:") : S("root:");
    ac_span last = table == AC_PASSWD ? S("mid:x:1:0:::") : S("mid:!:::::::");
    ac_span tail = table == AC_PASSWD ? S("::\n") : S(":::::::\n");
    memset(bytes, 'X', sizeof(bytes));
    memcpy(bytes, first.data, first.size);
    memcpy(bytes + AC_LINE_BYTES + 1 - tail.size, tail.data, tail.size);
    memcpy(bytes + AC_LINE_BYTES + 1, second.data, second.size);
    for (size_t n = sizeof(bytes); n >= sizeof(bytes) - 1; --n) {
        memcpy(bytes + n - last.size - tail.size, tail.data, tail.size);
        memcpy(bytes + n - last.size, last.data, last.size);
        files[table] = (ac_span){bytes, n};
        WARD_CHECK(!ac_image_import(&source, realm, files, 0, 0, &index_data));
        WARD_CHECK(!attempt(AC_GROUP, AC_ID_OK));
        WARD_CHECK(!attempt(AC_PASSWD, n == sizeof(bytes) ? AC_ID_LIMIT : AC_ID_OK));
    }
    WARD_CHECK(out.tables[table].length == AC_TABLE_BYTES &&
               out.tables[table].bytes[AC_TABLE_BYTES - 1] == '\n');
    return 0;
}

static int max_rows(void)
{
    char names[AC_ROWS][16], users[AC_ROWS * 40], shadows[AC_ROWS * 40];
    for (unsigned i = 0; i < AC_ROWS; ++i) {
        int n = snprintf(names[i], sizeof(names[i]), "test%u", i);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(names[i]));
    }
    memcpy(names[0], "root", 5);
    size_t a = 0, b = 0;
    for (unsigned i = 0; i < AC_ROWS; ++i) {
        unsigned uid = AC_ROWS - i - 1, other = (i + 13) % AC_ROWS;
        int n = snprintf(users + a, sizeof(users) - a, "%s:x:%u:0:::\n", names[uid], uid);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(users) - a);
        a += (size_t)n;
        n = snprintf(shadows + b, sizeof(shadows) - b, "%s:!:%u::::::\n", names[other], other);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(shadows) - b);
        b += (size_t)n;
    }
    const ac_span files[AC_TABLES] = {{users, a}, {shadows, b}, S("root:x:0:"), {0}};
    WARD_CHECK(!ac_image_import(&source, realm, files, 0, 0, &index_data));
    WARD_CHECK(!attempt(AC_PASSWD, AC_ID_OK));
    const ac_span result[AC_TABLES] = {
        ac_image_table(&out, AC_PASSWD), ac_image_table(&out, AC_SHADOW), files[AC_GROUP], {0}};
    WARD_CHECK(!ac_index_files(result, 0, 0, &index_data).error);
    WARD_CHECK(index_data.used[AC_PASSWD] == AC_ROWS && index_data.used[AC_SHADOW] == AC_ROWS);
    for (size_t i = 0; i < AC_ROWS; ++i) {
        ac_ref *primary = &index_data.rows[AC_PASSWD][i];
        ac_span partner = index_data.rows[AC_SHADOW][i].name;
        WARD_CHECK(primary->id == i && primary->name.size == partner.size &&
                   !memcmp(primary->name.data, partner.data, partner.size));
        WARD_CHECK(out.ids.rows[i].uid == AC_ROWS - 1 - i);
    }
    memset(&index_data, 0, sizeof(index_data));
    return 0;
}

int main(void)
{
    WARD_CHECK(!pairs() && !invalid() && !full(AC_PASSWD) && !full(AC_SHADOW) && !max_rows());
    return 0;
}
