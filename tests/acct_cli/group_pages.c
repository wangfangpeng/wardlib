/* In-memory standard-table fixtures. No system databases, identity lookup,
 * platform credentials, or workspace mutations participate. */
#include "api_groups.h"
#include "ward_test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    ac_image image;
    ac_table logical, physical, scratch;
} pages;

#define USERS                                                                                      \
    "root:x:0:0::/:/sh\na:x:1:10::/:/sh\nb:x:2:10::/:/sh\nc:x:3:10::/:/sh\nd:x:4:10::/:/"          \
    "sh\ne:x:5:10::/:/sh\n"
#define SHADOW "root:!:::::::\na:!:::::::\nb:!:::::::\nc:!:::::::\nd:!:::::::\ne:!:::::::\n"
#define GROUP "root:x:0:\nwork:x:0010:e,b,c,a,d\nlast:x:20:root,c,d"
#define PUBLIC                                                                                     \
    "root:x:0:\nwork:x:0010:e,b\nwork:x:0010:c,a\nwork:x:0010:d\nlast:x:20:root,c\nlast:x:20:d"
#define PRIVATE "last:!::d,c,root\nwork:!:c:a,b,c,d,e\nroot:!::"

static void set(ac_table *t, const char *text)
{
    t->length = strlen(text);
    memcpy(t->bytes, text, t->length);
}

static void seed(pages *p, int gshadow)
{
    memset(p, 0, sizeof(*p));
    ac_table *t = p->image.tables;
    p->image.gshadow = gshadow;
    set(&t[AC_PASSWD], USERS);
    set(&t[AC_SHADOW], SHADOW);
    set(&p->logical, GROUP);
    if (gshadow)
        set(&t[AC_GSHADOW], PRIVATE);
}

static int equal(const ac_table *a, const ac_table *b)
{
    return a->length == b->length && !memcmp(a->bytes, b->bytes, a->length);
}

static int roundtrip(pages *p, unsigned limit, size_t expected)
{
    size_t rows = 0;
    WARD_CHECK(ad_groups_pack(&p->logical, limit, &p->physical, &rows) == ACCT_OK &&
               rows == expected);
    ac_table *group = &p->image.tables[AC_GROUP];
    *group = p->physical;
    p->image.split = 1;
    rows = 0;
    WARD_CHECK(ad_groups_unpack(&p->image, limit, &p->scratch, &rows) == ACCT_OK &&
               rows == expected);
    WARD_CHECK(!p->image.split && equal(group, &p->logical) && !p->scratch.length);
    WARD_CHECK(ad_groups_pack(group, limit, &p->scratch, NULL) == ACCT_OK &&
               equal(&p->physical, &p->scratch));
    return 0;
}

static int known(pages *p)
{
    for (int g = 0; g < 2; ++g) {
        seed(p, g);
        for (unsigned lf = 0; lf < 2; ++lf) {
            if (lf)
                set(&p->logical, GROUP "\n");
            WARD_CHECK(!roundtrip(p, 2, 6));
            set(&p->scratch, lf ? PUBLIC "\n" : PUBLIC);
            WARD_CHECK(equal(&p->scratch, &p->physical));
            WARD_CHECK(!roundtrip(p, 0, 3) && equal(&p->physical, &p->logical));
            WARD_CHECK(!roundtrip(p, 3, 4));
            if (g) {
                set(&p->scratch, PRIVATE);
                WARD_CHECK(equal(&p->scratch, &p->image.tables[AC_GSHADOW]));
            }
        }
    }
    return 0;
}

static int reject(pages *p, unsigned limit, acct_rc expected)
{
    ac_table *group = &p->image.tables[AC_GROUP];
    p->physical = *group;
    p->image.split = 1;
    size_t rows = 100;
    WARD_CHECK(ad_groups_unpack(&p->image, limit, &p->scratch, &rows) == expected && !rows);
    WARD_CHECK(p->image.split && !memcmp(group, &p->physical, sizeof(*group)));
    return 0;
}

static int malformed(pages *p)
{
    static const char *const bad[] = {"",
                                      "root:x:0:\nwork:x:10:a\n\n",
                                      "root:x:0:\nwork:x:10:a\r\n",
                                      "root:x:0:\nwork:x:10:a,b,c", /* unsplit at a limit of two */
                                      "root:x:0:\nwork:x:10:a,b\nwork:x:10:c,d,e",
                                      "root:x:0:\nwork:x:10:a\nwork:x:10:b,c",
                                      "root:x:0:\nwork:x:10:a,b\nwork:x:10:",
                                      "root:x:0:\nwork:x:10:\nwork:x:10:b",
                                      "root:x:0:\nwork:x:10:a,b\nwork:x:10:b",
                                      "root:x:0:\nwork:x:10:a,a",
                                      "root:x:0:\nwork:x:10:a,b\nwork:x:10:missing",
                                      "root:x:0:\nwork:!:10:a,b\nwork:!:10:c",
                                      "root:x:0:\nwork:x:10:a,b\nwork::10:c",
                                      "root:x:0:\nwork:x:10:a,b\nwork:x:010:c",
                                      "root:x:0:\nwork:x:10:a,b\nwork:x:11:c",
                                      "root:x:0:\nwork:x:10:a,b\npeer:x:10:c",
                                      "root:x:0:\nwork:x:10:a,b\npeer:x:11:\nwork:x:10:d",
                                      "root:x:0:\nwork:x:10:a,\nwork:x:10:b",
                                      "root:x:0:\nwork:x:11:a,b"};
    seed(p, 0);
    ac_table *t = p->image.tables;
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        set(&t[AC_GROUP], bad[i]);
        WARD_CHECK(!reject(p, 2, ACCT_FORMAT));
    }
    set(&t[AC_GROUP], PUBLIC);
    WARD_CHECK(!reject(p, 0, ACCT_FORMAT) && !reject(p, 1, ACCT_FORMAT) &&
               !reject(p, 3, ACCT_FORMAT));
    t[AC_GROUP].bytes[6] = 0;
    WARD_CHECK(!reject(p, 2, ACCT_FORMAT));
    set(&t[AC_GROUP], PUBLIC);
    set(&t[AC_GSHADOW], PRIVATE);
    WARD_CHECK(!reject(p, 2, ACCT_FORMAT)); /* disabled companion */
    p->image.gshadow = 1;
    static const char *const companions[] = {
        "root:!::\nwork:!::a,b,c,d,e",                            /* missing last */
        "root:!::\nwork:!::a,b,c,d\nlast:!::c,d,root",            /* membership mismatch */
        "root:!::\nwork:!::a,b,c\nwork:!::d,e\nlast:!::c,d,root", /* split companion */
        "root:!::\nwork:!:missing:a,b,c,d,e\nlast:!::c,d,root"};
    for (size_t i = 0; i < sizeof(companions) / sizeof(*companions); ++i) {
        set(&t[AC_GSHADOW], companions[i]);
        WARD_CHECK(!reject(p, 2, ACCT_FORMAT));
    }
    set(&t[AC_GSHADOW], PRIVATE);
    t[AC_SHADOW].length = 0;
    WARD_CHECK(!reject(p, 2, ACCT_FORMAT));
    set(&t[AC_SHADOW], SHADOW);
    t[AC_PASSWD].length = AC_TABLE_BYTES + 1;
    WARD_CHECK(!reject(p, 2, ACCT_LIMIT));
    static const char *const invalid[] = {
        "",           "g:x:1:a,a",   "g:x:1:a,c,a",     "g:x:1:a\nh:x:1:b", "g:x:1:a\ng:x:2:b",
        "g:x:1:a,,c", "g:!:1:a,b,c", "g:x:1:a\ng:x:1:c"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
        size_t rows = 99;
        set(&p->logical, invalid[i]);
        WARD_CHECK(ad_groups_pack(&p->logical, 2, &p->physical, &rows) == ACCT_FORMAT && !rows &&
                   !p->physical.length && !p->physical.bytes[0]);
    }
    return 0;
}

static int args(pages *p)
{
    seed(p, 0);
    size_t n = 1;
    WARD_CHECK(ad_groups_pack(&p->logical, AC_MEMBERS + 1, &p->physical, &n) == ACCT_INVALID && !n);
    WARD_CHECK(ad_groups_pack(&p->logical, 1, &p->logical, NULL) == ACCT_INVALID);
    WARD_CHECK(ad_groups_pack(NULL, 0, &p->physical, NULL) == ACCT_INVALID);
    WARD_CHECK(ad_groups_pack(&p->logical, 0, NULL, NULL) == ACCT_INVALID);
    WARD_CHECK(ad_groups_unpack(&p->image, 1, NULL, NULL) == ACCT_INVALID);
    WARD_CHECK(ad_groups_unpack(NULL, 1, &p->scratch, NULL) == ACCT_INVALID);
    WARD_CHECK(ad_groups_unpack(&p->image, 1, &p->image.tables[AC_GSHADOW], NULL) == ACCT_INVALID);
    WARD_CHECK(!reject(p, 65, ACCT_INVALID));
    p->logical.length = AC_TABLE_BYTES + 1;
    WARD_CHECK(ad_groups_pack(&p->logical, 0, &p->physical, NULL) == ACCT_LIMIT);
    return 0;
}

static void append(ac_table *t, const char *s)
{
    size_t n = strlen(s);
    if (n > sizeof(t->bytes) - t->length)
        abort();
    memcpy(t->bytes + t->length, s, n);
    t->length += n;
}

static void repeat(ac_table *t, char c, size_t n)
{
    if (n > sizeof(t->bytes) - t->length)
        abort();
    memset(t->bytes + t->length, c, n);
    t->length += n;
}

/* The synthetic root is one of the 64 users and a member of the only
 * group. At limit=1 all 64 physical lines are needed for that one group. */
static int roster(pages *p)
{
    for (unsigned count = 63; count <= 64; ++count) {
        seed(p, 0);
        ac_table *t = p->image.tables;
        set(&t[AC_PASSWD], "root:x:0:0::/:/sh\n");
        set(&t[AC_SHADOW], "root:!:::::::\n");
        set(&p->logical, "root:x:0:root");
        for (unsigned i = 1; i < count; ++i) {
            char line[128];
            int n = snprintf(line, sizeof(line), "u%u:x:%u:0::/:/sh\n", i, i);
            WARD_CHECK(n > 0 && (size_t)n < sizeof(line));
            append(&t[AC_PASSWD], line);
            n = snprintf(line, sizeof(line), "u%u:!:::::::\n", i);
            WARD_CHECK(n > 0 && (size_t)n < sizeof(line));
            append(&t[AC_SHADOW], line);
            n = snprintf(line, sizeof(line), ",u%u", i);
            WARD_CHECK(n > 0 && (size_t)n < sizeof(line));
            append(&p->logical, line);
        }
        for (int gshadow = 0; gshadow <= 1; ++gshadow) {
            p->image.gshadow = gshadow;
            if (gshadow) {
                size_t prefix = strlen("root:x:0:");
                size_t length = p->logical.length - prefix;
                ac_table *shadow = &t[AC_GSHADOW];
                set(shadow, "root:!::");
                memcpy(shadow->bytes + shadow->length, p->logical.bytes + prefix, length);
                shadow->length += length;
            }
            for (unsigned limit = 0; limit <= 64; ++limit) {
                size_t rows = limit ? (count + limit - 1) / limit : 1;
                WARD_CHECK(!roundtrip(p, limit, rows));
            }
        }
        if (count == 64) {
            size_t rows = 9;
            WARD_CHECK(!roundtrip(p, 1, 64));
            t[AC_GROUP] = p->physical;
            append(&t[AC_GROUP], "\nextra:x:1:");
            append(&t[AC_GSHADOW], "\nextra:!::");
            WARD_CHECK(!reject(p, 1, ACCT_LIMIT));
            ac_table *logical = &p->logical;
            size_t original = logical->length;
            append(logical, "\nextra:x:1:");
            WARD_CHECK(ad_groups_pack(logical, 1, &p->physical, &rows) == ACCT_LIMIT && !rows &&
                       !p->physical.length && !p->physical.bytes[0]);
            WARD_CHECK(!roundtrip(p, 2, 33));
            logical->length = original;
            append(logical, ",more");
            WARD_CHECK(ad_groups_pack(logical, 64, &p->physical, NULL) == ACCT_LIMIT);
        }
    }
    return 0;
}

static int bytes(pages *p)
{
    ac_table *logical = &p->logical;
    ac_table *physical = &p->image.tables[AC_GROUP];
    for (size_t n = AC_TABLE_BYTES - 1; n <= AC_TABLE_BYTES; ++n) {
        /* Two independent rows, at the logical and physical table bound. */
        seed(p, 0);
        logical->length = 0;
        repeat(logical, 'a', AC_LINE_BYTES - strlen(":x:0:"));
        append(logical, ":x:0:\n");
        repeat(logical, 'b', AC_LINE_BYTES - strlen(":x:10:"));
        append(logical, ":x:10:\n");
        WARD_CHECK(logical->length == AC_TABLE_BYTES);
        logical->length = n;
        WARD_CHECK(!roundtrip(p, 0, 2) && p->physical.length == n);
    }
    for (size_t n = AC_TABLE_BYTES - 1; n <= AC_TABLE_BYTES + 1u; ++n) {
        /* One extra copy of the long group prefix when limit=1. The
         * logical input itself is always comfortably below table capacity. */
        seed(p, 0);
        set(logical, "root:x:0:\n");
        repeat(logical, 'x', 65514);
        append(logical, ":x:10:a,b\n");
        size_t used = logical->length + 65514 + strlen(":x:10:");
        repeat(logical, 'f', n - used - strlen(":x:11:\n"));
        append(logical, ":x:11:\n");
        if (n <= AC_TABLE_BYTES) {
            WARD_CHECK(!roundtrip(p, 1, 4) && p->physical.length == n);
        } else {
            size_t rows = 123;
            WARD_CHECK(ad_groups_pack(logical, 1, &p->physical, &rows) == ACCT_LIMIT && !rows &&
                       !p->physical.length && !p->physical.bytes[0]);
        }
    }
    for (size_t n = AC_LINE_BYTES - 1; n <= AC_LINE_BYTES + 1u; ++n) {
        seed(p, 0);
        set(&p->image.tables[AC_PASSWD], "root:x:0:0::/:/sh\na:x:1:0::/:/sh\nb:x:2:0::/:/sh");
        set(&p->image.tables[AC_SHADOW], "root:!:::::::\na:!:::::::\nb:!:::::::");
        size_t prefix = n - strlen(":x:0:a,b");
        repeat(physical, 'q', prefix);
        append(physical, ":x:0:a\n");
        repeat(physical, 'q', prefix);
        append(physical, ":x:0:b\n");
        logical->length = 0;
        repeat(logical, 'q', prefix);
        append(logical, ":x:0:a,b\n");
        if (n <= AC_LINE_BYTES) {
            WARD_CHECK(ad_groups_unpack(&p->image, 1, &p->scratch, NULL) == ACCT_OK &&
                       equal(physical, logical));
            WARD_CHECK(!roundtrip(p, 1, 2));
        } else {
            WARD_CHECK(!reject(p, 1, ACCT_LIMIT));
            WARD_CHECK(ad_groups_pack(logical, 1, &p->physical, NULL) == ACCT_LIMIT);
        }
    }
    return 0;
}

int main(void)
{
    pages *p = calloc(1, sizeof(*p));
    WARD_CHECK(p);
    int rc = known(p) || malformed(p) || args(p) || roster(p) || bytes(p);
    free(p);
    return rc;
}
