#include "image.h"
#include "ward_test.h"

#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
#define EDIT(k, n, ...) ((ac_change){.kind = (k), .name = S(n), __VA_ARGS__})
#define DO(x) WARD_CHECK(!change((x), AC_ID_OK))
#define DENY(x, y) WARD_CHECK(!change((x), (y)))

static ac_image book, next, before, empty;
static ac_scratch scratch;
static const ac_domain realm = {1, 2, 3};
static const ac_span tables[AC_TABLES] = {
    S("root:x:0:0::/:/bin/sh\nalpha:x:7:8:::\nbeta:x:9:8:Beta::"),
    S("alpha:!:1:0:90:7:::\nbeta:!:::::::\nroot:!:::::::"), S("root:x:0:\nusers:x:8:alpha,beta"),
    S("users:!:alpha:beta,alpha\nroot:!::")};

static int start(void)
{
    WARD_CHECK(ac_image_import(&book, realm, tables, 1, 0, &scratch) == AC_ID_OK);
    before = book;
    WARD_CHECK(ac_image_check(&book, &before.ids, &scratch) == AC_ID_OK);
    return 0;
}
static int has(ac_kind k, ac_span want)
{
    ac_span actual = ac_image_table(&book, k);
    return actual.size == want.size && !memcmp(actual.data, want.data, want.size);
}
static int change(ac_change op, ac_id_result expected)
{
    memcpy(&before, &book, sizeof(before));
    memset(&next, 0xff, sizeof(next));
    ac_id_result got = ac_image_rewrite(&book, &op, &next, &scratch);
    WARD_CHECK(got == expected);
    WARD_CHECK(!memcmp(&before, &book, sizeof(book)));
    WARD_CHECK(!scratch.used[0] && !scratch.rows[0][0].name.data);
    if (got == AC_ID_OK) {
        WARD_CHECK(next.ids.version.epoch == book.ids.version.epoch + 1);
        book = next;
        WARD_CHECK(ac_image_check(&book, &next.ids, &scratch) == AC_ID_OK);
    } else {
        WARD_CHECK(!memcmp(&next, &empty, sizeof(next)));
    }
    return 0;
}
static int accounts(void)
{
    WARD_CHECK(!start());
    ac_owner original = book.ids.rows[1].owner;
    ac_history_row *h = &book.history[1];
    ac_span saved = S("alpha:7:1:.............\n");
    h->length = saved.size;
    memcpy(h->data, saved.data, saved.size);
    DO(EDIT(AC_USER_NAME, "alpha", .value = S("gamma")));
    WARD_CHECK(ac_id_bound(&book.ids, original) == AC_ID_OK);
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:8:gamma,beta\n")));
    WARD_CHECK(has(AC_GSHADOW, S("users:!:gamma:beta,gamma\nroot:!::\n")));
    WARD_CHECK(has(AC_SHADOW, S("gamma:!:1:0:90:7:::\nbeta:!:::::::\nroot:!:::::::\n")));
    DO(EDIT(AC_USER_ID, "gamma", .id = 100));
    ac_span renamed = S("gamma:100:1:.............\n");
    WARD_CHECK(h->length == renamed.size && !memcmp(h->data, renamed.data, renamed.size));
    DO(EDIT(AC_USER_AGE, "gamma", .field = 5, .value = S("31")));
    DO(EDIT(AC_USER_AGE, "beta", .field = 3, .value = S("0")));
    WARD_CHECK(has(AC_SHADOW, S("gamma:!:1:0:31:7:::\nbeta:!:0::::::\nroot:!:::::::\n")));
    WARD_CHECK(ac_id_bound(&book.ids, original) == AC_ID_OK);
    DO(EDIT(AC_USER_DROP, "gamma", .id = 0));
    WARD_CHECK(ac_id_bound(&book.ids, original) == AC_ID_CONFLICT);
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:8:beta\n")));
    WARD_CHECK(has(AC_GSHADOW, S("users:!::beta\nroot:!::\n")));
    DO(EDIT(AC_USER_CREATE, "alpha", .id = 7, .primary = 8));
    ac_history_row *fresh = &book.history[2];
    ac_span clean = S("alpha:7:0:\n");
    WARD_CHECK(fresh->length == clean.size && !memcmp(fresh->data, clean.data, clean.size));
    WARD_CHECK(fresh->owner.account != original.account);
    WARD_CHECK(has(AC_PASSWD, S("root:x:0:0::/:/bin/sh\nbeta:x:9:8:Beta::\nalpha:x:7:8:::\n")));
    WARD_CHECK(has(AC_SHADOW, S("beta:!:0::::::\nroot:!:::::::\nalpha:!:::::::\n")));
    WARD_CHECK(ac_id_bound(&book.ids, original) == AC_ID_CONFLICT);
    DENY(EDIT(AC_USER_CREATE, "someone", .id = 19, .primary = 42), AC_ID_INVALID);
    DENY(EDIT(AC_USER_CREATE, "alpha", .id = 1), AC_ID_DUPLICATE);
    DENY(EDIT(AC_USER_ID, "beta", .id = 7), AC_ID_DUPLICATE);
    DENY(EDIT(AC_USER_NAME, "beta", .value = S("root")), AC_ID_PROTECTED);
    DENY(EDIT(AC_USER_PRIMARY, "root", .id = 8), AC_ID_PROTECTED);
    DENY(EDIT(AC_USER_DROP, "missing", .id = 0), AC_ID_MISSING);
    DENY(EDIT(AC_USER_DROP, "root", .id = 0), AC_ID_PROTECTED);
    return 0;
}
static int supplementary(void)
{
    WARD_CHECK(!start());
    DO(EDIT(AC_GROUP_CREATE, "staff", .id = 90));
    DO(EDIT(AC_USER_GROUPS, "alpha", .value = S("staff")));
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:8:beta\nstaff:x:90:alpha\n")));
    WARD_CHECK(has(AC_GSHADOW, S("users:!:alpha:beta\nroot:!::\nstaff:!::alpha\n")));
    DO(EDIT(AC_USER_APPEND_GROUPS, "beta", .value = S("staff,users")));
    DO(EDIT(AC_USER_REMOVE_GROUPS, "beta", .value = S("staff")));
    DO(EDIT(AC_USER_GROUPS, "alpha", .value = S("")));
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:8:beta\nstaff:x:90:\n")));
    DO(EDIT(AC_USER_HOME, "alpha", .value = S("/home/alpha")));
    DO(EDIT(AC_USER_SHELL, "alpha", .value = S("/bin/sh")));
    WARD_CHECK(
        has(AC_PASSWD,
            S("root:x:0:0::/:/bin/sh\nalpha:x:7:8::/home/alpha:/bin/sh\nbeta:x:9:8:Beta::\n")));
    DENY(EDIT(AC_USER_GROUPS, "alpha", .value = S("none")), AC_ID_MISSING);
    DENY(EDIT(AC_USER_GROUPS, "alpha", .value = S("users,users")), AC_ID_DUPLICATE);
    DENY(EDIT(AC_USER_GROUPS, "alpha", .value = S("users,")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_GROUPS, "alpha", .value = S("users,,staff")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_APPEND_GROUPS, "alpha", .value = S("")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_APPEND_GROUPS, "alpha", .value = S("root")), AC_ID_PROTECTED);
    DENY(EDIT(AC_USER_SHELL, "root", .value = S("/bin/sh")), AC_ID_PROTECTED);
    DENY(EDIT(AC_USER_HOME, "root", .value = S("/home/other")), AC_ID_PROTECTED);
    DENY(EDIT(AC_USER_GROUPS, "root", .value = S("users")), AC_ID_PROTECTED);
    DENY(EDIT(AC_USER_HOME, "beta", .value = S("/a/../b")), AC_ID_ARGUMENT);
    return 0;
}

static int individual_members(void)
{
    WARD_CHECK(!start());
    DO(EDIT(AC_USER_COMMENT, "alpha", .value = S("A. User")));
    WARD_CHECK(
        has(AC_PASSWD, S("root:x:0:0::/:/bin/sh\nalpha:x:7:8:A. User::\nbeta:x:9:8:Beta::\n")));
    DENY(EDIT(AC_USER_COMMENT, "alpha", .value = S("x:y")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_GROUP_ADD_MEMBER, "users", .value = S("beta")), AC_ID_DUPLICATE);
    DENY(EDIT(AC_GROUP_ADD_MEMBER, "users", .value = S("missing")), AC_ID_INVALID);
    DENY(EDIT(AC_GROUP_REMOVE_MEMBER, "users", .value = S("root")), AC_ID_PROTECTED);
    DENY(EDIT(AC_GROUP_ADD_MEMBER, "users", .value = S("root")), AC_ID_PROTECTED);
    DENY(EDIT(AC_GROUP_MEMBERS, "users", .value = S("alpha,root")), AC_ID_PROTECTED);
    DENY(EDIT(AC_GROUP_ADMINS, "users", .value = S("root")), AC_ID_PROTECTED);
    DO(EDIT(AC_GROUP_REMOVE_MEMBER, "users", .value = S("alpha")));
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:8:beta\n")));
    WARD_CHECK(has(AC_GSHADOW, S("users:!:alpha:beta\nroot:!::\n")));
    DO(EDIT(AC_GROUP_REMOVE_MEMBER, "users", .value = S("beta")));
    DO(EDIT(AC_GROUP_ADD_MEMBER, "users", .value = S("alpha")));
    DO(EDIT(AC_GROUP_ADD_MEMBER, "users", .value = S("beta")));
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:8:alpha,beta\n")));
    WARD_CHECK(has(AC_GSHADOW, S("users:!:alpha:alpha,beta\nroot:!::\n")));
    return 0;
}

static int groups(void)
{
    WARD_CHECK(!start());
    DO(EDIT(AC_GROUP_CREATE, "tools", .id = 44));
    DO(EDIT(AC_GROUP_NAME, "tools", .value = S("edit")));
    DO(EDIT(AC_GROUP_MEMBERS, "edit", .value = S("alpha,beta")));
    DO(EDIT(AC_GROUP_ADMINS, "edit", .value = S("beta")));
    DO(EDIT(AC_USER_PRIMARY, "alpha", .id = 44));
    DO(EDIT(AC_GROUP_ID, "edit", .id = 49));
    WARD_CHECK(has(AC_PASSWD, S("root:x:0:0::/:/bin/sh\nalpha:x:7:49:::\nbeta:x:9:8:Beta::\n")));
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:8:alpha,beta\nedit:x:49:alpha,beta\n")));
    WARD_CHECK(has(AC_GSHADOW, S("users:!:alpha:beta,alpha\nroot:!::\nedit:!:beta:alpha,beta\n")));
    DENY(EDIT(AC_GROUP_DROP, "edit", .id = 0), AC_ID_CONFLICT);
    DENY(EDIT(AC_GROUP_ID, "edit", .id = 8), AC_ID_DUPLICATE);
    DENY(EDIT(AC_GROUP_NAME, "edit", .value = S("users")), AC_ID_DUPLICATE);
    DENY(EDIT(AC_GROUP_MEMBERS, "edit", .value = S("alpha,alpha")), AC_ID_INVALID);
    DENY(EDIT(AC_GROUP_MEMBERS, "edit", .value = S("nobody")), AC_ID_INVALID);
    DENY(EDIT(AC_GROUP_ADMINS, "edit", .value = S("alpha,")), AC_ID_INVALID);
    DENY(EDIT(AC_GROUP_DROP, "root", .id = 0), AC_ID_PROTECTED);
    DENY(EDIT(AC_GROUP_ID, "users", .id = 0), AC_ID_PROTECTED);
    DENY(EDIT(AC_GROUP_CREATE, "root", .id = 2), AC_ID_PROTECTED);
    DENY(EDIT(AC_GROUP_ID, "missing", .id = 2), AC_ID_MISSING);
    DO(EDIT(AC_USER_PRIMARY, "alpha", .id = 8));
    DO(EDIT(AC_GROUP_DROP, "edit", .id = 0));
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:8:alpha,beta\n")));
    return 0;
}
static int boundaries(void)
{
    WARD_CHECK(!start());
    DENY(EDIT(AC_USER_AGE, "alpha", .field = 2, .value = S("1")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_AGE, "alpha", .field = 8, .value = S("12:9")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_AGE, "alpha", .field = 4, .value = S("x")), AC_ID_INVALID);
    DENY(EDIT(AC_USER_AGE, "alpha", .field = 8, .value = S("123\nextra")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_GROUP_MEMBERS, "users", .value = S("alpha\0")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_ID, "alpha", .id = UINT32_MAX), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_ID, "alpha", .id = 10, .primary = 8), AC_ID_ARGUMENT);
    DENY(EDIT(AC_GROUP_NAME, "users", .value = S("bad:name")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_NAME, "alpha", .value = S("+bad")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_DROP, "alpha", .field = 3), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_DROP, "alpha", .value = S("x")), AC_ID_ARGUMENT);
    DENY(EDIT(AC_USER_DROP, "alpha", .id = 1), AC_ID_ARGUMENT);
    DENY(EDIT(AC_EDIT_BOUND, "alpha", .id = 0), AC_ID_ARGUMENT);
    static char large[AC_LINE_BYTES];
    memset(large, '1', sizeof(large));
    DENY(EDIT(AC_USER_AGE, "alpha", .field = 5, .value = {large, sizeof(large)}), AC_ID_LIMIT);
    ac_span source[AC_TABLES] = {
        tables[0], tables[1], S("root:x:0:\nusers:x:8:alpha\nusers:x:8:beta"), {0}};
    WARD_CHECK(ac_image_import(&book, realm, source, 0, 1, &scratch) == AC_ID_OK);
    DENY(EDIT(AC_GROUP_REMOVE_MEMBER, "users", .value = S("alpha")), AC_ID_CONFLICT);
    DENY(EDIT(AC_USER_GROUPS, "alpha", .value = S("users")), AC_ID_CONFLICT);
    DENY(EDIT(AC_GROUP_ADMINS, "users", .value = S("alpha")), AC_ID_INVALID);
    DENY(EDIT(AC_GROUP_MEMBERS, "users", .value = S("alpha")), AC_ID_CONFLICT);
    DO(EDIT(AC_USER_NAME, "alpha", .value = S("a")));
    DO(EDIT(AC_GROUP_ID, "users", .id = 404));
    WARD_CHECK(has(AC_GROUP, S("root:x:0:\nusers:x:404:a\nusers:x:404:beta\n")));
    WARD_CHECK(!book.tables[AC_GSHADOW].length);
    book.ids.rows[1].uid = 77;
    DENY(EDIT(AC_USER_ID, "a", .id = 12), AC_ID_CONFLICT);
    WARD_CHECK(!start());
    book.history[1].length = 0;
    DENY(EDIT(AC_USER_ID, "beta", .id = 12), AC_ID_INVALID);
    WARD_CHECK(!start());
    book.history[1].owner.account++;
    DENY(EDIT(AC_USER_ID, "beta", .id = 12), AC_ID_CONFLICT);
    WARD_CHECK(!start());
    book.tables[AC_SHADOW].length = AC_TABLE_BYTES + 1;
    DENY(EDIT(AC_USER_ID, "beta", .id = 12), AC_ID_INVALID);
    WARD_CHECK(!start());
    book.ids.version.epoch = UINT64_MAX;
    DENY(EDIT(AC_USER_PRIMARY, "beta", .id = 8), AC_ID_LIMIT);
    source[0] = (ac_span){NULL, AC_TABLE_BYTES + 1};
    WARD_CHECK(ac_image_import(&next, realm, source, 0, 1, &scratch) == AC_ID_LIMIT);
    WARD_CHECK(ac_image_rewrite(&book, NULL, &book, &scratch) == AC_ID_ARGUMENT);
    ac_image_clear(&book);
    WARD_CHECK(!memcmp(&book, &empty, sizeof(book)));
    return 0;
}

int main(void)
{
    WARD_CHECK(!accounts());
    WARD_CHECK(!groups());
    WARD_CHECK(!individual_members());
    WARD_CHECK(!supplementary());
    WARD_CHECK(!boundaries());
    return 0;
}
