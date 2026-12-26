#include "identity.h"
#include "ward_test.h"

#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define DOMAIN ((ac_domain){5, 9, 12})
#define OP(code) ((ac_id_edit){.op = (code)})
#define RENAME(s) ((ac_id_edit){.op = AC_RENAME, .name = S(s)})
#define NUMBER(n) ((ac_id_edit){.op = AC_RENUMBER, .uid = (n)})

/* An invalid transition must not even advance a cursor or change an unused slot. */
#define REJECT(call, code)                                                                         \
    do {                                                                                           \
        memcpy(saved, &book, sizeof(book));                                                        \
        WARD_CHECK((call) == (code));                                                              \
        WARD_CHECK(!memcmp(saved, &book, sizeof(book)));                                           \
    } while (0)

static ac_id_map book, checkpoint;
static unsigned char saved[sizeof(book)];
static ac_scratch scratch;

static void fixture(ac_span files[AC_TABLES])
{
    files[AC_PASSWD] = S("root:x:0:0:::\na:x:7:0:::\nb:x:8:0:::");
    files[AC_SHADOW] = S("a::::::::\nb::::::::\nroot:!:::::::");
    files[AC_GROUP] = S("root:x:0:a,b");
    files[AC_GSHADOW] = S("root:!:root:b,a");
}

static int reset_fixture(void)
{
    ac_span files[AC_TABLES];
    fixture(files);
    memset(&book, 0, sizeof(book));
    WARD_CHECK(ac_id_seed(&book, DOMAIN, files, 1, 0, &scratch) == AC_ID_OK);
    WARD_CHECK(book.count == 3 && book.version.issued == 3 && book.version.epoch == 3);
    WARD_CHECK(!scratch.used[AC_PASSWD] && !scratch.rows[AC_PASSWD][0].name.data);
    return 0;
}

static int seed_and_verify(void)
{
    ac_span files[AC_TABLES];
    fixture(files);
    REJECT(ac_id_seed(&book, ((ac_domain){0}), files, 1, 0, &scratch), AC_ID_ARGUMENT);
    REJECT(ac_id_seed(&book, DOMAIN, files, 1, 0, NULL), AC_ID_ARGUMENT);
    REJECT(ac_id_seed(&book, DOMAIN, NULL, 1, 0, &scratch), AC_ID_ARGUMENT);
    REJECT(ac_id_seed(&book, DOMAIN, files, 0, 0, &scratch), AC_ID_INVALID);
    files[AC_SHADOW] = S("root:!:::::::");
    REJECT(ac_id_seed(&book, DOMAIN, files, 1, 0, &scratch), AC_ID_INVALID);
    fixture(files);
    files[AC_GSHADOW] = S("root:!:root:missing");
    REJECT(ac_id_seed(&book, DOMAIN, files, 1, 0, &scratch), AC_ID_INVALID);
    fixture(files);
    char mutable[] = "root:x:0:0:::\na:x:7:0:::\nb:x:8:0:::";
    files[AC_PASSWD] = S(mutable);
    WARD_CHECK(ac_id_seed(&book, DOMAIN, files, 1, 0, &scratch) == AC_ID_OK);
    memset(mutable, 0, sizeof(mutable));
    ac_id_snapshot a;
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK && a.target.uid == 7);
    fixture(files);
    REJECT(ac_id_seed(&book, DOMAIN, files, 1, 0, &scratch), AC_ID_CONFLICT);
    checkpoint = book;
    files[AC_PASSWD] = S("b:x:8:0:::\na:x:7:0:::\nroot:x:0:0:::");
    WARD_CHECK(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch) == AC_ID_OK);
    files[AC_PASSWD] = S("b:x:7:0:::\na:x:8:0:::\nroot:x:0:0:::");
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_CONFLICT);
    files[AC_GROUP] = S("root:x:0:");
    files[AC_GSHADOW] = (ac_span){0};
    files[AC_PASSWD] = S("root:x:0:0:::\na:x:7:0:::\nc:x:8:0:::");
    files[AC_SHADOW] = S("root:!:::::::\na::::::::\nc:!:::::::");
    REJECT(ac_id_verify(&book, &checkpoint, files, 0, 0, &scratch), AC_ID_CONFLICT);
    files[AC_PASSWD] = S("root:x:0:0:::");
    REJECT(ac_id_verify(&book, &checkpoint, files, 0, 0, &scratch), AC_ID_INVALID);
    files[AC_SHADOW] = S("root:!:::::::");
    REJECT(ac_id_verify(&book, &checkpoint, files, 0, 0, &scratch), AC_ID_CONFLICT);
    fixture(files);
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, NULL), AC_ID_ARGUMENT);
    scratch.used[AC_PASSWD] = 2;
    scratch.rows[AC_PASSWD][1].name = S("prior");
    ++checkpoint.version.epoch;
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_CONFLICT);
    WARD_CHECK(!scratch.used[AC_PASSWD] && !scratch.rows[AC_PASSWD][1].name.data);
    return 0;
}

static int rename_and_reuse(void)
{
    WARD_CHECK(!reset_fixture());
    ac_id_snapshot first, now;
    WARD_CHECK(ac_id_read(&book, S("a"), &first) == AC_ID_OK);
    const ac_owner original = first.target.owner;
    WARD_CHECK(ac_id_apply(&book, &first, RENAME("new")) == AC_ID_OK);
    WARD_CHECK(ac_id_bound(&book, original) == AC_ID_OK);
    REJECT(ac_id_apply(&book, &first, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_read(&book, S("new"), &now) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &now, RENAME("a")) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &now) == AC_ID_OK);
    WARD_CHECK(now.target.credential == first.target.credential &&
               now.target.uid == first.target.uid);
    WARD_CHECK(now.version.epoch == first.version.epoch + 2);
    REJECT(ac_id_apply(&book, &first, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    const ac_id_snapshot before_uid = now;
    WARD_CHECK(ac_id_apply(&book, &now, NUMBER(99)) == AC_ID_OK);
    REJECT(ac_id_apply(&book, &before_uid, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_read(&book, S("a"), &now) == AC_ID_OK && now.target.uid == 99);
    WARD_CHECK(ac_id_bound(&book, original) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &now, NUMBER(7)) == AC_ID_OK);
    REJECT(ac_id_apply(&book, &before_uid, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_read(&book, S("a"), &now) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &now, OP(AC_REMOVE)) == AC_ID_OK);
    WARD_CHECK(ac_id_bound(&book, original) == AC_ID_CONFLICT);
    WARD_CHECK(ac_id_read(&book, S("a"), &now) == AC_ID_MISSING);
    WARD_CHECK(!now.target.owner.serial && !now.target.size && !now.version.epoch);
    WARD_CHECK(ac_id_read(&book, S("b"), &now) == AC_ID_OK && now.target.uid == 8);
    REJECT(ac_id_add(&book, first.version, S("a"), 7), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_add(&book, book.version, S("a"), 7) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &now) == AC_ID_OK);
    WARD_CHECK(now.target.uid == 7 && now.target.credential == first.target.credential);
    WARD_CHECK(now.target.owner.account > first.version.issued);
    WARD_CHECK(now.target.owner.serial != original.serial);
    WARD_CHECK(ac_id_bound(&book, original) == AC_ID_CONFLICT);
    WARD_CHECK(ac_id_bound(&book, now.target.owner) == AC_ID_OK);
    REJECT(ac_id_apply(&book, &first, OP(AC_RUNTIME)), AC_ID_CONFLICT);
    /* Even a coincident version or a refreshed epoch cannot rebind an old identity. */
    first.version = book.version;
    REJECT(ac_id_apply(&book, &first, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_apply(&book, &now, OP(AC_REMOVE)) == AC_ID_OK);
    WARD_CHECK(book.version.issued == now.target.owner.account);
    WARD_CHECK(ac_id_add(&book, book.version, S("a"), 7) == AC_ID_OK);
    WARD_CHECK(ac_id_bound(&book, now.target.owner) == AC_ID_CONFLICT);
    return 0;
}

static int version_conflicts(void)
{
    WARD_CHECK(!reset_fixture());
    ac_id_snapshot a, b, updated;
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("b"), &b) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_CREDENTIAL)) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &updated) == AC_ID_OK);
    WARD_CHECK(updated.target.credential == 2 && updated.version.epoch == a.version.epoch + 1);
    WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_OK);
    REJECT(ac_id_apply(&book, &b, OP(AC_REMOVE)), AC_ID_CONFLICT);
    REJECT(ac_id_apply(&book, &a, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    a.version = book.version;
    REJECT(ac_id_apply(&book, &a, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    a = updated;
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_RUNTIME)) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &updated) == AC_ID_OK);
    WARD_CHECK(updated.version.epoch == a.version.epoch && updated.target.runtime == 2);
    REJECT(ac_id_apply(&book, &a, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    REJECT(ac_id_apply(&book, &a, OP(AC_RUNTIME)), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_OK);
    a = updated;
    ++a.target.owner.domain.id;
    WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_CONFLICT);
    REJECT(ac_id_apply(&book, &a, OP(AC_REMOVE)), AC_ID_CONFLICT);
    a = updated;
    ++a.target.owner.account;
    WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_CONFLICT);
    REJECT(ac_id_apply(&book, &a, OP(AC_REMOVE)), AC_ID_CONFLICT);
    a = updated;
    ++a.target.uid;
    REJECT(ac_id_apply(&book, &a, OP(AC_REMOVE)), AC_ID_CONFLICT);
    a = updated;
    a.target.name[0] = 'z';
    REJECT(ac_id_apply(&book, &a, OP(AC_REMOVE)), AC_ID_CONFLICT);
    a = updated;
    ++a.version.domain.id;
    REJECT(ac_id_add(&book, a.version, S("free"), 9), AC_ID_CONFLICT);
    a = updated;
    ++a.version.issued;
    REJECT(ac_id_add(&book, a.version, S("free"), 9), AC_ID_CONFLICT);
    return 0;
}

static int domain_and_state(void)
{
    WARD_CHECK(!reset_fixture());
    ac_id_snapshot a, first;
    WARD_CHECK(ac_id_read(&book, S("a"), &first) == AC_ID_OK);
    a = first;
    ++a.version.domain.root;
    ++a.target.owner.domain.root;
    REJECT(ac_id_apply(&book, &a, OP(AC_REMOVE)), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_CONFLICT);
    a = first;
    ++a.version.domain.ns;
    ++a.target.owner.domain.ns;
    REJECT(ac_id_apply(&book, &a, OP(AC_REMOVE)), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_CONFLICT);
    WARD_CHECK(ac_id_reconfigure(&book, first.version) == AC_ID_OK);
    WARD_CHECK(book.version.config == 2 && book.version.epoch == 4);
    REJECT(ac_id_apply(&book, &first, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    REJECT(ac_id_reconfigure(&book, first.version), AC_ID_CONFLICT);
    a = first;
    a.version.epoch = book.version.epoch;
    REJECT(ac_id_add(&book, a.version, S("free"), 9), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_read(&book, S("a"), &first) == AC_ID_OK);
    a = first;
    const ac_id_op events[] = {AC_DISABLE, AC_MARK, AC_ENABLE, AC_UNMARK};
    const int disabled[] = {1, 1, 0, 0}, marked[] = {0, 1, 1, 0};
    for (size_t i = 0; i < sizeof(events) / sizeof(events[0]); ++i) {
        WARD_CHECK(ac_id_apply(&book, &a, OP(events[i])) == AC_ID_OK);
        REJECT(ac_id_apply(&book, &a, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
        a.version = book.version;
        REJECT(ac_id_apply(&book, &a, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
        WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
        WARD_CHECK(a.target.disabled == disabled[i] && a.target.marked == marked[i]);
        WARD_CHECK(a.target.credential == 1 && ac_id_bound(&book, first.target.owner) == AC_ID_OK);
        REJECT(ac_id_apply(&book, &a, OP(events[i])), AC_ID_DUPLICATE);
    }
    REJECT(ac_id_apply(&book, &first, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_RUNTIME)) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_CREDENTIAL)) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_MARK)) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_DISABLE)) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    WARD_CHECK(a.target.credential == 2 && a.target.runtime == 2 && a.target.disabled &&
               a.target.marked);
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_REMOVE)) == AC_ID_OK);
    WARD_CHECK(ac_id_add(&book, book.version, S("a"), 7) == AC_ID_OK);
    WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_CONFLICT);
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    WARD_CHECK(a.target.credential == 1 && a.target.runtime == 1 && !a.target.disabled &&
               !a.target.marked);
    return 0;
}

static int import_limits(void)
{
    memset(&book, 0, sizeof(book));
    ac_span f[AC_TABLES] = {0};
    char pw[320], sp[320], key[AC_ID_NAME_MAX + 2];
    memset(key, 'k', sizeof(key));
    f[AC_GROUP] = S("root:x:0:");
    REJECT(ac_id_seed(NULL, DOMAIN, f, 0, 0, &scratch), AC_ID_ARGUMENT);
    const ac_id_version headers[] = {
        {.domain = DOMAIN}, {.epoch = 1}, {.issued = 1}, {.config = 1}};
    for (size_t i = 0; i < sizeof(headers) / sizeof(headers[0]); ++i) {
        book.version = headers[i];
        REJECT(ac_id_seed(&book, DOMAIN, f, 0, 0, &scratch), AC_ID_CONFLICT);
    }
    book.version = (ac_id_version){0};
    const ac_subject residue[] = {{.uid = 1},
                                  {.size = 1},
                                  {.credential = 1},
                                  {.runtime = 1},
                                  {.marked = 1},
                                  {.disabled = 1},
                                  {.owner = {.account = 1}},
                                  {.name = {'x'}},
                                  {.name = {[AC_ID_NAME_MAX - 1] = 'z'}}};
    for (size_t i = 0; i < sizeof(residue) / sizeof(residue[0]); ++i) {
        book.rows[AC_ROWS - 1] = residue[i];
        REJECT(ac_id_seed(&book, DOMAIN, f, 0, 0, &scratch), AC_ID_CONFLICT);
    }
    book.rows[AC_ROWS - 1] = (ac_subject){0};
    book.rows[1].owner.serial = 7;
    REJECT(ac_id_seed(&book, DOMAIN, f, 0, 0, &scratch), AC_ID_CONFLICT);
    book.rows[1].owner.serial = 0;
    static char oversized[AC_LINE_BYTES + 1];
    memset(oversized, 'x', sizeof(oversized));
    f[AC_PASSWD] = (ac_span){oversized, sizeof(oversized)};
    REJECT(ac_id_seed(&book, DOMAIN, f, 0, 0, &scratch), AC_ID_LIMIT);
    for (int n = AC_ID_NAME_MAX + 1; n >= AC_ID_NAME_MAX; --n) {
        key[n] = '\0';
        int np = snprintf(pw, sizeof(pw), "root:x:0:0:::\n%s:x:42:0:::", key);
        int ns = snprintf(sp, sizeof(sp), "root:!:::::::\n%s:!:::::::", key);
        WARD_CHECK(np > 0 && (size_t)np < sizeof(pw) && ns > 0 && (size_t)ns < sizeof(sp));
        f[AC_PASSWD] = (ac_span){pw, (size_t)np};
        f[AC_SHADOW] = (ac_span){sp, (size_t)ns};
        if (n > AC_ID_NAME_MAX) {
            REJECT(ac_id_seed(&book, DOMAIN, f, 0, 0, &scratch), AC_ID_LIMIT);
            WARD_CHECK(!scratch.rows[AC_PASSWD][0].name.data);
        } else {
            WARD_CHECK(ac_id_seed(&book, DOMAIN, f, 0, 0, &scratch) == AC_ID_OK);
            checkpoint = book;
            WARD_CHECK(ac_id_verify(&book, &checkpoint, f, 0, 0, &scratch) == AC_ID_OK);
        }
    }
    return 0;
}

static int bad_edits(void)
{
    WARD_CHECK(!reset_fixture());
    ac_id_snapshot root, a;
    WARD_CHECK(ac_id_read(&book, S("root"), &root) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    REJECT(ac_id_apply(&book, &root, OP(AC_NO_EDIT)), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &root, OP(AC_EDIT_END)), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &root, OP(AC_REMOVE)), AC_ID_PROTECTED);
    REJECT(ac_id_apply(&book, &root, NUMBER(55)), AC_ID_PROTECTED);
    REJECT(ac_id_apply(&book, &root, RENAME("admin")), AC_ID_PROTECTED);
    REJECT(ac_id_apply(&book, &a, RENAME("root")), AC_ID_PROTECTED);
    REJECT(ac_id_apply(&book, &a, RENAME("b")), AC_ID_DUPLICATE);
    REJECT(ac_id_apply(&book, &a, RENAME("+bad")), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &a, NUMBER(0)), AC_ID_PROTECTED);
    REJECT(ac_id_apply(&book, &a, NUMBER(8)), AC_ID_DUPLICATE);
    REJECT(ac_id_apply(&book, &a, NUMBER(UINT32_MAX)), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &a, OP(AC_NO_EDIT)), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, NULL, OP(AC_REMOVE)), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &a, ((ac_id_edit){.op = AC_REMOVE, .uid = 42})), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &a, ((ac_id_edit){.op = AC_CREDENTIAL, .name = S("x")})),
           AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &a, ((ac_id_edit){.op = AC_REMOVE, .name = {NULL, 1}})),
           AC_ID_ARGUMENT);
    REJECT(ac_id_add(&book, a.version, S("a"), 11), AC_ID_DUPLICATE);
    REJECT(ac_id_add(&book, a.version, S("other"), 7), AC_ID_DUPLICATE);
    REJECT(ac_id_add(&book, a.version, S("bad:key"), 11), AC_ID_ARGUMENT);
    REJECT(ac_id_add(&book, a.version, S("x\0y"), 11), AC_ID_ARGUMENT);
    REJECT(ac_id_add(&book, a.version, S("root"), 11), AC_ID_PROTECTED);
    REJECT(ac_id_add(&book, a.version, S("free"), 0), AC_ID_PROTECTED);
    REJECT(ac_id_add(&book, a.version, S("free"), UINT64_MAX), AC_ID_ARGUMENT);
    WARD_CHECK(ac_id_read(NULL, S("a"), &a) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_id_read(&book, S(""), &a) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_id_read(&book, S("a"), NULL) == AC_ID_ARGUMENT);
    const ac_id_op flags[] = {AC_DISABLE, AC_MARK, AC_ENABLE, AC_UNMARK};
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i) {
        WARD_CHECK(ac_id_apply(&book, &root, OP(flags[i])) == AC_ID_OK);
        REJECT(ac_id_apply(&book, &root, OP(AC_CREDENTIAL)), AC_ID_CONFLICT);
        WARD_CHECK(ac_id_read(&book, S("root"), &root) == AC_ID_OK && !root.target.uid);
        WARD_CHECK(root.target.disabled == (i < 2) && root.target.marked == (i == 1 || i == 2));
    }
    WARD_CHECK(ac_id_apply(&book, &root, OP(AC_CREDENTIAL)) == AC_ID_OK);
    return 0;
}

static int limits(void)
{
    WARD_CHECK(!reset_fixture());
    ac_id_snapshot a;
    char name[AC_ID_NAME_MAX + 1];
    memset(name, 'z', sizeof(name));
    ac_span long_name = {name, sizeof(name)};
    ac_span missing = {NULL, sizeof(name)};
    WARD_CHECK(ac_id_read(&book, long_name, &a) == AC_ID_LIMIT);
    WARD_CHECK(ac_id_read(&book, missing, &a) == AC_ID_ARGUMENT);
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    REJECT(ac_id_add(&book, a.version, missing, 9), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &a, ((ac_id_edit){.op = AC_RENAME, .name = missing})),
           AC_ID_ARGUMENT);
    REJECT(ac_id_add(&book, a.version, long_name, 9), AC_ID_LIMIT);
    REJECT(ac_id_apply(&book, &a, ((ac_id_edit){.op = AC_RENAME, .name = long_name})), AC_ID_LIMIT);
    WARD_CHECK(ac_id_add(&book, a.version, S(name), UINT32_MAX - 1) == AC_ID_OK);
    WARD_CHECK(ac_id_read(&book, S(name), &a) == AC_ID_OK && a.target.size == AC_ID_NAME_MAX);
    for (size_t i = book.count; i < AC_ROWS; ++i) {
        char key[16];
        int n = snprintf(key, sizeof(key), "user%zu", i);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(key));
        WARD_CHECK(ac_id_add(&book, book.version, (ac_span){key, (size_t)n}, i + 100) == AC_ID_OK);
    }
    REJECT(ac_id_add(&book, book.version, S("extra"), 999), AC_ID_LIMIT);
    WARD_CHECK(ac_id_read(&book, S("user63"), &a) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_REMOVE)) == AC_ID_OK);
    WARD_CHECK(ac_id_add(&book, book.version, S("user63"), 163) == AC_ID_OK);
    WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_CONFLICT);
    book.version.epoch = UINT64_MAX - 1;
    WARD_CHECK(ac_id_add(&book, book.version, S("full"), 1122) == AC_ID_LIMIT);
    WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &a, OP(AC_REMOVE)) == AC_ID_OK);
    WARD_CHECK(book.version.epoch == UINT64_MAX);
    REJECT(ac_id_reconfigure(&book, book.version), AC_ID_LIMIT);
    REJECT(ac_id_add(&book, book.version, S("a"), 7), AC_ID_LIMIT);
    WARD_CHECK(ac_id_read(&book, S("b"), &a) == AC_ID_OK);
    REJECT(ac_id_apply(&book, &a, OP(AC_CREDENTIAL)), AC_ID_LIMIT);
    book.rows[0].runtime = UINT64_MAX;
    WARD_CHECK(ac_id_read(&book, S("root"), &a) == AC_ID_OK);
    REJECT(ac_id_apply(&book, &a, OP(AC_NO_EDIT)), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &a, OP(AC_EDIT_END)), AC_ID_ARGUMENT);
    REJECT(ac_id_apply(&book, &a, OP(AC_RUNTIME)), AC_ID_LIMIT);
    return 0;
}

static int reject_rollback(void)
{
    WARD_CHECK(!reset_fixture());
    ac_span files[AC_TABLES];
    fixture(files);
    ac_id_snapshot old;
    WARD_CHECK(ac_id_read(&book, S("b"), &old) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&book, &old, OP(AC_REMOVE)) == AC_ID_OK);
    WARD_CHECK(ac_id_add(&book, book.version, S("b"), 8) == AC_ID_OK);
    checkpoint = book;
    WARD_CHECK(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch) == AC_ID_OK);
    REJECT(ac_id_verify(&book, NULL, files, 1, 0, &scratch), AC_ID_ARGUMENT);
    REJECT(ac_id_verify(&book, &book, files, 1, 0, &scratch), AC_ID_ARGUMENT);
    book.rows[2].owner = old.target.owner;
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_CONFLICT);
    book = checkpoint;
    book.rows[2].name[0] = 'c';
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_CONFLICT);
    book = checkpoint;
    ++book.rows[1].runtime;
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_CONFLICT);
    book = checkpoint;
    ++book.version.epoch;
    checkpoint = book;
    --book.count;
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_CONFLICT);
    book = checkpoint;
    book.rows[0].marked = 1;
    book.rows[1].disabled = 1;
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_INVALID);
    book = checkpoint;
    ++book.rows[0].credential;
    ++book.rows[1].credential;
    REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_INVALID);
    return 0;
}

static int damaged_metadata(void)
{
    ac_span files[AC_TABLES];
    fixture(files);
    for (int i = 0; i < 31; ++i) {
        WARD_CHECK(!reset_fixture());
        ac_id_snapshot a;
        WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_OK);
        checkpoint = book;
        switch (i) {
        case 0:
            book.rows[0].uid = 9;
            break;
        case 1:
            book.rows[1].owner.domain.id++;
            break;
        case 2:
            book.rows[1].owner.account = 0;
            break;
        case 3:
            book.rows[1].owner.serial = 0;
            break;
        case 4:
            book.rows[1].credential = 0;
            break;
        case 5:
            book.rows[1].runtime = 0;
            break;
        case 6:
            book.rows[1].name[0] = 'b';
            break;
        case 7:
            book.rows[1].uid = 8;
            break;
        case 8:
            book.rows[2].owner = book.rows[1].owner;
            break;
        case 9:
            book.version.issued--;
            break;
        case 10:
            book.version.epoch--;
            break;
        case 11:
            book.count = AC_ROWS + 1;
            break;
        case 12:
            book.rows[2].credential = UINT64_MAX;
            break;
        case 13:
            book.rows[2].uid = UINT32_MAX;
            break;
        case 14:
            book.version.domain.id = 0;
            break;
        case 15:
            book.rows[1].owner.serial++;
            break;
        case 16:
            book.rows[0].uid = 11;
            book.rows[0].name[0] = 'g';
            break;
        case 17:
            book.version.config = 0;
            break;
        case 18:
            book.version.config++;
            break;
        case 19:
            book.version.epoch = 5;
            book.rows[2].marked = 2;
            break;
        case 20:
            book.version.epoch = 5;
            book.rows[1].disabled = 2;
            break;
        case 21:
            book.version.domain.ns = 0;
            break;
        case 22:
            book.rows[2].size = 0;
            break;
        case 23:
            book.count = 0;
            break;
        case 24:
            book.count--;
            break;
        case 25:
            book.rows[1].owner.serial = 4;
            break;
        case 26:
            ++book.rows[1].credential;
            break;
        case 27:
            book.rows[1].disabled = 1;
            break;
        case 28:
            book.version.epoch = 5;
            book.rows[1].owner.serial = 3;
            break;
        case 29:
            book.version.epoch = 6;
            book.version.issued = 4;
            book.rows[1].owner.serial = 3;
            book.rows[2].owner = (ac_owner){DOMAIN, 4, 4};
            break;
        default:
            book.rows[2].owner.account++;
            break;
        }
        REJECT(ac_id_reconfigure(&book, a.version), AC_ID_INVALID);
        REJECT(ac_id_verify(&book, &checkpoint, files, 1, 0, &scratch), AC_ID_INVALID);
        REJECT(ac_id_apply(&book, &a, OP(AC_REMOVE)), AC_ID_INVALID);
        REJECT(ac_id_add(&book, a.version, S("new"), 77), AC_ID_INVALID);
        WARD_CHECK(ac_id_bound(&book, a.target.owner) == AC_ID_INVALID);
        WARD_CHECK(ac_id_read(&book, S("a"), &a) == AC_ID_INVALID && !a.target.size);
    }
    return 0;
}

/* Enumerate every prefix of five events for two synthetic accounts. A runtime
 * change on one must not invalidate a pending operation on the other. */
enum { WALK_DEPTH = 5 };
typedef enum {
    MOVE_NAME,
    MOVE_ID,
    ROTATE,
    TOUCH,
    TOGGLE_DISABLE,
    TOGGLE_MARK,
    RECREATE,
    CONFIG_CHANGE,
    TOUCH_OTHER,
    WALK_EVENTS
} walk_event;

typedef struct {
    ac_id_map states[WALK_DEPTH + 1], probe;
    size_t transitions, stale, live, recreated;
} walk_context;

static int walk(walk_context *ctx, unsigned depth, unsigned active_name)
{
    if (depth == WALK_DEPTH)
        return 0;
    const ac_span names[] = {S("a"), S("c")};
    const ac_id_map *parent = &ctx->states[depth];
    ac_id_map *next = &ctx->states[depth + 1];
    ac_id_snapshot a, other;
    WARD_CHECK(ac_id_read(parent, names[active_name], &a) == AC_ID_OK);
    WARD_CHECK(ac_id_read(parent, S("b"), &other) == AC_ID_OK);
    for (int event = 0; event < WALK_EVENTS; ++event) {
        *next = *parent;
        unsigned name = active_name;
        ac_id_edit edit = OP(AC_NO_EDIT);
        switch (event) {
        case MOVE_NAME:
            name = 1 - active_name;
            edit = (ac_id_edit){.op = AC_RENAME, .name = names[name]};
            break;
        case MOVE_ID:
            edit = NUMBER(a.target.uid == 7 ? 9 : 7);
            break;
        case ROTATE:
            edit = OP(AC_CREDENTIAL);
            break;
        case TOUCH:
            edit = OP(AC_RUNTIME);
            break;
        case TOGGLE_DISABLE:
            edit = OP(a.target.disabled ? AC_ENABLE : AC_DISABLE);
            break;
        case TOGGLE_MARK:
            edit = OP(a.target.marked ? AC_UNMARK : AC_MARK);
            break;
        case RECREATE:
            edit = OP(AC_REMOVE);
            break;
        case CONFIG_CHANGE:
            WARD_CHECK(ac_id_reconfigure(next, a.version) == AC_ID_OK);
            break;
        case TOUCH_OTHER:
            WARD_CHECK(ac_id_apply(next, &other, OP(AC_RUNTIME)) == AC_ID_OK);
            break;
        default:
            return 1;
        }
        if (edit.op != AC_NO_EDIT)
            WARD_CHECK(ac_id_apply(next, &a, edit) == AC_ID_OK);
        int replaced = event == RECREATE;
        if (replaced) {
            WARD_CHECK(ac_id_add(next, next->version, names[name], a.target.uid) == AC_ID_OK);
            ++ctx->recreated;
        }
        ++ctx->transitions;
        WARD_CHECK(ac_id_bound(next, a.target.owner) == (replaced ? AC_ID_CONFLICT : AC_ID_OK));
        ac_id_snapshot fresh;
        WARD_CHECK(ac_id_read(next, names[name], &fresh) == AC_ID_OK);
        unsigned commits = (event == TOUCH || event == TOUCH_OTHER) ? 0U : (replaced ? 2U : 1U);
        WARD_CHECK(fresh.version.epoch == a.version.epoch + commits);
        WARD_CHECK(fresh.version.issued == a.version.issued + (unsigned)replaced);
        WARD_CHECK(fresh.version.config == a.version.config + (event == CONFIG_CHANGE));
        WARD_CHECK(fresh.target.credential ==
                   (replaced ? 1 : a.target.credential + (event == ROTATE)));
        WARD_CHECK(fresh.target.runtime == (replaced ? 1 : a.target.runtime + (event == TOUCH)));
        WARD_CHECK(fresh.target.disabled ==
                   (replaced ? 0 : a.target.disabled ^ (event == TOGGLE_DISABLE)));
        WARD_CHECK(fresh.target.marked ==
                   (replaced ? 0 : a.target.marked ^ (event == TOGGLE_MARK)));
        for (int second = 0; second < 2; ++second) {
            const ac_id_snapshot *pending = second ? &other : &a;
            memcpy(&ctx->probe, next, sizeof(*next));
            ac_id_result r = ac_id_apply(&ctx->probe, pending, OP(AC_RUNTIME));
            if (event == (second ? TOUCH : TOUCH_OTHER)) {
                WARD_CHECK(r == AC_ID_OK);
                ++ctx->live;
            } else {
                WARD_CHECK(r == AC_ID_CONFLICT && !memcmp(&ctx->probe, next, sizeof(*next)));
                ++ctx->stale;
            }
        }
        WARD_CHECK(!walk(ctx, depth + 1, name));
    }
    return 0;
}

static int interleavings(void)
{
    static walk_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    WARD_CHECK(!reset_fixture());
    ctx.states[0] = book;
    WARD_CHECK(!walk(&ctx, 0, 0));
    WARD_CHECK(ctx.transitions == 66429 && ctx.recreated == 7381);
    WARD_CHECK(ctx.stale == 118096 && ctx.live == 14762);
    return 0;
}

int main(void)
{
    WARD_CHECK(!seed_and_verify());
    WARD_CHECK(!rename_and_reuse());
    WARD_CHECK(!version_conflicts());
    WARD_CHECK(!domain_and_state());
    WARD_CHECK(!import_limits());
    WARD_CHECK(!bad_edits());
    WARD_CHECK(!limits());
    WARD_CHECK(!reject_rollback());
    WARD_CHECK(!damaged_metadata());
    WARD_CHECK(!interleavings());
    return 0;
}
