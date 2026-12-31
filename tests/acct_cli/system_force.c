/* Dedicated monitor for isolated synthetic workspaces. No option, environment
 * variable, executable name or file can select this grant in the CLI. */
#include "api_disk.h"
#include "cli/executor.h"
#include "ward_test.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define S(s) ((ac_span){s, sizeof(s) - 1})
#define N(a) (sizeof(a) / sizeof((a)[0]))
#define LIMITS "GID_MIN 1000\nGID_MAX 1010\nSYS_GID_MIN 995\nSYS_GID_MAX 999\n"
typedef struct {
    unsigned mask, reference;
    uint64_t gid;
    char *argv[10];
} sample;

#define SYS_GID(id, mask, code, gid, ...) {mask, code, gid, {__VA_ARGS__, NULL}},
static const sample vectors[] = {
#include "../acct/group_sysgid_vectors.inc"
};
#undef SYS_GID
_Static_assert(N(vectors) == 56, "frozen system GID probes");

typedef struct {
    acct_config cfg;
    acct_actor a;
    acct_domain *d;
    uint64_t epoch;
    unsigned reads, revoke;
} fixture;

static acct_rc current(void *ctx, acct_actor *out)
{
    fixture *f = ctx;
    *out = f->a;
    if (++f->reads == f->revoke)
        ++out->grant;
    return ACCT_OK;
}

static int settings(int fd, const char *text)
{
    int file =
        openat(fd, "login.defs", O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_TRUNC, 0600);
    size_t length = strlen(text);
    WARD_CHECK(file >= 0 && write(file, text, length) == (ssize_t)length);
    return close(file);
}

static int reopen(fixture *f)
{
    acct_close(&f->d);
    WARD_CHECK(!f->d && acct_open(&f->cfg, &f->d) == ACCT_OK);
    return 0;
}

static int finish(fixture *f)
{
    acct_close(&f->d);
    WARD_CHECK(!f->d);
    return close(f->cfg.fd);
}

static int start(fixture *f, unsigned mask)
{
    char path[] = "system-groups.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_DIRECTORY | O_CLOEXEC | O_RDONLY | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, ACCT_GSHADOW) == ACCT_OK && !settings(fd, LIMITS));
    f->a = (acct_actor){.role = ACCT_ADMIN,
                        .service = 2,
                        .session = 3,
                        .grant = 4,
                        .now = 5,
                        .expires = 500,
                        .allowed = AC_API_COMMANDS};
    f->cfg = (acct_config){.fd = fd,
                           .gshadow = ACCT_GSHADOW,
                           .context = f,
                           .current = current,
                           .recipients = 1,
                           .retention = 86400};
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK);
    f->cfg.system_force = (ac_force_policy){.domain = s->key.id,
                                            .session = 3,
                                            .service = 2,
                                            .grant = 5,
                                            .minimum = 995,
                                            .maximum = 999,
                                            .rows = 64,
                                            .probes = 65};
    ac_api_store_close(&s);
    WARD_CHECK(!reopen(f));
    acct_query q = {0};
    acct_view *v = NULL;
    acct_scope scope = {.mask = AC_API_ALL, .request = 1, .until = 400};
    WARD_CHECK(acct_issue_op(f->d, &f->a, &scope, &q.id) == ACCT_OK &&
               acct_snapshot(f->d, &f->a, &q, &v) == ACCT_OK);
    ac_change *changes = calloc(9, sizeof(*changes));
    WARD_CHECK(changes);
    changes[0] = (ac_change){.kind = AC_GROUP_CREATE, .name = S("base"), .id = 1000};
    changes[1] = (ac_change){.kind = AC_GROUP_CREATE, .name = S("aux"), .id = 1002};
    changes[2] = (ac_change){.kind = AC_USER_CREATE, .name = S("bob"), .id = 1001, .primary = 1000};
    changes[3] = (ac_change){.kind = AC_USER_CREATE, .name = S("a"), .id = 1000, .primary = 1000};
    const char *names[] = {"sys995", "sys996", "sys997", "sys998", "sys999"};
    size_t count = 4;
    for (unsigned i = 0; i < N(names); ++i) {
        if (mask & (1u << i))
            changes[count++] =
                (ac_change){.kind = AC_GROUP_CREATE, .name = {names[i], 6}, .id = 995u + i};
    }
    acct_intent in = {q.id, 1, changes, count};
    acct_plan *p = NULL;
    acct_rc rc = acct_prepare(f->d, &f->a, v, &in, &p);
    free(changes);
    acct_view_drop(&v);
    WARD_CHECK(rc == ACCT_OK);
    acct_result result;
    WARD_CHECK(acct_apply(f->d, &f->a, &p, &result) == ACCT_OK && result.phase == ACCT_NEW);
    f->epoch = result.epoch;
    f->a.allowed = AC_API_SYSTEM_FORCE;
    f->a.grant = 5;
    return 0;
}

static int invoke(fixture *f, char *const *argv, size_t argc)
{
    return cli_execute(f->d, &f->a, "groupadd", 0, argv, argc);
}

static int verify(fixture *f, uint64_t gid, unsigned joined, int force)
{
    /* Read the full wire image after closing the execution handle. */
    acct_close(&f->d);
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK);
    WARD_CHECK(ad_load(s, 0) == ACCT_OK && s->serial == (gid ? 2u : 1u));
    WARD_CHECK(s->active.ids.version.epoch == f->epoch + (gid ? 1u + joined : 0u));
    ac_record row;
    ac_span line;
    ac_id_result found = ac_image_find(&s->active, AC_GROUP, S("extra"), &row, &line);
    if (gid) {
        WARD_CHECK(found == AC_ID_OK && row.number[2] == gid);
        WARD_CHECK(row.fields[3].size == 3u * joined &&
                   (!joined || !memcmp(row.fields[3].data, "bob", 3)));
        if (ACCT_GSHADOW) {
            WARD_CHECK(ac_image_find(&s->active, AC_GSHADOW, S("extra"), &row, &line) == AC_ID_OK);
            WARD_CHECK(row.fields[3].size == 3u * joined &&
                       (!joined || !memcmp(row.fields[3].data, "bob", 3)));
        }
        const ad_receipt *r = &s->slots[1];
        WARD_CHECK(r->phase == ACCT_NEW && r->changes == 1u + joined && r->outstanding == 1 &&
                   r->tables == ((1u << AC_GROUP) | (ACCT_GSHADOW ? (1u << AC_GSHADOW) : 0u)));
        WARD_CHECK(r->allowed == (force ? AC_API_SYSTEM_FORCE : AC_API_COMMANDS) &&
                   r->scope.mask == (force ? AC_API_SYSTEM_FORCE : AC_API_BIT(AC_GROUP_CREATE)));
    } else {
        WARD_CHECK(found == AC_ID_MISSING);
    }
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return finish(f);
}

static int replay(void)
{
    unsigned both = 0, denied = 0, different = 0;
    for (size_t i = 0; i < N(vectors); ++i) {
        const sample *v = &vectors[i];
        fixture f = {0};
        WARD_CHECK(!start(&f, v->mask));
        int force = 0;
        size_t n = 1;
        for (; n < N(v->argv) && v->argv[n]; ++n)
            force |= !strcmp(v->argv[n], "-f");
        WARD_CHECK(n < N(v->argv) && !strcmp(v->argv[0], "groupadd"));
        f.a.allowed = AC_API_COMMANDS;
        f.a.grant = 4;
        if (force) {
            WARD_CHECK(invoke(&f, v->argv + 1, n - 1) == 2);
            f.a.allowed = AC_API_SYSTEM_FORCE;
            f.a.grant = 5;
        }
        int code = invoke(&f, v->argv + 1, n - 1);
        if (i >= 51) {
            /* s52..56 cross the trusted range, including a same-name case. */
            WARD_CHECK(!v->reference && code == 4);
            ++different;
        } else {
            WARD_CHECK((unsigned)code == v->reference);
            if (code)
                ++denied;
            else
                ++both;
        }
        int created = !code && !strcmp(v->argv[n - 1], "extra");
        WARD_CHECK(!verify(&f, created ? v->gid : 0, i == 49 || i == 50, force));
    }
    WARD_CHECK(both == 46 && denied == 5 && different == 5);
    return 0;
}

#define ARGS(...) ((char *[]){__VA_ARGS__})
#define RUN(...) invoke(&f, ARGS(__VA_ARGS__), N(ARGS(__VA_ARGS__)))

static int refused(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 8));
    WARD_CHECK(RUN("-f", "extra") == 2 && RUN("-r", "extra") == 2 && RUN("extra") == 2);
    WARD_CHECK(RUN("-r", "-f", "-g", "998", "-g", "999", "extra") == 2);
    WARD_CHECK(RUN("-r", "-f", "-o", "-g", "998", "extra") == 2);
    WARD_CHECK(RUN("-r", "-f", "-K", "GID_MIN=995", "extra") == 2);
    WARD_CHECK(RUN("-r", "-f", "-K", "SYS_GID_MAX=999", "extra") == 2);
    WARD_CHECK(RUN("-r", "-f", "-K", "PASS_MAX_DAYS=3", "extra") == 2);
    WARD_CHECK(RUN("-r", "-f", "-U", "missing", "extra") == 10);
    WARD_CHECK(RUN("-r", "-f", "-g0", "extra") == 4);
    WARD_CHECK(RUN("-r", "-f", "root") != 0);
    WARD_CHECK(RUN("-r", "-f", "490") != 0);
    WARD_CHECK(cli_execute(f.d, &f.a, "useradd", 0, ARGS("-r", "-f", "extra"), 3) == 2);
    WARD_CHECK(cli_execute(f.d, &f.a, "groupadd", 1, ARGS("-r", "-f", "extra"), 3) == 2);
    WARD_CHECK(!settings(f.cfg.fd, "") && RUN("-r", "-f", "extra") == 2);
    WARD_CHECK(!settings(f.cfg.fd, "SYS_GID_MIN 996\nSYS_GID_MAX 999\n") &&
               RUN("-r", "-f", "sys998") == 2);
    WARD_CHECK(!settings(f.cfg.fd, LIMITS));
    ac_force_policy trusted = f.cfg.system_force;
    for (unsigned i = 0; i < 12; ++i) {
        f.cfg.system_force = trusted;
        ac_force_policy *p = &f.cfg.system_force;
        switch (i) {
        case 0:
            *p = (ac_force_policy){0};
            break;
        case 1:
            ++p->domain;
            break;
        case 2:
            ++p->session;
            break;
        case 3:
            ++p->grant;
            break;
        case 4:
            ++p->service;
            break;
        case 5:
            p->minimum = 994;
            break;
        case 6:
            p->maximum = 1000;
            break;
        case 7:
            p->minimum = 999;
            p->maximum = 998;
            break;
        case 8:
            p->reserved = 32;
            break;
        case 9:
            p->rows = 0;
            break;
        case 10:
            p->probes = 0;
            break;
        case 11:
            p->rows = AC_ROWS + 1;
            break;
        }
        acct_close(&f.d);
        WARD_CHECK(acct_open(&f.cfg, &f.d) == ACCT_DENIED && !f.d);
        f.a.allowed = AC_API_COMMANDS;
        WARD_CHECK(!reopen(&f));
        f.a.allowed = AC_API_SYSTEM_FORCE;
        WARD_CHECK(RUN("-r", "-f", "extra") != 0 && RUN("-r", "-f", "sys998") != 0);
    }
    f.cfg.system_force = trusted;
    WARD_CHECK(!reopen(&f));
    f.a.allowed |= AC_API_BIT(AC_GROUP_CREATE);
    WARD_CHECK(RUN("-r", "-f", "extra") != 0);
    f.a.allowed = AC_API_SYSTEM_FORCE;
    f.a.expires = f.a.now;
    WARD_CHECK(RUN("-r", "-f", "sys998") != 0);
    f.a.expires = 500;
    /* Every authorization observation on a no-op must remain valid. */
    f.reads = 0;
    WARD_CHECK(RUN("-r", "-f", "sys998") == 0);
    unsigned reads = f.reads;
    WARD_CHECK(reads > 1);
    for (unsigned i = 1; i <= reads; ++i) {
        f.reads = 0;
        f.revoke = i;
        WARD_CHECK(RUN("-r", "-f", "sys998") != 0);
    }
    f.revoke = 0;
    return verify(&f, 0, 0, 0);
}

static int exclusions(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 8)); /* 998 occupied */
    ac_force_policy *p = &f.cfg.system_force;
    p->reserved = 8;
    WARD_CHECK(!reopen(&f));
    WARD_CHECK(RUN("-r", "-f", "-g998", "extra") == 4 && RUN("-r", "-f", "sys998") == 4);
    p->reserved = 7; /* 995..997 reserved */
    p->rows = 4;
    WARD_CHECK(!reopen(&f) && RUN("-r", "-f", "extra") == 4);
    p->rows = 64;
    p->probes = 3;
    WARD_CHECK(!reopen(&f) && RUN("-r", "-f", "extra") == 4);
    WARD_CHECK(RUN("-r", "-f", "-g", "995", "sys998") == 4);
    p->probes = 4;
    WARD_CHECK(!reopen(&f) && RUN("-r", "-f", "-g", "998", "extra") == 4);
    p->probes = 5; /* explicit collision, three excluded predecessors, wrap */
    WARD_CHECK(!reopen(&f));
    WARD_CHECK(RUN("--system", "--force", "--gid=998", "extra") == 0);
    return verify(&f, 999, 0, 1);
}

static int narrower(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 8));
    f.cfg.system_force.minimum = 997;
    f.cfg.system_force.maximum = 998;
    WARD_CHECK(!reopen(&f) && RUN("-r", "-f", "extra") == 2);
    WARD_CHECK(!settings(f.cfg.fd, "SYS_GID_MIN 997\nSYS_GID_MAX 998\n"));
    WARD_CHECK(RUN("-r", "-f", "-g999", "extra") == 4);
    WARD_CHECK(RUN("-r", "-f", "-g999", "sys998") == 4);
    WARD_CHECK(RUN("-f", "-r", "-g998", "extra") == 0);
    return verify(&f, 997, 0, 1);
}

/* An unchanged match is checked as a logical group even when it currently
 * occupies two records. Its incoming member option must have no effect. */
static int split(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 8) && !settings(f.cfg.fd, LIMITS "MAX_MEMBERS_PER_GROUP 1\n"));
    f.a.allowed = AC_API_COMMANDS;
    f.a.grant = 4;
    WARD_CHECK(cli_execute(f.d, &f.a, "groupmod", 0, ARGS("-U", "bob,a", "sys998"), 3) == 0);
    f.a.allowed = AC_API_SYSTEM_FORCE;
    f.a.grant = 5;
    WARD_CHECK(!reopen(&f));
    WARD_CHECK(RUN("-r", "-f", "-g997", "-U", "bob", "sys998") == 0);
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f.cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK);
    WARD_CHECK(ad_load(s, 0) == ACCT_OK && s->physical_rows == 5 && s->serial == 2);
    ac_record row;
    ac_span line;
    WARD_CHECK(ac_image_find(&s->active, AC_GROUP, S("sys998"), &row, &line) == AC_ID_OK &&
               row.number[2] == 998 && row.fields[3].size == 5 &&
               !memcmp(row.fields[3].data, "bob,a", 5));
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return finish(&f);
}

static int prepared(unsigned mode)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 8));
    acct_scope scope = {.request = 24, .until = 400, .mask = AC_API_SYSTEM_FORCE};
    acct_query q = {0};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_result result;
    acct_scope ordinary = scope;
    ordinary.mask = AC_API_BIT(AC_GROUP_CREATE);
    WARD_CHECK(acct_issue_op(f.d, &f.a, &ordinary, &q.id) == ACCT_DENIED);
    ordinary.mask |= AC_API_SYSTEM_FORCE;
    WARD_CHECK(acct_issue_op(f.d, &f.a, &ordinary, &q.id) == ACCT_INVALID);
    WARD_CHECK(acct_issue_op(f.d, &f.a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(f.d, &f.a, &q, &v) == ACCT_OK);
    ac_change c = {.kind = AC_GROUP_CREATE, .name = S("extra"), .id = 997};
    acct_intent in = {q.id, f.epoch, &c, 1};
    WARD_CHECK(acct_prepare(f.d, &f.a, v, &in, &p) == ACCT_DENIED && !p);
    WARD_CHECK(ac_api_force_prepare(f.d, &f.a, v, &in, 999, &p) == ACCT_DENIED && !p);
    WARD_CHECK(ac_api_force_prepare(f.d, &f.a, v, &in, 994, &p) == ACCT_DENIED && !p);
    c.kind = AC_GROUP_DROP;
    WARD_CHECK(ac_api_force_prepare(f.d, &f.a, v, &in, 998, &p) == ACCT_DENIED && !p);
    c.kind = AC_GROUP_CREATE;
    WARD_CHECK(ac_api_force_prepare(f.d, &f.a, v, &in, 998, &p) == ACCT_OK);
    acct_view_drop(&v);
    acct_actor original = f.a;
    acct_rc expected = ACCT_DENIED;
    switch (mode) {
    case 0:
        f.a.expires = f.a.now;
        break;
    case 1:
    case 2:
        f.revoke = f.reads + mode;
        break;
    case 3:
        f.a.allowed = AC_API_COMMANDS;
        break;
    case 4:
        expected = ACCT_CONFLICT;
        WARD_CHECK(!settings(f.cfg.fd, LIMITS "# newer\n"));
        break;
    case 5:
        expected = ACCT_CONFLICT;
        WARD_CHECK(RUN("-r", "-f", "other") == 0);
        break;
    case 6:
        expected = ACCT_OK;
        break;
    }
    WARD_CHECK(acct_apply(f.d, &f.a, &p, &result) == expected && !p);
    f.a = original;
    f.revoke = 0;
    WARD_CHECK(result.phase == (expected ? ACCT_PHASE_NONE : ACCT_NEW));
    if (expected) {
        WARD_CHECK(acct_lookup(f.d, &f.a, &q.id, &result) == ACCT_OK &&
                   result.phase == ACCT_RESERVED);
        WARD_CHECK(acct_cancel_op(f.d, &f.a, &q.id, &result) == ACCT_OK &&
                   result.phase == ACCT_OLD);
    }
    /* Neither the scope nor the successful ID grants access to an ordinary
     * actor after reopen, even if service, session and grant happen to match. */
    f.a.allowed = AC_API_COMMANDS;
    WARD_CHECK(!reopen(&f) && acct_lookup(f.d, &f.a, &q.id, &result) == ACCT_UNKNOWN);
    WARD_CHECK(RUN("-r", "-f", "extra") == 2);
    f.a = original;
    WARD_CHECK(acct_lookup(f.d, &f.a, &q.id, &result) == ACCT_OK &&
               result.phase == (expected ? ACCT_OLD : ACCT_NEW));
    acct_query inspect = {0};
    ac_scratch index;
    WARD_CHECK(acct_snapshot(f.d, &f.a, &inspect, &v) == ACCT_OK &&
               ac_api_read_index(v, &index) == ACCT_OK);
    int seen = 0;
    for (size_t i = 0; i < index.used[AC_GROUP]; ++i) {
        ac_ref *r = &index.rows[AC_GROUP][i];
        if (r->name.size == 5 && !memcmp(r->name.data, "extra", 5)) {
            WARD_CHECK(r->id == 997);
            ++seen;
        }
    }
    WARD_CHECK(seen == !expected);
    acct_view_drop(&v);
    return finish(&f);
}

int main(void)
{
    WARD_CHECK(!replay());
    WARD_CHECK(!refused());
    WARD_CHECK(!exclusions());
    WARD_CHECK(!narrower());
    WARD_CHECK(!split());
    for (unsigned mode = 0; mode <= 6; ++mode)
        WARD_CHECK(!prepared(mode));
    return 0;
}
