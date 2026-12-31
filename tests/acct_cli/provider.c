#include "api_import.h"
#include "api_store.h"
#include "ward_test.h"
#include "cli/password.h"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

/* Structural placeholders only. The monitor returns a scripted verdict and
 * never performs cryptography. No live provider, principal or credential. */
#define SPAN(x) ((ac_span){(x), sizeof(x) - 1})
#define SAMPLE                                                                                     \
    "$sm3$synthetic$"                                                                              \
    "..........................................."
typedef struct {
    acct_actor actor;
    acct_verdict script;
    int revoke;
    int approved, called;
    const acct_view *active;
} context;

static acct_rc current(void *ctx, acct_actor *out)
{
    *out = ((context *)ctx)->actor;
    return ACCT_OK;
}

static acct_rc compare(void *ctx, ac_scheme scheme, ac_span encoded, acct_secret_span value,
                       acct_verdict *out)
{
    context *c = ctx;
    ++c->called;
    acct_summary summary;
    if (acct_status(c->active, &summary) != ACCT_BUSY || scheme != AC_SCHEME_SM3 ||
        encoded.size != sizeof(SAMPLE) - 1 || !value.size)
        return ACCT_INVALID;
    if (c->revoke)
        ++c->actor.session;
    *out = c->script;
    return ACCT_OK;
}

static acct_rc approve(void *ctx, const acct_id *id, const ac_id_snapshot *snap, ac_scheme scheme,
                       uint32_t rounds)
{
    context *c = ctx;
    if (!id || !snap->target.uid || scheme != AC_SCHEME_SM3 || rounds != 5000)
        return ACCT_DENIED;
    ++c->approved;
    return ACCT_OK;
}

static int create(acct_domain *d, acct_actor *a, uint64_t request, int initial)
{
    ac_change edits[] = {
        {.kind = AC_GROUP_CREATE, .name = SPAN("orchard"), .id = 2300},
        {.kind = AC_USER_CREATE, .name = SPAN("first"), .id = 2301, .primary = 2300},
        {.kind = AC_USER_CREATE, .name = SPAN("second"), .id = 2302, .primary = 2300}};
    if (!initial)
        edits[0] = (ac_change){.kind = AC_GROUP_CREATE, .name = SPAN("other"), .id = 2400};
    a->role = ACCT_ADMIN;
    a->allowed = AC_API_ALL;
    acct_scope scope = {request, a->expires,
                        AC_API_BIT(AC_GROUP_CREATE) | AC_API_BIT(AC_USER_CREATE)};
    acct_query q = {0};
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_OK);
    acct_view *v = NULL;
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK);
    acct_summary s;
    WARD_CHECK(acct_status(v, &s) == ACCT_OK);
    acct_intent intent = {q.id, s.epoch, edits, initial ? 3u : 1u};
    acct_plan *p = NULL;
    WARD_CHECK(acct_prepare(d, a, v, &intent, &p) == ACCT_OK);
    acct_view_drop(&v);
    acct_result r;
    WARD_CHECK(acct_apply(d, a, &p, &r) == ACCT_OK && r.phase == ACCT_NEW);
    return 0;
}

static int feed(acct_domain *d, acct_actor *a, const char *text, int expected)
{
    int pipes[2];
    WARD_CHECK(pipe(pipes) == 0);
    WARD_CHECK(write(pipes[1], text, strlen(text)) == (ssize_t)strlen(text) && !close(pipes[1]));
    int saved = dup(STDIN_FILENO);
    WARD_CHECK(saved >= 0 && dup2(pipes[0], STDIN_FILENO) >= 0 && !close(pipes[0]));
    char *args[] = {"-e"};
    int rc = cli_password(d, a, args, 1);
    WARD_CHECK(dup2(saved, STDIN_FILENO) >= 0 && !close(saved));
    WARD_CHECK(rc == expected);
    return 0;
}

static int marker(acct_domain *d, acct_actor *a, uint64_t request, ac_api_action action, int fd,
                  int config)
{
    a->role = ACCT_ADMIN;
    a->allowed = AC_API_ALL;
    acct_scope scope = {request, a->expires, AC_API_BIT(action)};
    acct_query q = {0};
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_OK);
    acct_view *v = NULL;
    acct_plan *p = NULL;
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK);
    WARD_CHECK(ac_api_admin_plan(v, action, SPAN("first"), &p) == ACCT_OK);
    acct_view_drop(&v);
    acct_result r;
    if (config) {
        int file = openat(fd, "login.defs", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
        WARD_CHECK(file >= 0 && !close(file));
        WARD_CHECK(acct_apply(d, a, &p, &r) == ACCT_CONFLICT && !p);
        WARD_CHECK(!unlinkat(fd, "login.defs", 0));
        WARD_CHECK(acct_cancel_op(d, a, &q.id, &r) == ACCT_OK && r.phase == ACCT_OLD);
    } else {
        WARD_CHECK(acct_apply(d, a, &p, &r) == ACCT_OK && r.phase == ACCT_NEW);
    }
    return 0;
}

static int verify(int fd)
{
    context c = {.actor = {.role = ACCT_ADMIN,
                           .grant = 1,
                           .session = 5,
                           .service = 3,
                           .now = 8640000,
                           .expires = 8640100,
                           .allowed = AC_API_ALL}};
    acct_config cfg = {.context = &c,
                       .current = current,
                       .retention = 200,
                       .recipients = 1,
                       .fd = fd,
                       .gshadow = 1,
                       .supported_schemes = 1u << AC_SCHEME_SM3,
                       .compare = compare,
                       .approve_seed = approve};
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    WARD_CHECK(!create(d, &c.actor, 10, 1));
    acct_summary before, after;
    WARD_CHECK(acct_workspace_status(fd, &before) == ACCT_OK);
    c.actor.allowed = AC_API_IMPORT;
    WARD_CHECK(!feed(d, &c.actor, "first:" SAMPLE "\nsecond:invalid\n", 1));
    WARD_CHECK(!feed(d, &c.actor, "first:" SAMPLE "\nfirst:" SAMPLE "\n", 1));
    WARD_CHECK(!feed(d, &c.actor, "first:" SAMPLE "\nroot:" SAMPLE "\n", 1));
    WARD_CHECK(!feed(d, &c.actor, "first:" SAMPLE "\n", 0));
    WARD_CHECK(acct_workspace_status(fd, &after) == ACCT_OK && after.epoch == before.epoch + 1);
    WARD_CHECK(!feed(d, &c.actor, "first:" SAMPLE "\n", 1));
    WARD_CHECK(!feed(d, &c.actor, "second:" SAMPLE "\n", 0));
    WARD_CHECK(acct_workspace_status(fd, &after) == ACCT_OK && after.epoch == before.epoch + 2);
    WARD_CHECK(c.approved == 5);
    c.actor.allowed = 0;
    c.actor.role = ACCT_VERIFY_ONLY;
    acct_query q = {.subject = SPAN("first")};
    acct_view *v = NULL;
    WARD_CHECK(acct_snapshot(d, &c.actor, &q, &v) == ACCT_OK);
    c.active = v;
    acct_verdict verdict = ACCT_MATCH;
    const unsigned char probe[] = {1};
    acct_secret_span input = {probe, sizeof(probe)};
    WARD_CHECK(acct_check_secret(v, (acct_secret_span){NULL, 1}, &verdict) == ACCT_INVALID &&
               verdict == ACCT_UNDECIDED && !c.called);
    WARD_CHECK(acct_check_secret(v, input, &verdict) == ACCT_UNKNOWN && verdict == ACCT_UNDECIDED);
    c.script = ACCT_MISMATCH;
    WARD_CHECK(acct_check_secret(v, input, &verdict) == ACCT_OK && verdict == ACCT_MISMATCH);
    c.script = ACCT_MATCH;
    WARD_CHECK(acct_check_secret(v, input, &verdict) == ACCT_OK && verdict == ACCT_MATCH);
    c.revoke = 1;
    WARD_CHECK(acct_check_secret(v, input, &verdict) == ACCT_DENIED && verdict == ACCT_UNDECIDED);
    c.revoke = 0;
    acct_view_drop(&v);
    WARD_CHECK(acct_snapshot(d, &c.actor, &q, &v) == ACCT_OK);
    c.active = v;
    acct_actor saved = c.actor;
    WARD_CHECK(!create(d, &c.actor, 11, 0));
    c.actor = saved;
    WARD_CHECK(acct_check_secret(v, input, &verdict) == ACCT_CONFLICT &&
               verdict == ACCT_UNDECIDED && c.called == 4);
    acct_view_drop(&v);
    acct_close(&d);
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    WARD_CHECK(!marker(d, &c.actor, 12, AC_API_USER_LOCK, fd, 1));
    WARD_CHECK(!marker(d, &c.actor, 13, AC_API_USER_LOCK, fd, 0));
    c.actor = saved;
    WARD_CHECK(acct_snapshot(d, &c.actor, &q, &v) == ACCT_OK);
    WARD_CHECK(acct_check_secret(v, input, &verdict) == ACCT_DENIED && verdict == ACCT_UNDECIDED);
    acct_view_drop(&v);
    WARD_CHECK(!marker(d, &c.actor, 14, AC_API_USER_UNLOCK, fd, 0));
    c.actor = saved;
    acct_close(&d);
    cfg.compare = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && acct_snapshot(d, &c.actor, &q, &v) == ACCT_OK);
    WARD_CHECK(acct_check_secret(v, input, &verdict) == ACCT_UNSUPPORTED &&
               verdict == ACCT_UNDECIDED);
    acct_view_drop(&v);
    q.subject = SPAN("root");
    WARD_CHECK(acct_snapshot(d, &c.actor, &q, &v) == ACCT_OK);
    WARD_CHECK(acct_check_secret(v, input, &verdict) == ACCT_DENIED && verdict == ACCT_UNDECIDED);
    acct_view_drop(&v);
    acct_close(&d);
    return 0;
}

int main(void)
{
    int fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, 1) == ACCT_OK);
    WARD_CHECK(!verify(fd));
    return close(fd);
}
