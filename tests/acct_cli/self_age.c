/* Two independent trusted contexts over one private synthetic store. The
 * administrator builds fixtures. The monitor supplies only self-read authority. */
#include "api_disk.h"
#include "cli/executor.h"
#include "cli/age_adapter.h"
#include "ward_test.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define S(s) ((ac_span){s, sizeof(s) - 1})
#define N(a) (sizeof(a) / sizeof((a)[0]))

enum {
    REENTER = 1,
    MUTATE_TARGET,
    RACE,
    REVOKE,
    EXPIRE,
    ROLE,
    SESSION,
    CHANGE_OWNER,
    FAILURE,
    REAL_ROOT,
    EFFECTIVE_ROOT,
    WRONG_OWNER,
    WRONG_SERIAL,
    WRONG_ROOT,
    WRONG_NAMESPACE,
    WRONG_DOMAIN,
    WRONG_SERVICE,
    WRONG_SESSION,
    WRONG_GRANT,
    WRONG_UID,
    ZERO_UID,
    CHANGE_END
};

typedef struct {
    acct_domain *d, *admin;
    acct_actor caller, writer;
    acct_config cfg;
    ac_api_self proof;
    acct_id operation;
    acct_plan *pending;
    uint64_t request;
    unsigned reads, change, at;
    acct_rc nested;
    char alias[5];
} fixture;

static const int64_t initial[6] = {1, 2, 90, 7, 3, 400};
static const int64_t zero[6] = {0};

static acct_rc current(void *ctx, acct_actor *out)
{
    *out = *(acct_actor *)ctx;
    return ACCT_OK;
}

static acct_rc principal(void *ctx, acct_actor *out)
{
    *out = ((fixture *)ctx)->caller;
    return ACCT_OK;
}

static acct_rc identify(void *ctx, const acct_actor *actor, ac_api_self *out)
{
    fixture *f = ctx;
    if (actor->role != ACCT_SELF_AGE || actor->allowed)
        return ACCT_DENIED;
    *out = f->proof;
    if (++f->reads != f->at)
        return ACCT_OK;
    switch (f->change) {
    case REENTER: {
        int64_t days[6] = {1};
        acct_close(&f->d);
        f->nested = ac_api_self_age(f->d, actor, S("first"), days);
        if (!f->d || memcmp(days, zero, sizeof(days)))
            return ACCT_DENIED;
        break;
    }
    case MUTATE_TARGET:
        memcpy(f->alias, "first", 5);
        break;
    case RACE: {
        acct_result r;
        f->nested = acct_apply(f->admin, &f->writer, &f->pending, &r);
        if (r.phase != ACCT_NEW)
            f->nested = ACCT_UNKNOWN;
        break;
    }
    case REVOKE:
        ++f->caller.grant;
        break;
    case EXPIRE:
        f->caller.now = f->caller.expires;
        break;
    case ROLE:
        f->caller.role = ACCT_INSPECT;
        break;
    case SESSION:
        ++f->caller.session;
        break;
    case CHANGE_OWNER:
        ++out->owner.account;
        out->real_uid = out->effective_uid = 1702;
        break;
    case FAILURE:
        return ACCT_NOT_FOUND;
    case REAL_ROOT:
        out->real_uid = 0;
        break;
    case EFFECTIVE_ROOT:
        out->effective_uid = 0;
        break;
    case WRONG_OWNER:
        ++out->owner.account;
        break;
    case WRONG_SERIAL:
        ++out->owner.serial;
        break;
    case WRONG_ROOT:
        ++out->owner.domain.root;
        break;
    case WRONG_NAMESPACE:
        ++out->owner.domain.ns;
        break;
    case WRONG_DOMAIN:
        ++out->owner.domain.id;
        break;
    case WRONG_SERVICE:
        ++out->service;
        break;
    case WRONG_SESSION:
        ++out->session;
        break;
    case WRONG_GRANT:
        ++out->grant;
        break;
    case WRONG_UID:
        out->real_uid = out->effective_uid = 1702;
        break;
    case ZERO_UID:
        out->real_uid = out->effective_uid = 0;
        break;
    default:
        return ACCT_DENIED;
    }
    return ACCT_OK;
}

static int prepare(fixture *f, const ac_change *edits, size_t count)
{
    acct_query q = {0};
    acct_view *v = NULL;
    acct_scope scope = {.mask = AC_API_ALL, .request = ++f->request, .until = 490};
    WARD_CHECK(!f->pending && acct_issue_op(f->admin, &f->writer, &scope, &q.id) == ACCT_OK &&
               acct_snapshot(f->admin, &f->writer, &q, &v) == ACCT_OK);
    acct_summary summary;
    WARD_CHECK(acct_status(v, &summary) == ACCT_OK);
    acct_intent in = {q.id, summary.epoch, edits, count};
    WARD_CHECK(acct_prepare(f->admin, &f->writer, v, &in, &f->pending) == ACCT_OK);
    acct_view_drop(&v);
    f->operation = q.id;
    return 0;
}

static int edit(fixture *f, const ac_change *edits, size_t count)
{
    acct_result r;
    WARD_CHECK(!prepare(f, edits, count));
    WARD_CHECK(acct_apply(f->admin, &f->writer, &f->pending, &r) == ACCT_OK && r.phase == ACCT_NEW);
    return 0;
}

static int inspect(fixture *f, ac_span name, ac_api_self *proof, uint64_t *serial, uint64_t *epoch)
{
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK);
    WARD_CHECK(ad_enter(s, 0) == ACCT_OK && ad_load(s, 0) == ACCT_OK);
    if (proof) {
        ac_id_snapshot snap;
        WARD_CHECK(ac_id_read(&s->active.ids, name, &snap) == AC_ID_OK);
        *proof = (ac_api_self){.owner = snap.target.owner,
                               .grant = f->caller.grant,
                               .session = f->caller.session,
                               .service = f->caller.service,
                               .real_uid = snap.target.uid,
                               .effective_uid = snap.target.uid};
    }
    if (serial)
        *serial = s->serial;
    if (epoch)
        *epoch = s->active.ids.version.epoch;
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return 0;
}

static int start(fixture *f)
{
    char path[] = "self-age.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_DIRECTORY | O_CLOEXEC | O_RDONLY | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, ACCT_GSHADOW) == ACCT_OK);
    f->writer = (acct_actor){.role = ACCT_ADMIN,
                             .allowed = AC_API_COMMANDS,
                             .service = 2,
                             .session = 3,
                             .grant = 4,
                             .now = 5,
                             .expires = 500};
    acct_config cfg = {.fd = fd,
                       .gshadow = ACCT_GSHADOW,
                       .context = &f->writer,
                       .current = current,
                       .recipients = 1,
                       .retention = 86400};
    WARD_CHECK(acct_open(&cfg, &f->admin) == ACCT_OK);
    f->caller = (acct_actor){
        .role = ACCT_SELF_AGE, .service = 6, .session = 7, .grant = 8, .now = 5, .expires = 500};
    cfg.context = f;
    cfg.current = principal;
    cfg.self_identity = identify;
    f->cfg = cfg;
    ac_change *list = calloc(9, sizeof(*list));
    WARD_CHECK(list);
    list[0] = (ac_change){.kind = AC_GROUP_CREATE, .name = S("base"), .id = 1700};
    list[1] = (ac_change){.kind = AC_USER_CREATE, .name = S("first"), .id = 1701, .primary = 1700};
    list[2] = (ac_change){.kind = AC_USER_CREATE, .name = S("other"), .id = 1702, .primary = 1700};
    const ac_span values[] = {S("1"), S("2"), S("90"), S("7"), S("3"), S("400")};
    for (unsigned i = 0; i < 6; ++i)
        list[3 + i] = (ac_change){
            .kind = AC_USER_AGE, .name = S("first"), .field = 3 + i, .value = values[i]};
    int rc = edit(f, list, 9);
    free(list);
    WARD_CHECK(!rc && !inspect(f, S("first"), &f->proof, NULL, NULL));
    WARD_CHECK(acct_open(&cfg, &f->d) == ACCT_OK);
    return 0;
}

static int result(fixture *f, ac_span name, acct_rc expected, const int64_t *values)
{
    int64_t days[6] = {77, 77, 77, 77, 77, 77};
    WARD_CHECK(ac_api_self_age(f->d, &f->caller, name, days) == expected);
    WARD_CHECK(!memcmp(days, values ? values : zero, sizeof(days)));
    return 0;
}

static int capture(fixture *f, const char *tool, int prefix, char *const *args, size_t n,
                   int expected, int iso)
{
    int pipes[2];
    WARD_CHECK(!fflush(stdout) && pipe(pipes) == 0);
    int prior = dup(STDOUT_FILENO);
    WARD_CHECK(prior >= 0 && dup2(pipes[1], STDOUT_FILENO) >= 0 && !close(pipes[1]));
    int code = cli_execute(f->d, &f->caller, tool, prefix, args, n);
    WARD_CHECK(!fflush(stdout) && dup2(prior, STDOUT_FILENO) >= 0 && !close(prior));
    char got[CLI_AGE_TEXT_CAP + 1] = {0};
    ssize_t count = read(pipes[0], got, sizeof(got));
    WARD_CHECK(count >= 0 && count < (ssize_t)sizeof(got) && !close(pipes[0]) && code == expected);
    if (expected)
        return count != 0;
    size_t size = 0;
    char text[CLI_AGE_TEXT_CAP];
    WARD_CHECK(!cli_age_display(initial, iso, text, sizeof(text), &size));
    WARD_CHECK(size == (size_t)count && !memcmp(text, got, size));
    WARD_CHECK(strstr(got, iso ? "1970-01-02" : "Jan 02, 1970") && !strstr(got, "first"));
    return 0;
}

static int command(fixture *f)
{
    char *good[][5] = {{"-l", "first"},
                       {"--list", "first"},
                       {"-li", "first"},
                       {"-il", "first"},
                       {"-l", "-i", "first"},
                       {"--list", "--iso8601", "first"},
                       {"-i", "-l", "--", "first"}};
    for (size_t i = 0; i < N(good); ++i) {
        size_t n = 0;
        while (good[i][n])
            ++n;
        WARD_CHECK(!capture(f, "chage", 0, good[i], n, 0, i >= 2));
    }
    char *bad[][6] = {{"-l"},
                      {"first"},
                      {"-M", "12", "first"},
                      {"-d", "0", "first"},
                      {"-l", "-W", "5", "first"},
                      {"-i", "first"},
                      {"-il", "--list", "first"},
                      {"--list", "-li", "first"},
                      {"-l", "first", "other"},
                      {"-R", "/image", "-l", "first"},
                      {"-P", "/image", "-l", "first"},
                      {"-lM", "first"},
                      {"-l", "--iso8601", "-i", "first"}};
    unsigned before = f->reads;
    for (size_t i = 0; i < N(bad); ++i) {
        size_t n = 0;
        while (bad[i][n])
            ++n;
        WARD_CHECK(!capture(f, "chage", 0, bad[i], n, 2, 0));
    }
    WARD_CHECK(!capture(f, "chage", 1, good[0], 2, 2, 0));
    WARD_CHECK(!capture(f, "usermod", 0, good[0], 2, 2, 0));
    WARD_CHECK(!capture(f, "chage", 0, NULL, 0, 2, 0));
    WARD_CHECK(!capture(f, "chage", 0, good[0], 3, 2, 0));
    WARD_CHECK(!capture(f, "chage", 0, good[0], 41, 2, 0));
    WARD_CHECK(f->reads == before);
    WARD_CHECK(!capture(f, "chage", 0, (char *[]){"-l", "other"}, 2, 1, 0));
    WARD_CHECK(!capture(f, "chage", 0, (char *[]){"-l", "unknown"}, 2, 1, 0));
    WARD_CHECK(!capture(f, "chage", 0, (char *[]){"-l", "root"}, 2, 1, 0));
    return 0;
}

static int restricted(fixture *f)
{
    WARD_CHECK(!result(f, S("first"), ACCT_OK, initial));
    WARD_CHECK(!result(f, S("other"), ACCT_DENIED, NULL));
    WARD_CHECK(!result(f, S("unknown"), ACCT_DENIED, NULL));
    WARD_CHECK(!result(f, S("root"), ACCT_DENIED, NULL));
    WARD_CHECK(!result(f, (ac_span){0}, ACCT_INVALID, NULL));
    WARD_CHECK(!result(f, S("a:b"), ACCT_INVALID, NULL));
    WARD_CHECK(!result(f, (ac_span){"x", AC_ID_NAME_MAX + 1}, ACCT_INVALID, NULL));
    WARD_CHECK(ac_api_self_age(f->d, &f->caller, S("first"), NULL) == ACCT_INVALID);
    acct_query q = {0};
    acct_view *v = NULL;
    WARD_CHECK(acct_snapshot(f->d, &f->caller, &q, &v) == ACCT_DENIED && !v);
    q.id = f->operation;
    WARD_CHECK(acct_snapshot(f->d, &f->caller, &q, &v) == ACCT_DENIED && !v);
    acct_scope scope = {.mask = AC_API_ALL, .request = 50, .until = 200};
    acct_id noid = {0};
    WARD_CHECK(acct_issue_op(f->d, &f->caller, &scope, &q.id) == ACCT_DENIED &&
               !memcmp(&q.id, &noid, sizeof(noid)));
    acct_result r;
    WARD_CHECK(acct_lookup(f->d, &f->caller, &f->operation, &r) == ACCT_DENIED &&
               r.phase == ACCT_PHASE_NONE);
    WARD_CHECK(acct_cancel_op(f->d, &f->caller, &f->operation, &r) == ACCT_DENIED &&
               r.phase == ACCT_PHASE_NONE);
    acct_issues issues;
    acct_event event;
    ac_fail_view view;
    WARD_CHECK(acct_verify_storage(f->d, &f->caller, &issues) == ACCT_DENIED);
    WARD_CHECK(acct_notify_next(f->d, &f->caller, &event) == ACCT_DENIED);
    WARD_CHECK(ac_api_fail_query(f->d, &f->caller, S("first"), &view) == ACCT_DENIED);
    acct_config partial = f->cfg;
    partial.self_identity = NULL;
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&partial, &d) == ACCT_DENIED && !d);
    f->caller.allowed = AC_API_ALL;
    WARD_CHECK(acct_open(&f->cfg, &d) == ACCT_DENIED && !d);
    WARD_CHECK(!result(f, S("first"), ACCT_DENIED, NULL));
    f->caller.allowed = 0;
    int64_t days[6] = {1};
    WARD_CHECK(ac_api_self_age(f->admin, &f->writer, S("first"), days) == ACCT_DENIED &&
               !memcmp(days, zero, sizeof(days)));
    return 0;
}

static int authority(fixture *f)
{
    for (unsigned at = 1; at <= 2; ++at) {
        for (unsigned change = REVOKE; change < CHANGE_END; ++change) {
            acct_actor saved = f->caller;
            f->reads = 0;
            f->at = at;
            f->change = change;
            if (change == EXPIRE)
                f->caller.expires = f->caller.now + 1;
            WARD_CHECK(!result(f, S("first"), ACCT_DENIED, NULL) && f->reads == at);
            saved.now = f->caller.now;
            f->caller = saved;
        }
        f->reads = 0;
        f->change = REENTER;
        f->nested = ACCT_UNKNOWN;
        WARD_CHECK(!result(f, S("first"), ACCT_OK, initial) && f->nested == ACCT_BUSY);
    }
    memcpy(f->alias, "other", 5);
    f->at = 1;
    f->reads = 0;
    f->change = MUTATE_TARGET;
    WARD_CHECK(!result(f, (ac_span){f->alias, 5}, ACCT_DENIED, NULL) &&
               !memcmp(f->alias, "first", 5));
    f->reads = 0;
    f->change = REVOKE;
    f->at = 2;
    WARD_CHECK(!capture(f, "chage", 0, (char *[]){"-li", "first"}, 2, 1, 0));
    --f->caller.grant;
    f->at = 0;
    WARD_CHECK(!result(f, S("first"), ACCT_OK, initial));
    return 0;
}

static int lifecycle(fixture *f)
{
    ac_change c = {.kind = AC_USER_AGE, .name = S("first"), .field = 5, .value = S("120")};
    WARD_CHECK(!prepare(f, &c, 1));
    f->change = RACE;
    f->at = 2;
    f->reads = 0;
    WARD_CHECK(!result(f, S("first"), ACCT_CONFLICT, NULL));
    WARD_CHECK(f->nested == ACCT_OK && !f->pending);
    f->at = 0;
    int64_t next[6];
    memcpy(next, initial, sizeof(next));
    next[2] = 120;
    WARD_CHECK(!result(f, S("first"), ACCT_OK, next));
    c = (ac_change){.kind = AC_USER_NAME, .name = S("first"), .value = S("new")};
    WARD_CHECK(!edit(f, &c, 1));
    WARD_CHECK(!result(f, S("first"), ACCT_DENIED, NULL));
    WARD_CHECK(!result(f, S("new"), ACCT_OK, next));
    c = (ac_change){.kind = AC_USER_ID, .name = S("new"), .id = 1711};
    WARD_CHECK(!edit(f, &c, 1));
    WARD_CHECK(!result(f, S("new"), ACCT_DENIED, NULL));
    ++f->caller.grant;
    f->proof.grant = f->caller.grant;
    f->proof.real_uid = f->proof.effective_uid = 1711;
    WARD_CHECK(!result(f, S("new"), ACCT_OK, next));
    c = (ac_change){.kind = AC_USER_DROP, .name = S("new")};
    WARD_CHECK(!edit(f, &c, 1));
    WARD_CHECK(!result(f, S("new"), ACCT_DENIED, NULL));
    c = (ac_change){.kind = AC_USER_CREATE, .name = S("new"), .id = 1711, .primary = 1700};
    WARD_CHECK(!edit(f, &c, 1));
    acct_close(&f->d);
    WARD_CHECK(acct_open(&f->cfg, &f->d) == ACCT_OK);
    WARD_CHECK(!result(f, S("new"), ACCT_DENIED, NULL));
    ac_owner previous = f->proof.owner;
    ++f->caller.grant;
    WARD_CHECK(!inspect(f, S("new"), &f->proof, NULL, NULL));
    WARD_CHECK(previous.account != f->proof.owner.account &&
               previous.serial != f->proof.owner.serial);
    const int64_t blank[6] = {-1, -1, -1, -1, -1, -1};
    WARD_CHECK(!result(f, S("new"), ACCT_OK, blank));
    return 0;
}

int main(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f));
    uint64_t before = 0, after = 0, epoch = 0, end = 0;
    WARD_CHECK(!inspect(&f, (ac_span){0}, NULL, &before, &epoch));
    WARD_CHECK(!restricted(&f) && !command(&f) && !authority(&f));
    WARD_CHECK(!inspect(&f, (ac_span){0}, NULL, &after, &end) && before == after && epoch == end);
    WARD_CHECK(!lifecycle(&f));
    acct_close(&f.d);
    acct_close(&f.admin);
    WARD_CHECK(!f.d && !f.admin && !close(f.cfg.fd));
    return 0;
}
