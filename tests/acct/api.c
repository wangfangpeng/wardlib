#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "api_state.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define S(lit) ((ac_span){(lit), sizeof(lit) - 1})

int api_fail_test(int fd, int gshadow);
int api_policy_test(int fd, int gshadow);

acct_rc api_consume(acct_domain *d, const acct_actor *actor, const acct_query *query,
                    const acct_intent *intent, acct_result *result);

typedef struct {
    acct_actor current;
    acct_domain *d;
    acct_plan *plan;
    acct_intent *intent;
    int count, revoke;
    int rejected;
} monitor;

static void *foreign(void *opaque)
{
    monitor *m = opaque;
    acct_plan *p = m->plan;
    acct_result result;
    acct_plan_drop(&p);
    if (!p)
        return opaque;
    acct_rc rc = acct_apply(m->d, &m->current, &p, &result);
    return p == m->plan && (rc == ACCT_DENIED || rc == ACCT_BUSY) && !result.epoch ? NULL : opaque;
}

static acct_rc sample(void *ctx, acct_actor *out)
{
    monitor *m = ctx;
    *out = m->current;
    if (m->plan)
        m->rejected = foreign(m) == NULL;
    if (m->intent)
        *m->intent = (acct_intent){0};
    if (++m->count == m->revoke)
        ++out->session;
    return ACCT_OK;
}

static int eq(acct_id a, acct_id b)
{
    return !memcmp(a.bytes, b.bytes, sizeof a.bytes);
}

static int remove_test(int fd, const char *path)
{
    static const char *const files[] = {"passwd",      "shadow",    "group",  "gshadow",
                                        "passwd-",     "shadow-",   "group-", "gshadow-",
                                        ".acct.state", ".acct.root"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i)
        WARD_CHECK(unlinkat(fd, files[i], 0) == 0 || errno == ENOENT);
    WARD_CHECK(!close(fd) && !rmdir(path));
    return 0;
}

static void *inspect_thread(void *opaque)
{
    acct_view *v = opaque;
    acct_summary s = {1, 2, 3};
    acct_rc rc = acct_status(v, &s);
    return rc == ACCT_DENIED && !s.epoch && !s.accounts && !s.group_rows ? NULL : opaque;
}

static int inspect(acct_domain *d, monitor *m, uint64_t epoch)
{
    acct_actor save = m->current;
    acct_query q = {0};
    acct_view *v = NULL;
    acct_summary summary;
    acct_issues issues;
    ac_scratch index;
    ac_span fields[6];
    m->current.role = ACCT_INSPECT;
    m->current.allowed = 0;
    WARD_CHECK(acct_snapshot(d, &m->current, &q, &v) == ACCT_OK);
    WARD_CHECK(acct_status(v, &summary) == ACCT_OK && summary.epoch == epoch);
    WARD_CHECK(acct_verify(v, &issues) == ACCT_OK && !issues.count);
    WARD_CHECK(ac_api_read_index(v, &index) == ACCT_DENIED && !index.used[AC_PASSWD]);
    WARD_CHECK(ac_api_age(v, S("root"), fields) == ACCT_DENIED && !fields[0].data);
    acct_scope scope = {1, 500, AC_API_BIT(AC_GROUP_CREATE)};
    acct_id id;
    WARD_CHECK(acct_issue_op(d, &m->current, &scope, &id) == ACCT_DENIED && eq(id, (acct_id){0}));
    acct_domain *still = d;
    acct_close(&still);
    WARD_CHECK(still == d);
    pthread_t thread;
    void *status = NULL;
    WARD_CHECK(!pthread_create(&thread, NULL, inspect_thread, v));
    WARD_CHECK(!pthread_join(thread, &status) && !status);
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid)
        _exit(inspect_thread(v) ? 1 : 0);
    int exit_code = 1;
    WARD_CHECK(waitpid(pid, &exit_code, 0) == pid && WIFEXITED(exit_code) &&
               WEXITSTATUS(exit_code) == 0);
    m->current = save;
    WARD_CHECK(acct_status(v, &summary) == ACCT_DENIED && !summary.epoch);
    acct_view_drop(&v);
    WARD_CHECK(!v);
    return 0;
}

static int create(acct_domain *d, monitor *m, acct_id *issued, uint64_t epoch)
{
    acct_scope scope = {1, 500, AC_API_BIT(AC_GROUP_CREATE)};
    acct_actor *actor = &m->current;
    acct_id repeated;
    acct_result result;
    WARD_CHECK(acct_issue_op(d, actor, &scope, issued) == ACCT_OK && !eq(*issued, (acct_id){0}));
    WARD_CHECK(acct_issue_op(d, actor, &scope, &repeated) == ACCT_OK && eq(repeated, *issued));
    WARD_CHECK(acct_lookup(d, actor, issued, &result) == ACCT_OK && result.phase == ACCT_RESERVED);
    acct_query q = {.id = *issued};
    ac_change c = {.kind = AC_GROUP_CREATE, .name = S("batch"), .id = 510};
    acct_intent intent = {.id = *issued, .epoch = epoch, .changes = &c, .count = 1};
    WARD_CHECK(api_consume(d, actor, &q, &intent, &result) == ACCT_OK && result.phase == ACCT_NEW &&
               result.epoch == epoch + 1 && eq(result.id, *issued));
    WARD_CHECK(acct_issue_op(d, actor, &scope, &repeated) == ACCT_OK && eq(repeated, *issued));
    acct_view *v = NULL;
    WARD_CHECK(acct_snapshot(d, actor, &q, &v) == ACCT_CONFLICT && !v);
    ++actor->session;
    WARD_CHECK(acct_lookup(d, actor, issued, &result) != ACCT_OK &&
               result.phase == ACCT_PHASE_NONE);
    --actor->session;
    WARD_CHECK(acct_lookup(d, actor, issued, &result) == ACCT_OK && result.phase == ACCT_NEW);
    return 0;
}

static int events(acct_domain *d, monitor *m, acct_id expected, int gshadow)
{
    acct_actor saved = m->current;
    acct_event event, repeated;
    WARD_CHECK(acct_notify_next(d, &saved, &event) == ACCT_DENIED && !event.id.epoch);
    m->current.role = ACCT_DELIVER;
    m->current.allowed = 0;
    m->current.recipient = 1;
    WARD_CHECK(acct_notify_next(d, &m->current, &event) == ACCT_OK && eq(event.id.id, expected));
    WARD_CHECK(event.changed_tables == ((1u << AC_GROUP) | (gshadow ? (1u << AC_GSHADOW) : 0)) &&
               event.changes == 1 && event.id.recipient == 1);
    WARD_CHECK(acct_notify_next(d, &m->current, &repeated) == ACCT_OK &&
               eq(repeated.id.id, expected));
    ++repeated.id.recipient;
    WARD_CHECK(acct_notify_ack(d, &m->current, &repeated.id) == ACCT_DENIED);
    repeated.id = event.id;
    ++repeated.id.epoch;
    WARD_CHECK(acct_notify_ack(d, &m->current, &repeated.id) != ACCT_OK);
    WARD_CHECK(acct_notify_ack(d, &m->current, &event.id) == ACCT_OK);
    WARD_CHECK(acct_notify_next(d, &m->current, &event) == ACCT_NOT_FOUND && !event.id.epoch);
    m->current = saved;
    return 0;
}

static int edits(acct_domain *d, monitor *m, uint64_t epoch)
{
    acct_actor *actor = &m->current;
    acct_scope scope = {2, 500, AC_API_ALL};
    acct_query query = {0};
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    acct_result result;
    char text[] = "sample";
    ac_change edits[] = {{.kind = AC_USER_CREATE, .name = S("alice"), .id = 901, .primary = 510},
                         {.kind = AC_USER_COMMENT, .name = S("alice"), .value = {text, 6}},
                         {.kind = AC_USER_AGE, .name = S("alice"), .value = S("90"), .field = 5},
                         {.kind = AC_GROUP_ADD_MEMBER, .name = S("batch"), .value = S("alice")}};
    WARD_CHECK(acct_issue_op(d, actor, &scope, &query.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, actor, &query, &view) == ACCT_OK);
    acct_intent in = {query.id, epoch, edits, 4};
    m->intent = &in;
    WARD_CHECK(acct_prepare(d, actor, view, &in, &plan) == ACCT_OK && !ac_api_plan_unchanged(plan));
    WARD_CHECK(!in.count);
    m->intent = NULL;
    memset(text, '!', 6);
    memset(edits, 0, sizeof(edits));
    acct_view_drop(&view);
    WARD_CHECK(acct_apply(d, actor, &plan, &result) == ACCT_OK && !plan &&
               result.phase == ACCT_NEW && result.epoch == epoch + 4);
    WARD_CHECK(acct_apply(d, actor, &plan, &result) == ACCT_INVALID && !plan && !result.epoch);
    query = (acct_query){0};
    WARD_CHECK(acct_snapshot(d, actor, &query, &view) == ACCT_OK);
    ac_span ages[6];
    ac_scratch index;
    WARD_CHECK(ac_api_age(view, S("alice"), ages) == ACCT_OK && ages[2].size == 2 &&
               !memcmp(ages[2].data, "90", 2));
    WARD_CHECK(ac_api_age(view, S("absent"), ages) == ACCT_NOT_FOUND && !ages[2].data);
    WARD_CHECK(ac_api_read_index(view, &index) == ACCT_OK && index.used[AC_PASSWD] == 2 &&
               index.used[AC_GROUP] == 2 && index.rows[AC_GROUP][1].member_bits == 2);
    acct_view_drop(&view);
    return 0;
}

static int failures(acct_domain *d, monitor *m, int fd, uint64_t epoch)
{
    acct_actor *actor = &m->current;
    acct_scope scope = {3, 500, AC_API_BIT(AC_GROUP_CREATE)};
    acct_query query = {0};
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    acct_result result;
    acct_summary summary;
    ac_change changes[] = {{.kind = AC_GROUP_CREATE, .name = S("first"), .id = 515},
                           {.kind = AC_GROUP_CREATE, .name = S("second"), .id = 510}};
    WARD_CHECK(acct_issue_op(d, actor, &scope, &query.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, actor, &query, &view) == ACCT_OK);
    acct_intent in = {query.id, epoch, changes, 2};
    WARD_CHECK(acct_prepare(d, actor, view, &in, &plan) == ACCT_CONFLICT && !plan);
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK && summary.epoch == epoch &&
               summary.group_rows == 2);
    acct_view_drop(&view);
    WARD_CHECK(acct_cancel_op(d, actor, &query.id, &result) == ACCT_OK && result.phase == ACCT_OLD);

    for (unsigned n = 0; n < 6; ++n) {
        scope.request++;
        WARD_CHECK(acct_issue_op(d, actor, &scope, &query.id) == ACCT_OK);
        WARD_CHECK(acct_snapshot(d, actor, &query, &view) == ACCT_OK);
        in = (acct_intent){query.id, epoch, changes, 1};
        if (!n) {
            in.count = 17;
            WARD_CHECK(acct_prepare(d, actor, view, &in, &plan) == ACCT_LIMIT && !plan);
            in.count = 1;
            ++in.epoch;
            WARD_CHECK(acct_prepare(d, actor, view, &in, &plan) == ACCT_CONFLICT && !plan);
            --in.epoch;
            ++in.id.bytes[0];
            WARD_CHECK(acct_prepare(d, actor, view, &in, &plan) == ACCT_DENIED && !plan);
            in.id = query.id;
            changes[0].kind = AC_USER_CREATE;
            WARD_CHECK(acct_prepare(d, actor, view, &in, &plan) == ACCT_DENIED && !plan);
            changes[0].kind = AC_GROUP_CREATE;
        }
        WARD_CHECK(acct_prepare(d, actor, view, &in, &plan) == ACCT_OK && plan);
        acct_view_drop(&view);
        if (n == 0) {
            m->plan = plan;
            m->d = d;
            pthread_t thread;
            void *status = NULL;
            WARD_CHECK(!pthread_create(&thread, NULL, foreign, m));
            WARD_CHECK(!pthread_join(thread, &status) && !status);
            pid_t pid = fork();
            WARD_CHECK(pid >= 0);
            if (!pid)
                _exit(foreign(m) ? 1 : 0);
            int code;
            WARD_CHECK(waitpid(pid, &code, 0) == pid && WIFEXITED(code) && WEXITSTATUS(code) == 0);
            WARD_CHECK(acct_lookup(d, actor, &query.id, &result) == ACCT_OK && m->rejected);
            m->plan = NULL;
            m->d = NULL;
            acct_plan_drop(&plan);
        } else if (n == 1)
            WARD_CHECK(acct_apply(d, actor, &plan, NULL) == ACCT_INVALID);
        else if (n == 2)
            WARD_CHECK(acct_apply(NULL, actor, &plan, &result) == ACCT_INVALID);
        else if (n == 3) {
            ++actor->grant;
            WARD_CHECK(acct_apply(d, actor, &plan, &result) == ACCT_DENIED);
            --actor->grant;
        } else if (n == 4) {
            m->revoke = m->count + 2;
            WARD_CHECK(acct_apply(d, actor, &plan, &result) == ACCT_DENIED);
            m->revoke = 0;
        } else {
            WARD_CHECK(acct_cancel_op(d, actor, &query.id, &result) == ACCT_OK);
            WARD_CHECK(acct_apply(d, actor, &plan, &result) == ACCT_CONFLICT);
        }
        WARD_CHECK(!plan);
        WARD_CHECK(acct_cancel_op(d, actor, &query.id, &result) == ACCT_OK &&
                   result.phase == ACCT_OLD);
        WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK && summary.epoch == epoch);
    }
    return 0;
}

static int home_scope(acct_domain *d, monitor *m, uint64_t epoch)
{
    acct_actor *a = &m->current;
    acct_scope scope = {70, 500, AC_API_HOME};
    acct_query q = {0};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_result receipt;
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_INVALID && eq(q.id, (acct_id){0}));
    scope.mask |= AC_API_BIT(AC_USER_CREATE);
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_DENIED && eq(q.id, (acct_id){0}));
    a->allowed = AC_API_HOME;
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_DENIED && eq(q.id, (acct_id){0}));
    a->allowed = AC_API_COMMANDS | AC_API_IMPORT;
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_DENIED && eq(q.id, (acct_id){0}));
    a->allowed = AC_API_COMMANDS;
    scope.mask |= AC_API_IMPORT;
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_INVALID && eq(q.id, (acct_id){0}));
    scope.mask &= ~AC_API_IMPORT;
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK);
    ac_change create_user = {
        .kind = AC_USER_CREATE, .name = S("waiting"), .id = 1005, .primary = 510};
    acct_intent in = {q.id, epoch, &create_user, 1};
    /* This workspace has no approved template or pre-existing parent. */
    WARD_CHECK(acct_prepare(d, a, v, &in, &p) == ACCT_DENIED && !p);
    acct_view_drop(&v);
    WARD_CHECK(acct_cancel_op(d, a, &q.id, &receipt) == ACCT_OK && receipt.phase == ACCT_OLD);
    a->allowed = AC_API_ALL;
    return 0;
}

static int concurrent(acct_domain *d, monitor *m, acct_config *cfg, uint64_t epoch)
{
    acct_actor *a = &m->current;
    acct_domain *other = NULL;
    WARD_CHECK(acct_open(cfg, &other) == ACCT_OK);
    acct_scope scope = {101, 500, AC_API_BIT(AC_GROUP_ID)};
    acct_query q = {0};
    acct_result result;
    acct_view *v = NULL;
    acct_plan *same = NULL;
    ac_change c = {.kind = AC_GROUP_ID, .name = S("batch"), .id = 510};
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK);
    acct_intent in = {q.id, epoch, &c, 1};
    WARD_CHECK(acct_prepare(other, a, v, &in, &same) == ACCT_DENIED && !same);
    WARD_CHECK(acct_prepare(d, a, v, &in, &same) == ACCT_OK && ac_api_plan_unchanged(same));
    acct_view_drop(&v);
    WARD_CHECK(acct_apply(d, a, &same, &result) == ACCT_OK && result.phase == ACCT_OLD);
    ++scope.request;
    WARD_CHECK(acct_issue_op(d, a, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK);
    in.id = q.id;
    WARD_CHECK(acct_prepare(d, a, v, &in, &same) == ACCT_OK);
    acct_view_drop(&v);
    acct_query fresh = {0};
    acct_actor saved = *a;
    a->role = ACCT_MIGRATE;
    a->allowed = 0;
    WARD_CHECK(acct_snapshot(d, a, &fresh, &v) == ACCT_OK);
    *a = saved;
    ++scope.request;
    scope.mask = AC_API_BIT(AC_USER_COMMENT);
    WARD_CHECK(acct_issue_op(other, a, &scope, &fresh.id) == ACCT_OK);
    ac_change edit = {.kind = AC_USER_COMMENT, .name = S("alice"), .value = S("note")};
    acct_intent newer = {fresh.id, epoch, &edit, 1};
    WARD_CHECK(api_consume(other, a, &fresh, &newer, &result) == ACCT_OK &&
               result.phase == ACCT_NEW);
    a->role = ACCT_MIGRATE;
    a->allowed = 0;
    acct_inventory inv;
    WARD_CHECK(acct_preflight(d, a, v, &inv) == ACCT_CONFLICT && !inv.epoch);
    acct_view_drop(&v);
    *a = saved;
    WARD_CHECK(acct_apply(d, a, &same, &result) == ACCT_CONFLICT && !same && !result.epoch);
    WARD_CHECK(acct_cancel_op(d, a, &q.id, &result) == ACCT_OK && result.phase == ACCT_OLD);
    acct_close(&other);
    return 0;
}

static int candidate(acct_domain *d, monitor *m, const acct_view *v)
{
    acct_actor *a = &m->current;
    ac_image *image = malloc(sizeof(*image));
    WARD_CHECK(image);
    *image = *v->image;
    static const char table[] = "root:*:::::::\nalice::::::::\n";
    static const char history[] = "alice:901:2:ABCDEFGHIJKLM,$future$stub\n";
    memcpy(image->tables[AC_SHADOW].bytes, table, sizeof(table) - 1);
    image->tables[AC_SHADOW].length = sizeof(table) - 1;
    memcpy(image->history[1].data, history, sizeof(history) - 1);
    image->history[1].length = sizeof(history) - 1;
    acct_inventory inv;
    ac_api_locations loc;
    WARD_CHECK(ac_api_preflight(d, a, v, image, 2, &inv, &loc) == ACCT_OK);
    WARD_CHECK(inv.prohibited == 1 && inv.empty == 1 && inv.blocked == 1 && inv.history_rows == 2 &&
               inv.history_entries == 2 && inv.history_unsupported == 2 &&
               inv.history_unknown == 1 && loc.shadow_count == 1 && loc.shadow[0] == 2 &&
               loc.history_count == 1 && loc.history[0] == 2);
    WARD_CHECK(ac_api_preflight(d, a, v, image, 1, &inv, &loc) == ACCT_LIMIT && !inv.epoch &&
               !loc.shadow_count && !loc.history_count);
    m->revoke = m->count + 2;
    WARD_CHECK(ac_api_preflight(d, a, v, image, 2, &inv, &loc) == ACCT_DENIED && !inv.epoch &&
               !loc.shadow_count && !loc.history_count);
    m->revoke = 0;
    image->history[1].owner = image->history[0].owner;
    WARD_CHECK(ac_api_preflight(d, a, v, image, 2, &inv, &loc) == ACCT_CONFLICT && !inv.epoch);
    image->history[1] = v->image->history[1];
    image->history[2] = image->history[1];
    WARD_CHECK(ac_api_preflight(d, a, v, image, 2, &inv, &loc) == ACCT_FORMAT && !inv.epoch);
    image->history[2].length = 0;
    image->history[1].length = 0;
    WARD_CHECK(ac_api_preflight(d, a, v, image, 2, &inv, &loc) == ACCT_FORMAT && !inv.epoch);
    image->history[1] = v->image->history[1];
    ++image->ids.rows[1].credential;
    WARD_CHECK(ac_api_preflight(d, a, v, image, 2, &inv, &loc) != ACCT_OK && !inv.epoch);
    *image = *v->image;
    image->tables[AC_PASSWD].length = AC_TABLE_BYTES + 1;
    WARD_CHECK(ac_api_preflight(d, a, v, image, 2, &inv, &loc) == ACCT_LIMIT && !inv.epoch);
    *image = *v->image;
    image->gshadow = !image->gshadow;
    WARD_CHECK(ac_api_preflight(d, a, v, image, 2, &inv, &loc) == ACCT_CONFLICT && !inv.epoch);
    ac_image_clear(image);
    free(image);
    return 0;
}

static int maintenance(acct_domain *d, monitor *m, uint64_t epoch)
{
    acct_actor saved = m->current;
    acct_query query = {0};
    acct_view *v = NULL;
    acct_issues issues;
    acct_result result;
    acct_inventory inv;
    WARD_CHECK(acct_verify_storage(d, &saved, &issues) == ACCT_DENIED && !issues.count);
    WARD_CHECK(acct_recover(d, &saved, &result) == ACCT_DENIED && !result.epoch);
    WARD_CHECK(acct_snapshot(d, &saved, &query, &v) == ACCT_OK);
    WARD_CHECK(acct_preflight(d, &saved, v, &inv) == ACCT_DENIED && !inv.marked);
    acct_view_drop(&v);
    m->current.role = ACCT_MIGRATE;
    m->current.allowed = 0;
    WARD_CHECK(acct_snapshot(d, &m->current, &query, &v) == ACCT_OK);
    WARD_CHECK(acct_preflight(d, &m->current, v, &inv) == ACCT_OK && inv.marked == 2 &&
               !inv.blocked && inv.epoch == epoch && inv.history_rows == 2 && !inv.history_entries);
    WARD_CHECK(!candidate(d, m, v));
    ++m->current.grant;
    WARD_CHECK(acct_preflight(d, &m->current, v, &inv) == ACCT_DENIED && !inv.marked &&
               !inv.blocked);
    --m->current.grant;
    acct_view_drop(&v);
    m->current.role = ACCT_VERIFY_ONLY;
    WARD_CHECK(acct_snapshot(d, &m->current, &query, &v) == ACCT_INVALID && !v);
    query.subject = S("alice");
    WARD_CHECK(acct_snapshot(d, &m->current, &query, &v) == ACCT_OK && !v->image &&
               v->format.category == AC_MARKED && !v->encoded_size);
    acct_summary summary;
    WARD_CHECK(acct_status(v, &summary) == ACCT_DENIED && !summary.epoch);
    WARD_CHECK(acct_verify(v, &issues) == ACCT_DENIED && !issues.count);
    WARD_CHECK(acct_preflight(d, &m->current, v, &inv) == ACCT_DENIED && !inv.epoch);
    acct_view_drop(&v);
    query.subject = (ac_span){0};
    m->current.role = ACCT_MAINTAIN;
    WARD_CHECK(acct_snapshot(d, &m->current, &query, &v) == ACCT_DENIED && !v);
    WARD_CHECK(acct_verify_storage(d, &m->current, &issues) == ACCT_OK && !issues.count);
    WARD_CHECK(acct_recover(d, &m->current, &result) == ACCT_OK && result.epoch == epoch &&
               result.phase == ACCT_PHASE_NONE);
    m->current = saved;
    return 0;
}

static int run(int gshadow)
{
    char path[] = "workspace-api-XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(fd >= 0);
    monitor m = {.current = {.role = ACCT_ADMIN,
                             .grant = 1,
                             .session = 2,
                             .service = 3,
                             .expires = 1000,
                             .now = 10,
                             .allowed = AC_API_ALL}};
    acct_config cfg = {.context = &m,
                       .current = sample,
                       .fd = fd,
                       .gshadow = gshadow,
                       .recipients = 1,
                       .retention = 800,
                       .supported_schemes = 1u << AC_SCHEME_SM3};
    acct_domain *d = NULL;
    acct_summary summary;
    WARD_CHECK(acct_workspace_status(fd, &summary) != ACCT_OK && !summary.epoch);
    WARD_CHECK(acct_open(&cfg, &d) != ACCT_OK && !d);
    WARD_CHECK(ac_api_store_init(fd, gshadow) == ACCT_OK);
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK && summary.epoch &&
               summary.accounts == 1 && summary.group_rows == 1);
    uint64_t epoch = summary.epoch;
    cfg.fd = dup(fd);
    WARD_CHECK(cfg.fd >= 0 && acct_open(&cfg, &d) == ACCT_OK);
    WARD_CHECK(!close(cfg.fd));
    cfg.fd = fd;
    WARD_CHECK(!inspect(d, &m, epoch));
    acct_id id = {0};
    WARD_CHECK(!create(d, &m, &id, epoch));
    acct_close(&d);
    WARD_CHECK(!d && acct_open(&cfg, &d) == ACCT_OK);
    acct_result result;
    WARD_CHECK(acct_lookup(d, &m.current, &id, &result) == ACCT_OK && result.phase == ACCT_NEW);
    WARD_CHECK(!events(d, &m, id, gshadow));
    WARD_CHECK(!edits(d, &m, epoch + 1));
    WARD_CHECK(!failures(d, &m, fd, epoch + 5));
    WARD_CHECK(!maintenance(d, &m, epoch + 5));
    WARD_CHECK(!home_scope(d, &m, epoch + 5));
    WARD_CHECK(!concurrent(d, &m, &cfg, epoch + 5));
    acct_close(&d);
    WARD_CHECK(!d);
    WARD_CHECK(acct_workspace_status(fd, &summary) == ACCT_OK && summary.epoch == epoch + 6 &&
               summary.accounts == 2 && summary.group_rows == 2);
    WARD_CHECK(!api_fail_test(fd, gshadow));
    WARD_CHECK(!api_policy_test(fd, gshadow));
    return remove_test(fd, path);
}

int main(void)
{
    WARD_CHECK(!run(0));
    WARD_CHECK(!run(1));
    return 0;
}
