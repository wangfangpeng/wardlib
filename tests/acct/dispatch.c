#include "dispatch.h"
#include "ward_test.h"

#include <pthread.h>
#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define BIT(k) (UINT32_C(1) << (k))
#define RUN(req, ...)                                                                              \
    ac_dispatch_run(&f.profile, (ac_span[]){__VA_ARGS__},                                          \
                    sizeof((ac_span[]){__VA_ARGS__}) / sizeof(ac_span), (req), 500, &out)

static const ac_span files[AC_TABLES] = {S("root:x:0:0:::\na:x:1:10:::"),
                                         S("root:!:::::::\na:!:10:1:7:2:::"),
                                         S("root:x:0:\nusers:x:10:a"), S("users:!:a:a\nroot:!::")};

typedef struct {
    ac_dispatch_profile profile;
    acct_execution actor;
    size_t probe, fault;
    acct_rc inject, delivery;
    int cancel, transfer, already_used;
    char *mutate;
    ac_creation_policy *revise;
    acct_id delivered;
    unsigned deliveries, queries, clears;
} fixture;

static acct_rc current(void *context, acct_execution *out)
{
    fixture *f = context;
    /* Serialized by the domain monitor lock. */
    if (++f->probe == f->fault)
        return f->inject;
    *out = f->actor;
    return ACCT_OK;
}

static acct_rc deliver(void *context, acct_id id)
{
    fixture *f = context;
    ++f->deliveries;
    f->delivered = id;
    if (f->mutate)
        *f->mutate = 'z';
    if (f->revise) {
        f->revise->allow_system_group_force = 0;
        f->revise->grant = 0;
        f->revise->gids[0] = 6;
    }
    if (f->transfer)
        ++f->actor.session;
    if (f->cancel) {
        ac_tx_result result;
        return acct_cancel_op(f->profile.domain, id, &result);
    }
    if (f->already_used) {
        /* Fault injection: another path wrongly consumed this reservation.
         * The dispatcher cannot claim it applied its own requested change. */
        acct_view *view = NULL;
        acct_plan *plan = NULL;
        ac_change change = {.kind = AC_GROUP_CREATE, .name = S("other"), .id = 40};
        acct_rc rc = acct_snapshot(f->profile.domain, &id, &view);
        if (!rc)
            rc = acct_prepare(f->profile.domain, view, &change, 1, &plan);
        acct_view_drop(&view);
        if (rc)
            return rc;
        ac_tx_result result;
        return acct_apply(f->profile.domain, &plan, &result);
    }
    return f->delivery;
}

static acct_rc failure(void *context, const acct_view *view, const ac_dispatch_failure *call,
                       ac_fail_view *out)
{
    fixture *f = context;
    /* Distinct, synthetic authority permits one exact owner and epoch. */
    acct_summary s;
    *out = (ac_fail_view){.revision = 99};
    if (acct_admin_check(view) || acct_status(view, &s) || s.epoch != call->epoch ||
        call->epoch != 1 || call->uid != 1 || call->name.size != 1 || *call->name.data != 'a' ||
        call->until <= f->actor.now || call->until > f->actor.expires || !call->request)
        return ACCT_DENIED;
    if (call->kind == AC_CMD_QUERY_FAILURE) {
        ++f->queries;
        *out = (ac_fail_view){.revision = 1, .count = 3, .locked = 1};
    } else if (call->kind == AC_CMD_RESET_FAILURE) {
        ++f->clears;
        *out = (ac_fail_view){.revision = 2};
    } else {
        return ACCT_UNSUPPORTED;
    }
    return ACCT_OK;
}

static int start_with(fixture *f, const ac_span data[AC_TABLES], int split, uint64_t recipients)
{
    *f = (fixture){0};
    f->actor = (acct_execution){
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    f->profile = (ac_dispatch_profile){.edit_tools = BIT(AC_TOOL_PWCK) - 1u,
                                       .edit_mask = BIT(AC_EDIT_BOUND) - 2u,
                                       .context = f,
                                       .deliver = deliver,
                                       .failure = failure};
    acct_config cfg = {.key = {9, 8, 7},
                       .current = current,
                       .context = f,
                       .retention = 100,
                       .gshadow = 1,
                       .split = split,
                       .recipients = recipients};
    WARD_CHECK(!acct_open(&cfg, data, &f->profile.domain));
    return 0;
}

static int start(fixture *f)
{
    return start_with(f, files, 0, 0);
}

static int inspection(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.kind == AC_CMD_CHECK_USERS);
    WARD_CHECK(out.summary.epoch == 1 && out.summary.accounts == 2 && out.summary.group_rows == 2);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.kind == AC_CMD_CHECK_GROUPS);
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("-i"), S("a")) && out.kind == AC_CMD_LIST_AGE);
    WARD_CHECK(out.age_size && out.age_size < sizeof(out.age_text) &&
               strstr(out.age_text, "1970-01-11"));
    WARD_CHECK(out.iso8601 && out.days[0] == 10 && out.days[1] == 1 && out.days[2] == 7 &&
               out.days[3] == 2 && out.days[4] == -1 && out.days[5] == -1);
    WARD_CHECK(RUN(0, S("chage"), S("-l"), S("none")) == ACCT_NOT_FOUND && !out.days[0]);
    f.actor.role = ACCT_INSPECT;
    f.actor.real_uid = f.actor.effective_uid = 1;
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("a")) && out.days[0] == 10 && !out.iso8601);
    WARD_CHECK(out.age_size && out.age_size < sizeof(out.age_text) && strstr(out.age_text, "Jan"));
    WARD_CHECK(!RUN(0, S("chage"), S("--list"), S("a")) && !out.iso8601);
    WARD_CHECK(!RUN(0, S("chage"), S("-il"), S("a")) && out.iso8601 && out.age_size);
    WARD_CHECK(RUN(0, S("chage"), S("-li"), S("root")) == ACCT_DENIED && !out.age_size);
    WARD_CHECK(RUN(0, S("chage"), S("-l"), S("root")) == ACCT_DENIED && !out.kind && !out.age_size);
    WARD_CHECK(RUN(0, S("pwck"), S("-r")) == ACCT_DENIED && !out.summary.accounts);
    WARD_CHECK(RUN(0, S("grpck"), S("-r")) == ACCT_DENIED && !out.summary.group_rows);
    WARD_CHECK(RUN(1, S("faillock"), S("--user=a")) == ACCT_DENIED);
    WARD_CHECK(RUN(2, S("faillock"), S("--user=a"), S("--reset")) == ACCT_DENIED);
    WARD_CHECK(RUN(3, S("userdel"), S("a")) == ACCT_DENIED && !out.id.request);
    f.actor.effective_uid = 0;
    WARD_CHECK(RUN(0, S("chage"), S("-l"), S("a")) == ACCT_DENIED);
    WARD_CHECK(RUN(0, S("chage"), S("-l"), S("root")) == ACCT_DENIED);
    f.actor.now = f.actor.expires;
    WARD_CHECK(RUN(0, S("grpck"), S("-r")) == ACCT_DENIED);
    WARD_CHECK(!f.deliveries && !f.queries && !f.clears);
    acct_close(&f.profile.domain);
    return 0;
}

static int targeted(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(!RUN(1, S("faillock"), S("--user"), S("a")));
    WARD_CHECK(out.kind == AC_CMD_QUERY_FAILURE && out.failure.locked && out.failure.count == 3);
    WARD_CHECK(!RUN(2, S("faillock"), S("--user=a"), S("--reset")));
    WARD_CHECK(out.kind == AC_CMD_RESET_FAILURE && !out.failure.revision && !out.failure.locked);
    WARD_CHECK(RUN(3, S("faillock"), S("--user=root"), S("--reset")) == ACCT_DENIED);
    WARD_CHECK(!out.kind && !out.failure.revision);
    WARD_CHECK(RUN(4, S("faillock"), S("--user=nobody")) == ACCT_NOT_FOUND);
    WARD_CHECK(RUN(5, S("faillock"), S("--reset")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(0, S("faillock"), S("--user=a")) == ACCT_INVALID);
    ac_span args[] = {S("faillock"), S("--user=a")};
    WARD_CHECK(ac_dispatch_run(&f.profile, args, 2, 6, 0, &out) == ACCT_INVALID);
    WARD_CHECK(ac_dispatch_run(&f.profile, args, 2, 7, 10, &out) == ACCT_DENIED);
    f.fault = f.probe + 3;
    f.inject = ACCT_IO;
    WARD_CHECK(RUN(8, S("faillock"), S("--user=a")) == ACCT_IO && !out.kind);
    f.profile.failure = NULL;
    WARD_CHECK(RUN(9, S("faillock"), S("--user=a")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!f.deliveries && f.queries == 1 && f.clears == 1);
    acct_close(&f.profile.domain);
    return 0;
}

static int admission(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(ac_dispatch_run(NULL, NULL, 0, 0, 0, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_dispatch_run(NULL, NULL, 0, 0, 0, &out) == ACCT_INVALID);
    WARD_CHECK(ac_dispatch_run(&(ac_dispatch_profile){0}, NULL, 0, 0, 0, &out) == ACCT_INVALID);
    WARD_CHECK(ac_dispatch_lookup(NULL, (acct_id){0}, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_dispatch_lookup(NULL, (acct_id){0}, &out) == ACCT_INVALID);
    WARD_CHECK(ac_dispatch_lookup(&(ac_dispatch_profile){0}, (acct_id){0}, &out) == ACCT_INVALID);
    WARD_CHECK(ac_dispatch_lookup(&f.profile, (acct_id){0}, &out) == ACCT_INVALID);
    acct_id fake = {.number = {9, 1}};
    WARD_CHECK(ac_dispatch_lookup(&f.profile, fake, &out) == ACCT_INVALID);
    fake.request = 1;
    WARD_CHECK(ac_dispatch_lookup(&f.profile, fake, &out) == ACCT_UNKNOWN && !out.id.request);
    WARD_CHECK(RUN(0, S("userdel"), S("a")) == ACCT_INVALID);
    ac_span args[] = {S("userdel"), S("a")};
    WARD_CHECK(ac_dispatch_run(&f.profile, args, 2, 1, 0, &out) == ACCT_INVALID);
    WARD_CHECK(RUN(1, S("userdel"), S("-r"), S("a")) == ACCT_UNSUPPORTED);
    size_t probes = f.probe;
    f.profile.edit_tools = BIT(AC_TOOL_BOUND);
    WARD_CHECK(RUN(1, S("userdel"), S("a")) == ACCT_INVALID);
    for (unsigned k = AC_TOOL_PWCK; k < AC_TOOL_BOUND; ++k) {
        f.profile.edit_tools = BIT(k) | BIT(AC_TOOL_USERDEL);
        WARD_CHECK(RUN(1, S("userdel"), S("a")) == ACCT_INVALID);
        WARD_CHECK(RUN(0, S("pwck"), S("-r")) == ACCT_INVALID && !out.summary.epoch);
    }
    f.profile.edit_tools = BIT(AC_TOOL_USERDEL);
    f.profile.edit_mask = BIT(AC_CHANGE_NONE) | BIT(AC_USER_DROP);
    WARD_CHECK(RUN(1, S("userdel"), S("a")) == ACCT_INVALID);
    f.profile.edit_mask = BIT(AC_EDIT_BOUND);
    WARD_CHECK(RUN(1, S("faillock"), S("--user=a")) == ACCT_INVALID && !f.queries);
    WARD_CHECK(f.probe == probes);
    f.profile.edit_mask = BIT(AC_EDIT_BOUND) - 2u;
    f.profile.edit_tools = BIT(AC_TOOL_GROUPMOD);
    WARD_CHECK(RUN(1, S("groupmod"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("gpasswd"), S("-M"), S("a"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = BIT(AC_GROUP_MEMBERS);
    WARD_CHECK(RUN(1, S("groupmod"), S("-g20"), S("-Ua"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = UINT32_MAX;
    WARD_CHECK(RUN(1, S("groupmod"), S("-Ua"), S("users")) == ACCT_INVALID);
    f.profile.side_effect_mask = 0;
    f.profile.edit_mask = BIT(AC_GROUP_ID);
    WARD_CHECK(RUN(1, S("groupmod"), S("-g20"), S("-Ua"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.deliver = NULL;
    WARD_CHECK(RUN(1, S("groupmod"), S("-g20"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!f.deliveries && !out.id.request);
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.epoch == 1);
    acct_close(&f.profile.domain);
    return 0;
}

static int committed(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(!RUN(1, S("groupadd"), S("-g20"), S("team")));
    WARD_CHECK(out.kind == AC_CMD_EDIT && out.id.scope == ACCT_GROUPS && out.receipt.epoch == 2);
    char name[] = "b";
    f.mutate = name;
    WARD_CHECK(!RUN(2, S("useradd"), S("-u50"), S("-g20"), S(name)));
    WARD_CHECK(name[0] == 'z' && out.id.request == 2 && out.id.scope == ACCT_ACCOUNTS);
    WARD_CHECK(out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 3);
    WARD_CHECK(out.id.number.number == f.delivered.number.number && f.deliveries == 2);
    acct_id id = out.id;
    acct_view *v = NULL;
    WARD_CHECK(!acct_snapshot(f.profile.domain, NULL, &v));
    uint32_t uid, primary;
    WARD_CHECK(!acct_find(v, S("b"), &uid, &primary) && uid == 50 && primary == 20);
    WARD_CHECK(acct_find(v, S("z"), &uid, &primary) == ACCT_NOT_FOUND);
    acct_view_drop(&v);
    char value[] = "5";
    f.mutate = value;
    WARD_CHECK(!RUN(3, S("chage"), S("-m"), S(value), S("-E1970-01-20"), S("-I-1"), S("b")));
    WARD_CHECK(value[0] == 'z' && out.receipt.epoch == 4);
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("b")));
    WARD_CHECK(out.days[1] == 5 && out.days[4] == -1 && out.days[5] == 19);
    f.mutate = NULL;
    WARD_CHECK(RUN(3, S("userdel"), S("b")) == ACCT_CONFLICT && !out.id.request);
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &out) && out.receipt.outcome == AC_TX_NEW);
    WARD_CHECK(out.receipt.epoch == 3 && out.id.request == 2);
    id.key.ns++;
    WARD_CHECK(ac_dispatch_lookup(&f.profile, id, &out) == ACCT_UNKNOWN && !out.id.request);
    WARD_CHECK(!RUN(4, S("gpasswd"), S("-M"), S("a,b"), S("-A"), S("a"), S("team")));
    WARD_CHECK(!RUN(5, S("usermod"), S("-u51"), S("-lbee"), S("b")));
    WARD_CHECK(!RUN(6, S("groupmod"), S("-g21"), S("-nrenamed"), S("team")));
    WARD_CHECK(!RUN(7, S("userdel"), S("bee")));
    WARD_CHECK(!RUN(8, S("groupdel"), S("renamed")));
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 9);
    WARD_CHECK(f.deliveries == 8 && out.summary.accounts == 2 && out.summary.group_rows == 2);
    acct_close(&f.profile.domain);
    return 0;
}

static int aborted(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    f.delivery = ACCT_IO;
    WARD_CHECK(RUN(1, S("userdel"), S("a")) == ACCT_IO && out.cause == ACCT_IO);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && out.id.request == 1);
    acct_id id = out.id;
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &out) && out.receipt.outcome == AC_TX_OLD);
    f.delivery = ACCT_OK;
    f.cancel = 1;
    WARD_CHECK(RUN(2, S("userdel"), S("a")) == ACCT_CONFLICT);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && out.cause == ACCT_CONFLICT);
    f.cancel = 0;
    /* Protected rename fails after the candidate GID change. No partial write. */
    WARD_CHECK(RUN(3, S("groupmod"), S("-g20"), S("-nroot"), S("users")) == ACCT_DENIED);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && out.id.request == 3);
    f.fault = f.probe + 2;
    f.inject = ACCT_IO;
    WARD_CHECK(RUN(4, S("userdel"), S("a")) == ACCT_IO && out.receipt.outcome == AC_TX_OLD);
    const acct_rc errors[] = {ACCT_DENIED, ACCT_CONFLICT, ACCT_LIMIT};
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
        f.fault = f.probe + 4;
        f.inject = errors[i];
        WARD_CHECK(RUN(5 + i, S("userdel"), S("a")) == errors[i]);
        WARD_CHECK(out.receipt.outcome == AC_TX_OLD && out.cause == errors[i]);
    }
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.epoch == 1);
    WARD_CHECK(!RUN(8, S("groupadd"), S("-g20"), S("new")) && out.receipt.epoch == 2);
    acct_close(&f.profile.domain);
    return 0;
}

static int uncertain(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    f.fault = 4;
    f.inject = ACCT_IO;
    /* An ambiguous apply must not cause cancellation even when lookup sees a
     * reservation. The injected error here is known to precede commit. */
    WARD_CHECK(RUN(1, S("userdel"), S("a")) == ACCT_UNKNOWN && out.cause == ACCT_IO);
    WARD_CHECK(out.id.request == 1 && out.receipt.outcome == AC_TX_RESERVED);
    acct_id id = out.id;
    WARD_CHECK(ac_dispatch_lookup(&f.profile, id, &out) == ACCT_UNKNOWN);
    WARD_CHECK(out.receipt.outcome == AC_TX_RESERVED && out.id.request == 1);
    ac_tx_result r;
    WARD_CHECK(!acct_cancel_op(f.profile.domain, id, &r) && r.outcome == AC_TX_OLD);
    f.transfer = 1;
    WARD_CHECK(RUN(2, S("userdel"), S("a")) == ACCT_UNKNOWN && out.cause == ACCT_UNKNOWN);
    WARD_CHECK(out.id.request == 2 && !out.receipt.outcome);
    id = out.id;
    WARD_CHECK(ac_dispatch_lookup(&f.profile, id, &out) == ACCT_UNKNOWN && !out.id.request);
    --f.actor.session;
    f.transfer = 0;
    WARD_CHECK(!acct_cancel_op(f.profile.domain, id, &r) && r.outcome == AC_TX_OLD);
    /* Issue, failed delivery, initial lookup, failed cancel, second lookup. */
    f.delivery = ACCT_DENIED;
    f.fault = f.probe + 3;
    WARD_CHECK(RUN(3, S("userdel"), S("a")) == ACCT_UNKNOWN && out.cause == ACCT_DENIED);
    WARD_CHECK(out.receipt.outcome == AC_TX_RESERVED);
    id = out.id;
    f.actor.now = 500;
    WARD_CHECK(ac_dispatch_lookup(&f.profile, id, &out) == ACCT_UNKNOWN);
    WARD_CHECK(out.receipt.outcome == AC_TX_PENDING && f.deliveries == 3);
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.epoch == 1);
    acct_close(&f.profile.domain);
    return 0;
}

static int consumed(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    f.already_used = 1;
    WARD_CHECK(RUN(1, S("groupadd"), S("-g30"), S("team")) == ACCT_CONFLICT);
    WARD_CHECK(out.receipt.outcome == AC_TX_NEW && out.id.request == 1 && f.deliveries == 1);
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, out.id, &out) && out.receipt.epoch == 2);
    f.already_used = 0;
    WARD_CHECK(!RUN(2, S("groupadd"), S("-g30"), S("team")) && out.receipt.epoch == 3);
    acct_close(&f.profile.domain);
    return 0;
}

typedef struct {
    const ac_dispatch_profile *profile;
    acct_rc rc;
    ac_dispatch_result out;
} worker;

static void *compete(void *context)
{
    worker *w = context;
    ac_span args[] = {S("groupadd"), S("-g22"), S("staff")};
    w->rc = ac_dispatch_run(w->profile, args, 3, 1, 500, &w->out);
    return NULL;
}

static int concurrent(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    enum { COUNT = 4 };
    pthread_t threads[COUNT];
    worker tasks[COUNT];
    for (size_t i = 0; i < COUNT; ++i) {
        tasks[i] = (worker){.profile = &f.profile};
        WARD_CHECK(!pthread_create(&threads[i], NULL, compete, &tasks[i]));
    }
    unsigned successes = 0;
    for (size_t i = 0; i < COUNT; ++i) {
        WARD_CHECK(!pthread_join(threads[i], NULL));
        if (tasks[i].rc == ACCT_OK) {
            ++successes;
            WARD_CHECK(tasks[i].out.receipt.outcome == AC_TX_NEW && tasks[i].out.id.request == 1);
        } else {
            WARD_CHECK(tasks[i].rc == ACCT_CONFLICT && !tasks[i].out.id.request);
        }
    }
    WARD_CHECK(successes == 1 && f.deliveries == 1);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 2 &&
               out.summary.group_rows == 3);
    acct_close(&f.profile.domain);
    return 0;
}

static int metadata(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(!RUN(0, S("pwck"), S("-r"), S("--quiet")) && out.quiet);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r"), S("-S")) && out.quiet);
    WARD_CHECK(!RUN(1, S("groupadd"), S("-g28"), S("extra")));
    WARD_CHECK(!RUN(2, S("useradd"), S("-u19"), S("-g10"), S("-Gextra"), S("-d/home/new"),
                    S("-s/bin/sh"), S("-c"), S("Example"), S("new")));
    WARD_CHECK(!RUN(3, S("usermod"), S("-a"), S("-Gusers"), S("new")));
    WARD_CHECK(!RUN(4, S("usermod"), S("-r"), S("-Gextra"), S("new")));
    WARD_CHECK(!RUN(5, S("gpasswd"), S("-a"), S("new"), S("extra")));
    WARD_CHECK(!RUN(6, S("gpasswd"), S("-d"), S("new"), S("extra")));
    WARD_CHECK(RUN(7, S("usermod"), S("-Gmissing"), S("new")) == ACCT_NOT_FOUND);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && !out.quiet && out.summary.epoch == 7);
    acct_close(&f.profile.domain);
    return 0;
}

static int provisioned(void)
{
    ac_creation_policy cfg = {.grant = 1,
                              .default_group = 10,
                              .ceiling = 1000,
                              .row_limit = 20,
                              .probe_limit = 20,
                              .uid_count = 1,
                              .uids = {100},
                              .gid_count = 1,
                              .gids = {200}};
    WARD_CHECK(!ac_defaults_parse(S("UID_MIN 100\nUID_MAX 103\nGID_MIN 200\nGID_MAX 202\n"
                                    "PASS_MIN_DAYS 2\nPASS_MAX_DAYS 45\nPASS_WARN_AGE 6\n"),
                                  7, &cfg.login, NULL));
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(RUN(1, S("useradd"), S("new")) == ACCT_UNSUPPORTED);
    f.profile.creation = &cfg;
    WARD_CHECK(!RUN(1, S("groupadd"), S("project")));
    char name[] = "project";
    f.mutate = name;
    WARD_CHECK(!RUN(2, S("useradd"), S("-g"), S(name), S("-f9"), S("new")));
    WARD_CHECK(name[0] == 'z');
    f.mutate = NULL;
    WARD_CHECK(!RUN(3, S("useradd"), S("other")));
    acct_view *v = NULL;
    WARD_CHECK(!acct_snapshot(f.profile.domain, NULL, &v));
    uint32_t uid, gid;
    WARD_CHECK(!acct_find(v, S("new"), &uid, &gid) && uid == 101 && gid == 201);
    WARD_CHECK(!acct_find(v, S("other"), &uid, &gid) && uid == 102 && gid == 10);
    acct_view_drop(&v);
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("new")));
    WARD_CHECK(out.days[1] == 2 && out.days[2] == 45 && out.days[3] == 6 && out.days[4] == 9);
    WARD_CHECK(!RUN(4, S("usermod"), S("-gusers"), S("new")));
    WARD_CHECK(!RUN(5, S("useradd"), S("-g10"), S("-u103"), S("last")));
    WARD_CHECK(RUN(6, S("useradd"), S("full")) == ACCT_LIMIT);
    WARD_CHECK(RUN(7, S("useradd"), S("-u100"), S("reserved")) == ACCT_CONFLICT);
    WARD_CHECK(RUN(8, S("groupadd"), S("-g201"), S("taken")) == ACCT_CONFLICT);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 6);
    acct_close(&f.profile.domain);

    WARD_CHECK(!start(&f));
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("useradd"), S("-gmissing"), S("z")) == ACCT_NOT_FOUND);
    WARD_CHECK(RUN(2, S("useradd"), S("-u104"), S("z")) == ACCT_DENIED);
    cfg.grant = 2;
    WARD_CHECK(RUN(3, S("groupadd"), S("z")) == ACCT_DENIED);
    cfg.grant = 1;
    cfg.default_group = 0;
    WARD_CHECK(RUN(4, S("useradd"), S("z")) == ACCT_UNSUPPORTED);
    cfg.default_group = 10;
    f.profile.side_effect_mask = BIT(AC_USER_AGE);
    WARD_CHECK(RUN(5, S("useradd"), S("z")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = 0;
    cfg.login.values[AC_DEF_CREATE_HOME].value = 1;
    WARD_CHECK(RUN(6, S("useradd"), S("z")) == ACCT_UNSUPPORTED);
    cfg.login.values[AC_DEF_CREATE_HOME].value = 0;
    cfg.ceiling = 0;
    WARD_CHECK(RUN(7, S("groupadd"), S("z")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(8, S("usermod"), S("-gusers"), S("a")) == ACCT_LIMIT);
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.epoch == 1);
    acct_close(&f.profile.domain);
    WARD_CHECK(!start(&f));
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("usermod"), S("-g10"), S("a")) == ACCT_LIMIT);
    cfg.ceiling = 1000;
    cfg.grant = 2;
    WARD_CHECK(RUN(2, S("usermod"), S("-g10"), S("a")) == ACCT_DENIED);
    WARD_CHECK(RUN(3, S("usermod"), S("-gusers"), S("a")) == ACCT_DENIED);
    cfg.grant = 1;
    WARD_CHECK(RUN(4, S("usermod"), S("-g11"), S("a")) == ACCT_NOT_FOUND);
    WARD_CHECK(RUN(5, S("usermod"), S("-gunlisted"), S("a")) == ACCT_NOT_FOUND);
    WARD_CHECK(!RUN(6, S("groupadd"), S("-g201"), S("new")));
    WARD_CHECK(!RUN(7, S("usermod"), S("-g201"), S("a")));
    WARD_CHECK(!RUN(8, S("usermod"), S("-gusers"), S("a")));
    acct_close(&f.profile.domain);
    return 0;
}

/* A home plan cannot be executed as a partial account-only edit. Exercise
 * the writable dispatcher with valid IDs, grants and both pinned sources. */
static int home_write_boundary(void)
{
    const ac_span options[][3] = {
        {S("-m")},
        {S("--create-home")},
        {S("-k"), S("/alt")},
        {S("-k/alt")},
        {S("--skel"), S("/alt")},
        {S("--skel=/alt")},
        {S("-m"), S("-k"), S("/alt")},
        {S("--skel=/alt"), S("--create-home")},
        {S("-M"), S("-k/alt")},
        {S("-M"), S("-m")},
        {S("-m"), S("-M")},
        {S("--no-create-home"), S("--create-home")},
        {S("--create-home"), S("--no-create-home")},
        {S("-M"), S("--create-home")},
        {S("--create-home"), S("-M")},
        {S("--no-create-home"), S("-m")},
        {S("-m"), S("--no-create-home")},
        {{0}} /* With CREATE_HOME=yes even the implicit request must stop. */
    };
    const ac_span settings[] = {S("UID_MIN 100\nUID_MAX 105\nCREATE_HOME no\n"),
                                S("UID_MIN 100\nUID_MAX 105\nCREATE_HOME yes\n")};
    for (size_t enabled = 0; enabled < 2; ++enabled) {
        fixture f;
        WARD_CHECK(!start(&f));
        ac_creation_policy cfg = {.grant = f.actor.grant,
                                  .ceiling = 1000,
                                  .row_limit = 20,
                                  .probe_limit = 20,
                                  .user_source = 91,
                                  .file =
                                      S("GROUP=users\nHOME=/data\nSKEL=/template\nLOG_INIT=no\n"),
                                  .mail_default = AC_UD_MAIL_NO};
        WARD_CHECK(!ac_defaults_parse(settings[enabled], 7, &cfg.login, NULL));
        f.profile.creation = &cfg;
        ac_dispatch_result out;
        for (size_t i = 0; i < sizeof(options) / sizeof(*options); ++i) {
            if (!enabled && !options[i][0].data)
                continue;
            ac_span args[7] = {S("useradd"), S("-u100"), S("-g10")};
            size_t count = 3;
            for (size_t j = 0; j < 3 && options[i][j].data; ++j)
                args[count++] = options[i][j];
            args[count++] = S("sample");
            memset(&out, 0x55, sizeof(out));
            WARD_CHECK(ac_dispatch_run(&f.profile, args, count, 1, 500, &out) == ACCT_UNSUPPORTED);
            WARD_CHECK(!out.id.request && !out.id.number.number && !out.receipt.id.number &&
                       out.receipt.outcome == AC_TX_EMPTY && !out.receipt.epoch &&
                       !out.receipt.pending && !f.deliveries);
        }
        acct_view *view = NULL;
        acct_summary summary;
        uint32_t uid, gid;
        WARD_CHECK(!acct_snapshot(f.profile.domain, NULL, &view));
        WARD_CHECK(!acct_status(view, &summary) && summary.epoch == 1 && summary.accounts == 2 &&
                   summary.group_rows == 2);
        WARD_CHECK(acct_find(view, S("sample"), &uid, &gid) == ACCT_NOT_FOUND);
        acct_view_drop(&view);
        /* The untouched request and first operation number are still usable. */
        if (enabled)
            WARD_CHECK(!RUN(1, S("useradd"), S("-u100"), S("-g10"), S("-M"), S("sample")));
        else
            WARD_CHECK(!RUN(1, S("useradd"), S("-u100"), S("-g10"), S("sample")));
        WARD_CHECK(out.id.number.number == 1 && f.deliveries == 1 &&
                   out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2);
        acct_close(&f.profile.domain);
    }
    return 0;
}

/* Explicit -d wins in either order. An unused -b must still be valid.
 * Only the effective path enters the edit batch. A trusted profile is required. */
static int explicit_home(void)
{
    const ac_span forms[][2] = {{S("-b/home/projects"), S("-d/home/other")},
                                {S("--home-dir=/home/other"), S("--base-dir=/home/projects")}};
    for (size_t variant = 0; variant < 4; ++variant) {
        size_t i = variant % 2;
        int suppress = variant >= 2;
        fixture f;
        WARD_CHECK(!start(&f));
        ac_creation_policy cfg = {.grant = f.actor.grant,
                                  .default_group = 10,
                                  .ceiling = 1000,
                                  .row_limit = 20,
                                  .probe_limit = 20};
        ac_span settings = suppress ? S("UID_MIN 100\nUID_MAX 105\nCREATE_HOME yes\n")
                                    : S("UID_MIN 100\nUID_MAX 105\nCREATE_HOME no\n");
        WARD_CHECK(!ac_defaults_parse(settings, 7, &cfg.login, NULL));
        f.profile.creation = &cfg;
        ac_span argv[] = {S("useradd"), S("-u100"),  S("-g10"), forms[i][0],
                          forms[i][1],  S("sample"), {0}};
        size_t argc = 6;
        if (suppress) {
            argv[5] = S("-M");
            argv[argc++] = S("sample");
        }
        ac_cmd_request r;
        ac_cmd_binding b;
        WARD_CHECK(ac_cmd_parse(argv, argc, &r) == ACCT_UNSUPPORTED);
        /* With explicit IDs and no -M, the unused -b alone still needs a
         * trusted profile. Plain -d remains available without that profile. */
        const ac_span direct[] = {S("useradd"), S("-u100"), S("-g10"), S("-d/home/other"),
                                  S("sample")};
        WARD_CHECK(!ac_cmd_parse(direct, sizeof(direct) / sizeof(*direct), &r));
        WARD_CHECK(!ac_cmd_parse_bound(argv, argc, &r, &b) && !b.base && b.no_home == suppress);
        unsigned homes = 0;
        for (size_t k = 0; k < r.count; ++k) {
            if (r.changes[k].kind != AC_USER_HOME)
                continue;
            ac_span path = r.changes[k].value;
            WARD_CHECK(path.size == sizeof("/home/other") - 1 &&
                       !memcmp(path.data, "/home/other", path.size));
            ++homes;
        }
        WARD_CHECK(homes == 1);
        ac_dispatch_result out;
        f.profile.side_effect_mask = BIT(AC_USER_HOME);
        WARD_CHECK(ac_dispatch_run(&f.profile, argv, argc, 1, 500, &out) == ACCT_UNSUPPORTED);
        f.profile.side_effect_mask = 0;
        WARD_CHECK(RUN(1, S("useradd"), i ? S("-d/ok") : S("-b.."), i ? S("-b..") : S("-d/ok"),
                       S("sample")) == ACCT_FORMAT);
        WARD_CHECK(!f.deliveries && !out.id.request);
        WARD_CHECK(!ac_dispatch_run(&f.profile, argv, argc, 1, 500, &out));
        WARD_CHECK(out.id.number.number == 1 && out.receipt.outcome == AC_TX_NEW &&
                   f.deliveries == 1);
        acct_close(&f.profile.domain);
    }
    return 0;
}

static int special_creation(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    ac_creation_policy cfg = {
        .grant = 1, .default_group = 10, .ceiling = 1000, .row_limit = 20, .probe_limit = 20};
    WARD_CHECK(
        !ac_defaults_parse(S("UID_MIN 100\nUID_MAX 103\nGID_MIN 200\nGID_MAX 203\n"
                             "SYS_UID_MIN 50\nSYS_UID_MAX 59\nSYS_GID_MIN 30\nSYS_GID_MAX 39\n"
                             "USERGROUPS_ENAB yes\nCREATE_HOME yes\n"),
                           7, &cfg.login, NULL));
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("foo")) == ACCT_UNSUPPORTED);
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("useradd"), S("-N"), S("-U"), S("foo")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-U"), S("-gusers"), S("foo")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-b/home"), S("-d/opt/abc"), S("foo")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("useradd"), S("-b.."), S("foo")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-r"), S("-f3"), S("foo")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-r"), S("-e3"), S("foo")) == ACCT_FORMAT);
    f.profile.edit_tools -= BIT(AC_TOOL_GROUPADD);
    WARD_CHECK(RUN(1, S("useradd"), S("-r"), S("foo")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!f.deliveries);
    f.profile.edit_tools += BIT(AC_TOOL_GROUPADD);
    WARD_CHECK(!RUN(1, S("groupadd"), S("-r"), S("extra")));
    WARD_CHECK(!RUN(2, S("useradd"), S("--system"), S("-U"), S("svc")));
    WARD_CHECK(out.id.scope == ACCT_MIXED);
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("svc")));
    for (size_t i = 0; i < 6; ++i)
        WARD_CHECK(out.days[i] == -1);
    WARD_CHECK(!RUN(3, S("useradd"), S("-M"), S("-b/home"), S("new")));
    WARD_CHECK(!RUN(4, S("useradd"), S("-M"), S("-N"), S("other")));
    WARD_CHECK(!RUN(5, S("useradd"), S("-M"), S("-gextra"), S("third")));
    WARD_CHECK(RUN(6, S("useradd"), S("-M"), S("-U"), S("a")) != ACCT_OK);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD);
    f.profile.side_effect_mask = BIT(AC_GROUP_CREATE);
    WARD_CHECK(RUN(7, S("useradd"), S("-M"), S("last")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.accounts == 6 &&
               out.summary.group_rows == 5 && out.summary.epoch == 6);
    acct_view *v = NULL;
    WARD_CHECK(!acct_snapshot(f.profile.domain, NULL, &v));
    uint32_t uid, gid;
    WARD_CHECK(!acct_find(v, S("svc"), &uid, &gid) && uid == 59 && gid == 38);
    WARD_CHECK(!acct_find(v, S("new"), &uid, &gid) && uid == 100 && gid == 200);
    WARD_CHECK(!acct_find(v, S("other"), &uid, &gid) && uid == 101 && gid == 10);
    WARD_CHECK(!acct_find(v, S("third"), &uid, &gid) && uid == 102 && gid == 39);
    acct_view_drop(&v);
    acct_close(&f.profile.domain);
    return 0;
}

/* Replay raw empty fields and argv through the domain and dispatcher. The
 * expected bytes come from the two matching LC_ALL=C guest captures. */
static int date_observations(void)
{
    static const struct {
        const char *id;
        ac_span shadow;
        int iso;
        int64_t days[6];
        const char *expected, *options[3];
    } cases[] = {
#define AGE_CASE(id, raw, iso, l, m, x, w, i, e, last, end, grace, account, min, max, warn, ...)   \
    {id,                                                                                           \
     {"root:!:::::::\nsample:!:" raw ":", sizeof("root:!:::::::\nsample:!:" raw ":") - 1},         \
     iso,                                                                                          \
     {l, m, x, w, i, e},                                                                           \
     "Last password change\t\t\t\t\t: " last "\n"                                                  \
     "Password expires\t\t\t\t\t: " end "\n"                                                       \
     "Password inactive\t\t\t\t\t: " grace "\n"                                                    \
     "Account expires\t\t\t\t\t\t: " account "\n"                                                  \
     "Minimum number of days between password change\t\t: " min "\n"                               \
     "Maximum number of days between password change\t\t: " max "\n"                               \
     "Number of days of warning before password expires\t: " warn "\n",                            \
     {__VA_ARGS__}},
#include "age_vectors.inc"
#undef AGE_CASE
    };
    _Static_assert(sizeof(cases) / sizeof(cases[0]) == 66, "frozen chage queries");
    for (size_t j = 0; j < sizeof(cases) / sizeof(cases[0]); ++j) {
        fixture f;
        ac_dispatch_result out;
        const ac_span data[AC_TABLES] = {
            S("root:x:0:0::/root:/bin/sh\nsample:x:1001:1000::/home/sample:/bin/sh"),
            cases[j].shadow, S("root:x:0:\nbase:x:1000:"), S("root:!::\nbase:!::")};
        WARD_CHECK(!start_with(&f, data, 0, 0));
        ac_span args[4] = {S("chage")};
        size_t count = 1;
        for (size_t k = 0; cases[j].options[k]; ++k) {
            WARD_CHECK(k < 2);
            const char *opt = cases[j].options[k];
            args[count++] = (ac_span){opt, strlen(opt)};
        }
        args[count++] = S("sample");
        acct_rc rc = ac_dispatch_run(&f.profile, args, count, 0, 500, &out);
        if (rc || out.age_size != strlen(cases[j].expected) ||
            memcmp(out.age_text, cases[j].expected, out.age_size)) {
            fputs("chage mismatch in ", stderr);
            fputs(cases[j].id, stderr);
            fputc('\n', stderr);
            acct_close(&f.profile.domain);
            return 1;
        }
        WARD_CHECK(out.kind == AC_CMD_LIST_AGE && out.iso8601 == cases[j].iso &&
                   !memcmp(out.days, cases[j].days, sizeof(out.days)));
        WARD_CHECK(!out.id.request && !f.deliveries);
        WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.epoch == 1);
        acct_close(&f.profile.domain);
    }
    return 0;
}

static int consistent_dates(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(RUN(1, S("chage"), S("-m8"), S("a")) == ACCT_FORMAT);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(RUN(2, S("chage"), S("-M9223372036854775807"), S("a")) == ACCT_LIMIT);
    WARD_CHECK(RUN(3, S("chage"), S("-E2932897"), S("a")) == ACCT_LIMIT);
    WARD_CHECK(RUN(4, S("chage"), S("-I2932890"), S("a")) == ACCT_LIMIT);
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("a")) && out.days[1] == 1 && out.days[2] == 7 &&
               out.days[5] == -1);
    WARD_CHECK(!RUN(5, S("chage"), S("-m8"), S("-M10"), S("-E2932896"), S("a")));
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("-i"), S("a")) && out.days[1] == 8 &&
               out.days[2] == 10 && out.age_size < sizeof(out.age_text) &&
               strstr(out.age_text, "9999-12-31"));
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.epoch == 2);
    acct_close(&f.profile.domain);
    return 0;
}

static int ownership(void)
{
    fixture f;
    ac_dispatch_result out;
    ac_creation_policy cfg = {
        .grant = 1, .default_group = 10, .ceiling = 1000, .row_limit = 20, .probe_limit = 20};
    WARD_CHECK(!ac_defaults_parse(S("UID_MIN 100\nUID_MAX 105\nGID_MIN 200\nGID_MAX 205\n"
                                    "USERGROUPS_ENAB yes\n"),
                                  7, &cfg.login, NULL));
    WARD_CHECK(!start(&f));
    f.profile.creation = &cfg;
    WARD_CHECK(!RUN(1, S("useradd"), S("new")));
    f.profile.edit_tools -= BIT(AC_TOOL_GROUPDEL);
    WARD_CHECK(RUN(2, S("userdel"), S("new")) == ACCT_UNSUPPORTED);
    f.profile.edit_tools += BIT(AC_TOOL_GROUPDEL);
    WARD_CHECK(!RUN(3, S("userdel"), S("new")) && out.id.scope == ACCT_MIXED);
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.accounts == 2 &&
               out.summary.group_rows == 2);
    WARD_CHECK(!RUN(4, S("useradd"), S("new")));
    WARD_CHECK(!RUN(5, S("gpasswd"), S("-A"), S("a"), S("new")));
    WARD_CHECK(!RUN(6, S("userdel"), S("new")));
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.accounts == 2 &&
               out.summary.group_rows == 3);
    WARD_CHECK(RUN(7, S("useradd"), S("new")) != ACCT_OK);
    WARD_CHECK(RUN(8, S("userdel"), S("missing")) == ACCT_NOT_FOUND);
    acct_close(&f.profile.domain);

    /* Import a legacy numeric name, distinct from the group with GID 10. */
    ac_span legacy[AC_TABLES];
    memcpy(legacy, files, sizeof(legacy));
    legacy[AC_GROUP] = S("root:x:0:\nusers:x:10:a\n10:x:202:");
    legacy[AC_GSHADOW] = S("users:!:a:a\nroot:!::\n10:!::");
    WARD_CHECK(!start_with(&f, legacy, 0, 0));
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("groupadd"), S("-g202"), S("10")) == ACCT_FORMAT);
    WARD_CHECK(!f.deliveries && !out.id.request);
    WARD_CHECK(RUN(1, S("groupadd"), S("010")) == ACCT_FORMAT);
    WARD_CHECK(!f.deliveries && !out.id.request);
    WARD_CHECK(RUN(2, S("usermod"), S("-g10"), S("a")) == ACCT_CONFLICT);
    WARD_CHECK(RUN(3, S("useradd"), S("-g10"), S("new")) == ACCT_CONFLICT);
    WARD_CHECK(RUN(4, S("useradd"), S("-g010"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(4, S("groupadd"), S("-r"), S("system")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!RUN(5, S("useradd"), S("-N"), S("-gusers"), S("new")));
    WARD_CHECK(!RUN(6, S("userdel"), S("new")));
    f.profile.side_effect_mask = BIT(AC_USER_HOME);
    WARD_CHECK(RUN(7, S("useradd"), S("-b/opt"), S("new")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = 0;
    cfg.login.values[AC_DEF_USER_GROUPS].value = 0;
    WARD_CHECK(!RUN(7, S("useradd"), S("-U"), S("abc")));
    WARD_CHECK(!RUN(8, S("userdel"), S("abc")));
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.group_rows == 4);
    acct_close(&f.profile.domain);
    return 0;
}

static int ordered(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(RUN(1, S("pwck"), S("-s")) == ACCT_UNSUPPORTED);
    f.profile.sort_tools = BIT(AC_TOOL_USERADD);
    WARD_CHECK(RUN(1, S("grpck"), S("-s")) == ACCT_INVALID);
    f.profile.sort_tools = BIT(AC_TOOL_PWCK);
    WARD_CHECK(RUN(1, S("grpck"), S("-s")) == ACCT_UNSUPPORTED);
    f.actor.role = ACCT_INSPECT;
    WARD_CHECK(RUN(1, S("pwck"), S("-s")) == ACCT_DENIED);
    f.actor.role = ACCT_ADMIN;
    WARD_CHECK(!f.deliveries);
    WARD_CHECK(!RUN(1, S("pwck"), S("-s")) && out.id.scope == ACCT_ACCOUNTS &&
               out.receipt.outcome == AC_TX_NEW);
    f.profile.sort_tools = BIT(AC_TOOL_GRPCK);
    WARD_CHECK(!RUN(2, S("grpck"), S("--sort")) && out.id.scope == ACCT_GROUPS);
    f.delivery = ACCT_IO;
    WARD_CHECK(RUN(3, S("grpck"), S("-s")) == ACCT_IO && out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.epoch == 3 && out.summary.accounts == 2);
    acct_close(&f.profile.domain);
    return 0;
}

static int creation_files(void)
{
    fixture f;
    ac_dispatch_result out;
    ac_creation_policy cfg = {.grant = 1,
                              .ceiling = 1000,
                              .row_limit = 20,
                              .probe_limit = 20,
                              .user_source = 91,
                              .mail_default = AC_UD_MAIL_NO};
    WARD_CHECK(!ac_defaults_parse(S("UID_MIN 100\nUID_MAX 105\nGID_MIN 200\nGID_MAX 205\n"
                                    "SYS_UID_MIN 40\nSYS_UID_MAX 45\n"),
                                  7, &cfg.login, NULL));
    WARD_CHECK(!start(&f));
    f.profile.creation = &cfg;
    char file[] = "GROUP=users\nHOME=/data\nSHELL=/bin/sh\nINACTIVE=8\n"
                  "EXPIRE=1970-01-31\nGROUPS=201\nLOG_INIT=no\n";
    cfg.file = S(file);
    WARD_CHECK(!RUN(1, S("groupadd"), S("-g201"), S("project")));
    f.mutate = file + 6;
    WARD_CHECK(!RUN(2, S("useradd"), S("new")));
    WARD_CHECK(file[6] == 'z');
    f.mutate = NULL;
    file[6] = 'u';
    acct_view *v = NULL;
    uint32_t uid, gid;
    WARD_CHECK(!acct_snapshot(f.profile.domain, NULL, &v));
    WARD_CHECK(!acct_find(v, S("new"), &uid, &gid) && uid == 100 && gid == 10);
    acct_view_drop(&v);
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("new")) && out.days[4] == 8 && out.days[5] == 30);
    WARD_CHECK(!RUN(3, S("gpasswd"), S("-dnew"), S("project")));
    WARD_CHECK(!RUN(4, S("useradd"), S("-d/custom"), S("-s/bin/other"), S("-G"), S(""), S("-e"),
                    S(""), S("-f-1"), S("-g201"), S("second")));
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("second")) && out.days[4] == -1 && out.days[5] == -1);
    WARD_CHECK(!RUN(5, S("useradd"), S("-r"), S("service")));
    WARD_CHECK(!RUN(0, S("chage"), S("-l"), S("service")) && out.days[4] == -1 &&
               out.days[5] == -1);
    f.profile.side_effect_mask = BIT(AC_USER_HOME);
    WARD_CHECK(RUN(6, S("useradd"), S("other")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = BIT(AC_USER_SHELL);
    WARD_CHECK(RUN(7, S("useradd"), S("other")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = BIT(AC_USER_GROUPS);
    WARD_CHECK(RUN(8, S("useradd"), S("other")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.accounts == 5 && out.summary.epoch == 6);
    acct_close(&f.profile.domain);

    WARD_CHECK(!start(&f));
    f.profile.creation = &cfg;
    cfg.default_group = 10;
    WARD_CHECK(RUN(1, S("useradd"), S("x")) == ACCT_INVALID);
    cfg.default_group = 0;
    cfg.user_source = 0;
    WARD_CHECK(RUN(1, S("useradd"), S("x")) == ACCT_INVALID);
    cfg.user_source = 92;
    cfg.file = (ac_span){NULL, 2};
    WARD_CHECK(RUN(1, S("useradd"), S("x")) == ACCT_INVALID);
    cfg.file = (ac_span){"", AC_LINE_BYTES + 1u};
    WARD_CHECK(RUN(1, S("useradd"), S("x")) == ACCT_LIMIT);
    WARD_CHECK(!f.deliveries);
    cfg.file = S("GROUP=users\n");
    WARD_CHECK(RUN(1, S("useradd"), S("x")) == ACCT_UNSUPPORTED);
    cfg.file = S("GROUP=users\nLOG_INIT=no\nCREATE_MAIL_SPOOL=yes\n");
    WARD_CHECK(RUN(2, S("useradd"), S("x")) == ACCT_UNSUPPORTED);
    cfg.file = S("GROUP=users\nLOG_INIT=no\nINACTIVE=abc\n");
    WARD_CHECK(RUN(3, S("useradd"), S("x")) == ACCT_FORMAT);
    cfg.file = S("GROUP=missing\nLOG_INIT=no\n");
    WARD_CHECK(RUN(4, S("useradd"), S("x")) == ACCT_UNSUPPORTED);
    cfg.file = S("GROUP=users\nLOG_INIT=no\n");
    cfg.mail_default = AC_UD_MAIL_UNSET;
    WARD_CHECK(RUN(5, S("useradd"), S("x")) == ACCT_UNSUPPORTED);
    cfg.mail_default = AC_UD_MAIL_NO;
    WARD_CHECK(!RUN(6, S("useradd"), S("x")));
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.accounts == 3);
    acct_close(&f.profile.domain);
    return 0;
}

static int delivery_gates(void)
{
    fixture f;
    ac_dispatch_result out;
    ac_creation_policy cfg = {.grant = 1,
                              .ceiling = 1000,
                              .row_limit = 20,
                              .probe_limit = 20,
                              .user_source = 1,
                              .mail_default = AC_UD_MAIL_NO,
                              .file = S("GROUP=0\nLOG_INIT=no\n")};
    WARD_CHECK(!start(&f));
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("useradd"), S("x")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupadd"), S("x")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!ac_defaults_parse(S("UID_MIN 100\nUID_MAX 105\nGID_MIN 200\nGID_MAX 205\n"
                                    "CREATE_HOME yes\n"),
                                  7, &cfg.login, NULL));
    WARD_CHECK(RUN(1, S("useradd"), S("x")) == ACCT_UNSUPPORTED);
    cfg.mail_default = 77u;
    WARD_CHECK(RUN(1, S("useradd"), S("-M"), S("x")) == ACCT_INVALID);
    cfg.mail_default = AC_UD_MAIL_NO;
    f.profile.side_effect_mask = BIT(AC_GROUP_CREATE);
    WARD_CHECK(RUN(1, S("useradd"), S("-M"), S("-U"), S("x")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = BIT(AC_USER_AGE);
    WARD_CHECK(RUN(1, S("useradd"), S("-M"), S("x")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = BIT(AC_USER_HOME);
    WARD_CHECK(RUN(1, S("useradd"), S("-M"), S("x")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = 0;
    cfg.grant = 0;
    WARD_CHECK(RUN(1, S("useradd"), S("-M"), S("x")) == ACCT_DENIED);
    cfg.grant = 1;
    WARD_CHECK(!f.deliveries && !out.id.request);
    WARD_CHECK(RUN(1, S("useradd"), S("-M"), S("x")) == ACCT_DENIED);
    cfg.file = S("GROUP=root\nLOG_INIT=no\n");
    WARD_CHECK(RUN(2, S("useradd"), S("-M"), S("x")) == ACCT_DENIED);
    WARD_CHECK(!RUN(3, S("useradd"), S("-M"), S("-gusers"), S("x")));
    cfg.file = S("GROUP=root\nGROUP=users\nLOG_INIT=no\n");
    WARD_CHECK(RUN(4, S("useradd"), S("-M"), S("y")) == ACCT_CONFLICT);
    WARD_CHECK(!RUN(5, S("usermod"), S("-c"), S("-h"), S("a")) && out.kind == AC_CMD_EDIT);
    WARD_CHECK(!RUN(6, S("usermod"), S("--comment"), S("--help"), S("a")) &&
               out.kind == AC_CMD_EDIT);
    WARD_CHECK(RUN(7, S("userdel"), S("--"), S("-h")) != ACCT_OK && !out.help.size);
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.accounts == 3);
    acct_close(&f.profile.domain);
    return 0;
}

static int fragmented(void)
{
    fixture f;
    ac_dispatch_result out;
    const ac_span split[AC_TABLES] = {files[0], files[1], S("root:x:0:\na:x:10:a\na:x:10:"),
                                      S("a:!::a\nroot:!::")};
    WARD_CHECK(!start_with(&f, split, 1, 0));
    ac_creation_policy cfg = {.grant = 1, .ceiling = 1000, .row_limit = 20, .probe_limit = 20};
    WARD_CHECK(!ac_defaults_parse(S("USERGROUPS_ENAB yes\nGID_MIN 10\nGID_MAX 15\n"), 2, &cfg.login,
                                  NULL));
    cfg.allow_group_force = 1;
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("a")) == ACCT_CONFLICT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    WARD_CHECK(!RUN(2, S("userdel"), S("a")));
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.accounts == 1 &&
               out.summary.group_rows == 3);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 2);
    acct_close(&f.profile.domain);
    return 0;
}

static int force_policy(ac_creation_policy *cfg)
{
    *cfg = (ac_creation_policy){.grant = 1,
                                .ceiling = 1000,
                                .row_limit = 20,
                                .probe_limit = 20,
                                .allow_group_force = 1,
                                .gid_count = 1,
                                .gids = {14}};
    WARD_CHECK(!ac_defaults_parse(S("GID_MIN 10\nGID_MAX 15\n"), 7, &cfg->login, NULL));
    return 0;
}

static int force_admission(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f) && !force_policy(&cfg));
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g10"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.creation = &cfg;
    cfg.allow_group_force = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("--force"), S("users")) == ACCT_DENIED);
    cfg.allow_group_force = 2;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_DENIED);
    cfg.allow_group_force = 1;
    f.profile.side_effect_mask = BIT(AC_GROUP_CREATE);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = 0;
    f.profile.edit_tools &= ~BIT(AC_TOOL_GROUPADD);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.edit_tools |= BIT(AC_TOOL_GROUPADD);
    f.profile.edit_mask &= ~BIT(AC_GROUP_CREATE);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.edit_mask |= BIT(AC_GROUP_CREATE);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("root")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("42")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("bad.name")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g0"), S("users")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g9"), S("new")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("--gid=16"), S("users")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g14"), S("users")) == ACCT_CONFLICT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g14"), S("new")) == ACCT_CONFLICT);
    cfg.login.values[AC_DEF_GID_MIN].origin = AC_DEF_UNSET;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_UNSUPPORTED);
    cfg.login.values[AC_DEF_GID_MIN].origin = AC_DEF_LOGIN;
    cfg.login.values[AC_DEF_GID_MAX].origin = AC_DEF_COMMAND;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_UNSUPPORTED);
    cfg.login.values[AC_DEF_GID_MAX].origin = AC_DEF_LOGIN;
    cfg.probe_limit = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_UNSUPPORTED);
    cfg.probe_limit = 20;
    cfg.row_limit = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_UNSUPPORTED);
    cfg.row_limit = 20;
    cfg.login.values[AC_DEF_GID_MIN].value = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_DENIED);
    cfg.login.values[AC_DEF_GID_MIN].value = 16;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_DENIED);
    cfg.login.values[AC_DEF_GID_MIN].value = 10;
    cfg.login.values[AC_DEF_GID_MAX].value = UINT32_MAX;
    cfg.ceiling = UINT32_MAX;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_DENIED);
    cfg.login.values[AC_DEF_GID_MAX].value = 15;
    cfg.ceiling = 14;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_DENIED);
    cfg.ceiling = 1000;
    cfg.gid_count = AC_ROWS + 1;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_DENIED);
    WARD_CHECK(!f.deliveries && !out.id.request && !out.unchanged);

    /* Neither a valid requested ID nor automatic selection authorizes an
     * existing group outside the manager's range or in the reserved list. */
    WARD_CHECK(!force_policy(&cfg));
    cfg.login.values[AC_DEF_GID_MIN].value = 11;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g11"), S("users")) == ACCT_DENIED);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    cfg.login.values[AC_DEF_GID_MIN].value = 10;
    cfg.gids[0] = 10;
    WARD_CHECK(RUN(2, S("groupadd"), S("-f"), S("users")) == ACCT_CONFLICT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(RUN(3, S("groupadd"), S("-f"), S("-g10"), S("new")) == ACCT_CONFLICT);
    cfg.gids[0] = 14;
    cfg.grant = 2;
    WARD_CHECK(RUN(4, S("groupadd"), S("-f"), S("users")) == ACCT_DENIED);
    WARD_CHECK(!out.unchanged && !RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 1);
    acct_close(&f.profile.domain);
    return 0;
}

static int force_existing(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, files, 0, 1) && !force_policy(&cfg));
    f.profile.creation = &cfg;
    char name[] = "users";
    f.mutate = name;
    WARD_CHECK(!RUN(1, S("groupadd"), S("--force"), S(name)));
    WARD_CHECK(name[0] == 'z' && f.deliveries == 1 && out.kind == AC_CMD_EDIT &&
               out.id.scope == ACCT_GROUPS && out.id.number.number == f.delivered.number.number &&
               out.unchanged && !out.cause && out.receipt.outcome == AC_TX_OLD &&
               out.receipt.epoch == 1 && !out.receipt.pending);
    f.mutate = NULL;
    acct_id original = out.id;
    acct_audit_record audit;
    WARD_CHECK(acct_audit_lookup(f.profile.domain, original, &audit) == ACCT_NOT_FOUND);
    WARD_CHECK(!RUN(2, S("groupadd"), S("-f"), S("-g10"), S("users")) && out.unchanged);
    WARD_CHECK(!RUN(3, S("groupadd"), S("--gid=12"), S("--force"), S("users")) && out.unchanged);
    WARD_CHECK(RUN(3, S("groupadd"), S("-f"), S("users")) == ACCT_CONFLICT && !out.unchanged &&
               !out.id.request);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 1 &&
               out.summary.group_rows == 2);
    f.actor.role = ACCT_DELIVER;
    f.actor.recipient = 1;
    acct_event event;
    WARD_CHECK(acct_notify_next(f.profile.domain, &event) == ACCT_UNKNOWN && !event.operation);
    f.actor.role = ACCT_ADMIN;
    f.actor.recipient = 0;
    /* The ignored GID remains free. A real creation has a distinct receipt. */
    WARD_CHECK(!RUN(4, S("groupadd"), S("-f"), S("-g12"), S("new")));
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2 &&
               out.receipt.pending == 1);
    acct_id created = out.id;
    WARD_CHECK(!acct_audit_lookup(f.profile.domain, created, &audit) && audit.changes == 1);
    WARD_CHECK(!RUN(5, S("groupadd"), S("-f"), S("-g12"), S("users")) && out.unchanged &&
               out.receipt.epoch == 2);
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, original, &out) && out.unchanged &&
               out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, created, &out) && !out.unchanged &&
               out.receipt.outcome == AC_TX_NEW);
    ++f.actor.session;
    WARD_CHECK(ac_dispatch_lookup(&f.profile, original, &out) == ACCT_UNKNOWN && !out.unchanged);
    --f.actor.session;
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, original, &out) && out.unchanged);
    f.actor.now += 100;
    WARD_CHECK(ac_dispatch_lookup(&f.profile, original, &out) == ACCT_UNKNOWN && !out.unchanged);
    /* An ordinary cancellation reusing the expired slot must lose its reason. */
    f.cancel = 1;
    WARD_CHECK(RUN(6, S("groupadd"), S("-f"), S("users")) == ACCT_CONFLICT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, out.id, &out) && !out.unchanged);
    acct_close(&f.profile.domain);
    return 0;
}

static int primary_is(fixture *f, uint32_t expected)
{
    acct_view *v = NULL;
    uint32_t uid, gid;
    WARD_CHECK(!acct_snapshot(f->profile.domain, NULL, &v));
    WARD_CHECK(!acct_find(v, S("a"), &uid, &gid) && uid == 1 && gid == expected);
    acct_view_drop(&v);
    return 0;
}

/* Final newlines isolate the changes to the two membership columns. */
static const ac_span member_files[AC_TABLES] = {
    S("root:x:0:0:::\na:x:1:10:::\nb:x:2:10:::\nc:x:3:10:::\n"),
    S("root:!:::::::\na:!:10:1:7:2:::\nb:!:::::::\nc:!:::::::\n"),
    S("root:x:0:\nusers:x:10:a\nother:x:11:\n"), S("users:!:a:a\nroot:!::\nother:!::\n")};

static int append_members(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 1));
    f.profile.edit_tools = BIT(AC_TOOL_GROUPMOD);
    f.profile.edit_mask = BIT(AC_GROUP_MEMBERS) | BIT(AC_GROUP_ADD_MEMBER);
    WARD_CHECK(RUN(1, S("groupmod"), S("-aU"), S("b"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupmod"), S("--append"), S("-aU"), S("b"), S("users")) ==
               ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Ub"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.edit_mask = BIT(AC_GROUP_APPEND_MEMBERS);
    WARD_CHECK(RUN(1, S("groupmod"), S("-Ub"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = BIT(AC_GROUP_APPEND_MEMBERS);
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Ub"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = 0;
    f.profile.edit_tools = BIT(AC_TOOL_GPASSWD);
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Ub"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("gpasswd"), S("-ab"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.edit_tools = BIT(AC_TOOL_GROUPMOD);
    f.actor.role = ACCT_INSPECT;
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Ub"), S("users")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupmod"), S("-aU"), S("b"), S("users")) == ACCT_DENIED);
    WARD_CHECK(!f.deliveries && !out.id.request);
    f.actor.role = ACCT_ADMIN;

    char list[] = "c,b";
    f.mutate = list;
    WARD_CHECK(!RUN(1, S("groupmod"), S("-U"), S(list), S("--append"), S("users")));
    WARD_CHECK(list[0] == 'z' && f.deliveries == 1 && out.kind == AC_CMD_EDIT &&
               out.id.scope == ACCT_GROUPS && out.id.number.number == f.delivered.number.number &&
               out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2 && !out.unchanged);
    f.mutate = NULL;
    acct_id id = out.id;
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(f.profile.domain, id, &audit) && audit.kind == ACCT_AUDIT_EDIT &&
               audit.changes == 1 && audit.epoch == 2);
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &out) && out.receipt.outcome == AC_TX_NEW);
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Uc,b"), S("users")) == ACCT_CONFLICT &&
               !out.id.request && f.deliveries == 1);
    WARD_CHECK(!primary_is(&f, 10));
    f.actor.role = ACCT_DELIVER;
    f.actor.recipient = 1;
    acct_event event;
    WARD_CHECK(!acct_notify_next(f.profile.domain, &event) && event.operation == id.number.number &&
               event.epoch == 2 && event.changes == 1 &&
               event.changed_tables == (BIT(AC_GROUP) | BIT(AC_GSHADOW)));
    WARD_CHECK(!acct_notify_ack(f.profile.domain, &event));
    WARD_CHECK(acct_notify_next(f.profile.domain, &event) == ACCT_UNKNOWN);

    /* Check that both additions and the original member are present. */
    f.actor.role = ACCT_ADMIN;
    f.actor.recipient = 0;
    ++f.actor.grant;
    f.profile.edit_tools = BIT(AC_TOOL_GPASSWD);
    f.profile.edit_mask = BIT(AC_GROUP_REMOVE_MEMBER);
    WARD_CHECK(!RUN(2, S("gpasswd"), S("-da"), S("users")));
    WARD_CHECK(!RUN(3, S("gpasswd"), S("-dc"), S("users")));
    WARD_CHECK(!RUN(4, S("gpasswd"), S("-db"), S("users")));
    acct_close(&f.profile.domain);
    return 0;
}

static int append_failures(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 0));
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Ub"), S("missing")) == ACCT_NOT_FOUND);
    WARD_CHECK(RUN(2, S("groupmod"), S("--append"), S("--users=b,missing"), S("users")) ==
               ACCT_NOT_FOUND);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && !out.unchanged);
    WARD_CHECK(RUN(3, S("groupmod"), S("-a"), S("-Ub,root"), S("users")) == ACCT_DENIED);
    WARD_CHECK(RUN(4, S("groupmod"), S("-a"), S("-Ub"), S("root")) == ACCT_DENIED);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 1);
    WARD_CHECK(!primary_is(&f, 10));
    WARD_CHECK(!RUN(5, S("groupmod"), S("-a"), S("-Ub"), S("users")) && out.receipt.epoch == 2);
    WARD_CHECK(!RUN(6, S("groupmod"), S("--append"), S("--users=b"), S("users")));
    /* An already-present member still goes through the regular edit transaction. */
    WARD_CHECK(out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 3 && !out.unchanged);
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(f.profile.domain, out.id, &audit) &&
               audit.kind == ACCT_AUDIT_EDIT && audit.changes == 1 && audit.epoch == 3);
    WARD_CHECK(!RUN(7, S("gpasswd"), S("-db"), S("users")));
    acct_close(&f.profile.domain);

    const ac_span split[] = {member_files[0], member_files[1],
                             S("root:x:0:\nusers:x:10:a\nusers:x:10:\nother:x:11:\n"),
                             member_files[3]};
    WARD_CHECK(!start_with(&f, split, 1, 0));
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Ub"), S("users")) == ACCT_CONFLICT);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    acct_close(&f.profile.domain);
    return 0;
}

static int append_combined(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 1));
    f.profile.edit_mask = BIT(AC_GROUP_APPEND_MEMBERS) | BIT(AC_GROUP_ID);
    WARD_CHECK(RUN(1, S("groupmod"), S("-g12"), S("-a"), S("-Ub"), S("-nnew"), S("users")) ==
               ACCT_UNSUPPORTED);
    f.profile.edit_mask = BIT(AC_GROUP_APPEND_MEMBERS) | BIT(AC_GROUP_NAME);
    WARD_CHECK(RUN(1, S("groupmod"), S("-nnew"), S("-Ub"), S("-a"), S("-g12"), S("users")) ==
               ACCT_UNSUPPORTED);
    WARD_CHECK(!f.deliveries && !out.id.request);

    /* A conflicting rename is the last change. Both earlier candidates
     * (renumbering and appending) must be discarded with it. */
    f.profile.edit_mask |= BIT(AC_GROUP_ID) | BIT(AC_GROUP_REMOVE_MEMBER);
    WARD_CHECK(RUN(1, S("groupmod"), S("-g12"), S("-a"), S("-Ub"), S("-nother"), S("users")) ==
               ACCT_CONFLICT);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1 && !out.unchanged);
    acct_audit_record audit;
    WARD_CHECK(acct_audit_lookup(f.profile.domain, out.id, &audit) == ACCT_NOT_FOUND);
    WARD_CHECK(!primary_is(&f, 10));
    WARD_CHECK(RUN(2, S("gpasswd"), S("-db"), S("users")) == ACCT_NOT_FOUND);

    /* The existing member a is kept once. Both tables must receive c and b,
     * including when the same transaction changes the GID and name. */
    WARD_CHECK(!RUN(3, S("groupmod"), S("-nnew"), S("--users=c,a,b"), S("--append"), S("--gid=12"),
                    S("users")));
    WARD_CHECK(out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2 && !out.unchanged);
    WARD_CHECK(!acct_audit_lookup(f.profile.domain, out.id, &audit) && audit.changes == 3);
    WARD_CHECK(!primary_is(&f, 12));
    f.actor.role = ACCT_DELIVER;
    f.actor.recipient = 1;
    acct_event event;
    WARD_CHECK(!acct_notify_next(f.profile.domain, &event) &&
               event.operation == out.id.number.number && event.epoch == 2 && event.changes == 3 &&
               event.changed_tables == (BIT(AC_PASSWD) | BIT(AC_GROUP) | BIT(AC_GSHADOW)));
    WARD_CHECK(!acct_notify_ack(f.profile.domain, &event));
    WARD_CHECK(acct_notify_next(f.profile.domain, &event) == ACCT_UNKNOWN);
    f.actor.role = ACCT_ADMIN;
    f.actor.recipient = 0;
    WARD_CHECK(RUN(4, S("gpasswd"), S("-da"), S("users")) == ACCT_NOT_FOUND);
    WARD_CHECK(!RUN(5, S("gpasswd"), S("-da"), S("new")));
    WARD_CHECK(!RUN(6, S("gpasswd"), S("-db"), S("new")));
    WARD_CHECK(!RUN(7, S("gpasswd"), S("-dc"), S("new")));
    acct_close(&f.profile.domain);
    return 0;
}

static int force_members_existing(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 1) && !force_policy(&cfg));
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g12"), S("-Ub"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.creation = &cfg;
    cfg.allow_group_force = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-Ub"), S("users")) == ACCT_DENIED);
    cfg.allow_group_force = 1;
    f.profile.edit_mask = BIT(AC_GROUP_CREATE) | BIT(AC_GROUP_APPEND_MEMBERS);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-Ub"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("--users="), S("new")) == ACCT_UNSUPPORTED);
    f.profile.edit_mask = BIT(AC_GROUP_MEMBERS);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-Ub"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.edit_mask |= BIT(AC_GROUP_CREATE);
    f.profile.side_effect_mask = BIT(AC_GROUP_MEMBERS);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-Ub"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.side_effect_mask = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-U,,"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("--users=b"), S("-Uc"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(!f.deliveries && !out.id.request);

    /* Check syntax and permissions even on a match. Resolving the list or
     * replacing members, including with an empty list, would change semantics. */
    cfg.allow_narrow = 1;
    WARD_CHECK(!RUN(1, S("groupadd"), S("--users=b,missing"), S("--key=GID_MAX=12"), S("-g12"),
                    S("--force"), S("users")));
    WARD_CHECK(out.unchanged && out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1 &&
               !out.receipt.pending && !out.cause);
    acct_id id = out.id;
    acct_audit_record audit;
    WARD_CHECK(acct_audit_lookup(f.profile.domain, id, &audit) == ACCT_NOT_FOUND);
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &out) && out.unchanged);
    WARD_CHECK(!RUN(2, S("groupadd"), S("-f"), S("-Ub"), S("users")) && out.unchanged);
    WARD_CHECK(!RUN(3, S("groupadd"), S("-f"), S("-U"), S(""), S("users")) && out.unchanged);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 1 &&
               out.summary.group_rows == 3 && !primary_is(&f, 10));
    f.actor.role = ACCT_DELIVER;
    f.actor.recipient = 1;
    acct_event event;
    WARD_CHECK(acct_notify_next(f.profile.domain, &event) == ACCT_UNKNOWN);
    f.actor.role = ACCT_ADMIN;
    f.actor.recipient = 0;
    f.profile.edit_mask = BIT(AC_GROUP_REMOVE_MEMBER);
    WARD_CHECK(RUN(4, S("gpasswd"), S("-db"), S("users")) == ACCT_NOT_FOUND);
    WARD_CHECK(!RUN(5, S("gpasswd"), S("-da"), S("users")));
    acct_close(&f.profile.domain);
    return 0;
}

static int member_list_limits(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 0) && !force_policy(&cfg));
    f.profile.creation = &cfg;
    /* t11..13 consume the would-be help flag as a member. t14..15 have
     * an operand. None may emit help or reserve an edit. */
    WARD_CHECK(RUN(1, S("groupmod"), S("-aU"), S("-h"), S("aux")) == ACCT_FORMAT &&
               !out.help.size && !out.id.request);
    WARD_CHECK(RUN(1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_FORMAT && !out.help.size &&
               !out.id.request);
    WARD_CHECK(RUN(1, S("groupmod"), S("-U"), S("--help"), S("aux")) == ACCT_FORMAT &&
               !out.help.size && !out.id.request);
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-h"), S("aux")) == ACCT_FORMAT && !out.help.size &&
               !out.id.request);
    WARD_CHECK(RUN(1, S("groupmod"), S("--help"), S("aux")) == ACCT_FORMAT && !out.help.size &&
               !out.id.request);
    /* Empty fields count against the input budget before compaction. */
    char raw[AC_MEMBERS + 1];
    memset(raw, ',', sizeof(raw));
    raw[0] = 'b';
    ac_span excess = {raw, sizeof(raw)};
    WARD_CHECK(RUN(1, S("groupmod"), S("-aU"), excess, S("users")) == ACCT_LIMIT);
    WARD_CHECK(RUN(1, S("groupmod"), S("-U"), excess, S("users")) == ACCT_LIMIT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-U"), excess, S("users")) == ACCT_LIMIT);
    WARD_CHECK(RUN(1, S("groupmod"), S("--users=,,,"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-U,"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupmod"), S("-aU"), S(""), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupmod"), S("-Ub,b"), S("--users=c"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Ub,,b,../c"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-Ua,a,,."), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-U,,,"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-Ua"), S("--users=a"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-U"), S(""), S("-Ua"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupmod"), S("-g14"), S("-Ua"), S("--users=a"), S("-naux"), S("users")) ==
               ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupdel"), S("--force"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupdel"), S("-f"), S("absent")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!f.deliveries && !out.id.request);
    /* Other list options retain their strict grammar. */
    WARD_CHECK(RUN(1, S("gpasswd"), S("-Mb,b"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("gpasswd"), S("-Ab,,c"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("usermod"), S("-Gother,other"), S("a")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("usermod"), S("-a"), S("-Gother,"), S("a")) == ACCT_FORMAT);
    f.profile.edit_mask = BIT(AC_GROUP_CREATE) | BIT(AC_GROUP_APPEND_MEMBERS);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-Ub,b,"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupmod"), S("-Ub,b,"), S("users")) == ACCT_UNSUPPORTED);
    f.profile.edit_mask = BIT(AC_GROUP_MEMBERS);
    WARD_CHECK(RUN(1, S("groupmod"), S("-aU"), S("b,,b"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!f.deliveries && !out.id.request);

    ac_span limit = {raw, sizeof(raw) - 1};
    f.mutate = raw;
    WARD_CHECK(!RUN(1, S("groupmod"), S("-U"), limit, S("users")));
    f.mutate = NULL;
    WARD_CHECK(raw[0] == 'z' && out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2);
    f.profile.edit_mask |= BIT(AC_GROUP_REMOVE_MEMBER);
    WARD_CHECK(RUN(2, S("gpasswd"), S("-da"), S("users")) == ACCT_NOT_FOUND);
    WARD_CHECK(!RUN(3, S("gpasswd"), S("-db"), S("users")));
    WARD_CHECK(!RUN(4, S("groupmod"), S("-Uc,,c,"), S("users")));
    WARD_CHECK(RUN(5, S("groupmod"), S("--users=missing,b,,b"), S("users")) == ACCT_FORMAT);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 4);
    WARD_CHECK(!RUN(6, S("groupmod"), S("--users="), S("users")));
    WARD_CHECK(RUN(7, S("gpasswd"), S("-dc"), S("users")) == ACCT_NOT_FOUND);
    acct_close(&f.profile.domain);
    return 0;
}

static int group_error_priority(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    /* A later option can take precedence over surplus operands. */
    WARD_CHECK(RUN(1, S("groupmod"), S("a"), S("b"), S("--help")) == ACCT_FORMAT &&
               !out.group_error && !out.id.request && ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(1, S("groupdel"), S("a"), S("b"), S("c"), S("-R"), S("/alt")) == ACCT_FORMAT &&
               !out.group_error && !out.id.request && ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(1, S("groupadd"), S("a"), S("b"), S("--"), S("-R")) == ACCT_FORMAT &&
               out.group_error == AC_GERR_USAGE && !out.id.request &&
               ac_dispatch_group_exit(&out) == 2);
    WARD_CHECK(RUN(1, S("groupdel"), S("--"), S("a"), S("b"), S("--help")) == ACCT_FORMAT &&
               out.group_error == AC_GERR_USAGE && !out.id.request &&
               ac_dispatch_group_exit(&out) == 2);
    WARD_CHECK(RUN(1, S("groupmod"), S("-nusers"), S("root")) == ACCT_DENIED && !out.group_error &&
               ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(2, S("groupmod"), S("-aU"), S("missing"), S("root")) == ACCT_DENIED &&
               !out.group_error && ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(3, S("groupmod"), S("-g10"), S("root")) == ACCT_DENIED && !out.group_error &&
               ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(4, S("groupmod"), S("-g0"), S("users")) == ACCT_DENIED && !out.group_error &&
               ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(5, S("groupmod"), S("-nusers"), S("absent")) == ACCT_NOT_FOUND &&
               out.group_error == AC_GERR_MISSING_GROUP && ac_dispatch_group_exit(&out) == 6);
    WARD_CHECK(RUN(6, S("groupmod"), S("-aU"), S("missing"), S("absent")) == ACCT_NOT_FOUND &&
               out.group_error == AC_GERR_MISSING_GROUP && ac_dispatch_group_exit(&out) == 6);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 1 && !primary_is(&f, 10));
    acct_close(&f.profile.domain);
    return 0;
}

static int group_error_codes(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f) && ac_dispatch_group_exit(NULL) == -1);
    WARD_CHECK(RUN(1, S("groupdel"), S("-f"), S("missing")) == ACCT_UNSUPPORTED &&
               !out.group_error && ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(1, S("groupadd"), S("-N"), S("team")) == ACCT_UNSUPPORTED &&
               out.group_error == AC_GERR_USAGE && ac_dispatch_group_exit(&out) == 2);
    WARD_CHECK(RUN(1, S("groupadd"), S("-R"), S("/alt"), S("team")) == ACCT_UNSUPPORTED &&
               !out.group_error && ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(1, S("groupdel"), S("users")) == ACCT_CONFLICT &&
               out.group_error == AC_GERR_PRIMARY && ac_dispatch_group_exit(&out) == 8);
    acct_id id = out.id;
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &out) && out.receipt.outcome == AC_TX_OLD &&
               !out.group_error && ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(RUN(2, S("groupmod"), S("-g10"), S("missing")) == ACCT_NOT_FOUND &&
               out.group_error == AC_GERR_MISSING_GROUP && ac_dispatch_group_exit(&out) == 6);
    WARD_CHECK(RUN(3, S("groupmod"), S("-Umissing"), S("users")) == ACCT_FORMAT &&
               out.group_error == AC_GERR_MISSING_MEMBER && ac_dispatch_group_exit(&out) == 10);
    WARD_CHECK(RUN(4, S("groupmod"), S("-aU"), S("missing"), S("users")) == ACCT_NOT_FOUND &&
               out.group_error == AC_GERR_MISSING_MEMBER && ac_dispatch_group_exit(&out) == 10);
    WARD_CHECK(RUN(5, S("groupadd"), S("-g10"), S("team")) == ACCT_CONFLICT &&
               out.group_error == AC_GERR_GID_TAKEN && ac_dispatch_group_exit(&out) == 4);
    WARD_CHECK(RUN(6, S("groupadd"), S("-g20"), S("users")) == ACCT_CONFLICT &&
               out.group_error == AC_GERR_NAME_TAKEN && ac_dispatch_group_exit(&out) == 9);
    WARD_CHECK(RUN(7, S("gpasswd"), S("-amissing"), S("users")) != ACCT_OK && !out.group_error &&
               ac_dispatch_group_exit(&out) == -1);
    acct_close(&f.profile.domain);
    /* A transport failure that happens to use the same library status
     * cannot be presented as a missing group. */
    WARD_CHECK(!start(&f));
    f.delivery = ACCT_NOT_FOUND;
    WARD_CHECK(RUN(1, S("groupdel"), S("users")) == ACCT_NOT_FOUND && !out.group_error &&
               ac_dispatch_group_exit(&out) == -1);
    acct_close(&f.profile.domain);
    return 0;
}

static int ordinary_group_edits(void)
{
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 0) && !f.profile.creation);
    /* Explicit unbound ID creation follows the same list rules. */
    f.profile.edit_mask = BIT(AC_GROUP_CREATE);
    WARD_CHECK(RUN(1, S("groupadd"), S("-g15"), S("-Ub,b"), S("aux")) == ACCT_UNSUPPORTED);
    f.profile.edit_mask = BIT(AC_GROUP_MEMBERS);
    WARD_CHECK(RUN(1, S("groupmod"), S("-g10"), S("-Ub,b"), S("users")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!f.deliveries && !out.id.request);
    f.profile.edit_mask |= BIT(AC_GROUP_CREATE) | BIT(AC_GROUP_ID) | BIT(AC_GROUP_REMOVE_MEMBER);
    char raw[] = ",b,,b,c,";
    f.mutate = &raw[1];
    WARD_CHECK(!RUN(1, S("groupadd"), S("-g15"), S("-U"), S(raw), S("aux")));
    f.mutate = NULL;
    WARD_CHECK(raw[1] == 'z' && out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2);
    WARD_CHECK(!RUN(2, S("gpasswd"), S("-db"), S("aux")));
    WARD_CHECK(!RUN(3, S("gpasswd"), S("-dc"), S("aux")));
    WARD_CHECK(!RUN(4, S("groupmod"), S("-g10"), S("users")));
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 5 &&
               !primary_is(&f, 10));
    WARD_CHECK(RUN(5, S("groupmod"), S("-g15"), S("users")) == ACCT_CONFLICT);
    WARD_CHECK(RUN(6, S("groupmod"), S("-g10"), S("absent")) == ACCT_NOT_FOUND);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 5 && !primary_is(&f, 10));
    acct_close(&f.profile.domain);
    return 0;
}

static int member_list_edits(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 0) && !force_policy(&cfg));
    f.profile.creation = &cfg;
    /* Valid syntax does not allow filters to hide missing or protected users.
     * A failed membership update must roll back the accompanying creation. */
    WARD_CHECK(RUN(1, S("groupmod"), S("-a"), S("-Ub,,b,missing"), S("users")) == ACCT_NOT_FOUND);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && !out.unchanged);
    WARD_CHECK(RUN(2, S("groupmod"), S("-a"), S("-Ub,root,,b"), S("users")) == ACCT_DENIED);
    WARD_CHECK(RUN(3, S("groupadd"), S("-f"), S("-Uc,c,,missing"), S("team")) == ACCT_FORMAT);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && !out.unchanged);
    WARD_CHECK(!RUN(4, S("groupadd"), S("-f"), S("--users=b,,b,missing,"), S("users")));
    WARD_CHECK(out.unchanged && out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 1 &&
               out.summary.group_rows == 3);
    WARD_CHECK(RUN(5, S("gpasswd"), S("-db"), S("users")) == ACCT_NOT_FOUND);

    char add[] = ",c,,b,c,";
    f.mutate = &add[1];
    WARD_CHECK(!RUN(6, S("groupmod"), S("-aU"), S(add), S("users")));
    WARD_CHECK(add[1] == 'z' && out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2);
    char create[] = "b,b,,c,";
    f.mutate = &create[5];
    WARD_CHECK(!RUN(7, S("groupadd"), S("-f"), S("-U"), S(create), S("team")));
    WARD_CHECK(create[5] == 'z' && out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 3);
    f.mutate = NULL;
    f.actor.now += 100;
    WARD_CHECK(!RUN(8, S("gpasswd"), S("-da"), S("users")));
    WARD_CHECK(!RUN(9, S("gpasswd"), S("-db"), S("users")));
    WARD_CHECK(!RUN(10, S("gpasswd"), S("-dc"), S("users")));
    WARD_CHECK(!RUN(11, S("gpasswd"), S("-db"), S("team")));
    WARD_CHECK(!RUN(12, S("gpasswd"), S("-dc"), S("team")));
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 8 && !primary_is(&f, 10));
    acct_close(&f.profile.domain);
    return 0;
}

static int force_narrow(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 0) && !force_policy(&cfg));
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-KGID_MAX=12"), S("users")) == ACCT_DENIED);
    /* The reserved-ID check must not run before range authorization. */
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g14"), S("-KGID_MIN=12"), S("new")) ==
               ACCT_DENIED);
    cfg.allow_narrow = 2;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-KGID_MIN=12"), S("new")) == ACCT_DENIED);
    cfg.allow_narrow = 1;
    cfg.allow_group_force = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-KGID_MAX=12"), S("users")) == ACCT_DENIED);
    cfg.allow_group_force = 1;
    cfg.ceiling = 12;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-KGID_MAX=12"), S("new")) == ACCT_DENIED);
    cfg.ceiling = 1000;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-KGID_MIN=9"), S("users")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-KGID_MAX=16"), S("new")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g14"), S("-KGID_MAX=16"), S("new")) ==
               ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g14"), S("-KGID_MAX=12"), S("users")) ==
               ACCT_DENIED);
    /* Neither an existing name nor an occupied explicit GID overrides -K. */
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g12"), S("-KGID_MAX=11"), S("users")) ==
               ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g10"), S("-KGID_MIN=11"), S("new")) ==
               ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g14"), S("-KGID_MIN=12"), S("new")) ==
               ACCT_CONFLICT);
    WARD_CHECK(!f.deliveries && !out.id.request);

    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g12"), S("-KGID_MIN=11"), S("-Ub"), S("users")) ==
               ACCT_DENIED);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    WARD_CHECK(RUN(2, S("groupadd"), S("-f"), S("-KGID_MAX=10"), S("other")) == ACCT_DENIED);
    /* Both GIDs in [10,11] are occupied. Falling back outside is forbidden. */
    WARD_CHECK(RUN(3, S("groupadd"), S("-f"), S("-g10"), S("-KGID_MAX=11"), S("new")) ==
               ACCT_LIMIT);
    WARD_CHECK(RUN(4, S("groupadd"), S("-f"), S("-KGID_MAX=11"), S("new")) == ACCT_LIMIT);
    cfg.gids[0] = 10;
    cfg.grant = ++f.actor.grant;
    WARD_CHECK(RUN(5, S("groupadd"), S("-f"), S("-g12"), S("-KGID_MAX=12"), S("users")) ==
               ACCT_CONFLICT);
    WARD_CHECK(!out.unchanged && !RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 1 &&
               out.summary.group_rows == 3);
    acct_close(&f.profile.domain);
    return 0;
}

static int force_members_new(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start_with(&f, member_files, 0, 1) && !force_policy(&cfg));
    f.profile.creation = &cfg;
    cfg.allow_narrow = 1;
    f.profile.edit_mask = BIT(AC_GROUP_CREATE) | BIT(AC_GROUP_MEMBERS);
    /* Membership replacement checks references in the candidate index.
     * The preceding create must not survive a missing or protected member. */
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("-g12"), S("-Ub,missing"), S("team")) ==
               ACCT_FORMAT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    acct_audit_record audit;
    WARD_CHECK(acct_audit_lookup(f.profile.domain, out.id, &audit) == ACCT_NOT_FOUND);
    WARD_CHECK(RUN(2, S("groupadd"), S("-f"), S("-Ub,root"), S("team")) == ACCT_DENIED);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 1 &&
               out.summary.group_rows == 3);

    char members[] = "c,b";
    f.mutate = members;
    WARD_CHECK(!RUN(3, S("groupadd"), S("--gid=11"), S("--key=GID_MAX=12"), S("--users"),
                    S(members), S("-KGID_MIN=11"), S("--force"), S("team")));
    f.mutate = NULL;
    WARD_CHECK(members[0] == 'z' && !out.unchanged && out.receipt.outcome == AC_TX_NEW &&
               out.receipt.epoch == 2 && out.receipt.pending == 1);
    WARD_CHECK(!acct_audit_lookup(f.profile.domain, out.id, &audit) && audit.changes == 2);
    f.actor.role = ACCT_DELIVER;
    f.actor.recipient = 1;
    acct_event event;
    WARD_CHECK(!acct_notify_next(f.profile.domain, &event) &&
               event.operation == out.id.number.number && event.epoch == 2 && event.changes == 2 &&
               event.changed_tables == (BIT(AC_GROUP) | BIT(AC_GSHADOW)));
    WARD_CHECK(!acct_notify_ack(f.profile.domain, &event));
    WARD_CHECK(acct_notify_next(f.profile.domain, &event) == ACCT_UNKNOWN);
    f.actor.role = ACCT_ADMIN;
    f.actor.recipient = 0;
    f.profile.edit_mask |= BIT(AC_USER_PRIMARY) | BIT(AC_GROUP_REMOVE_MEMBER);
    WARD_CHECK(!RUN(4, S("usermod"), S("-gteam"), S("a")) && !primary_is(&f, 12));
    WARD_CHECK(!RUN(5, S("gpasswd"), S("-dc"), S("team")));
    WARD_CHECK(!RUN(6, S("gpasswd"), S("-db"), S("team")));
    /* Only the per-call copy may be narrowed. Skip reserved 14, then use
     * the original range on the next call, including its original source. */
    WARD_CHECK(!RUN(7, S("groupadd"), S("-f"), S("--users="), S("-KGID_MIN=14"), S("empty")));
    WARD_CHECK(!out.unchanged && !acct_audit_lookup(f.profile.domain, out.id, &audit) &&
               audit.changes == 2);
    WARD_CHECK(!RUN(8, S("usermod"), S("-gempty"), S("a")) && !primary_is(&f, 15));
    WARD_CHECK(cfg.login.source == 7 && cfg.login.values[AC_DEF_GID_MIN].value == 10 &&
               cfg.login.values[AC_DEF_GID_MIN].origin == AC_DEF_LOGIN &&
               cfg.login.values[AC_DEF_GID_MIN].line == 1 &&
               cfg.login.values[AC_DEF_GID_MAX].value == 15 &&
               cfg.login.values[AC_DEF_GID_MAX].origin == AC_DEF_LOGIN &&
               cfg.login.values[AC_DEF_GID_MAX].line == 2);
    f.actor.now += 100;
    WARD_CHECK(!RUN(9, S("groupadd"), S("-f"), S("-g13"), S("next")) && !out.unchanged);
    acct_close(&f.profile.domain);
    return 0;
}

static int force_allocation(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f) && !force_policy(&cfg));
    f.profile.creation = &cfg;
    WARD_CHECK(!RUN(1, S("groupadd"), S("-f"), S("-g12"), S("first")));
    cfg.probe_limit = 1;
    WARD_CHECK(RUN(2, S("groupadd"), S("-f"), S("-g10"), S("second")) == ACCT_LIMIT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(!out.group_error && ac_dispatch_group_exit(&out) == -1);
    cfg.probe_limit = 2;
    /* Existing 10 and 12: normal allocation chooses 13, a hint would choose 11. */
    WARD_CHECK(!RUN(3, S("groupadd"), S("--force"), S("--gid=10"), S("second")));
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 3);
    WARD_CHECK(!RUN(4, S("usermod"), S("-gsecond"), S("a")) && !primary_is(&f, 13));
    /* Two probes cover the explicit collision and reserved 14. The third
     * probe is required to claim the only free ID above 13. */
    WARD_CHECK(RUN(5, S("groupadd"), S("-f"), S("-g10"), S("third")) == ACCT_LIMIT);
    WARD_CHECK(!out.group_error && ac_dispatch_group_exit(&out) == -1);
    cfg.probe_limit = 3;
    WARD_CHECK(!RUN(6, S("groupadd"), S("-f"), S("-g10"), S("third")));
    WARD_CHECK(!RUN(7, S("usermod"), S("-gthird"), S("a")) && !primary_is(&f, 15));
    WARD_CHECK(!RUN(8, S("groupadd"), S("-f"), S("wrap")) && !out.unchanged);
    f.actor.now += 100;
    WARD_CHECK(!RUN(9, S("usermod"), S("-gwrap"), S("a")) && !primary_is(&f, 11));
    cfg.probe_limit = 20;
    WARD_CHECK(RUN(10, S("groupadd"), S("-g10"), S("-f"), S("full")) == ACCT_LIMIT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(out.group_error == AC_GERR_GID_EXHAUSTED && ac_dispatch_group_exit(&out) == 4);
    cfg.row_limit = 6;
    WARD_CHECK(!RUN(11, S("groupadd"), S("-f"), S("first")) && out.unchanged);
    /* Make GID 16 available while keeping the group table at capacity. */
    cfg.login.values[AC_DEF_GID_MAX].value = 16;
    cfg.grant = ++f.actor.grant;
    WARD_CHECK(RUN(12, S("groupadd"), S("-f"), S("-g16"), S("capped")) == ACCT_LIMIT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(!out.group_error && ac_dispatch_group_exit(&out) == -1);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 8 &&
               out.summary.group_rows == 6);
    cfg.row_limit = 7;
    cfg.grant = ++f.actor.grant;
    WARD_CHECK(!RUN(13, S("groupadd"), S("-f"), S("-g16"), S("capped")) && !out.unchanged &&
               out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 9);
    acct_close(&f.profile.domain);
    return 0;
}

static int force_system(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    const ac_span data[AC_TABLES] = {files[0], files[1], S("root:x:0:\nusers:x:10:a\nsvc:x:8:"),
                                     S("users:!:a:a\nroot:!::\nsvc:!::")};
    WARD_CHECK(!start_with(&f, data, 0, 0) && !force_policy(&cfg));
    f.profile.creation = &cfg;
    cfg.allow_system_group_force = 1;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("svc")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!ac_defaults_parse(S("GID_MIN 10\nGID_MAX 15\nSYS_GID_MIN 5\nSYS_GID_MAX 9\n"), 7,
                                  &cfg.login, NULL));
    cfg.gids[0] = 7;
    /* Neither force grant confers the other, even for a name match. */
    cfg.allow_system_group_force = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("svc")) == ACCT_DENIED);
    cfg.allow_system_group_force = 2;
    WARD_CHECK(RUN(1, S("groupadd"), S("--force"), S("--system"), S("new")) == ACCT_DENIED);
    cfg.allow_system_group_force = 1;
    cfg.allow_group_force = 0;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_DENIED);
    f.profile.edit_mask = BIT(AC_GROUP_CREATE);
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("-Ua"), S("svc")) == ACCT_UNSUPPORTED);
    f.profile.edit_mask |= BIT(AC_GROUP_MEMBERS) | BIT(AC_USER_PRIMARY);
    cfg.allow_narrow = 1;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("-KGID_MIN=11"), S("new")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("-KSYS_GID_MIN=6"), S("new")) ==
               ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("-KSYS_GID_MAX=8"), S("svc")) ==
               ACCT_UNSUPPORTED);
    ac_def_value *lo = &cfg.login.values[AC_DEF_SYS_GID_MIN];
    ac_def_value *hi = &cfg.login.values[AC_DEF_SYS_GID_MAX];
    lo->origin = AC_DEF_PRODUCT;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("new")) == ACCT_UNSUPPORTED);
    lo->origin = AC_DEF_LOGIN;
    hi->origin = AC_DEF_COMMAND;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("new")) == ACCT_UNSUPPORTED);
    hi->origin = AC_DEF_LOGIN;
    hi->value = 10;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("svc")) == ACCT_DENIED);
    hi->value = 4;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("new")) == ACCT_DENIED);
    hi->value = 9;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("-g4"), S("new")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("-g10"), S("new")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("-g7"), S("svc")) == ACCT_CONFLICT);
    WARD_CHECK(!f.deliveries && !out.id.request && !out.unchanged);

    /* A valid system GID cannot bless an existing ordinary or reserved group. */
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("-g6"), S("users")) == ACCT_DENIED);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    cfg.gids[0] = 8;
    cfg.grant = ++f.actor.grant;
    WARD_CHECK(RUN(2, S("groupadd"), S("-f"), S("-r"), S("svc")) == ACCT_CONFLICT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    cfg.gids[0] = 7;
    cfg.grant = ++f.actor.grant;
    WARD_CHECK(!RUN(3, S("groupadd"), S("--system"), S("--force"), S("-g6"), S("svc")));
    WARD_CHECK(out.unchanged && out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    acct_id id = out.id;
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &out) && out.unchanged);

    /* The explicit collision at 8 costs one probe. The descending scan
     * must skip reserved 7 before it can select 6, despite 9 being free. */
    for (size_t budget = 1; budget <= 2; ++budget) {
        cfg.probe_limit = budget;
        cfg.grant = ++f.actor.grant;
        WARD_CHECK(RUN(3 + budget, S("groupadd"), S("-f"), S("-r"), S("-g8"), S("new")) ==
                   ACCT_LIMIT);
        WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    }
    cfg.probe_limit = 3;
    cfg.grant = ++f.actor.grant;
    ac_creation_policy before = cfg;
    f.revise = &cfg;
    WARD_CHECK(!RUN(6, S("groupadd"), S("-r"), S("-f"), S("-g8"), S("new")));
    f.revise = NULL;
    WARD_CHECK(!cfg.allow_system_group_force && !cfg.grant && cfg.gids[0] == 6 && !out.unchanged &&
               out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2);
    WARD_CHECK(RUN(7, S("groupadd"), S("-r"), S("-f"), S("new")) == ACCT_DENIED);
    WARD_CHECK(!out.id.request);
    cfg = before;
    cfg.grant = ++f.actor.grant;
    WARD_CHECK(!RUN(7, S("usermod"), S("-gnew"), S("a")) && !primary_is(&f, 6));
    f.actor.now += 100;
    WARD_CHECK(!RUN(8, S("groupadd"), S("-r"), S("-f"), S("-g5"), S("floor")));
    WARD_CHECK(!RUN(9, S("groupadd"), S("-r"), S("-f"), S("wrap")));
    WARD_CHECK(!RUN(10, S("usermod"), S("-gwrap"), S("a")) && !primary_is(&f, 9));
    cfg.probe_limit = 20;
    cfg.grant = ++f.actor.grant;
    WARD_CHECK(RUN(11, S("groupadd"), S("-r"), S("-f"), S("full")) == ACCT_LIMIT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.group_rows == 6 &&
               out.summary.epoch == 6);
    acct_close(&f.profile.domain);

    /* With 8 occupied and 7..5 all reserved, the fourth probe wraps to 9. */
    WARD_CHECK(!start_with(&f, data, 0, 0));
    cfg = before;
    cfg.grant = f.actor.grant;
    cfg.gid_count = 3;
    cfg.gids[1] = 6;
    cfg.gids[2] = 5;
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-f"), S("upper")) == ACCT_LIMIT);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD && out.receipt.epoch == 1);
    cfg.probe_limit = 4;
    cfg.grant = ++f.actor.grant;
    WARD_CHECK(!RUN(2, S("groupadd"), S("-r"), S("-f"), S("upper")));
    WARD_CHECK(!RUN(3, S("usermod"), S("-gupper"), S("a")) && !primary_is(&f, 9));
    acct_close(&f.profile.domain);
    return 0;
}

static int force_interrupted(void)
{
    fixture f;
    ac_creation_policy cfg;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f) && !force_policy(&cfg));
    f.profile.creation = &cfg;
    f.delivery = ACCT_IO;
    WARD_CHECK(RUN(1, S("groupadd"), S("-f"), S("users")) == ACCT_IO);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(!ac_dispatch_lookup(&f.profile, out.id, &out) && !out.unchanged);
    f.delivery = ACCT_OK;
    f.transfer = 1;
    WARD_CHECK(RUN(2, S("groupadd"), S("-f"), S("users")) == ACCT_UNKNOWN && !out.unchanged);
    --f.actor.session;
    f.transfer = 0;
    ac_tx_result result;
    WARD_CHECK(!acct_cancel_op(f.profile.domain, out.id, &result) && result.outcome == AC_TX_OLD);
    f.already_used = 1;
    WARD_CHECK(RUN(3, S("groupadd"), S("-f"), S("users")) == ACCT_CONFLICT);
    WARD_CHECK(!out.unchanged && out.receipt.outcome == AC_TX_NEW);
    f.already_used = 0;
    WARD_CHECK(!RUN(0, S("grpck"), S("-r")) && out.summary.epoch == 2 &&
               out.summary.group_rows == 3);
    acct_close(&f.profile.domain);
    return 0;
}

static int command_overrides(void)
{
    ac_creation_policy cfg = {.grant = 1,
                              .default_group = 10,
                              .ceiling = 1000,
                              .row_limit = 20,
                              .probe_limit = 20,
                              .uid_count = 1,
                              .uids = {103},
                              .gid_count = 1,
                              .gids = {203}};
    WARD_CHECK(!ac_defaults_parse(S("UID_MIN 100\nUID_MAX 105\nGID_MIN 200\nGID_MAX 205\n"), 7,
                                  &cfg.login, NULL));
    fixture f;
    ac_dispatch_result out;
    WARD_CHECK(!start(&f));
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=101"), S("u")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("useradd"), S("-l"), S("u")) == ACCT_UNSUPPORTED);
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=101"), S("u")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("useradd"), S("-l"), S("u")) == ACCT_DENIED);
    cfg.allow_narrow = cfg.allow_no_log_init = 1;
    WARD_CHECK(RUN(1, S("useradd"), S("-l"), S("u")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("useradd"), S("-K"), S("-h"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("--key"), S("--help"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=101"), S("-D")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-r"), S("-KGID_MIN=201"), S("g")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("u"), S("--key")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("--key==1"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("--key=UID_MAX="), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=0"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=0100"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MAX=4294967295"), S("u")) == ACCT_LIMIT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=100,UID_MAX=101"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=100"), S("--key"), S("UID_MIN=101"), S("u")) ==
               ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MAX=100"), S("-KUID_MIN=101"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=100"), S("-r"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-KGID_MIN=201"), S("u")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-KUID_MIN=101"), S("g")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("useradd"), S("-KPASS_MAX_DAYS=95"), S("u")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=99"), S("u")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("useradd"), S("-KUID_MIN=106"), S("u")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-KGID_MAX=206"), S("g")) == ACCT_DENIED);
    WARD_CHECK(RUN(1, S("groupadd"), S("-KGID_MAX=201"), S("-g202"), S("g")) == ACCT_DENIED);
    cfg.ceiling = 204;
    WARD_CHECK(RUN(1, S("groupadd"), S("-KGID_MAX=201"), S("g")) == ACCT_DENIED);
    cfg.ceiling = 1000;
    cfg.login.values[AC_DEF_GID_MAX].origin = AC_DEF_UNSET;
    WARD_CHECK(RUN(1, S("groupadd"), S("-KGID_MAX=201"), S("g")) == ACCT_UNSUPPORTED);
    cfg.login.values[AC_DEF_GID_MAX].origin = AC_DEF_LOGIN;
    WARD_CHECK(!f.deliveries && !out.id.request);
    WARD_CHECK(
        !RUN(1, S("groupadd"), S("--key=GID_MAX=204"), S("-K"), S("GID_MIN=203"), S("project")));
    char key[] = "UID_MIN=103";
    f.mutate = &key[8];
    WARD_CHECK(
        !RUN(2, S("useradd"), S("-gproject"), S("--key"), S(key), S("-KUID_MAX=104"), S("u")));
    WARD_CHECK(key[8] == 'z');
    f.mutate = NULL;
    WARD_CHECK(!RUN(3, S("useradd"), S("-KUID_MAX=101"), S("-u101"), S("-U"), S("private")));
    WARD_CHECK(RUN(4, S("useradd"), S("-KUID_MIN=103"), S("-KUID_MAX=103"), S("full")) ==
               ACCT_LIMIT);
    WARD_CHECK(out.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(!RUN(5, S("useradd"), S("next")));
    acct_view *v = NULL;
    uint32_t uid, gid;
    WARD_CHECK(!acct_snapshot(f.profile.domain, NULL, &v));
    WARD_CHECK(!acct_find(v, S("u"), &uid, &gid) && uid == 104 && gid == 204);
    WARD_CHECK(!acct_find(v, S("private"), &uid, &gid) && uid == 101 && gid == 205);
    WARD_CHECK(!acct_find(v, S("next"), &uid, &gid) && uid == 105 && gid == 10);
    WARD_CHECK(acct_find(v, S("full"), &uid, &gid) == ACCT_NOT_FOUND);
    WARD_CHECK(cfg.login.values[AC_DEF_UID_MIN].value == 100 &&
               cfg.login.values[AC_DEF_GID_MIN].value == 200);
    acct_view_drop(&v);
    acct_close(&f.profile.domain);

    WARD_CHECK(!start(&f));
    cfg.default_group = 0;
    cfg.user_source = 1;
    cfg.mail_default = AC_UD_MAIL_NO;
    cfg.file = S("GROUP=users\nLOG_INIT=yes\n");
    f.profile.creation = &cfg;
    WARD_CHECK(RUN(1, S("useradd"), S("-l"), S("--no-log-init"), S("u")) == ACCT_FORMAT);
    WARD_CHECK(RUN(1, S("useradd"), S("-D"), S("-l")) == ACCT_UNSUPPORTED);
    WARD_CHECK(RUN(1, S("useradd"), S("u")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!RUN(2, S("useradd"), S("--no-log-init"), S("u")));
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(f.profile.domain, out.id, &audit) &&
               audit.kind == ACCT_AUDIT_EDIT);
    WARD_CHECK(RUN(3, S("useradd"), S("v")) == ACCT_UNSUPPORTED);
    cfg.file = S("GROUP=users\nLOG_INIT=yes\nCREATE_MAIL_SPOOL=yes\n");
    WARD_CHECK(RUN(4, S("useradd"), S("-l"), S("v")) == ACCT_UNSUPPORTED);
    cfg.file = S("GROUP=users\n");
    f.profile.side_effect_mask = BIT(AC_USER_CREATE);
    WARD_CHECK(RUN(5, S("useradd"), S("-l"), S("v")) == ACCT_UNSUPPORTED);
    WARD_CHECK(!out.id.request);
    f.profile.side_effect_mask = 0;
    WARD_CHECK(!RUN(5, S("useradd"), S("-l"), S("v")));
    WARD_CHECK(!RUN(0, S("pwck"), S("-r")) && out.summary.accounts == 4 && out.summary.epoch == 3);
    acct_close(&f.profile.domain);
    return 0;
}

int main(void)
{
    WARD_CHECK(!append_members());
    WARD_CHECK(!append_failures());
    WARD_CHECK(!append_combined());
    WARD_CHECK(!force_admission());
    WARD_CHECK(!force_existing());
    WARD_CHECK(!force_members_existing());
    WARD_CHECK(!member_list_limits());
    WARD_CHECK(!group_error_priority());
    WARD_CHECK(!group_error_codes());
    WARD_CHECK(!ordinary_group_edits());
    WARD_CHECK(!member_list_edits());
    WARD_CHECK(!force_narrow());
    WARD_CHECK(!force_members_new());
    WARD_CHECK(!force_allocation());
    WARD_CHECK(!force_system());
    WARD_CHECK(!force_interrupted());
    WARD_CHECK(!command_overrides());
    WARD_CHECK(!fragmented());
    WARD_CHECK(!delivery_gates());
    WARD_CHECK(!creation_files());
    WARD_CHECK(!ordered());
    WARD_CHECK(!date_observations());
    WARD_CHECK(!consistent_dates());
    WARD_CHECK(!ownership());
    WARD_CHECK(!home_write_boundary());
    WARD_CHECK(!explicit_home());
    WARD_CHECK(!special_creation());
    ac_dispatch_result out;
    WARD_CHECK(!ac_dispatch_run(NULL, (ac_span[]){S("useradd"), S("--help")}, 2, 0, 0, &out));
    WARD_CHECK(out.help.size && out.kind == AC_CMD_HELP && !out.id.request);
    WARD_CHECK(ac_dispatch_run(NULL, (ac_span[]){S("pwck"), S("-h"), S("file")}, 3, 0, 0, &out) ==
               ACCT_FORMAT);
    WARD_CHECK(!out.help.size);
    WARD_CHECK(!provisioned());
    WARD_CHECK(!metadata());
    WARD_CHECK(!inspection());
    WARD_CHECK(!targeted());
    WARD_CHECK(!admission());
    WARD_CHECK(!committed());
    WARD_CHECK(!aborted());
    WARD_CHECK(!uncertain());
    WARD_CHECK(!consumed());
    WARD_CHECK(!concurrent());
    return 0;
}
