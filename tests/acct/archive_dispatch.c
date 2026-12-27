#include "archive_fixture.h"
#include "archive_ledger_fixture.h"

static const ac_span edit[] = {S("groupmod"), S("-g20"), S("-nteam"), S("-aU"), S("b"), S("users")};

typedef struct {
    int report, resume;
    uint64_t request;
} peer;

/* Report only the reservation number. The parent never receives a result
 * from the writer. A private nonblocking pipe stands in for local delivery. */
static acct_rc deliver(void *ctx, acct_id id)
{
    peer *p = ctx;
    if (id.scope != ACCT_GROUPS || id.request != p->request || !id.number.number ||
        write(p->report, &id.number.number, sizeof(uint64_t)) != (ssize_t)sizeof(uint64_t))
        return ACCT_IO;
    if (p->request == 1)
        _exit(41);
    return ACCT_OK;
}

static int writer(int root, const acct_config *cfg, peer *p)
{
    ac_dispatch_profile profile = {.edit_tools = BIT(AC_TOOL_GROUPMOD),
                                   .edit_mask = BIT(AC_GROUP_ID) | BIT(AC_GROUP_NAME) |
                                                BIT(AC_GROUP_APPEND_MEMBERS),
                                   .context = p,
                                   .deliver = deliver};
    WARD_CHECK(!acct_archive_open(cfg, root, NULL, &profile.domain));
    char go;
    WARD_CHECK(!fcntl(p->report, F_SETFL, O_NONBLOCK));
    WARD_CHECK(write(p->report, "R", 1) == 1 && read(p->resume, &go, 1) == 1 && go == 'G');
    ac_dispatch_result out;
    WARD_CHECK(
        !ac_dispatch_run(&profile, edit, sizeof(edit) / sizeof(edit[0]), p->request, 500, &out));
    WARD_CHECK(out.receipt.outcome == AC_TX_NEW && out.receipt.epoch == 2);
    /* Simulate loss of the reply without a graceful close. */
    _exit(42);
}

static int issue(int root, const acct_config *cfg, uint64_t request, acct_id *id)
{
    int numbers[2], resume[2];
    WARD_CHECK(!pipe(numbers) && !pipe(resume));
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        if (close(numbers[0]) || close(resume[1]))
            _exit(2);
        peer p = {numbers[1], resume[0], request};
        _exit(writer(root, cfg, &p));
    }
    WARD_CHECK(!close(numbers[1]) && !close(resume[0]));
    *id = (acct_id){
        .key = cfg->key, .number = {cfg->key.id, 0}, .request = request, .scope = ACCT_GROUPS};
    char ready;
    WARD_CHECK(read(numbers[0], &ready, 1) == 1 && ready == 'R');
    acct_domain *other = NULL;
    WARD_CHECK(acct_archive_open(cfg, root, NULL, &other) == ACCT_BUSY && !other);
    WARD_CHECK(write(resume[1], "G", 1) == 1);
    WARD_CHECK(read(numbers[0], &id->number.number, sizeof(uint64_t)) == (ssize_t)sizeof(uint64_t));
    WARD_CHECK(!close(numbers[0]) && !close(resume[1]));
    int status;
    WARD_CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    WARD_CHECK(WEXITSTATUS(status) == (request == 1 ? 41 : 42));
    return 0;
}

static int reopen(int root)
{
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {.key = {9, 8, 7},
                             .current = current,
                             .context = &actor,
                             .retention = 100,
                             .gshadow = 1,
                             .recipients = 3};
    ac_dispatch_profile profile = {0};
    acct_domain **d = &profile.domain;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, d) && !acct_archive_close(d) && !*d);
    acct_id abandoned, applied, duplicate;
    ac_dispatch_result out;
    ac_tx_result result;
    WARD_CHECK(!issue(root, &cfg, 1, &abandoned));
    ++actor.now;
    WARD_CHECK(!acct_archive_open(&cfg, root, NULL, d));
    WARD_CHECK(!check_users(*d, 1, 10));
    WARD_CHECK(!acct_lookup(*d, abandoned, &result) && result.outcome == AC_TX_RESERVED);
    WARD_CHECK(!acct_cancel_op(*d, abandoned, &result) && result.outcome == AC_TX_OLD);
    WARD_CHECK(!acct_archive_close(d));

    WARD_CHECK(!issue(root, &cfg, 2, &applied) && applied.number.number > abandoned.number.number);
    ++actor.now;
    WARD_CHECK(!acct_archive_open(&cfg, root, NULL, d));
    WARD_CHECK(!check_users(*d, 2, 20));
    WARD_CHECK(!ac_dispatch_lookup(&profile, abandoned, &out) && out.receipt.outcome == AC_TX_OLD &&
               !out.unchanged);
    ++actor.session;
    WARD_CHECK(ac_dispatch_lookup(&profile, applied, &out) == ACCT_UNKNOWN && !out.id.request);
    --actor.session;
    WARD_CHECK(!ac_dispatch_lookup(&profile, applied, &out) && out.receipt.outcome == AC_TX_NEW &&
               out.receipt.epoch == 2 && out.receipt.pending == 3);
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(*d, applied, &audit) && audit.kind == ACCT_AUDIT_EDIT &&
               audit.operation == applied.number.number && audit.epoch == 2 && audit.changes == 3);
    WARD_CHECK(acct_issue_op(*d, 2, ACCT_GROUPS, 500, &duplicate) == ACCT_CONFLICT &&
               !duplicate.number.number);
    WARD_CHECK(!check_group(*d, 1));
    for (uint64_t recipient = 1; recipient <= 2; ++recipient) {
        acct_event event;
        actor.role = ACCT_DELIVER;
        actor.recipient = recipient;
        WARD_CHECK(!acct_notify_next(*d, &event) && event.operation == applied.number.number &&
                   event.epoch == 2 && event.recipient == recipient && event.changes == 3);
        WARD_CHECK(event.changed_tables == (BIT(AC_PASSWD) | BIT(AC_GROUP) | BIT(AC_GSHADOW)));
        WARD_CHECK(!acct_notify_ack(*d, &event));
        WARD_CHECK(!acct_archive_close(d));
        actor.role = ACCT_ADMIN;
        actor.recipient = 0;
        ++actor.now;
        WARD_CHECK(!acct_archive_open(&cfg, root, NULL, d));
        WARD_CHECK(!ac_dispatch_lookup(&profile, applied, &out) &&
                   out.receipt.pending == (recipient == 1 ? 2u : 0u));
        actor.role = ACCT_DELIVER;
        actor.recipient = recipient;
        WARD_CHECK(acct_notify_next(*d, &event) == ACCT_UNKNOWN && !event.operation);
    }
    WARD_CHECK(!acct_archive_close(d));
    return 0;
}

/* Neither child nor parent inherits an open handle. Two local finalizers
 * observed revision one. The later ticket is delivered first. The earlier
 * one must survive a BUSY result, use the fresh domain epoch on retry and
 * merge exactly once. A stale success must not erase either attempt. */
static int two_finalizers(int root)
{
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {.key = {9, 8, 7},
                             .current = current,
                             .context = &actor,
                             .retention = 100,
                             .gshadow = 1,
                             .recipients = 1};
    acct_domain *d = NULL;
    acct_id id;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    WARD_CHECK(
        !fixture_ledger(d, S("b"), &actor, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(!acct_archive_close(&d));
    int ready[2], resume[2];
    WARD_CHECK(!pipe(ready) && !pipe(resume));
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    char mark;
    if (!child) {
        if (close(ready[0]) || close(resume[1]) || acct_archive_open(&cfg, root, NULL, &d) ||
            write(ready[1], "R", 1) != 1 || read(resume[0], &mark, 1) != 1 || mark != 'G')
            _exit(1);
        if (fixture_ledger(d, S("b"), &actor, 2, 12, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL,
                           &id) ||
            id.number.number != 2)
            _exit(2);
        _exit(0);
    }
    WARD_CHECK(!close(ready[1]) && !close(resume[0]));
    WARD_CHECK(read(ready[0], &mark, 1) == 1 && mark == 'R');
    WARD_CHECK(acct_archive_open(&cfg, root, NULL, &d) == ACCT_BUSY && !d);
    WARD_CHECK(write(resume[1], "G", 1) == 1 && !close(ready[0]) && !close(resume[1]));
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
    WARD_CHECK(!fixture_ledger(d, S("b"), &actor, 3, 11, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG,
                               NULL, &id));
    WARD_CHECK(id.number.number == 3 && !acct_archive_close(&d));
    WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
    WARD_CHECK(fixture_ledger(d, S("b"), &actor, 4, 11, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL,
                              &id) == AC_LEDGER_REPEATED);
    WARD_CHECK(id.scope == ACCT_FAILURES && id.number.number == 3 && id.request == 3);
    WARD_CHECK(fixture_ledger(d, S("b"), &actor, 4, 13, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_SUCCESS,
                              NULL, &id) == AC_LEDGER_CONFLICT);
    ac_fail_view counts;
    WARD_CHECK(!fixture_ledger(d, S("b"), &actor, 0, 20, 0, AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL,
                               &counts, &id));
    WARD_CHECK(counts.count == 2 && counts.revision == 3 && !check_users(d, 4, 10));
    actor.role = ACCT_DELIVER;
    actor.recipient = 1;
    acct_event event;
    for (uint64_t i = 1; i <= 3; ++i) {
        WARD_CHECK(!acct_notify_next(d, &event) && event.operation == i && event.epoch == i + 1 &&
                   event.changed_tables == ACCT_FAILURE_BIT && event.changes == 1);
        WARD_CHECK(!acct_notify_ack(d, &event));
    }
    WARD_CHECK(acct_notify_next(d, &event) == ACCT_UNKNOWN && !event.operation);
    WARD_CHECK(!acct_archive_close(&d));
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    WARD_CHECK(!isolated(two_finalizers));
    return isolated(reopen);
}
