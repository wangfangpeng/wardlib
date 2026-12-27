#include "home.h"
#include "ward_test.h"

#include <string.h>

typedef struct {
    ac_home_grant grant;
    ac_home_sample sample;
    ac_home_io lookup, read, save;
    unsigned writes;
    int replace, lost;
} fixture;

static ac_home_io lookup(void *ctx, ac_tx_id op, ac_home_grant *out)
{
    fixture *f = ctx;
    if (op.domain != f->sample.task.job.operation.domain ||
        op.number != f->sample.task.job.operation.number)
        return AC_HOME_REVOKED;
    *out = f->grant;
    return f->lookup;
}

static ac_home_io read_slot(void *ctx, ac_tx_id op, ac_home_sample *out)
{
    fixture *f = ctx;
    (void)op;
    /* Clone the exact representation for this fixture's compare-and-save. */
    memcpy(out, &f->sample, sizeof(*out));
    return f->read;
}

static ac_home_io save(void *ctx, const ac_home_sample *expected, const ac_home_task *next)
{
    fixture *f = ctx;
    if (f->replace)
        ++f->sample.stage.birth;
    if (memcmp(&f->sample, expected, sizeof(f->sample)))
        return AC_HOME_REPLACED;
    if (f->save != AC_HOME_IO_OK)
        return f->save;
    f->sample.task = *next;
    ++f->writes;
    return f->lost ? AC_HOME_UNAVAILABLE : AC_HOME_IO_OK;
}

static fixture initial(int install)
{
    ac_domain domain = {3, 4, 5};
    ac_home_job job = {.request = {domain, 6, 7, 8},
                       .operation = {5, 9},
                       .subject = {domain, 10, 11},
                       .epoch = 12,
                       .config = 13,
                       .ticket = 14,
                       .mount = 15,
                       .parent = 16,
                       .parent_birth = 17,
                       .staging = 18,
                       .destination = 19,
                       .inode = 20,
                       .birth = 21,
                       .seal = 22,
                       .entries = install ? 3 : 0};
    ac_home_access access = {job, AC_HOME_FINISH, 23, 24, 25, 26};
    ac_home_node stage = {AC_HOME_DIRECTORY, 15,         16, 17, 18, 20, 21, 22, job.entries,
                          job.operation,     job.subject};
    return (fixture){.grant = {access, 27, 31},
                     .sample = {.task = {job, AC_HOME_QUEUED, AC_TX_PENDING, 0, 0},
                                .current = access,
                                .now = 27,
                                .hold = 14,
                                .receipt = {job.operation, install ? AC_TX_NEW : AC_TX_OLD,
                                            install ? 13 : 12, 0},
                                .stage = stage,
                                .final = {.kind = AC_HOME_ABSENT,
                                          .mount = 15,
                                          .parent = 16,
                                          .parent_birth = 17,
                                          .name = 19}},
                     .lookup = AC_HOME_IO_OK,
                     .read = AC_HOME_IO_OK,
                     .save = AC_HOME_IO_OK};
}

static ac_home_rc step(fixture *f, ac_home_report *out)
{
    ac_home_store store = {f, lookup, read_slot, save};
    return ac_home_step(&store, f->sample.task.job.operation, out);
}

static int no_action(fixture *f, ac_home_rc expected)
{
    unsigned writes = f->writes;
    ac_home_report out;
    memset(&out, 0x55, sizeof(out));
    WARD_CHECK(step(f, &out) == expected);
    WARD_CHECK(f->writes == writes && out.action == AC_HOME_NONE);
    if (expected == AC_HOME_DENIED || out.account == AC_TX_EMPTY)
        WARD_CHECK(!out.attempt && !out.pending && !out.restricted && out.account == AC_TX_EMPTY);
    else
        WARD_CHECK(out.pending && out.restricted);
    return 0;
}

static void result(fixture *f, ac_home_delivery outcome)
{
    ac_home_sample *s = &f->sample;
    s->proof =
        (ac_home_proof){outcome,
                        s->receipt.outcome == AC_TX_NEW ? AC_HOME_INSTALL : AC_HOME_DISCARD_EMPTY,
                        s->task.job.operation,
                        s->task.job.ticket,
                        s->task.attempt,
                        77};
}

static void applied(fixture *f)
{
    ac_home_sample *s = &f->sample;
    if (s->receipt.outcome == AC_TX_NEW) {
        s->final = s->stage;
        s->final.name = s->task.job.destination;
    }
    s->stage = (ac_home_node){
        .kind = AC_HOME_ABSENT, .mount = 15, .parent = 16, .parent_birth = 17, .name = 18};
}

static int inspection_access(void)
{
    fixture f = initial(1);
    ac_home_store store = {&f, lookup, read_slot, save};
    ac_tx_id op = f.sample.task.job.operation;
    ac_home_sample out;
    ac_home_progress progress;
    WARD_CHECK(ac_home_inspection_sample(&store, op, NULL, &progress) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_inspection_sample(&store, op, &out, NULL) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_inspection_sample(NULL, op, &out, &progress) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_inspection_sample(&store, (ac_tx_id){0, 9}, &out, &progress) ==
               AC_HOME_INVALID);
    WARD_CHECK(ac_home_inspection_sample(&store, (ac_tx_id){5, 0}, &out, &progress) ==
               AC_HOME_INVALID);
    store.lookup = NULL;
    WARD_CHECK(ac_home_inspection_sample(&store, op, &out, &progress) == AC_HOME_INVALID);
    store.lookup = lookup;
    store.read = NULL;
    WARD_CHECK(ac_home_inspection_sample(&store, op, &out, &progress) == AC_HOME_INVALID);
    store.read = read_slot;

    /* Neither FINISH authority nor an unreadable slot discloses a prior result. */
#define HIDDEN(change)                                                                             \
    do {                                                                                           \
        f = initial(1);                                                                            \
        f.grant.access.use = f.sample.current.use = AC_HOME_INSPECT;                               \
        change;                                                                                    \
        out = f.sample;                                                                            \
        progress = AC_HOME_COMPLETE;                                                               \
        WARD_CHECK(ac_home_inspection_sample(&store, op, &out, &progress) == AC_HOME_UNKNOWN);     \
        WARD_CHECK(!f.writes && progress == AC_HOME_UNRESOLVED && !out.hold &&                     \
                   !out.current.grant && out.task.phase == AC_HOME_EMPTY &&                        \
                   out.receipt.outcome == AC_TX_EMPTY);                                            \
    } while (0)
    HIDDEN(f.grant.access.use = f.sample.current.use = AC_HOME_FINISH);
    HIDDEN(f.lookup = AC_HOME_REVOKED);
    HIDDEN(f.lookup = AC_HOME_UNAVAILABLE);
    HIDDEN(f.grant.access.job.ticket = f.sample.current.job.ticket = f.sample.task.job.ticket =
               f.sample.hold = 0);
    HIDDEN(f.read = AC_HOME_UNAVAILABLE);
    HIDDEN(f.read = AC_HOME_REPLACED);
    HIDDEN(f.sample.current.use = AC_HOME_FINISH);
    HIDDEN(f.sample.now = f.grant.expires);
    HIDDEN(++f.sample.current.session);
    HIDDEN(++f.sample.current.job.subject.serial);
    HIDDEN(++f.sample.task.job.ticket);
    HIDDEN(++f.sample.hold);
#undef HIDDEN
    return 0;
}

/* Supply a query-only copy with no save callback. The original FINISH
 * fixture remains available for an independent transition check. */
static int inspect(fixture f, ac_home_progress expected)
{
    f.grant.access.use = f.sample.current.use = AC_HOME_INSPECT;
    ac_home_store store = {&f, lookup, read_slot, NULL};
    ac_home_sample out = {0};
    ac_home_progress progress = expected == AC_HOME_COMPLETE ? AC_HOME_WAITING : AC_HOME_COMPLETE;
    WARD_CHECK(ac_home_inspection_sample(&store, f.sample.task.job.operation, &out, &progress) ==
               AC_HOME_OK);
    WARD_CHECK(progress == expected && out.hold == f.sample.hold &&
               out.receipt.outcome == f.sample.receipt.outcome &&
               out.task.phase == f.sample.task.phase && out.task.attempt == f.sample.task.attempt &&
               out.task.completion == f.sample.task.completion &&
               out.proof.outcome == f.sample.proof.outcome &&
               out.proof.marker == f.sample.proof.marker);
    return 0;
}

static int failed_delivery(void)
{
    fixture f = initial(1);
    ac_home_report report;
    WARD_CHECK(!step(&f, &report));
    result(&f, AC_HOME_FAILED);
    WARD_CHECK(!inspect(f, AC_HOME_COMPENSATE) && !no_action(&f, AC_HOME_REVIEW));
#define UNRESOLVED(change)                                                                         \
    do {                                                                                           \
        fixture bad = f;                                                                           \
        change;                                                                                    \
        WARD_CHECK(!inspect(bad, AC_HOME_UNRESOLVED));                                             \
    } while (0)
    UNRESOLVED(bad.sample.task.phase = AC_HOME_QUEUED);
    UNRESOLVED(bad.sample.task.phase = AC_HOME_DONE);
    UNRESOLVED(bad.sample.task.account = AC_TX_OLD);
    UNRESOLVED(bad.sample.task.completion = 77);
    UNRESOLVED(bad.sample.task.attempt = bad.sample.proof.attempt = 0);
    UNRESOLVED(bad.sample.receipt.outcome = AC_TX_PENDING);
    UNRESOLVED(++bad.sample.receipt.id.number);
    UNRESOLVED(++bad.sample.receipt.epoch);
    UNRESOLVED(++bad.sample.proof.operation.domain);
    UNRESOLVED(++bad.sample.proof.attempt);
    UNRESOLVED(++bad.sample.proof.ticket);
    UNRESOLVED(bad.sample.proof.action = AC_HOME_DISCARD_EMPTY);
    UNRESOLVED(bad.sample.proof.marker = 0);
    UNRESOLVED(++bad.sample.stage.seal);
    UNRESOLVED(applied(&bad));
    UNRESOLVED(bad.sample.final.kind = AC_HOME_UNVERIFIED);

    /* The foreign entry proves occupancy only. Its inode must be distinct
     * and it cannot carry any provenance, content or ownership assertion. */
    f.sample.final.kind = AC_HOME_OTHER;
    f.sample.final.inode = 99;
    WARD_CHECK(!inspect(f, AC_HOME_COMPENSATE) && !no_action(&f, AC_HOME_REVIEW));
    UNRESOLVED(bad.sample.final.inode = 0);
    UNRESOLVED(bad.sample.final.inode = bad.sample.stage.inode);
    UNRESOLVED(bad.sample.final.inode = bad.sample.task.job.parent);
    UNRESOLVED(++bad.sample.final.parent_birth);
    UNRESOLVED(++bad.sample.final.name);
    UNRESOLVED(++bad.sample.final.birth);
    UNRESOLVED(++bad.sample.final.seal);
    UNRESOLVED(++bad.sample.final.entries);
    UNRESOLVED(bad.sample.final.created_by = bad.sample.task.job.operation);
    UNRESOLVED(bad.sample.final.owner = bad.sample.task.job.subject);
    UNRESOLVED(bad.sample.proof = (ac_home_proof){0});
#undef UNRESOLVED
    f = initial(0);
    WARD_CHECK(!step(&f, &report));
    result(&f, AC_HOME_FAILED);
    WARD_CHECK(!inspect(f, AC_HOME_UNRESOLVED) && !no_action(&f, AC_HOME_REVIEW));
    return 0;
}

static int lifecycle(int install)
{
    fixture f = initial(install);
    ac_home_report out;
    ac_tx_outcome account = f.sample.receipt.outcome;
    ac_home_action action = install ? AC_HOME_INSTALL : AC_HOME_DISCARD_EMPTY;
    f.sample.receipt.outcome = AC_TX_PENDING;
    WARD_CHECK(!inspect(f, AC_HOME_UNRESOLVED));
    WARD_CHECK(!no_action(&f, AC_HOME_UNKNOWN));
    f.sample.receipt.outcome = account;
    WARD_CHECK(!inspect(f, AC_HOME_WAITING));
    WARD_CHECK(!step(&f, &out));
    WARD_CHECK(out.account == account && out.action == action && out.pending && out.restricted &&
               out.attempt == 1 && f.writes == 1 && f.sample.task.phase == AC_HOME_IN_FLIGHT);
    WARD_CHECK(!no_action(&f, AC_HOME_UNKNOWN));
    WARD_CHECK(!inspect(f, AC_HOME_UNRESOLVED));
    result(&f, AC_HOME_UNCERTAIN);
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW)); /* unknown with a decision marker */
    f.sample.proof.marker = 0;
    WARD_CHECK(!inspect(f, AC_HOME_UNRESOLVED));
    WARD_CHECK(!no_action(&f, AC_HOME_UNKNOWN)); /* exact in-flight attempt */
    ac_home_proof current = f.sample.proof;
    ++f.sample.proof.operation.number;
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f.sample.proof = current;
    ++f.sample.proof.ticket;
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f.sample.proof = current;
    ++f.sample.proof.attempt;
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f.sample.proof = current;
    f.sample.proof.action = install ? AC_HOME_DISCARD_EMPTY : AC_HOME_INSTALL;
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f.sample.proof = (ac_home_proof){.ticket = current.ticket};
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f.sample.proof = current;
    ++f.sample.stage.birth;
    WARD_CHECK(!no_action(&f, AC_HOME_CHANGED));
    --f.sample.stage.birth;
    result(&f, AC_HOME_APPLIED);
    WARD_CHECK(!no_action(&f, AC_HOME_CHANGED)); /* marker without the post-image */
    result(&f, AC_HOME_NO_EFFECT);
    WARD_CHECK(!inspect(f, AC_HOME_WAITING));
    WARD_CHECK(!step(&f, &out) && out.action == action && out.attempt == 2 && f.writes == 2);
    WARD_CHECK(!no_action(&f, AC_HOME_CHANGED)); /* old no-effect proof */
    applied(&f);
    f.sample.proof = current;
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW)); /* unknown from previous attempt */
    ++f.sample.proof.attempt;
    WARD_CHECK(!no_action(&f, AC_HOME_UNKNOWN));
    result(&f, AC_HOME_NO_EFFECT);
    WARD_CHECK(!no_action(&f, AC_HOME_CHANGED)); /* post-image contradicts no-effect */
    f.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!no_action(&f, AC_HOME_UNKNOWN)); /* post-image alone proves nothing */
    WARD_CHECK(!inspect(f, AC_HOME_UNRESOLVED));
    result(&f, AC_HOME_APPLIED);
    WARD_CHECK(!inspect(f, AC_HOME_WAITING)); /* not yet saved */
    WARD_CHECK(!step(&f, &out) && !out.pending && out.restricted == install &&
               out.account == account && out.action == AC_HOME_NONE && out.attempt == 2);
    WARD_CHECK(f.writes == 3 && f.sample.task.phase == AC_HOME_DONE &&
               f.sample.task.completion == 77);
    WARD_CHECK(!inspect(f, AC_HOME_COMPLETE));
    WARD_CHECK(!step(&f, &out) && !out.pending && f.writes == 3);
    ++f.sample.proof.marker;
    WARD_CHECK(!inspect(f, AC_HOME_UNRESOLVED));
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f.sample.proof.outcome = AC_HOME_NO_EFFECT;
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f.sample.proof.outcome = AC_HOME_UNCERTAIN;
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!inspect(f, AC_HOME_COMPLETE));
    WARD_CHECK(!step(&f, &out) && !out.pending && out.action == AC_HOME_NONE &&
               out.account == account && out.restricted == install && f.writes == 3);
    f.sample.final.birth++;
    WARD_CHECK(!no_action(&f, AC_HOME_CHANGED));
    return 0;
}

static int uncertain(void)
{
    fixture f = initial(1);
    ac_home_report out;
    f.save = AC_HOME_UNAVAILABLE;
    WARD_CHECK(!no_action(&f, AC_HOME_UNKNOWN));
    f.save = AC_HOME_IO_OK;
    f.lost = 1;
    WARD_CHECK(step(&f, &out) == AC_HOME_UNKNOWN && out.action == AC_HOME_NONE &&
               out.account == AC_TX_NEW && out.pending && f.writes == 1);
    WARD_CHECK(!no_action(&f, AC_HOME_UNKNOWN)); /* enqueue succeeded, reply lost */
    applied(&f);
    result(&f, AC_HOME_APPLIED);
    WARD_CHECK(step(&f, &out) == AC_HOME_UNKNOWN && out.action == AC_HOME_NONE &&
               out.account == AC_TX_NEW && out.pending && f.writes == 2);
    f.lost = 0;
    WARD_CHECK(!step(&f, &out) && !out.pending && out.restricted && f.writes == 2);
    f = initial(0);
    WARD_CHECK(!step(&f, &out));
    f.sample.task.attempt = UINT64_MAX;
    result(&f, AC_HOME_NO_EFFECT);
    WARD_CHECK(!no_action(&f, AC_HOME_LIMIT));
    return 0;
}

static int mutations(void)
{
    fixture f = initial(1);
    ac_home_report out;
#define REJECT(change, expected)                                                                   \
    do {                                                                                           \
        f = initial(1);                                                                            \
        change;                                                                                    \
        WARD_CHECK(!no_action(&f, expected));                                                      \
    } while (0)
    REJECT(f.lookup = AC_HOME_UNAVAILABLE, AC_HOME_UNKNOWN);
    REJECT(f.read = AC_HOME_UNAVAILABLE, AC_HOME_UNKNOWN);
    REJECT(f.save = AC_HOME_REVOKED, AC_HOME_DENIED);
    REJECT(f.replace = 1, AC_HOME_CHANGED);
    REJECT(f.grant.access.use = AC_HOME_INSPECT, AC_HOME_DENIED);
    REJECT(f.grant.issued = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.grant = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.session = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.service = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.boot = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.request.domain.ns = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.request.domain.id = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.operation.number = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.request.request = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.request.actor = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.request.scope = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.subject.domain.id = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.subject.serial = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.subject.account = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.epoch = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.config = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.ticket = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.mount = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.parent = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.parent_birth = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.staging = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.destination = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.inode = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.birth = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.seal = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.epoch = UINT64_MAX, AC_HOME_DENIED);
    REJECT(f.grant.access.job.request.domain.root = 0, AC_HOME_DENIED);
    REJECT(f.grant.access.job.destination = f.grant.access.job.staging, AC_HOME_DENIED);
    REJECT(f.grant.access.job.inode = f.grant.access.job.parent, AC_HOME_DENIED);
    REJECT(f.sample.now = 26, AC_HOME_DENIED);
    REJECT(f.sample.now = 31, AC_HOME_DENIED);
    REJECT(++f.sample.current.grant, AC_HOME_DENIED);
    REJECT(++f.sample.current.service, AC_HOME_DENIED);
    REJECT(++f.sample.current.session, AC_HOME_DENIED);
    REJECT(++f.sample.current.boot, AC_HOME_DENIED);
    REJECT(f.sample.current.use = AC_HOME_INSPECT, AC_HOME_DENIED);
    REJECT(++f.sample.task.job.request.actor, AC_HOME_DENIED);
    REJECT(++f.sample.task.job.request.scope, AC_HOME_DENIED);
    REJECT(++f.sample.task.job.request.request, AC_HOME_DENIED);
    REJECT(++f.sample.task.job.request.domain.ns, AC_HOME_DENIED);
    REJECT(++f.sample.current.job.epoch, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.ticket, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.mount, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.parent, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.parent_birth, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.inode, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.birth, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.seal, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.entries, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.config, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.subject.account, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.subject.serial, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.operation.number, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.destination, AC_HOME_CHANGED);
    REJECT(++f.sample.current.job.staging, AC_HOME_CHANGED);
    REJECT(++f.sample.hold, AC_HOME_CHANGED);
    REJECT(++f.sample.receipt.id.domain, AC_HOME_CHANGED);
    REJECT(++f.sample.receipt.epoch, AC_HOME_CHANGED);
    REJECT(f.sample.task.phase = AC_HOME_EMPTY, AC_HOME_REVIEW);
    REJECT(f.sample.task.account = AC_TX_NEW, AC_HOME_REVIEW);
    REJECT(f.sample.task.completion = 2, AC_HOME_REVIEW);
    REJECT(f.sample.proof.action = AC_HOME_INSTALL, AC_HOME_REVIEW);
    REJECT(f.sample.proof.outcome = AC_HOME_NO_EFFECT, AC_HOME_REVIEW);
    REJECT(f.sample.task.attempt = 3, AC_HOME_REVIEW);
    REJECT(++f.sample.proof.attempt, AC_HOME_REVIEW);
    REJECT(++f.sample.proof.ticket, AC_HOME_REVIEW);
    REJECT(++f.sample.proof.operation.number, AC_HOME_REVIEW);
    REJECT(f.sample.proof.marker = 12, AC_HOME_REVIEW);
    REJECT(f.sample.stage.kind = AC_HOME_OTHER, AC_HOME_CHANGED);
    REJECT(f.sample.final.kind = AC_HOME_DIRECTORY, AC_HOME_CHANGED);
    REJECT(f.sample.final.kind = AC_HOME_UNVERIFIED, AC_HOME_CHANGED);
    REJECT(++f.sample.final.inode, AC_HOME_CHANGED);
    REJECT(++f.sample.final.seal, AC_HOME_CHANGED);
    REJECT(++f.sample.final.entries, AC_HOME_CHANGED);
    REJECT(++f.sample.final.created_by.number, AC_HOME_CHANGED);
    REJECT(++f.sample.final.owner.serial, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.mount, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.parent, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.parent_birth, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.name, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.inode, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.birth, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.seal, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.entries, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.owner.domain.root, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.owner.account, AC_HOME_CHANGED);
    REJECT(++f.sample.stage.created_by.number, AC_HOME_CHANGED);
#undef REJECT
    f = initial(0);
    f.sample.task.job.entries = f.sample.current.job.entries = f.grant.access.job.entries =
        f.sample.stage.entries = 1;
    WARD_CHECK(!no_action(&f, AC_HOME_REVIEW));
    f = initial(0);
    f.sample.stage.created_by = (ac_tx_id){0};
    WARD_CHECK(!no_action(&f, AC_HOME_CHANGED)); /* empty, but pre-existing */
    f = initial(0);
    WARD_CHECK(!step(&f, &out));
    result(&f, AC_HOME_NO_EFFECT);
#define BAD(change, expected)                                                                      \
    do {                                                                                           \
        fixture bad = f;                                                                           \
        change;                                                                                    \
        WARD_CHECK(!no_action(&bad, expected));                                                    \
    } while (0)
    BAD(++bad.sample.proof.attempt, AC_HOME_CHANGED);
    BAD(++bad.sample.proof.ticket, AC_HOME_CHANGED);
    BAD(++bad.sample.proof.operation.number, AC_HOME_CHANGED);
    BAD(bad.sample.proof.marker = 0, AC_HOME_CHANGED);
    BAD(bad.sample.proof.action = AC_HOME_INSTALL, AC_HOME_CHANGED);
    BAD(bad.sample.task.attempt = 0, AC_HOME_REVIEW);
    BAD(bad.sample.task.account = AC_TX_NEW, AC_HOME_REVIEW);
    BAD(bad.sample.task.completion = 8, AC_HOME_REVIEW);
    BAD(bad.sample.task.phase = AC_HOME_DONE, AC_HOME_REVIEW);
    BAD(bad.replace = 1, AC_HOME_CHANGED);
#undef BAD
    return 0;
}

int main(void)
{
    fixture f = initial(0);
    ac_home_report out;
    ac_home_store store = {&f, lookup, read_slot, save};
    ac_tx_id op = f.sample.task.job.operation;
    WARD_CHECK(ac_home_step(NULL, op, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_step(&store, op, NULL) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_step(&store, (ac_tx_id){0}, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_step(&store, (ac_tx_id){op.domain, 0}, &out) == AC_HOME_INVALID);
    store.lookup = NULL;
    WARD_CHECK(ac_home_step(&store, op, &out) == AC_HOME_INVALID);
    store.lookup = lookup;
    store.read = NULL;
    WARD_CHECK(ac_home_step(&store, op, &out) == AC_HOME_INVALID);
    store.read = read_slot;
    store.save = NULL;
    WARD_CHECK(ac_home_step(&store, op, &out) == AC_HOME_INVALID);
    store.save = save;
    ++op.number;
    WARD_CHECK(ac_home_step(&store, op, &out) == AC_HOME_DENIED);
    WARD_CHECK(!lifecycle(0));
    WARD_CHECK(!lifecycle(1));
    WARD_CHECK(!inspection_access());
    WARD_CHECK(!failed_delivery());
    WARD_CHECK(!uncertain());
    WARD_CHECK(!mutations());
    return 0;
}
