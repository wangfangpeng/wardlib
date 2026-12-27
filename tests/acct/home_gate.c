#include "home_gate.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const char child[] = "offline-fixture", stage[] = ".home-stage";
static const int directory = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
static ac_home_plan authorized, live;

typedef struct {
    char name[48];
    int root, dir;
    ac_journal journal;
    ac_home_route route;
    ac_home_gate gate;
} fixture;

static int absent(int dir, const char *name)
{
    struct stat st;
    return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

static int resolve(ac_home_plan *out, int create)
{
    ac_home_config config = {.user_source = 7,
                             .login_source = 8,
                             .login = S("HOME_MODE 0700"),
                             .mail_default = AC_UD_MAIL_NO};
    const ac_span args[] = {S("useradd"), create ? S("-m") : S("-M"), S("sample")};
    return ac_home_preflight(&config, args, COUNT(args), out, NULL) != ACCT_OK;
}

static int start(fixture *f, int populated)
{
    *f = (fixture){.name = "acct-home-gate-XXXXXX"};
    WARD_CHECK(mkdtemp(f->name));
    f->root = open(f->name, directory);
    WARD_CHECK(f->root >= 0 && !mkdirat(f->root, child, 0700));
    f->dir = openat(f->root, child, directory);
    WARD_CHECK(f->dir >= 0 && !mkdirat(f->dir, "skel", 0700));
    if (populated) {
        int fd =
            openat(f->dir, "skel/note", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        WARD_CHECK(fd >= 0 && write(fd, "x", 1) == 1 && !close(fd));
    }
    WARD_CHECK(!resolve(&authorized, 1) && !resolve(&live, 1));
    WARD_CHECK(!ac_journal_open(&f->journal, f->root, 3, 1));
    ac_tx_request owner = {{1, 1, 1}, 1, 91, 1};
    ac_tx_result r;
    WARD_CHECK(!ac_tx_reserve(&f->journal.store, owner, 40, &r) && r.outcome == AC_TX_RESERVED);
    f->route = (ac_home_route){.owner = owner,
                               .stage = {.operation = r.id,
                                         .subject = {owner.domain, 5, 6},
                                         .epoch = 1,
                                         .config = 9,
                                         .home_mode = authorized.mode,
                                         .max_entries = AC_STAGE_ENTRIES,
                                         .max_bytes = AC_STAGE_BYTES},
                               .ticket = 14,
                               .plan = &authorized};
    return 0;
}

static int finish(fixture *f)
{
    ac_home_gate_drop(&f->gate);
    WARD_CHECK(!f->gate.hold && f->gate.state == AC_STAGE_NONE);
    WARD_CHECK(!ac_journal_close(&f->journal));
    WARD_CHECK(absent(f->dir, "home"));
    const char *files[] = {".domain",   ".mode",           ".alpha",
                           "alpha.dat", "alpha.copy",      ".fixture-journal",
                           "skel/note", ".home-stage/note"};
    for (size_t i = 0; i < COUNT(files); ++i)
        WARD_CHECK(!unlinkat(f->dir, files[i], 0) || errno == ENOENT);
    WARD_CHECK(!unlinkat(f->dir, stage, AT_REMOVEDIR) && !unlinkat(f->dir, "skel", AT_REMOVEDIR));
    WARD_CHECK(!close(f->dir) && !unlinkat(f->root, child, AT_REMOVEDIR));
    WARD_CHECK(!close(f->root) && !rmdir(f->name));
    return 0;
}

static int ready(fixture *f)
{
    WARD_CHECK(!ac_home_gate_prepare(&f->journal, &f->route, &live, &f->gate));
    WARD_CHECK(f->gate.state == AC_STAGE_READY && f->gate.hold);
    WARD_CHECK(!ac_home_gate_check(&f->journal, &f->route, &live, &f->gate));
    return 0;
}

/* No rejected projection may implicitly cancel or consume the reservation. */
static int refused(fixture *f, const ac_home_route *route, ward_err_t expected,
                   ac_home_stage_cause cause)
{
    ac_home_gate gate = {.cause = AC_STAGE_RESIDUE};
    ward_err_t rc = ac_home_gate_prepare(&f->journal, route, &live, &gate);
    WARD_CHECK(rc && (!expected || rc == expected));
    WARD_CHECK(!gate.hold && gate.state == AC_STAGE_NONE && absent(f->dir, stage));
    WARD_CHECK(gate.cause == cause);
    ac_tx_result r;
    WARD_CHECK(!ac_tx_lookup(&f->journal.store, f->route.owner, f->route.stage.operation, &r));
    WARD_CHECK(r.outcome == AC_TX_RESERVED);
    return 0;
}

static int bindings(void)
{
    fixture f;
    WARD_CHECK(!start(&f, 0));
    WARD_CHECK(!mkdirat(f.dir, "home", 0700));
    WARD_CHECK(!refused(&f, &f.route, WARD_BUSY, AC_STAGE_OCCUPIED));
    WARD_CHECK(!unlinkat(f.dir, "home", AT_REMOVEDIR) && !unlinkat(f.dir, "skel", AT_REMOVEDIR));
    WARD_CHECK(!refused(&f, &f.route, WARD_NOENT, AC_STAGE_MISSING));
    WARD_CHECK(!mkdirat(f.dir, "skel", 0700));
    WARD_CHECK(!mkdirat(f.dir, stage, 0700));
    ac_home_gate prior = {0};
    WARD_CHECK(ac_home_gate_prepare(&f.journal, &f.route, &live, &prior) == WARD_BUSY);
    WARD_CHECK(!prior.hold && prior.state == AC_STAGE_REVIEW && prior.cause == AC_STAGE_RESIDUE);
    ac_home_gate_drop(&prior);
    WARD_CHECK(!prior.cause && !unlinkat(f.dir, stage, AT_REMOVEDIR));
    ac_home_route r;
#define REJECT(change)                                                                             \
    do {                                                                                           \
        r = f.route;                                                                               \
        live = authorized;                                                                         \
        change;                                                                                    \
        WARD_CHECK(!refused(&f, &r, WARD_OK, AC_STAGE_UNCLASSIFIED));                              \
    } while (0)
    REJECT(r.plan = NULL);
    REJECT(r.plan = &live; live.system = -1);
    REJECT(r.plan = &live; live.source = 0);
    REJECT(r.plan = &live; live.login_source = 0);
    REJECT(r.plan = &live; live.name_size = 0);
    REJECT(r.plan = &live; live.name_size = AC_ID_NAME_MAX + 1);
    REJECT(r.plan = &live; live.home_size = AC_LINE_BYTES + 1);
    REJECT(r.plan = &live; live.skel_size = AC_LINE_BYTES + 1);
    REJECT(++r.owner.domain.root);
    REJECT(++r.owner.domain.id);
    REJECT(live.system = -1);
    REJECT(live.create = 0);
    REJECT(live.source = 0);
    REJECT(live.login_source = 0);
    REJECT(live.name_size = 0);
    REJECT(--live.name_size);
    REJECT(--live.home_size);
    REJECT(--live.skel_size);
    REJECT(live.mode = r.stage.home_mode = 0750);
    REJECT(r.ticket = 0);
    REJECT(++r.owner.actor);
    REJECT(++r.owner.scope);
    REJECT(++r.stage.operation.number);
    REJECT(++r.stage.epoch);
    REJECT(++r.stage.subject.domain.ns);
    REJECT(r.stage.config = 0);
    REJECT(r.stage.home_mode = 0750);
    REJECT(++live.source);
    REJECT(++live.login_source);
    REJECT(live.system = 1);
    REJECT(live.name[0] = 'x');
    REJECT(live.home[1] = 'x');
    REJECT(live.skel[1] = 'x');
    REJECT(live.name_size = AC_ID_NAME_MAX + 1);
    REJECT(live.home_size = AC_LINE_BYTES + 1);
    REJECT(live.skel_size = AC_LINE_BYTES + 1);
#undef REJECT
    WARD_CHECK(!resolve(&authorized, 0) && !resolve(&live, 0));
    r = f.route;
    r.stage.home_mode = authorized.mode;
    WARD_CHECK(!refused(&f, &r, WARD_OK, AC_STAGE_UNCLASSIFIED));
    WARD_CHECK(!resolve(&authorized, 1) && !resolve(&live, 1));
    ac_home_gate invalid = {0};
    WARD_CHECK(ac_home_gate_prepare(NULL, &f.route, &live, &invalid) == WARD_INVALID &&
               ac_home_gate_prepare(&f.journal, NULL, &live, &invalid) &&
               ac_home_gate_prepare(&f.journal, &f.route, NULL, &invalid) &&
               ac_home_gate_prepare(&f.journal, &f.route, &live, NULL));
    ac_home_gate_drop(&invalid);
    ac_home_gate_drop(NULL);
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, NULL));
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &invalid));
    WARD_CHECK(!ready(&f));
    WARD_CHECK(ac_home_gate_check(NULL, &f.route, &live, &f.gate) == WARD_INVALID);
    WARD_CHECK(ac_home_gate_check(&f.journal, NULL, &live, &f.gate) == WARD_INVALID);
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, NULL, &f.gate) == WARD_INVALID);
    r = f.route;
    r.plan = NULL;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate) == WARD_INVALID);
    ++live.source;
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate) == WARD_CONCURRENT_MOD);
    --live.source;
    WARD_CHECK(!resolve(&live, 0));
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate) == WARD_CONCURRENT_MOD);
    WARD_CHECK(!resolve(&live, 1));
    r = f.route;
    ++r.owner.request;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate));
    r = f.route;
    ++r.ticket;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate));
    r = f.route;
    ++r.stage.subject.serial;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate));
    r = f.route;
    ++r.stage.config;
    WARD_CHECK(ac_home_gate_check(&f.journal, &r, &live, &f.gate));
    ++authorized.source;
    ++live.source;
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    --authorized.source;
    --live.source;
    WARD_CHECK(!renameat(f.dir, ".alpha", f.dir, "saved"));
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    WARD_CHECK(!renameat(f.dir, "saved", f.dir, ".alpha"));
    WARD_CHECK(!ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    f.journal.store.now = 40;
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    return finish(&f);
}

typedef struct {
    ac_home_grant grant;
    ac_home_sample sample;
    unsigned writes;
} provider;

static ac_home_io lookup(void *ctx, ac_tx_id op, ac_home_grant *out)
{
    provider *p = ctx;
    ac_tx_id id = p->grant.access.job.operation;
    if (id.domain != op.domain || id.number != op.number)
        return AC_HOME_REVOKED;
    *out = p->grant;
    return AC_HOME_IO_OK;
}

static ac_home_io read_slot(void *ctx, ac_tx_id op, ac_home_sample *out)
{
    provider *p = ctx;
    ac_tx_id id = p->sample.task.job.operation;
    if (id.domain != op.domain || id.number != op.number)
        return AC_HOME_UNAVAILABLE;
    memcpy(out, &p->sample, sizeof(*out));
    return AC_HOME_IO_OK;
}

static ac_home_io save(void *ctx, const ac_home_sample *expected, const ac_home_task *next)
{
    provider *p = ctx;
    if (memcmp(&p->sample, expected, sizeof(*expected)))
        return AC_HOME_REPLACED;
    p->sample.task = *next;
    ++p->writes;
    return AC_HOME_IO_OK;
}

static provider queued(ac_home_job job, ac_tx_result receipt)
{
    ac_home_access access = {job, AC_HOME_FINISH, 23, 24, 25, 26};
    ac_home_node tree = {AC_HOME_DIRECTORY, job.mount,     job.parent, job.parent_birth,
                         job.staging,       job.inode,     job.birth,  job.seal,
                         job.entries,       job.operation, job.subject};
    return (provider){.grant = {access, 2, 10},
                      .sample = {.task = {job, AC_HOME_QUEUED, AC_TX_PENDING, 0, 0},
                                 .current = access,
                                 .now = 3,
                                 .hold = job.ticket,
                                 .receipt = receipt,
                                 .stage = tree,
                                 .final = {.kind = AC_HOME_ABSENT,
                                           .mount = job.mount,
                                           .parent = job.parent,
                                           .parent_birth = job.parent_birth,
                                           .name = job.destination}}};
}

static int step(fixture *f, provider *p, ac_home_action action)
{
    ac_home_store store = {p, lookup, read_slot, save};
    ac_home_report out;
    memset(&out, 0x55, sizeof(out));
    unsigned before = p->writes;
    ac_home_rc rc = ac_home_gate_step(&f->journal, &f->gate, &store, &out);
    WARD_CHECK(out.action == action && absent(f->dir, "home"));
    if (action == AC_HOME_NONE) {
        WARD_CHECK(rc != AC_HOME_OK && p->writes == before);
    } else {
        WARD_CHECK(!rc && out.pending && out.restricted &&
                   out.account == p->sample.receipt.outcome);
        WARD_CHECK(p->writes == before + 1 && p->sample.task.phase == AC_HOME_IN_FLIGHT &&
                   out.attempt == p->writes && p->sample.task.attempt == out.attempt);
    }
    return 0;
}

/* Even mutually consistent grant, task and node samples must match the
 * private hold, the physical directory pair and the journal decision. */
static int drift(fixture *f, ac_home_job job, ac_tx_result result)
{
    uint64_t *fields[] = {&job.request.actor,   &job.request.scope, &job.subject.serial,
                          &job.subject.account, &job.ticket,        &job.config,
                          &job.entries,         &job.parent,        &job.inode};
    for (size_t i = 0; i < COUNT(fields); ++i) {
        ++*fields[i];
        provider changed = queued(job, result);
        WARD_CHECK(!step(f, &changed, AC_HOME_NONE));
        --*fields[i];
    }
    provider p;
#define REJECT(change)                                                                             \
    do {                                                                                           \
        p = queued(job, result);                                                                   \
        change;                                                                                    \
        WARD_CHECK(!step(f, &p, AC_HOME_NONE));                                                    \
    } while (0)
    REJECT(p.sample.task = (ac_home_task){0});
    REJECT(++p.sample.task.job.request.request);
    REJECT(++p.sample.task.job.request.domain.ns);
    REJECT(++p.sample.task.job.subject.domain.id);
    REJECT(++p.sample.task.job.epoch);
    REJECT(p.sample.receipt.outcome = AC_TX_OLD);
    REJECT(++p.sample.task.job.operation.number);
    REJECT(++p.grant.access.job.operation.number);
    REJECT(++p.sample.current.grant);
    REJECT(p.sample.now = p.grant.expires);
    REJECT(++p.sample.receipt.epoch);
    REJECT(++p.sample.receipt.id.number);
    REJECT(p.sample.receipt.pending = 0);
#undef REJECT
    return 0;
}

/* No status may escape on failed authorization or unverified evidence. */
static int no_report(fixture *f, provider *p, ac_home_rc expected)
{
    ac_home_store store = {p, lookup, read_slot, save};
    ac_home_report out;
    memset(&out, 0x55, sizeof(out));
    unsigned before = p->writes;
    WARD_CHECK(ac_home_gate_step(&f->journal, &f->gate, &store, &out) == expected);
    struct stat tree;
    WARD_CHECK(!fstatat(f->dir, stage, &tree, AT_SYMLINK_NOFOLLOW) && S_ISDIR(tree.st_mode) &&
               (uint64_t)tree.st_ino == p->sample.task.job.inode);
    WARD_CHECK(out.account == AC_TX_EMPTY && out.action == AC_HOME_NONE && !out.attempt &&
               !out.pending && !out.restricted && p->writes == before && absent(f->dir, "home"));
    return 0;
}

/* Malformed task data must still be referred for review after authentication. */
static int review(fixture *f, provider p)
{
    ac_home_store store = {&p, lookup, read_slot, save};
    ac_home_report out;
    WARD_CHECK(ac_home_gate_step(&f->journal, &f->gate, &store, &out) == AC_HOME_REVIEW);
    WARD_CHECK(out.pending && out.restricted && out.action == AC_HOME_NONE && !p.writes);
    return 0;
}

static int delivery(int commit, int populated, int wrong_ticket)
{
    fixture f;
    WARD_CHECK(!start(&f, populated) && !ready(&f));
    struct stat parent, tree;
    WARD_CHECK(!fstat(f.dir, &parent) && !fstatat(f.dir, stage, &tree, AT_SYMLINK_NOFOLLOW));
    WARD_CHECK(S_ISDIR(tree.st_mode) && absent(f.dir, ".home-stage/note") == !populated);
    ac_home_job job = {.request = f.route.owner,
                       .operation = f.route.stage.operation,
                       .subject = f.route.stage.subject,
                       .epoch = f.route.stage.epoch,
                       .config = f.route.stage.config,
                       .ticket = f.route.ticket,
                       .mount = 15,
                       .parent = (uint64_t)parent.st_ino,
                       .parent_birth = 17,
                       .staging = 18,
                       .destination = 19,
                       .inode = (uint64_t)tree.st_ino,
                       .birth = 21,
                       .seal = 22,
                       .entries = (uint64_t)populated};
    ac_tx_store *store = &f.journal.store;
    ac_tx_result r;
    WARD_CHECK(!ac_tx_lookup(store, job.request, job.operation, &r) && r.outcome == AC_TX_RESERVED);
    provider p = queued(job, r);
    WARD_CHECK(ac_home_staged_sample(NULL, &p.grant) == AC_HOME_REVOKED);
    WARD_CHECK(ac_home_staged_sample(&p.sample, NULL) == AC_HOME_REVOKED);
    ac_home_grant inspect = p.grant;
    inspect.access.use = AC_HOME_INSPECT;
    WARD_CHECK(ac_home_staged_sample(&p.sample, &inspect) == AC_HOME_REVOKED);
    ac_home_report out;
    ac_home_store callbacks = {&p, lookup, read_slot, save};
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, &callbacks, NULL) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_step(NULL, &f.gate, &callbacks, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_step(&f.journal, NULL, &callbacks, &out) == AC_HOME_INVALID);
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, NULL, &out) == AC_HOME_INVALID);
    callbacks.save = NULL;
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, &callbacks, &out) == AC_HOME_INVALID);
    callbacks.read = NULL;
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, &callbacks, &out) == AC_HOME_INVALID);
    callbacks.lookup = NULL;
    WARD_CHECK(ac_home_gate_step(&f.journal, &f.gate, &callbacks, &out) == AC_HOME_INVALID);
    WARD_CHECK(!p.writes && !out.action && !out.account);
    WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
    WARD_CHECK(!ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    if (commit) {
        ac_tx_plan plan;
        WARD_CHECK(!ac_journal_plan(&f.journal, job.request, job.operation,
                                    job.ticket + (uint64_t)wrong_ticket, &plan));
        WARD_CHECK(!ac_tx_apply(store, job.request, job.operation, &plan, &r));
    } else {
        WARD_CHECK(!ac_tx_cancel(store, job.request, job.operation, &r));
    }
    WARD_CHECK(ac_home_gate_check(&f.journal, &f.route, &live, &f.gate));
    WARD_CHECK(!ac_tx_lookup(store, job.request, job.operation, &r));
    WARD_CHECK(r.outcome == (commit ? AC_TX_NEW : AC_TX_OLD) &&
               r.epoch == job.epoch + (uint64_t)commit);
    p = queued(job, r);
    if (wrong_ticket) {
        WARD_CHECK(!no_report(&f, &p, AC_HOME_CHANGED));
        return finish(&f);
    }
    if (commit) {
        /* A complete slot cannot stand in for an unreadable NEW manifest. */
        WARD_CHECK(!renameat(f.dir, "alpha.dat", f.dir, "saved"));
        provider expired = p;
        expired.sample.now = expired.grant.expires;
        WARD_CHECK(!no_report(&f, &expired, AC_HOME_DENIED));
        expired = p;
        ++expired.sample.current.grant;
        WARD_CHECK(!no_report(&f, &expired, AC_HOME_DENIED));
        WARD_CHECK(!no_report(&f, &p, AC_HOME_UNKNOWN));
        WARD_CHECK(!renameat(f.dir, "saved", f.dir, "alpha.dat"));
    }
    if (!commit && populated) {
        WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
        WARD_CHECK(!absent(f.dir, ".home-stage/note"));
        return finish(&f);
    }
    if (commit)
        WARD_CHECK(!drift(&f, job, r));
    provider malformed = p;
    malformed.sample.task.phase = AC_HOME_DONE;
    WARD_CHECK(!review(&f, malformed));
    malformed = p;
    malformed.sample.proof.outcome = AC_HOME_APPLIED;
    WARD_CHECK(!review(&f, malformed));
    ac_home_action act = commit ? AC_HOME_INSTALL : AC_HOME_DISCARD_EMPTY;
    WARD_CHECK(!step(&f, &p, act));
    WARD_CHECK(!step(&f, &p, AC_HOME_NONE)); /* no reply */
    p.sample.proof = (ac_home_proof){AC_HOME_NO_EFFECT, act, job.operation, job.ticket, 1, 77};
    WARD_CHECK(!step(&f, &p, act));
    WARD_CHECK(!step(&f, &p, AC_HOME_NONE)); /* previous proof */
    p.sample.proof.attempt = 2;
    provider done = p;
    done.sample.proof.outcome = AC_HOME_APPLIED;
    if (commit) {
        done.sample.final = done.sample.stage;
        done.sample.final.name = job.destination;
    }
    done.sample.stage = (ac_home_node){.kind = AC_HOME_ABSENT,
                                       .mount = job.mount,
                                       .parent = job.parent,
                                       .parent_birth = job.parent_birth,
                                       .name = job.staging};
    WARD_CHECK(!no_report(&f, &done, AC_HOME_CHANGED));
    provider uncertain = done;
    uncertain.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!no_report(&f, &uncertain, AC_HOME_CHANGED));
    done.sample.task.phase = AC_HOME_DONE;
    done.sample.task.completion = done.sample.proof.marker;
    done.sample.proof = (ac_home_proof){0};
    WARD_CHECK(!step(&f, &done, AC_HOME_NONE));
    if (commit && populated) {
        /* The decision still exists after ACK and a later account edit.
         * Neither its old notification mask nor a stale epoch can authorize a retry. */
        WARD_CHECK(!ac_tx_ack(store, 1, job.operation));
        WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
        WARD_CHECK(!ac_tx_lookup(store, job.request, job.operation, &p.sample.receipt));
        WARD_CHECK(!p.sample.receipt.pending);
        ac_tx_request next = job.request;
        ++next.request;
        ac_tx_plan plan;
        WARD_CHECK(!ac_tx_reserve(store, next, 40, &r));
        WARD_CHECK(!ac_journal_plan(&f.journal, next, r.id, 22, &plan));
        WARD_CHECK(!ac_tx_apply(store, next, plan.id, &plan, &r));
        WARD_CHECK(r.epoch == p.sample.receipt.epoch + 1);
        WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
        return finish(&f);
    }
    WARD_CHECK(!renameat(f.dir, stage, f.dir, "saved") && !mkdirat(f.dir, stage, 0700));
    WARD_CHECK(!step(&f, &p, AC_HOME_NONE));
    WARD_CHECK(!unlinkat(f.dir, stage, AT_REMOVEDIR) && !renameat(f.dir, "saved", f.dir, stage));
    return finish(&f);
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    WARD_CHECK(!bindings());
    WARD_CHECK(!delivery(1, 0, 1));
    WARD_CHECK(!delivery(1, 0, 0) && !delivery(1, 1, 0));
    WARD_CHECK(!delivery(0, 0, 0) && !delivery(0, 1, 0));
    return 0;
}
