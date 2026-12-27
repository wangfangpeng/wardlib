#include "home_gate.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* All fields are process-local. A missing hold cannot be recreated by
 * opening a name left in the fixture. No persistent claims are synthesized. */
struct ac_home_hold {
    ac_tx_request owner;
    ac_home_stage_plan stage;
    uint64_t ticket;
    ac_home_stage_result tree;
    ac_home_plan plan;
};

static int same_domain(ac_domain a, ac_domain b)
{
    return a.id == b.id && a.root == b.root && a.ns == b.ns;
}

static int same_request(ac_tx_request a, ac_tx_request b)
{
    return a.actor == b.actor && a.scope == b.scope && a.request == b.request &&
           same_domain(a.domain, b.domain);
}

static int same_projection(const ac_home_plan *a, const ac_home_plan *b)
{
    return a->source == b->source && a->login_source == b->login_source && a->create == b->create &&
           a->system == b->system && a->mode == b->mode && a->name_size == b->name_size &&
           a->home_size == b->home_size && a->skel_size == b->skel_size &&
           !memcmp(a->name, b->name, a->name_size) && !memcmp(a->home, b->home, a->home_size) &&
           !memcmp(a->skel, b->skel, a->skel_size);
}

/* Bound every slice before a comparison. The projection is a selector for
 * an already assigned fixture, not a directory lookup or proof of identity. */
static int valid_route(const ac_home_route *r)
{
    if (!r || !r->ticket || !r->plan)
        return 0;
    const ac_home_plan *p = r->plan;
    if (p->create != 1 || (unsigned)p->system > 1 || !p->source || !p->login_source ||
        !p->name_size || p->name_size > sizeof(p->name) ||
        !ac_account_path((ac_span){p->home, p->home_size}) ||
        !ac_account_path((ac_span){p->skel, p->skel_size}))
        return 0;
    /* Bind the authorized parent to an exact fixture selector. The leaf
     * remains logical and is covered by the projection and ticket. */
    static const char *const prefix[] = {"/home/", "/home/projects/", "/home/projects/group/"};
    _Static_assert(sizeof(prefix) / sizeof(*prefix) == AC_PARENT_COUNT, "complete parent map");
    unsigned location = (unsigned)r->stage.location;
    if (location >= sizeof(prefix) / sizeof(*prefix))
        return 0;
    size_t n = strlen(prefix[location]);
    return p->home_size > n && !memcmp(p->home, prefix[location], n) &&
           !memchr(p->home + n, '/', p->home_size - n) && p->mode == r->stage.home_mode &&
           same_domain(r->owner.domain, r->stage.subject.domain);
}

static int reserved(ac_journal *j, const ac_home_route *r)
{
    uint64_t epoch;
    ac_tx_result receipt;
    return ac_storage_owned(&j->guard) &&
           !ac_tx_lookup(&j->store, r->owner, r->stage.operation, &receipt) &&
           receipt.outcome == AC_TX_RESERVED && !ac_tx_visible(&j->store, &epoch) &&
           epoch == r->stage.epoch;
}

void ac_home_gate_drop(ac_home_gate *gate)
{
    if (!gate)
        return;
    if (gate->hold) {
        ac_home_stage_drop(&gate->hold->tree);
        (void)ward_memzero(gate->hold, sizeof(*gate->hold));
        free(gate->hold);
    }
    *gate = (ac_home_gate){0};
}

ward_err_t ac_home_gate_prepare(ac_journal *j, const ac_home_route *route, const ac_home_plan *live,
                                ac_home_gate *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ac_home_gate){0};
    if (!j || !live || !valid_route(route))
        return WARD_INVALID;
    if (!same_projection(route->plan, live) || !reserved(j, route))
        return WARD_TRUST;
    ac_home_hold *h = calloc(1, sizeof(*h));
    if (!h)
        return WARD_NOMEM;
    h->owner = route->owner;
    h->ticket = route->ticket;
    h->stage = route->stage;
    h->plan = *live;
    ward_err_t rc = ac_home_stage_prepare(&j->guard, &h->stage, &h->tree);
    out->state = h->tree.state;
    out->cause = h->tree.cause;
    out->parent_level = h->tree.parent_level;
    if (rc) {
        ac_home_gate discarded = {.hold = h};
        ac_home_gate_drop(&discarded);
        return rc;
    }
    out->hold = h;
    return WARD_OK;
}

static int ready(const ac_home_gate *gate)
{
    return gate && gate->state == AC_STAGE_READY && gate->hold;
}

ward_err_t ac_home_gate_check(ac_journal *j, const ac_home_route *route, const ac_home_plan *live,
                              const ac_home_gate *gate)
{
    if (!j || !ready(gate) || !live || !valid_route(route))
        return WARD_INVALID;
    const ac_home_hold *h = gate->hold;
    if (h->ticket != route->ticket || !same_request(h->owner, route->owner) ||
        !same_projection(route->plan, live) || !same_projection(&h->plan, live) ||
        !reserved(j, route))
        return WARD_CONCURRENT_MOD;
    return ac_home_stage_verify(&j->guard, &route->stage, &h->tree);
}

typedef struct {
    ac_journal *journal;
    const ac_home_hold *hold;
    const ac_home_store *provider;
    ac_home_grant grant;
} delivery;

static ac_home_io grant(void *ctx, ac_tx_id id, ac_home_grant *out)
{
    delivery *d = ctx;
    const ac_home_store *p = d->provider;
    ac_home_io status = p->lookup(p->ctx, id, out);
    if (status == AC_HOME_IO_OK)
        d->grant = *out;
    return status;
}

/* Use the independent journal and local hold for the account result.
 * Unverified directory observations cannot override a settled decision. */
static ac_home_io decision(ac_journal *j, const ac_home_hold *h, const ac_home_job *job,
                           ac_tx_result *out)
{
    const ac_home_stage_plan *p = &h->stage;
    if (job->operation.domain != p->operation.domain ||
        job->operation.number != p->operation.number || job->ticket != h->ticket ||
        !same_request(job->request, h->owner) ||
        !same_domain(job->subject.domain, p->subject.domain) ||
        job->subject.account != p->subject.account || job->subject.serial != p->subject.serial ||
        job->epoch != p->epoch || job->config != p->config || job->entries != h->tree.entries ||
        !ac_home_stage_bound(&h->tree, job->parent, job->inode))
        return AC_HOME_REPLACED;
    ac_tx_result r;
    uint64_t epoch;
    if (!ac_storage_owned(&j->guard) || ac_tx_lookup(&j->store, h->owner, p->operation, &r) ||
        ac_tx_visible(&j->store, &epoch) || (r.outcome != AC_TX_NEW && r.outcome != AC_TX_OLD))
        return AC_HOME_UNAVAILABLE;
    if (r.id.domain != p->operation.domain || r.id.number != p->operation.number ||
        r.epoch != epoch || epoch != p->epoch + (uint64_t)(r.outcome == AC_TX_NEW))
        return AC_HOME_REPLACED;
    /* A matching operation number alone is insufficient. The synthetic
     * journal writes the reserved ticket as the NEW manifest token. */
    if (r.outcome == AC_TX_NEW) {
        ac_storage_value current;
        if (ac_journal_read(j, &current) != AC_TX_OK)
            return AC_HOME_UNAVAILABLE;
        if (current.operation != p->operation.number || current.token != h->ticket)
            return AC_HOME_REPLACED;
    }
    *out = r;
    return AC_HOME_IO_OK;
}

static int same_receipt(ac_tx_result a, ac_tx_result b)
{
    return a.id.domain == b.id.domain && a.id.number == b.id.number && a.outcome == b.outcome &&
           a.epoch == b.epoch && a.pending == b.pending;
}

static int matches_tree(ac_journal *j, const ac_home_hold *h, const ac_home_sample *s)
{
    const ac_home_job *job = &s->task.job;
    ac_tree_image image = AC_TREE_STAGED;
    if (s->stage.kind == AC_HOME_ABSENT)
        image = s->receipt.outcome == AC_TX_NEW ? AC_TREE_INSTALLED : AC_TREE_ABSENT;
    return !ac_home_stage_verify_nodes(&j->guard, &h->stage, &h->tree, job->parent, job->inode,
                                       image);
}

static ac_home_io verify_sample(const delivery *d, const ac_home_sample *s)
{
    ac_home_io status = ac_home_check_sample(s, &d->grant);
    if (status != AC_HOME_IO_OK)
        return status;
    ac_tx_result r;
    status = decision(d->journal, d->hold, &s->task.job, &r);
    if (status != AC_HOME_IO_OK)
        return status;
    if (!same_receipt(r, s->receipt) || !matches_tree(d->journal, d->hold, s))
        return AC_HOME_REPLACED;
    return AC_HOME_IO_OK;
}

/* Only the authenticated failure path can set 12. Never echo paths,
 * account names, authorization tokens or diagnostic text from a provider. */
int ac_home_failure_notice(ac_home_notice *out)
{
    int n = snprintf(out->diagnostic, sizeof(out->diagnostic),
                     "useradd: operation %" PRIu64 "/%" PRIu64
                     ": account committed, access restricted, home delivery failed, "
                     "residue isolated, compensation pending. Do not repeat useradd.\n",
                     out->operation.domain, out->operation.number);
    if (n < 0 || (size_t)n >= sizeof(out->diagnostic)) {
        (void)ward_memzero(out->diagnostic, sizeof(out->diagnostic));
        return 0;
    }
    out->size = (size_t)n;
    out->exit_code = AC_HOME_EXIT_DIRECTORY;
    return 1;
}

ac_home_rc ac_home_gate_inspect(ac_journal *j, const ac_home_gate *gate, const ac_home_store *store,
                                ac_home_notice *out)
{
    if (!out)
        return AC_HOME_INVALID;
    *out = (ac_home_notice){.exit_code = AC_HOME_NO_EXIT};
    if (!j || !ready(gate) || !store || !store->lookup || !store->read)
        return AC_HOME_INVALID;
    if (ac_storage_revalidate(&j->guard, AC_STORAGE_A))
        return AC_HOME_UNKNOWN;
    const ac_home_hold *h = gate->hold;
    ac_home_sample s;
    ac_home_progress progress;
    if (ac_home_inspection_sample(store, h->stage.operation, &s, &progress) != AC_HOME_OK)
        return AC_HOME_UNKNOWN;
    ac_tx_result r;
    if (decision(j, h, &s.task.job, &r) != AC_HOME_IO_OK)
        return AC_HOME_UNKNOWN;
    out->operation = r.id;
    out->account = r.outcome;
    out->restricted = 1;
    /* A stale task sample may still accompany a verified account receipt.
     * Keep the directory unresolved until both observers agree. */
    if (!same_receipt(r, s.receipt) || progress == AC_HOME_UNRESOLVED)
        return AC_HOME_OK;
    if (progress == AC_HOME_COMPENSATE) {
        if (ac_home_stage_quarantined(&j->guard, &h->stage, &h->tree, s.task.job.parent,
                                      s.task.job.inode, s.final.inode) ||
            !ac_home_failure_notice(out))
            return AC_HOME_OK;
    } else if (!matches_tree(j, h, &s))
        return AC_HOME_OK;
    out->progress = progress;
    out->restricted = progress != AC_HOME_COMPLETE || r.outcome == AC_TX_NEW;
    return AC_HOME_OK;
}

static ac_home_io sample(void *ctx, ac_tx_id id, ac_home_sample *out)
{
    delivery *d = ctx;
    ac_home_io status = d->provider->read(d->provider->ctx, id, out);
    return status == AC_HOME_IO_OK ? verify_sample(d, out) : status;
}

static ac_home_io publish(void *ctx, const ac_home_sample *expected, const ac_home_task *next)
{
    delivery *d = ctx;
    if (next->phase == AC_HOME_DONE) {
        if (expected->stage.kind != AC_HOME_ABSENT || expected->proof.outcome != AC_HOME_APPLIED)
            return AC_HOME_REPLACED;
    } else if (next->phase != AC_HOME_IN_FLIGHT || expected->stage.kind != AC_HOME_DIRECTORY)
        return AC_HOME_REPLACED;
    ac_home_io status = verify_sample(d, expected);
    if (status != AC_HOME_IO_OK)
        return status;
    return d->provider->save(d->provider->ctx, expected, next);
}

ac_home_rc ac_home_gate_step(ac_journal *j, const ac_home_gate *gate, const ac_home_store *store,
                             ac_home_report *out)
{
    if (!out)
        return AC_HOME_INVALID;
    *out = (ac_home_report){0};
    if (!j || !ready(gate) || !store || !store->lookup || !store->read || !store->save)
        return AC_HOME_INVALID;
    if (ac_storage_revalidate(&j->guard, AC_STORAGE_A))
        return AC_HOME_UNKNOWN;
    delivery d = {.journal = j, .hold = gate->hold, .provider = store};
    ac_home_store guarded = {&d, grant, sample, publish};
    return ac_home_step(&guarded, d.hold->stage.operation, out);
}
