#include "home.h"

static int same_domain(ac_domain a, ac_domain b)
{
    return a.root == b.root && a.ns == b.ns && a.id == b.id;
}

static int same_id(ac_tx_id a, ac_tx_id b)
{
    return a.domain == b.domain && a.number == b.number;
}

static int same_owner(ac_owner a, ac_owner b)
{
    return same_domain(a.domain, b.domain) && a.serial == b.serial && a.account == b.account;
}

static int same_job(const ac_home_job *a, const ac_home_job *b)
{
    return same_domain(a->request.domain, b->request.domain) &&
           a->request.request == b->request.request && a->request.actor == b->request.actor &&
           a->request.scope == b->request.scope && same_id(a->operation, b->operation) &&
           same_owner(a->subject, b->subject) && a->epoch == b->epoch && a->config == b->config &&
           a->ticket == b->ticket && a->mount == b->mount && a->parent == b->parent &&
           a->parent_birth == b->parent_birth && a->staging == b->staging &&
           a->destination == b->destination && a->inode == b->inode && a->birth == b->birth &&
           a->seal == b->seal && a->entries == b->entries;
}

static int valid_job(const ac_home_job *j, ac_tx_id op)
{
    ac_tx_request r = j->request;
    return r.domain.root && r.domain.ns && r.domain.id == op.domain && same_id(j->operation, op) &&
           r.request && r.actor && r.scope && same_domain(r.domain, j->subject.domain) &&
           j->subject.serial && j->subject.account && j->epoch && j->epoch < UINT64_MAX &&
           j->config && j->ticket && j->mount && j->parent && j->parent_birth && j->staging &&
           j->destination && j->staging != j->destination && j->inode && j->parent != j->inode &&
           j->birth && j->seal;
}

static int authorized(const ac_home_sample *s, const ac_home_grant *g)
{
    const ac_home_access *a = &g->access, *b = &s->current;
    return b->use == a->use && a->grant && a->grant == b->grant && a->service &&
           a->service == b->service && a->session && a->session == b->session && a->boot &&
           a->boot == b->boot && g->issued && g->issued <= s->now && s->now < g->expires &&
           same_job(&a->job, &s->task.job);
}

/* ABSENT is a verified negative lookup in the same pinned parent. */
static int node_matches(const ac_home_node *n, const ac_home_job *job, uint64_t name, int present)
{
    if (n->mount != job->mount || n->parent != job->parent ||
        n->parent_birth != job->parent_birth || n->name != name)
        return 0;
    if (!present)
        return n->kind == AC_HOME_ABSENT && !n->inode && !n->birth && !n->seal && !n->entries &&
               same_id(n->created_by, (ac_tx_id){0}) && same_owner(n->owner, (ac_owner){0});
    return n->kind == AC_HOME_DIRECTORY && n->inode == job->inode && n->birth == job->birth &&
           n->seal == job->seal && n->entries == job->entries &&
           same_id(n->created_by, job->operation) && same_owner(n->owner, job->subject);
}

static ac_home_rc io_status(ac_home_io status)
{
    switch (status) {
    case AC_HOME_IO_OK:
        return AC_HOME_OK;
    case AC_HOME_REVOKED:
        return AC_HOME_DENIED;
    case AC_HOME_REPLACED:
        return AC_HOME_CHANGED;
    default:
        return AC_HOME_UNKNOWN;
    }
}

static int image_matches(const ac_home_sample *s, int install, int applied)
{
    const ac_home_job *j = &s->task.job;
    return node_matches(&s->stage, j, j->staging, !applied) &&
           node_matches(&s->final, j, j->destination, install && applied);
}

ac_home_io ac_home_check_sample(const ac_home_sample *s, const ac_home_grant *g)
{
    if (!s || !g || g->access.use != AC_HOME_FINISH || !authorized(s, g))
        return AC_HOME_REVOKED;
    if (s->hold != s->task.job.ticket || !same_job(&s->task.job, &s->current.job))
        return AC_HOME_REPLACED;
    if (image_matches(s, 0, 0))
        return AC_HOME_IO_OK;
    if (s->task.phase != AC_HOME_IN_FLIGHT && s->task.phase != AC_HOME_DONE)
        return AC_HOME_REPLACED;
    int install = s->receipt.outcome == AC_TX_NEW;
    if (!install && (s->receipt.outcome != AC_TX_OLD || s->task.job.entries))
        return AC_HOME_REPLACED;
    return image_matches(s, install, 1) ? AC_HOME_IO_OK : AC_HOME_REPLACED;
}

static int no_proof(const ac_home_proof *p)
{
    return p->outcome == AC_HOME_UNCERTAIN && !p->attempt && !p->marker && !p->ticket &&
           p->action == AC_HOME_NONE && same_id(p->operation, (ac_tx_id){0});
}

static int same_attempt(const ac_home_proof *p, const ac_home_task *t, ac_home_action action)
{
    return p->action == action && same_id(p->operation, t->job.operation) &&
           p->ticket == t->job.ticket && p->attempt == t->attempt;
}

static ac_home_rc decide(const ac_home_sample *s, ac_home_task *next, ac_home_report *out)
{
    const ac_home_task *t = &s->task;
    const ac_home_job *j = &t->job;
    const ac_home_proof *p = &s->proof;
    if (!same_id(j->operation, s->receipt.id))
        return AC_HOME_CHANGED;
    ac_tx_outcome decision = s->receipt.outcome;
    if (decision != AC_TX_NEW && decision != AC_TX_OLD)
        return AC_HOME_UNKNOWN;
    int install = decision == AC_TX_NEW;
    if (s->receipt.epoch != j->epoch + (uint64_t)install)
        return AC_HOME_CHANGED;
    ac_home_action act = install ? AC_HOME_INSTALL : AC_HOME_DISCARD_EMPTY;
    if (s->hold != j->ticket || !same_job(j, &s->current.job))
        return AC_HOME_CHANGED;
    out->account = decision;
    out->attempt = t->attempt;
    if (!install && j->entries)
        return AC_HOME_REVIEW;
    int applied = 0;
    switch (t->phase) {
    case AC_HOME_QUEUED:
        if (t->account != AC_TX_PENDING || t->attempt || t->completion || !no_proof(p))
            return AC_HOME_REVIEW;
        break;
    case AC_HOME_IN_FLIGHT:
    case AC_HOME_DONE:
        if (t->account != decision || !t->attempt ||
            (t->phase == AC_HOME_DONE) != (t->completion != 0))
            return AC_HOME_REVIEW;
        if (p->outcome == AC_HOME_UNCERTAIN) {
            if (t->phase == AC_HOME_IN_FLIGHT) {
                /* Unknown is either no reply or a bound status without a
                 * decision marker. A stale or partial reply is not missing. */
                if (!no_proof(p) && (p->marker || !same_attempt(p, t, act)))
                    return AC_HOME_REVIEW;
                return image_matches(s, install, 0) || image_matches(s, install, 1)
                           ? AC_HOME_UNKNOWN
                           : AC_HOME_CHANGED;
            }
            if (!no_proof(p))
                return AC_HOME_REVIEW;
            applied = 1;
            break;
        }
        /* Failure evidence is for inspection only. Never start another
         * attempt or save a completion from a reported failure. */
        if (p->outcome == AC_HOME_FAILED)
            return AC_HOME_REVIEW;
        if ((p->outcome != AC_HOME_NO_EFFECT && p->outcome != AC_HOME_APPLIED) ||
            !same_attempt(p, t, act) || !p->marker)
            return AC_HOME_CHANGED;
        applied = p->outcome == AC_HOME_APPLIED;
        if (t->phase == AC_HOME_DONE && (!applied || t->completion != p->marker))
            return AC_HOME_REVIEW;
        break;
    default:
        return AC_HOME_REVIEW;
    }
    if (!image_matches(s, install, applied))
        return AC_HOME_CHANGED;
    if (t->phase == AC_HOME_DONE) {
        out->pending = 0;
        out->restricted = install;
        return AC_HOME_OK;
    }
    *next = *t;
    next->account = decision;
    if (applied) {
        next->phase = AC_HOME_DONE;
        next->completion = p->marker;
    } else {
        if (t->attempt == UINT64_MAX)
            return AC_HOME_LIMIT;
        next->phase = AC_HOME_IN_FLIGHT;
        ++next->attempt;
    }
    return AC_HOME_OK;
}

/* OTHER is a foreign occupant, identified without reading or adopting
 * it. No ownership, creation, seal or content assertion is permitted. */
static int failed_layout(const ac_home_sample *s)
{
    const ac_home_job *j = &s->task.job;
    const ac_home_node *n = &s->final;
    if (!node_matches(&s->stage, j, j->staging, 1))
        return 0;
    if (n->kind != AC_HOME_OTHER)
        return node_matches(n, j, j->destination, 0);
    if (!n->inode || n->inode == j->inode || n->inode == j->parent)
        return 0;
    ac_home_node slot = *n;
    slot.kind = AC_HOME_ABSENT;
    slot.inode = 0;
    return node_matches(&slot, j, j->destination, 0);
}

static ac_home_progress classify(const ac_home_sample *s)
{
    const ac_home_task *t = &s->task;
    if (s->proof.outcome == AC_HOME_FAILED) {
        if (t->phase == AC_HOME_IN_FLIGHT && t->account == AC_TX_NEW && t->attempt &&
            !t->completion && s->receipt.outcome == AC_TX_NEW && s->proof.marker &&
            same_id(s->receipt.id, t->job.operation) && s->receipt.epoch == t->job.epoch + 1 &&
            same_attempt(&s->proof, t, AC_HOME_INSTALL) && failed_layout(s))
            return AC_HOME_COMPENSATE;
        return AC_HOME_UNRESOLVED;
    }
    /* Examine the normal transition without publishing it. A valid APPLIED
     * proof still needs a saved completion before a query may report DONE. */
    ac_home_task next = {0};
    ac_home_report report = {.pending = 1};
    if (decide(s, &next, &report) != AC_HOME_OK)
        return AC_HOME_UNRESOLVED;
    return report.pending ? AC_HOME_WAITING : AC_HOME_COMPLETE;
}

ac_home_rc ac_home_inspection_sample(const ac_home_store *store, ac_tx_id op, ac_home_sample *out,
                                     ac_home_progress *progress)
{
    if (!out || !progress)
        return AC_HOME_INVALID;
    *out = (ac_home_sample){0};
    *progress = AC_HOME_UNRESOLVED;
    if (!store || !store->lookup || !store->read || !op.domain || !op.number)
        return AC_HOME_INVALID;
    ac_home_grant grant = {0};
    ac_home_sample s = {0};
    if (store->lookup(store->ctx, op, &grant) != AC_HOME_IO_OK ||
        grant.access.use != AC_HOME_INSPECT || !valid_job(&grant.access.job, op) ||
        store->read(store->ctx, op, &s) != AC_HOME_IO_OK || !authorized(&s, &grant) ||
        !same_job(&s.task.job, &s.current.job) || s.hold != s.task.job.ticket)
        return AC_HOME_UNKNOWN;
    *out = s;
    *progress = classify(&s);
    return AC_HOME_OK;
}

ac_home_rc ac_home_step(const ac_home_store *store, ac_tx_id op, ac_home_report *out)
{
    if (!out)
        return AC_HOME_INVALID;
    *out = (ac_home_report){0};
    if (!store || !store->lookup || !store->read || !store->save || !op.domain || !op.number)
        return AC_HOME_INVALID;
    ac_home_grant g = {0};
    ac_home_rc rc = io_status(store->lookup(store->ctx, op, &g));
    if (rc)
        return rc;
    if (!valid_job(&g.access.job, op) || g.access.use != AC_HOME_FINISH)
        return AC_HOME_DENIED;
    ac_home_sample s = {0};
    rc = io_status(store->read(store->ctx, op, &s));
    if (rc)
        return rc;
    if (!authorized(&s, &g))
        return AC_HOME_DENIED;
    *out = (ac_home_report){.account = AC_TX_PENDING, .pending = 1, .restricted = 1};
    ac_home_task next = {0};
    rc = decide(&s, &next, out);
    if (rc || !out->pending)
        return rc;
    rc = io_status(store->save(store->ctx, &s, &next));
    if (rc == AC_HOME_DENIED)
        *out = (ac_home_report){0};
    if (rc)
        return rc;
    out->attempt = next.attempt;
    out->pending = next.phase != AC_HOME_DONE;
    out->restricted = out->pending || next.account == AC_TX_NEW;
    if (out->pending)
        out->action = next.account == AC_TX_NEW ? AC_HOME_INSTALL : AC_HOME_DISCARD_EMPTY;
    return AC_HOME_OK;
}
