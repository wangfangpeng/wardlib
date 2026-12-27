#ifndef WARD_ACCT_ARCHIVE_LEDGER_FIXTURE_H
#define WARD_ACCT_ARCHIVE_LEDGER_FIXTURE_H
#include "archive_ledger.h"
#include "domain_state.h"

/* Independent, local HOST monitor with a single synthetic active grant. */
typedef struct {
    ac_exec_grant grant;
    ac_ledger_event event;
    acct_ledger_source source;
    ac_exec_lookup time_status;
    acct_execution *revoke;
    uint64_t *advance, late;
    unsigned reads;
} ledger_monitor;

static ac_exec_lookup ledger_time(void *ctx, ac_fail_time *out)
{
    ledger_monitor *m = ctx;
    *out = m->event.now;
    return m->time_status;
}

static ac_exec_lookup ledger_grant(void *ctx, uint64_t request, ac_exec_grant *out)
{
    ledger_monitor *m = ctx;
    *out = m->grant;
    return request == m->grant.scope.intent.request ? AC_EX_FOUND : AC_EX_ABSENT;
}

static ac_exec_lookup ledger_observe(void *ctx, uint64_t request, ac_exec_sample *out,
                                     ac_ledger_event *event)
{
    ledger_monitor *m = ctx;
    *event = m->event;
    *out = (ac_exec_sample){.current = m->grant.scope,
                            .mono = event->now.mono,
                            .actor_matches = 1,
                            .target_matches = 1};
    if (++m->reads == 2 && m->revoke)
        m->revoke->grant++;
    if (m->reads == 2 && m->advance)
        *m->advance = m->late;
    return request == m->grant.scope.intent.request ? AC_EX_FOUND : AC_EX_ABSENT;
}

static int ledger_prepare(ledger_monitor *m, const acct_domain *d, ac_span name,
                          const acct_execution *who, uint64_t ticket, uint64_t revision,
                          ac_exec_use use, ac_fail_outcome outcome)
{
    ac_id_snapshot snap;
    ac_id_snapshot root_user;
    if (ac_id_read(&d->current->ids, name, &snap) ||
        ac_id_read(&d->current->ids, (ac_span){"root", 4}, &root_user))
        return 0;
    const ac_subject *s = &snap.target;
    ac_fail_target t = {.owner = s->owner,
                        .binding = snap.version.epoch,
                        .credential = s->credential,
                        .config = snap.version.config,
                        .uid = s->uid,
                        .disabled = s->disabled,
                        .marked = s->marked};
    ac_exec_intent intent = {use, s->owner, ticket, ticket + 100};
    ac_exec_actor actor = {root_user.target.owner,
                           11,
                           12,
                           13,
                           who->service,
                           who->session,
                           who->real_uid,
                           who->effective_uid,
                           who->real_gid,
                           who->effective_gid};
    ac_exec_binding binding = {intent,   actor,        1,         d->tx.epoch,
                               t.config, t.credential, t.binding, t.uid};
    *m = (ledger_monitor){
        .grant = {binding, who->grant, 1, who->expires},
        .event = {.now = {1, who->now, 10000 + who->now, AC_TIME_TRUSTED},
                  .target = t,
                  .ticket = {use == AC_EXEC_ADMIN_CLEAR ? AC_RESET_FAILURE : AC_FINAL_RESULT, t, 1,
                             revision, ticket, who->service},
                  .outcome = outcome},
        .time_status = AC_EX_FOUND};
    m->source = (acct_ledger_source){.ctx = m,
                                     .owner = s->owner,
                                     .clock = ledger_time,
                                     .grant = ledger_grant,
                                     .observe = ledger_observe,
                                     .policy = {.persistent = 1,
                                                .interval = 900,
                                                .duration = 300,
                                                .deny = 5,
                                                .max_boots = 3,
                                                .max_wait = 1000,
                                                .tolerance = 1}};
    return 1;
}

static ac_ledger_rc ledger_call(acct_domain *d, ac_span name, ledger_monitor *m, uint64_t request,
                                ac_fail_view *query, acct_id *id)
{
    *id = (acct_id){0};
    if (query)
        *query = (ac_fail_view){0};
    acct_view *view = NULL;
    acct_rc status = acct_snapshot(d, NULL, &view);
    if (status)
        return status == ACCT_RECOVERY ? AC_LEDGER_RECOVERY : AC_LEDGER_DENIED;
    const ac_exec_intent *intent = &m->grant.scope.intent;
    ac_ledger_rc rc;
    if (intent->use == AC_EXEC_NONE && !intent->request)
        rc = acct_archive_ledger_init(d, view, name, &m->source, request, id);
    else
        rc = acct_archive_ledger(d, view, name, &m->source,
                                 intent->use == AC_EXEC_NONE ? NULL : intent, request, query, id);
    acct_view_drop(&view);
    return rc;
}

static ac_ledger_rc fixture_ledger(acct_domain *d, ac_span name, const acct_execution *who,
                                   uint64_t request, uint64_t ticket, uint64_t revision,
                                   ac_exec_use use, ac_fail_outcome outcome, ac_fail_view *query,
                                   acct_id *id)
{
    *id = (acct_id){0};
    if (query)
        *query = (ac_fail_view){0};
    ledger_monitor m;
    if (!ledger_prepare(&m, d, name, who, ticket, revision, use, outcome))
        return AC_LEDGER_DENIED;
    return ledger_call(d, name, &m, request, query, id);
}
#endif
