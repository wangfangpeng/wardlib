#include "executor.h"

static int valid_owner(ac_owner a)
{
    return a.domain.root && a.domain.ns && a.domain.id && a.account && a.serial;
}

static int same_domain(ac_domain a, ac_domain b)
{
    return a.root == b.root && a.ns == b.ns && a.id == b.id;
}

static int same_owner(ac_owner a, ac_owner b)
{
    return same_domain(a.domain, b.domain) && a.account == b.account && a.serial == b.serial;
}

static int same_intent(const ac_exec_intent *a, const ac_exec_intent *b)
{
    return a->use == b->use && a->request == b->request && a->operation == b->operation &&
           same_owner(a->target, b->target);
}

static int same_actor(const ac_exec_actor *a, const ac_exec_actor *b)
{
    return same_owner(a->actor, b->actor) && a->pid == b->pid && a->birth == b->birth &&
           a->principal == b->principal && a->service == b->service && a->session == b->session &&
           a->ruid == b->ruid && a->euid == b->euid && a->rgid == b->rgid && a->egid == b->egid;
}

static int same_binding(const ac_exec_binding *a, const ac_exec_binding *b)
{
    return same_intent(&a->intent, &b->intent) && same_actor(&a->actor, &b->actor) &&
           a->boot == b->boot && a->epoch == b->epoch && a->config == b->config &&
           a->credential == b->credential && a->runtime == b->runtime &&
           a->target_uid == b->target_uid;
}

static int valid_sample(const ac_exec_sample *s)
{
    const ac_exec_binding *b = &s->current;
    const ac_exec_actor *a = &b->actor;
    return s->actor_matches == 1 && s->target_matches == 1 && valid_owner(a->actor) &&
           same_domain(a->actor.domain, b->intent.target.domain) && a->pid && a->birth &&
           a->principal && a->service && a->session && a->ruid != UINT32_MAX &&
           a->euid != UINT32_MAX && a->rgid != UINT32_MAX && a->egid != UINT32_MAX && b->boot &&
           b->epoch && b->config && b->credential && b->runtime && b->target_uid != UINT32_MAX;
}

static int allowed_use(const ac_exec_sample *s)
{
    const ac_exec_binding *b = &s->current;
    const ac_exec_actor *a = &b->actor;
    int self = same_owner(a->actor, b->intent.target);
    /* UID alone never proves identity. A disagreement on uniqueness or
     * ownership also invalidates an otherwise authorized admin request. */
    if (self != (a->ruid == b->target_uid))
        return 0;
    switch (b->intent.use) {
    case AC_EXEC_SELF_PIPE:
    case AC_EXEC_SELF_CHANGE:
        return self && !a->euid;
    case AC_EXEC_GROUP_VIEW:
        return a->ruid && a->ruid == a->euid && s->shadow_gid && a->egid == s->shadow_gid &&
               s->file_gid == s->shadow_gid && !s->file_uid && s->mode == 0640;
    case AC_EXEC_ADMIN_QUERY:
    case AC_EXEC_ADMIN_CLEAR:
    case AC_EXEC_LOCAL_FINAL:
        return !a->ruid && !a->euid;
    default:
        return 0;
    }
}

static ac_exec_rc capture(const ac_executor *e, const ac_exec_intent *intent, ac_exec_grant *grant,
                          ac_exec_sample *sample)
{
    ac_exec_lookup rc = e->lookup(e->ctx, intent->request, grant);
    if (rc != AC_EX_FOUND)
        return rc == AC_EX_ABSENT ? AC_EXEC_DENIED : AC_EXEC_IO;
    if (!grant->serial || !grant->issued || !same_intent(intent, &grant->scope.intent))
        return AC_EXEC_DENIED;
    rc = e->observe(e->ctx, intent->request, sample);
    if (rc != AC_EX_FOUND)
        return rc == AC_EX_ABSENT ? AC_EXEC_DENIED : AC_EXEC_IO;
    if (!valid_sample(sample) || !same_binding(&grant->scope, &sample->current) ||
        !allowed_use(sample))
        return AC_EXEC_DENIED;
    if (grant->issued > sample->mono || grant->expires <= sample->mono)
        return AC_EXEC_LATE;
    return AC_EXEC_READ_CHECKED;
}

static uint64_t unpack(const unsigned char *p)
{
    uint64_t n = 0;
    for (unsigned i = 0; i < 8; ++i)
        n |= (uint64_t)p[i] << (8 * i);
    return n;
}

static ac_exec_rc check_header(const unsigned char *frame, const ac_exec_binding *binding,
                               size_t *length)
{
    if (frame[0] != 'A' || frame[1] != 'C' || frame[2] != '8' || frame[3] != 1 || frame[6] ||
        frame[7])
        return AC_EXEC_FORMAT;
    if (unpack(frame + 8) != binding->intent.request ||
        unpack(frame + 16) != binding->intent.operation ||
        unpack(frame + 24) != binding->actor.service ||
        unpack(frame + 32) != binding->actor.session)
        return AC_EXEC_DENIED;
    *length = (size_t)frame[4] | ((size_t)frame[5] << 8);
    return *length <= AC_EXEC_LENGTH ? AC_EXEC_READ_CHECKED : AC_EXEC_LIMIT;
}

static ac_exec_rc receive(const ac_executor *e, const ac_exec_grant *grant)
{
    /* Consume only the header and a small chunk at a time. Always require EOF,
     * even at the exact maximum. Bound zero-progress retries independently. */
    unsigned char buf[AC_EXEC_HEADER];
    size_t header = 0, length = 0, got = 0;
    unsigned retries = 0, progress = 0;
    while (progress < AC_EXEC_HEADER + AC_EXEC_LENGTH + 2) {
        size_t pos = header < AC_EXEC_HEADER ? header : 0;
        size_t available = sizeof(buf) - pos, used = 0;
        ac_exec_io rc = e->pull(e->ctx, grant->expires, buf + pos, available, &used);
        if (used > available || (rc == AC_EX_DATA) != (used > 0))
            return AC_EXEC_IO;
        if (rc == AC_EX_AGAIN) {
            if (++retries > AC_EXEC_RETRIES)
                return AC_EXEC_LATE;
            continue;
        }
        ++progress;
        if (rc == AC_EX_TIMEOUT)
            return AC_EXEC_LATE;
        if (rc == AC_EX_EOF)
            return header == AC_EXEC_HEADER && got == length + 1 ? AC_EXEC_READ_CHECKED
                                                                 : AC_EXEC_TRUNCATED;
        if (rc != AC_EX_DATA)
            return AC_EXEC_IO;
        if (header < AC_EXEC_HEADER) {
            header += used;
            if (header == AC_EXEC_HEADER) {
                ac_exec_rc status = check_header(buf, &grant->scope, &length);
                if (status != AC_EXEC_READ_CHECKED)
                    return status;
            }
            continue;
        }
        for (size_t i = 0; i < used; ++i) {
            if (got > length || buf[i] != (got < length ? AC_EXEC_MARK : 0))
                return AC_EXEC_FORMAT;
            ++got;
        }
    }
    return AC_EXEC_LATE;
}

ac_exec_rc ac_exec_run(ac_executor *e, const ac_exec_intent *intent)
{
    if (!e || !intent || !e->lookup || !e->observe || !intent->request || !intent->operation ||
        !valid_owner(intent->target) || intent->use <= AC_EXEC_NONE || intent->use >= AC_EXEC_END ||
        (!!e->last_request != !!e->last_operation))
        return AC_EXEC_INVALID;
    ac_exec_intent bound = *intent;
    if (bound.use == AC_EXEC_DELEGATE || (bound.use == AC_EXEC_SELF_PIPE) != !!e->pull)
        return AC_EXEC_DENIED;
    ac_exec_grant first = {0}, final = {0};
    ac_exec_sample before = {0}, after = {0};
    ac_exec_rc rc = capture(e, &bound, &first, &before);
    if (rc != AC_EXEC_READ_CHECKED)
        return rc;
    if (bound.request <= e->last_request || bound.operation <= e->last_operation)
        return AC_EXEC_REPLAY;
    e->last_request = bound.request;
    e->last_operation = bound.operation;
    if (bound.use == AC_EXEC_SELF_PIPE) {
        rc = receive(e, &first);
        if (rc != AC_EXEC_READ_CHECKED)
            return rc;
    }
    rc = capture(e, &bound, &final, &after);
    if (rc != AC_EXEC_READ_CHECKED)
        return rc;
    if (final.serial != first.serial || final.issued != first.issued ||
        final.expires != first.expires || !same_binding(&first.scope, &final.scope) ||
        after.mono < before.mono ||
        (bound.use == AC_EXEC_GROUP_VIEW && before.shadow_gid != after.shadow_gid))
        return AC_EXEC_CHANGED;
    return bound.use == AC_EXEC_SELF_CHANGE || bound.use == AC_EXEC_ADMIN_CLEAR ||
                   bound.use == AC_EXEC_LOCAL_FINAL
               ? AC_EXEC_WRITE_CHECKED
               : AC_EXEC_READ_CHECKED;
}
