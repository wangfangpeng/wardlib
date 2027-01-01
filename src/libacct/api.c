#include "api_state.h"
#include "api_failure.h"
#include "api_disk.h"
#include "ward_common.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

_Static_assert(AC_API_ADMIN_END + 8 < 64, "the operation mask must cover every edit");
_Static_assert(sizeof(acct_id) == 16, "IDs are opaque 16-byte values");

static void discard(void *data, size_t size)
{
    if (data) {
        (void)ward_memzero(data, size);
        free(data);
    }
}

static int owned(const acct_domain *d)
{
    return d && d->process == getpid() && pthread_equal(d->thread, pthread_self());
}

static int same(const acct_actor *a, const acct_actor *b)
{
    return a->grant == b->grant && a->session == b->session && a->service == b->service &&
           a->role == b->role && a->recipient == b->recipient && a->allowed == b->allowed;
}

/* No command-line option can supply this authority. During the first
 * sample the directory is not open yet. Recheck its ID before returning. */
static int log_exception(const acct_domain *d, const acct_actor *a)
{
    if (!(a->allowed & AC_API_NO_LOG))
        return 1;
    const ac_no_log_policy *p = &d->cfg.no_log;
    return a->role == ACCT_ADMIN && p->domain && (!d->store || p->domain == d->store->key.id) &&
           p->grant == a->grant && p->service == a->service && p->session == a->session;
}

/* The monitor runs outside store operations. Its lifetime belongs to the executor. */
static acct_rc sample(acct_domain *d, const acct_actor *claimed, acct_actor *who)
{
    if (!d)
        return ACCT_INVALID;
    if (!owned(d))
        return ACCT_DENIED;
    if (d->sampling)
        return ACCT_BUSY;
    /* Even a monitor sharing storage with a caller cannot rewrite the
     * supplied identity or extend its deadline while being sampled. */
    acct_actor pinned;
    if (claimed) {
        pinned = *claimed;
        claimed = &pinned;
    }
    d->sampling = 1;
    *who = (acct_actor){0};
    acct_rc rc = d->cfg.current(d->cfg.context, who);
    d->sampling = 0;
    if (rc != ACCT_OK)
        return rc;
    if (who->now < d->clock)
        return ACCT_DENIED;
    d->clock = who->now;
    if (!who->grant || !who->session || !who->service || who->role < ACCT_INSPECT ||
        who->role > ACCT_GROUP_ADMIN || !ac_api_allowed_valid(who->allowed) ||
        ((who->role == ACCT_GROUP_ADMIN) != ac_member_mask(who->allowed)) ||
        (who->role == ACCT_GROUP_ADMIN && !ac_api_member_allowed(d, who)) ||
        (who->role == ACCT_SELF_AGE && (who->allowed || !d->cfg.self_identity)) ||
        !log_exception(d, who) ||
        (who->allowed == AC_API_SYSTEM_FORCE && !ac_api_force_allowed(d, who)) ||
        ((who->role == ACCT_FAIL_RESET) != (who->allowed == AC_API_RESET_ALL)) ||
        (who->role == ACCT_FAIL_LIST && who->allowed) ||
        (who->role == ACCT_DELIVER ? !who->recipient || who->recipient > d->cfg.recipients
                                   : who->recipient != 0))
        return ACCT_DENIED;
    if (claimed) {
        if (!same(claimed, who) || claimed->now > who->now)
            return ACCT_DENIED;
        if (claimed->expires < who->expires)
            who->expires = claimed->expires;
    }
    return who->now < who->expires ? ACCT_OK : ACCT_DENIED;
}

acct_rc ac_api_authorize(acct_domain *d, const acct_actor *a, acct_role role, acct_actor *who)
{
    if (!a)
        return ACCT_INVALID;
    acct_rc rc = sample(d, a, who);
    if (rc != ACCT_OK)
        return rc;
    return who->role == role ? ACCT_OK : ACCT_DENIED;
}

static int empty(const acct_id *id)
{
    return !memcmp(id->bytes, (unsigned char[16]){0}, sizeof id->bytes);
}

static acct_rc convert(ac_id_result code)
{
    switch (code) {
    case AC_ID_OK:
        return ACCT_OK;
    case AC_ID_ARGUMENT:
        return ACCT_INVALID;
    case AC_ID_INVALID:
        return ACCT_FORMAT;
    case AC_ID_LIMIT:
        return ACCT_LIMIT;
    case AC_ID_MISSING:
        return ACCT_NOT_FOUND;
    case AC_ID_DUPLICATE:
    case AC_ID_CONFLICT:
        return ACCT_CONFLICT;
    case AC_ID_PROTECTED:
        return ACCT_DENIED;
    }
    return ACCT_UNKNOWN;
}

acct_rc acct_open(const acct_config *cfg, acct_domain **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!cfg || cfg->fd < 0 || !cfg->current || !cfg->retention || !cfg->recipients ||
        cfg->recipients > 64 || (cfg->gshadow != 0 && cfg->gshadow != 1) ||
        (cfg->supported_schemes & 1u) || cfg->supported_schemes >= (1u << AC_SCHEME_END))
        return ACCT_INVALID;
    acct_domain *d = calloc(1, sizeof(*d));
    if (!d)
        return ACCT_LIMIT;
    d->process = getpid();
    d->thread = pthread_self();
    d->cfg = *cfg;
    acct_actor who;
    acct_rc rc = sample(d, NULL, &who);
    if (rc == ACCT_OK)
        rc = ac_api_store_open(&d->cfg, &d->store);
    if (!rc && !log_exception(d, &who))
        rc = ACCT_DENIED;
    if (!rc && who.allowed == AC_API_SYSTEM_FORCE && !ac_api_force_allowed(d, &who))
        rc = ACCT_DENIED;
    if (!rc && who.role == ACCT_GROUP_ADMIN && !ac_api_member_allowed(d, &who))
        rc = ACCT_DENIED;
    if (rc != ACCT_OK) {
        ac_api_store_close(&d->store);
        discard(d, sizeof(*d));
        return rc;
    }
    d->cfg.fd = -1;
    *out = d;
    return ACCT_OK;
}

void acct_close(acct_domain **domain)
{
    if (!domain || !*domain)
        return;
    acct_domain *d = *domain;
    if (!owned(d) || d->sampling || d->children)
        return;
    ac_api_store_close(&d->store);
    *domain = NULL;
    discard(d, sizeof(*d));
}

static acct_rc index_image(const ac_image *image, ac_scratch *out, acct_issues *issues)
{
    ac_span tables[AC_TABLES];
    for (int i = 0; i < AC_TABLES; ++i)
        tables[i] = ac_image_table(image, (ac_kind)i);
    ac_issue issue = ac_index_files(tables, image->gshadow, image->split, out);
    if (issue.error) {
        if (issues)
            *issues = (acct_issues){.count = 1,
                                    .line = issue.line,
                                    .field = issue.field,
                                    .table = (unsigned)issue.table,
                                    .code = (unsigned)issue.error,
                                    .truncated = 1};
        return issue.error == AC_LIMIT ? ACCT_LIMIT : ACCT_FORMAT;
    }
    return ACCT_OK;
}

/* The store checks the independent generation proof. Recheck the selected
 * tables, stable bindings, references, and histories before projection. */
acct_rc ac_api_validate(const ac_image *image, uint64_t epoch, acct_summary *summary,
                        acct_issues *issues)
{
    if (issues)
        *issues = (acct_issues){0};
    if (summary)
        *summary = (acct_summary){0};
    if (!image)
        return ACCT_INVALID;
    ac_scratch *scratch = calloc(1, sizeof(*scratch));
    if (!scratch)
        return ACCT_LIMIT;
    acct_rc rc = index_image(image, scratch, issues);
    if (rc == ACCT_OK) {
        size_t groups = scratch->used[AC_GROUP];
        rc = convert(ac_id_projection(&image->ids, scratch));
        for (size_t i = 0; rc == ACCT_OK && i < AC_ROWS; ++i) {
            const ac_history_row *row = &image->history[i];
            if (i >= image->ids.count) {
                if (row->length)
                    rc = ACCT_FORMAT;
                continue;
            }
            if (!row->length || row->length > sizeof(row->data) ||
                row->data[row->length - 1] != '\n') {
                rc = ACCT_FORMAT;
                break;
            }
            ac_history h;
            rc = convert(ac_history_read((ac_span){row->data, row->length - 1}, &image->ids.rows[i],
                                         row->owner, &h));
        }
        if (rc == ACCT_OK && (!epoch || image->ids.version.epoch != epoch))
            rc = ACCT_RECOVERY;
        if (rc == ACCT_OK && summary)
            *summary = (acct_summary){epoch, image->ids.count, groups};
    }
    discard(scratch, sizeof(*scratch));
    return rc;
}

acct_rc acct_workspace_status(int fd, acct_summary *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_summary){0};
    if (fd < 0)
        return ACCT_INVALID;
    ac_image *image = calloc(1, sizeof(*image));
    if (!image)
        return ACCT_LIMIT;
    uint64_t epoch = 0;
    size_t rows = 0;
    acct_rc rc = ac_api_store_readonly(fd, image, &epoch, &rows);
    if (rc == ACCT_OK)
        rc = ac_api_validate(image, epoch, out, NULL);
    if (!rc && rows)
        out->group_rows = rows;
    discard(image, sizeof(*image));
    return rc;
}

static acct_rc reservation(acct_domain *d, const acct_actor *who, const acct_id *id,
                           const acct_scope *expected, acct_scope *bound)
{
    acct_result result = {0};
    acct_scope scope = {0};
    acct_rc rc = ac_api_store_lookup(d->store, who, id, &result, &scope);
    if (rc != ACCT_OK)
        return rc;
    if (result.phase != ACCT_RESERVED || memcmp(&result.id, id, sizeof(*id)))
        return ACCT_CONFLICT;
    if (!scope.request || !scope.mask || (scope.mask & ~who->allowed) || who->now >= scope.until ||
        scope.until > who->expires)
        return ACCT_DENIED;
    if (expected && (expected->request != scope.request || expected->mask != scope.mask ||
                     expected->until != scope.until))
        return ACCT_CONFLICT;
    if (bound)
        *bound = scope;
    return ACCT_OK;
}

/* Only a single selected field survives in this short-lived view. No
 * table, history or names are retained by the comparison capability. */
static acct_rc pin_comparison(acct_view *v, const ac_image *image, ac_span name)
{
    for (size_t i = 0; i < image->ids.count; ++i) {
        const ac_subject *s = &image->ids.rows[i];
        if (s->size != name.size || memcmp(s->name, name.data, s->size))
            continue;
        v->subject = i;
        if (s->disabled || s->marked) {
            v->format.category = AC_MARKED;
            return ACCT_OK;
        }
        ac_record record;
        if (ac_image_find(image, AC_SHADOW, name, &record, NULL) != AC_ID_OK)
            return ACCT_FORMAT;
        ac_span field = record.fields[1];
        v->format = ac_classify(field);
        if (v->format.category == AC_RECOGNIZED) {
            if (field.size > sizeof(v->encoded))
                v->format.category = AC_DAMAGED;
            else {
                memcpy(v->encoded, field.data, field.size);
                v->encoded_size = field.size;
            }
        }
        return ACCT_OK;
    }
    return ACCT_NOT_FOUND;
}

acct_rc acct_snapshot(acct_domain *d, const acct_actor *a, const acct_query *q, acct_view **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!d || !a || !q)
        return ACCT_INVALID;
    acct_query fixed = *q;
    char name[AC_ID_NAME_MAX];
    if (fixed.subject.size) {
        if (!fixed.subject.data || fixed.subject.size > sizeof(name))
            return ACCT_INVALID;
        memcpy(name, fixed.subject.data, fixed.subject.size);
        fixed.subject.data = name;
    }
    q = &fixed;
    acct_actor who;
    acct_rc rc = sample(d, a, &who);
    if (rc != ACCT_OK)
        return rc;
    acct_scope scope = {0};
    if (who.role == ACCT_VERIFY_ONLY) {
        if (!empty(&q->id) || q->subject.size > AC_ID_NAME_MAX || !ac_name_valid(q->subject))
            return ACCT_INVALID;
    } else if (q->subject.size || q->subject.data) {
        return ACCT_INVALID;
    } else if (!empty(&q->id)) {
        if (who.role != ACCT_ADMIN)
            return ACCT_DENIED;
        rc = reservation(d, &who, &q->id, NULL, &scope);
        if (rc != ACCT_OK)
            return rc;
    } else if (who.role != ACCT_INSPECT && who.role != ACCT_ADMIN && who.role != ACCT_MIGRATE)
        return ACCT_DENIED;
    acct_view *v = calloc(1, sizeof(*v));
    if (!v)
        return ACCT_LIMIT;
    ac_image *image = calloc(1, sizeof(*image));
    uint64_t epoch = 0;
    int config = who.role == ACCT_ADMIN && who.allowed;
    if (config)
        v->sources = malloc(sizeof(*v->sources));
    size_t rows = 0;
    rc = image && (!config || v->sources)
             ? ac_api_store_load(d->store, image, &epoch, v->sources, &rows)
             : ACCT_LIMIT;
    if (rc == ACCT_OK)
        rc = ac_api_validate(image, epoch, &v->summary, NULL);
    if (!rc && rows)
        v->summary.group_rows = rows;
    v->subject = AC_ROWS;
    if (rc == ACCT_OK && who.role == ACCT_VERIFY_ONLY)
        rc = pin_comparison(v, image, q->subject);
    if (rc == ACCT_OK) {
        acct_actor final;
        rc = sample(d, &who, &final);
        if (rc == ACCT_OK && scope.until && final.now >= scope.until)
            rc = ACCT_DENIED;
    }
    if (rc != ACCT_OK || who.role == ACCT_INSPECT || who.role == ACCT_VERIFY_ONLY) {
        discard(image, sizeof(*image));
        image = NULL;
    }
    if (rc != ACCT_OK) {
        discard(v->sources, sizeof(*v->sources));
        discard(v, sizeof(*v));
        return rc;
    }
    v->domain = d;
    v->who = who;
    v->id = q->id;
    v->scope = scope;
    v->image = image;
    ++d->children;
    *out = v;
    return ACCT_OK;
}

acct_rc ac_api_view_current(const acct_view *v)
{
    if (!v)
        return ACCT_INVALID;
    acct_actor now;
    acct_rc rc = sample(v->domain, &v->who, &now);
    if (rc == ACCT_OK && v->scope.until && now.now >= v->scope.until)
        return ACCT_DENIED;
    return rc;
}

/* The monitor is external. Sample first, then verify the still-active
 * generation under the reader lock without calling any provider. */
acct_rc ac_api_view_epoch(const acct_view *v)
{
    acct_rc rc = ac_api_view_current(v);
    if (rc != ACCT_OK)
        return rc;
    ac_api_store *s = v->domain->store;
    rc = ad_enter(s, 0);
    if (rc != ACCT_OK)
        return rc;
    rc = ad_load(s, 0);
    if (rc == ACCT_OK && s->active.ids.version.epoch != v->summary.epoch)
        rc = ACCT_CONFLICT;
    return ad_leave(s, rc);
}

acct_rc acct_status(const acct_view *v, acct_summary *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_summary){0};
    acct_rc rc = ac_api_view_current(v);
    if (rc == ACCT_OK && v->who.role == ACCT_VERIFY_ONLY)
        return ACCT_DENIED;
    if (rc == ACCT_OK)
        *out = v->summary;
    return rc;
}

acct_rc ac_api_read_index(const acct_view *v, ac_scratch *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_scratch){0};
    acct_rc rc = ac_api_view_current(v);
    if (rc != ACCT_OK)
        return rc;
    return v->who.role == ACCT_ADMIN ? index_image(v->image, out, NULL) : ACCT_DENIED;
}

acct_rc ac_api_age(const acct_view *v, ac_span name, ac_span fields[6])
{
    if (!fields)
        return ACCT_INVALID;
    memset(fields, 0, 6 * sizeof(*fields));
    acct_rc rc = ac_api_view_current(v);
    if (rc != ACCT_OK)
        return rc;
    if (v->who.role != ACCT_ADMIN)
        return ACCT_DENIED;
    ac_record record;
    rc = convert(ac_image_find(v->image, AC_SHADOW, name, &record, NULL));
    if (rc == ACCT_OK)
        memcpy(fields, &record.fields[2], 6 * sizeof(*fields));
    return rc;
}

acct_rc acct_verify(const acct_view *v, acct_issues *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_issues){0};
    acct_rc rc = ac_api_view_current(v);
    if (rc != ACCT_OK)
        return rc;
    if (v->who.role == ACCT_VERIFY_ONLY)
        return ACCT_DENIED;
    if (v->image)
        return ac_api_validate(v->image, v->summary.epoch, NULL, out);
    /* A public view owns only the aggregate. No hidden protected image. */
    return v->summary.epoch && v->summary.accounts && v->summary.accounts <= AC_ROWS &&
                   v->summary.group_rows && v->summary.group_rows <= AC_ROWS
               ? ACCT_OK
               : ACCT_FORMAT;
}

void acct_view_drop(acct_view **view)
{
    if (!view || !*view)
        return;
    acct_view *v = *view;
    if (!owned(v->domain) || v->domain->sampling)
        return;
    --v->domain->children;
    discard(v->sources, sizeof(*v->sources));
    discard(v->image, sizeof(*v->image));
    discard(v, sizeof(*v));
    *view = NULL;
}

acct_rc acct_issue_op(acct_domain *d, const acct_actor *a, const acct_scope *scope, acct_id *op)
{
    if (!op)
        return ACCT_INVALID;
    *op = (acct_id){0};
    if (!scope || !scope->request || !scope->until || !ac_api_scope_valid(scope->mask))
        return ACCT_INVALID;
    acct_scope fixed = *scope;
    scope = &fixed;
    acct_actor who;
    acct_rc rc = ac_api_authorize(
        d, a, scope->mask == AC_API_RESET_ALL ? ACCT_FAIL_RESET : ACCT_ADMIN, &who);
    if (rc != ACCT_OK)
        return rc;
    if ((scope->mask & ~who.allowed) || who.now >= scope->until || scope->until > who.expires)
        return ACCT_DENIED;
    acct_id id = {0};
    rc = ac_api_store_reserve(d->store, &who, scope, &id);
    if (rc == ACCT_OK) {
        if (empty(&id))
            return ACCT_UNKNOWN;
        *op = id;
    }
    return rc;
}

static acct_rc fail_call(acct_domain *d, const acct_actor *a, ac_api_fail_call *call)
{
    if (!d || !a)
        return ACCT_INVALID;
    if (call->action == AFAIL_LIST) {
        if (a->role != ACCT_FAIL_LIST)
            return ACCT_DENIED;
    } else if (call->action == AFAIL_RESET_ALL) {
        if (a->role != ACCT_FAIL_RESET)
            return ACCT_DENIED;
    } else if (a->role != ACCT_FAIL_ADMIN && a->role != ACCT_FINALIZE)
        return ACCT_DENIED;
    char pinned[AC_ID_NAME_MAX];
    int named = call->action == AFAIL_QUERY || call->action == AFAIL_RESERVE ||
                call->action == AFAIL_CHECKPOINT;
    if (named) {
        if (!call->name.data || call->name.size > sizeof(pinned) || !ac_name_valid(call->name))
            return ACCT_INVALID;
        memcpy(pinned, call->name.data, call->name.size);
    }
    acct_actor first;
    acct_rc rc = ac_api_authorize(d, a, a->role, &first);
    if (rc != ACCT_OK)
        return rc;
    if (first.allowed != (call->action == AFAIL_RESET_ALL ? AC_API_RESET_ALL : 0) ||
        (call->action == AFAIL_CHECKPOINT && first.role != ACCT_FAIL_ADMIN))
        return ACCT_DENIED;
    ac_fail_time now = {0};
    if (!d->cfg.clock)
        return ACCT_UNSUPPORTED;
    d->sampling = 1;
    rc = d->cfg.clock(d->cfg.context, &now);
    d->sampling = 0;
    if (rc != ACCT_OK)
        return rc;
    if (!now.boot)
        return ACCT_INVALID;
    acct_actor who;
    rc = ac_api_authorize(d, &first, first.role, &who);
    if (rc != ACCT_OK)
        return rc;
    ac_api_fail_call local = *call;
    local.settings = d->cfg.failure_settings;
    if (named)
        local.name.data = pinned;
    rc = ac_api_fail_run(d->store, &who, &d->cfg.failure_policy, now, &local);
    call->event = local.event;
    call->result = local.result;
    call->view = local.view;
    call->settled_empty = local.settled_empty;
    return rc;
}

acct_rc ac_api_fail_list(acct_domain *d, const acct_actor *a, ac_api_fail_report *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_api_fail_report){0};
    ac_api_fail_report local = {0};
    ac_api_fail_call call = {.action = AFAIL_LIST, .report = &local};
    acct_rc rc = fail_call(d, a, &call);
    if (!rc)
        *out = local;
    (void)ward_memzero(&local, sizeof(local));
    return rc;
}

acct_rc ac_api_fail_reset_all(acct_domain *d, const acct_actor *a, const acct_id *id,
                              acct_result *out)
{
    if (!out)
        return ACCT_INVALID;
    acct_id pinned = id ? *id : (acct_id){0};
    *out = (acct_result){0};
    if (empty(&pinned))
        return ACCT_INVALID;
    ac_api_fail_call call = {.action = AFAIL_RESET_ALL, .event.id = pinned};
    acct_rc rc = fail_call(d, a, &call);
    if (!rc)
        *out = call.result;
    return rc;
}

static acct_rc fail_read(acct_domain *d, const acct_actor *a, ac_span name, ac_fail_view *out,
                         int *settled_empty)
{
    if (settled_empty)
        *settled_empty = 0;
    if (!out)
        return ACCT_INVALID;
    *out = (ac_fail_view){0};
    if (settled_empty && (!a || a->role != ACCT_FAIL_ADMIN))
        return ACCT_DENIED;
    ac_api_fail_call call = {.action = AFAIL_QUERY, .name = name};
    acct_rc rc = fail_call(d, a, &call);
    if (rc == ACCT_OK) {
        *out = call.view;
        if (settled_empty)
            *settled_empty = call.settled_empty;
    }
    return rc;
}

acct_rc ac_api_fail_query(acct_domain *d, const acct_actor *a, ac_span name, ac_fail_view *out)
{
    return fail_read(d, a, name, out, NULL);
}

acct_rc ac_api_fail_observe(acct_domain *d, const acct_actor *a, ac_span name, ac_fail_view *out,
                            int *settled_empty)
{
    if (!settled_empty) {
        if (out)
            *out = (ac_fail_view){0};
        return ACCT_INVALID;
    }
    return fail_read(d, a, name, out, settled_empty);
}

acct_rc ac_api_fail_reserve(acct_domain *d, const acct_actor *a, ac_span name, uint64_t request,
                            uint64_t until, acct_failure *event)
{
    if (!event)
        return ACCT_INVALID;
    *event = (acct_failure){0};
    ac_api_fail_call call = {
        .action = AFAIL_RESERVE, .name = name, .request = request, .until = until};
    acct_rc rc = fail_call(d, a, &call);
    if (rc == ACCT_OK)
        *event = call.event;
    return rc;
}

acct_rc ac_api_fail_checkpoint(acct_domain *d, const acct_actor *a, ac_span name)
{
    ac_api_fail_call call = {.action = AFAIL_CHECKPOINT, .name = name};
    return fail_call(d, a, &call);
}

acct_rc acct_merge_failure(acct_domain *d, const acct_actor *a, const acct_failure *event,
                           acct_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_result){0};
    if (!event || empty(&event->id))
        return ACCT_INVALID;
    ac_api_fail_call call = {.action = AFAIL_APPLY, .event = *event};
    acct_rc rc = fail_call(d, a, &call);
    if (rc == ACCT_OK)
        *out = call.result;
    return rc;
}

static acct_rc receipt(acct_domain *d, const acct_actor *a, const acct_id *op, acct_result *out,
                       int cancel)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_result){0};
    if (!op || empty(op))
        return ACCT_INVALID;
    acct_id pinned = *op;
    op = &pinned;
    if (a && (a->role == ACCT_FAIL_ADMIN || a->role == ACCT_FINALIZE)) {
        ac_api_fail_call call = {.action = cancel ? AFAIL_CANCEL : AFAIL_LOOKUP, .event.id = *op};
        acct_rc code = fail_call(d, a, &call);
        if (code == ACCT_OK)
            *out = call.result;
        return code;
    }
    acct_actor who;
    acct_rc rc =
        a && a->role == ACCT_GROUP_ADMIN
            ? ac_api_member_current(d, a, &who)
            : ac_api_authorize(d, a, a && a->role == ACCT_FAIL_RESET ? ACCT_FAIL_RESET : ACCT_ADMIN,
                               &who);
    if (rc != ACCT_OK)
        return rc;
    acct_result result = {0};
    rc = cancel ? ac_api_store_cancel(d->store, &who, op, &result)
                : ac_api_store_lookup(d->store, &who, op, &result, NULL);
    if (rc == ACCT_OK)
        *out = result;
    return rc;
}

acct_rc acct_lookup(acct_domain *d, const acct_actor *a, const acct_id *op, acct_result *out)
{
    return receipt(d, a, op, out, 0);
}

acct_rc acct_cancel_op(acct_domain *d, const acct_actor *a, const acct_id *op, acct_result *out)
{
    return receipt(d, a, op, out, 1);
}

static unsigned differences(const ac_image *a, const ac_image *b)
{
    unsigned mask = 0;
    for (int i = 0; i < AC_TABLES; ++i) {
        const ac_table *before = &a->tables[i], *after = &b->tables[i];
        if (before->length != after->length || memcmp(before->bytes, after->bytes, before->length))
            mask |= 1u << i;
    }
    /* A replacement under the same spelling and uid still gets a new owner. */
    if (a->ids.count != b->ids.count || a->ids.version.issued != b->ids.version.issued)
        return mask | (1u << AC_TABLES);
    for (size_t i = 0; i < a->ids.count; ++i) {
        const ac_history_row *before = &a->history[i], *after = &b->history[i];
        if (before->owner.account != after->owner.account || before->length != after->length ||
            memcmp(before->data, after->data, before->length))
            return mask | (1u << AC_TABLES);
    }
    return mask;
}

static acct_rc rewrite(const acct_view *v, const acct_intent *in, uint64_t edits, acct_plan *plan)
{
    const ac_image *src = v->image;
    ac_scratch *scratch = calloc(1, sizeof(*scratch));
    ac_image *first = calloc(1, sizeof(*first));
    ac_image *second = in->count == 1 ? NULL : calloc(1, sizeof(*second));
    acct_rc rc = scratch && first && (in->count == 1 || second) ? ACCT_OK : ACCT_LIMIT;
    for (size_t i = 0; rc == ACCT_OK && i < in->count; ++i) {
        const ac_change *step = &in->changes[i];
        if (step->kind <= AC_CHANGE_NONE || step->kind >= AC_EDIT_BOUND) {
            rc = ACCT_INVALID;
            break;
        }
        if (!(edits & AC_API_BIT(step->kind))) {
            rc = ACCT_DENIED;
            break;
        }
        ac_image *next = (i & 1u) ? second : first;
        rc = convert(ac_image_rewrite_preview(src, step, next, scratch));
        src = next;
    }
    if (rc == ACCT_OK) {
        plan->image = src == first ? first : second;
        plan->changed = differences(v->image, plan->image);
    }
    if (plan->image != first)
        discard(first, sizeof(*first));
    if (plan->image != second)
        discard(second, sizeof(*second));
    discard(scratch, sizeof(*scratch));
    return rc;
}

acct_rc acct_prepare(acct_domain *d, const acct_actor *a, const acct_view *v, const acct_intent *in,
                     acct_plan **out)
{
    return ac_api_prepare_home(d, a, v, in, (ac_span){0}, out);
}

/* An exception can describe just one new ordinary account. Its optional
 * private group must match that account. No edits to existing peers. */
static int single_creation(const acct_view *v, const acct_intent *in)
{
    uint64_t mask = v->scope.mask;
    size_t n = in->changes[0].kind == AC_GROUP_CREATE;
    if (n >= in->count || in->changes[n].kind != AC_USER_CREATE)
        return 0;
    const ac_change *add = &in->changes[n];
    if (!add->name.data || !add->name.size || add->name.size > AC_ID_NAME_MAX ||
        !ac_api_ordinary_ids(v, add->id, add->primary) || (n && in->changes[0].id != add->primary))
        return 0;
    uint64_t used = mask & (AC_API_NO_LOG | AC_API_HOME);
    for (size_t i = 0; i < in->count; ++i) {
        const ac_change *c = &in->changes[i];
        if ((unsigned)c->kind >= AC_EDIT_BOUND || (i != n && c->kind == AC_USER_CREATE) ||
            (i && c->kind == AC_GROUP_CREATE) || !c->name.data || c->name.size != add->name.size ||
            memcmp(c->name.data, add->name.data, c->name.size))
            return 0;
        used |= AC_API_BIT(c->kind);
    }
    return used == mask;
}

static acct_rc prepare_changes(acct_domain *d, const acct_actor *a, const acct_view *v,
                               const acct_intent *in, ac_span selected, const uint64_t *force,
                               acct_plan **out, ac_api_home_note *note)
{
    if (note)
        *note = AC_API_HOME_GENERIC;
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!d || !a || !v || !in || !in->changes || !in->count)
        return ACCT_INVALID;
    if ((v->scope.mask == AC_API_SYSTEM_FORCE) != (force != NULL))
        return ACCT_DENIED;
    if ((selected.data || selected.size) &&
        (!(v->scope.mask & AC_API_HOME) || !ac_api_home_path(selected, 1)))
        return ACCT_INVALID;
    /* Pin the descriptor and bounds before sampling the monitor. The edit
     * array and spans still follow the caller's immutable borrow contract. */
    acct_intent fixed = *in;
    in = &fixed;
    if (in->count > AC_API_BATCH)
        return ACCT_LIMIT;
    if (v->domain != d || !v->image || empty(&v->id) || memcmp(&v->id, &in->id, sizeof(v->id)))
        return ACCT_DENIED;
    if (v->summary.epoch != in->epoch)
        return ACCT_CONFLICT;
    acct_actor who;
    acct_rc rc = ac_api_authorize(d, a, ACCT_ADMIN, &who);
    if (rc != ACCT_OK)
        return rc;
    if (!same(&v->who, &who) || who.now >= v->who.expires)
        return ACCT_DENIED;
    if ((v->scope.mask & AC_API_NO_LOG) && !single_creation(v, in))
        return ACCT_DENIED;
    rc = reservation(d, &who, &v->id, &v->scope, NULL);
    if (rc != ACCT_OK)
        return rc;
    uint64_t edits = v->scope.mask;
    if (force) {
        rc = ac_api_force_check(v, in, *force);
        if (rc != ACCT_OK)
            return rc;
        edits = AC_API_BIT(AC_GROUP_CREATE) | AC_API_BIT(AC_GROUP_MEMBERS);
    }
    acct_plan *plan = calloc(1, sizeof(*plan));
    if (!plan)
        return ACCT_LIMIT;
    rc = rewrite(v, in, edits, plan);
    if (!rc)
        rc = ac_api_config_pin(v, plan);
    if (rc == ACCT_OK && (v->scope.mask & AC_API_HOME))
        rc = ac_api_home_plan(d->store, v, plan->image, in, selected, &plan->home,
                              who.allowed == AC_API_COMMANDS ? note : NULL);
    if (rc == ACCT_OK && !(v->scope.mask & AC_API_HOME))
        rc = ac_api_managed_plan(d->store, v, plan->image, in, &plan->home);
    if (rc != ACCT_OK) {
        ac_api_config_clear(&plan->config);
        discard(plan->image, sizeof(*plan->image));
        discard(plan, sizeof(*plan));
        return rc;
    }
    plan->domain = d;
    plan->who = who;
    plan->id = v->id;
    plan->scope = v->scope;
    plan->epoch = v->summary.epoch;
    plan->count = in->count;
    ++d->children;
    *out = plan;
    return ACCT_OK;
}

acct_rc ac_api_prepare_home(acct_domain *d, const acct_actor *a, const acct_view *v,
                            const acct_intent *in, ac_span selected, acct_plan **out)
{
    return prepare_changes(d, a, v, in, selected, NULL, out, NULL);
}

acct_rc ac_api_prepare_home_note(acct_domain *d, const acct_actor *a, const acct_view *v,
                                 const acct_intent *in, ac_span selected, acct_plan **out,
                                 ac_api_home_note *note)
{
    return prepare_changes(d, a, v, in, selected, NULL, out, note);
}

acct_rc ac_api_force_prepare(acct_domain *d, const acct_actor *a, const acct_view *v,
                             const acct_intent *in, uint64_t requested, acct_plan **out)
{
    return prepare_changes(d, a, v, in, (ac_span){0}, &requested, out, NULL);
}

int ac_api_plan_unchanged(const acct_plan *p)
{
    return p && owned(p->domain) && !p->changed;
}

void acct_plan_drop(acct_plan **p)
{
    if (!p || !*p)
        return;
    acct_plan *plan = *p;
    if (!owned(plan->domain) || plan->domain->sampling)
        return;
    *p = NULL;
    --plan->domain->children;
    ac_api_config_clear(&plan->config);
    discard(plan->image, sizeof(*plan->image));
    discard(plan, sizeof(*plan));
}

static acct_rc commit(acct_domain *d, const acct_actor *a, const acct_plan *p, acct_result *result)
{
    if (!d || !a || !p)
        return ACCT_INVALID;
    if (d != p->domain)
        return ACCT_DENIED;
    int delegated = ac_member_mask(p->scope.mask);
    acct_actor who;
    acct_rc rc =
        delegated ? ac_api_member_current(d, a, &who) : ac_api_authorize(d, a, ACCT_ADMIN, &who);
    if (rc != ACCT_OK)
        return rc;
    if (!same(&p->who, &who) || who.now >= p->who.expires)
        return ACCT_DENIED;
    rc = reservation(d, &who, &p->id, &p->scope, NULL);
    if (rc != ACCT_OK)
        return rc;
    /* The lookup was read-only. Re-sample authority before the store
     * acquires its writer and checks the receipt and epoch atomically. */
    acct_actor final;
    rc = delegated ? ac_api_member_current(d, &who, &final)
                   : ac_api_authorize(d, &who, ACCT_ADMIN, &final);
    if (rc != ACCT_OK)
        return rc;
    if (final.now >= p->scope.until || final.expires < p->scope.until)
        return ACCT_DENIED;
    return ac_api_store_commit(d->store, &final, &p->id, p->epoch, p->image, p->changed, p->count,
                               result, &p->home, &p->config);
}

acct_rc acct_apply(acct_domain *d, const acct_actor *a, acct_plan **consume, acct_result *out)
{
    if (out)
        *out = (acct_result){0};
    if (!consume || !*consume)
        return ACCT_INVALID;
    acct_plan *p = *consume;
    if (!owned(p->domain))
        return ACCT_DENIED;
    if (p->domain->sampling)
        return ACCT_BUSY;
    *consume = NULL;
    acct_result result = {0};
    acct_rc rc = out ? commit(d, a, p, &result) : ACCT_INVALID;
    acct_plan_drop(&p);
    if (rc == ACCT_OK)
        *out = result;
    return rc;
}

acct_rc acct_recover(acct_domain *d, const acct_actor *a, acct_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_result){0};
    acct_actor who;
    acct_rc rc = ac_api_authorize(d, a, ACCT_MAINTAIN, &who);
    if (rc != ACCT_OK)
        return rc;
    acct_result result = {0};
    rc = ac_api_store_recover(d->store, &who, &result);
    if (rc == ACCT_OK)
        *out = result;
    return rc;
}

acct_rc acct_verify_storage(acct_domain *d, const acct_actor *a, acct_issues *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_issues){0};
    acct_actor who;
    acct_rc rc = ac_api_authorize(d, a, ACCT_MAINTAIN, &who);
    if (rc != ACCT_OK)
        return rc;
    ac_image *image = calloc(1, sizeof(*image));
    if (!image)
        return ACCT_LIMIT;
    uint64_t epoch = 0;
    rc = ac_api_store_load(d->store, image, &epoch, NULL, NULL);
    if (rc == ACCT_OK)
        rc = ac_api_validate(image, epoch, NULL, out);
    discard(image, sizeof(*image));
    return rc;
}

acct_rc acct_notify_next(acct_domain *d, const acct_actor *a, acct_event *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_event){0};
    acct_actor who;
    acct_rc rc = ac_api_authorize(d, a, ACCT_DELIVER, &who);
    if (rc != ACCT_OK)
        return rc;
    acct_event event = {0};
    rc = ac_api_store_notify_next(d->store, &who, &event);
    if (rc == ACCT_OK)
        *out = event;
    return rc;
}

acct_rc acct_notify_ack(acct_domain *d, const acct_actor *a, const acct_event_id *id)
{
    if (!id || empty(&id->id) || !id->epoch || !id->recipient)
        return ACCT_INVALID;
    acct_event_id fixed = *id;
    id = &fixed;
    acct_actor who;
    acct_rc rc = ac_api_authorize(d, a, ACCT_DELIVER, &who);
    if (rc != ACCT_OK)
        return rc;
    if (id->recipient != who.recipient)
        return ACCT_DENIED;
    return ac_api_store_notify_ack(d->store, &who, id);
}

static acct_rc verify_candidate(const ac_image *candidate, const ac_image *trusted)
{
    if (candidate->gshadow != trusted->gshadow || candidate->split != trusted->split)
        return ACCT_CONFLICT;
    ac_span tables[AC_TABLES];
    for (int i = 0; i < AC_TABLES; ++i) {
        tables[i] = ac_image_table(candidate, (ac_kind)i);
        if (!tables[i].data)
            return ACCT_LIMIT;
    }
    for (size_t i = trusted->ids.count; i < AC_ROWS; ++i)
        if (candidate->history[i].length)
            return ACCT_FORMAT;
    ac_scratch *scratch = calloc(1, sizeof(*scratch));
    if (!scratch)
        return ACCT_LIMIT;
    acct_rc rc = convert(ac_id_verify(&candidate->ids, &trusted->ids, tables, trusted->gshadow,
                                      trusted->split, scratch));
    discard(scratch, sizeof(*scratch));
    return rc;
}

acct_rc ac_api_preflight(acct_domain *d, const acct_actor *a, const acct_view *v,
                         const ac_image *candidate, size_t capacity, acct_inventory *out,
                         ac_api_locations *where)
{
    if (where)
        *where = (ac_api_locations){0};
    if (!out)
        return ACCT_INVALID;
    *out = (acct_inventory){0};
    if (!d || !a || !v)
        return ACCT_INVALID;
    if (v->domain != d || !v->image || !empty(&v->id))
        return ACCT_DENIED;
    acct_actor who;
    acct_rc rc = ac_api_authorize(d, a, ACCT_MIGRATE, &who);
    if (rc != ACCT_OK)
        return rc;
    if (!same(&v->who, &who) || who.now >= v->who.expires || who.allowed)
        return ACCT_DENIED;
    if (!d->cfg.supported_schemes)
        return ACCT_UNSUPPORTED;
    if (candidate) {
        rc = verify_candidate(candidate, v->image);
        if (rc != ACCT_OK)
            return rc;
    } else {
        candidate = v->image;
    }
    ac_inventory inventory;
    rc = convert(ac_inventory_read(ac_image_table(candidate, AC_SHADOW), d->cfg.supported_schemes,
                                   &inventory));
    if (rc != ACCT_OK)
        return rc;
    acct_inventory report = {.empty = inventory.counts[AC_EMPTY_VALUE],
                             .prohibited = inventory.counts[AC_PROHIBITED],
                             .marked = inventory.counts[AC_MARKED],
                             .recognized = inventory.counts[AC_RECOGNIZED],
                             .unsupported = inventory.counts[AC_UNSUPPORTED],
                             .damaged = inventory.counts[AC_DAMAGED],
                             .blocked = inventory.blocked_count,
                             .epoch = v->summary.epoch};
    ac_api_locations locations = {.shadow_count = inventory.blocked_count};
    memcpy(locations.shadow, inventory.blocked_lines, sizeof(locations.shadow));
    size_t rows = report.empty + report.prohibited + report.marked + report.recognized +
                  report.unsupported + report.damaged;
    if (rows != v->image->ids.count)
        return ACCT_FORMAT;
    for (size_t i = 0; i < v->image->ids.count; ++i) {
        const ac_history_row *row = &candidate->history[i];
        if (!row->length || row->length > sizeof(row->data) || row->data[row->length - 1] != '\n')
            return ACCT_FORMAT;
        ac_history_stats stats;
        ac_span text = {row->data, row->length - 1};
        rc = convert(ac_history_review(text, &v->image->ids.rows[i], row->owner,
                                       d->cfg.supported_schemes, &stats));
        if (rc != ACCT_OK)
            return rc;
        ++report.history_rows;
        report.history_entries += stats.entries;
        report.history_unsupported += stats.unsupported;
        report.history_unknown += stats.unknown;
        if (stats.unsupported)
            locations.history[locations.history_count++] = i + 1;
    }
    if (locations.shadow_count + locations.history_count > capacity)
        return ACCT_LIMIT;
    rc = ac_api_view_epoch(v);
    if (rc == ACCT_OK && d->clock >= who.expires)
        rc = ACCT_DENIED;
    if (rc == ACCT_OK) {
        *out = report;
        if (where)
            *where = locations;
    }
    return rc;
}

/* Read-only comparison against this domain's pinned identity map. Candidate
 * files can replace the four tables in a disposable copy only. They cannot
 * supply their own history or establish ownership of a migrated account. */
acct_rc ac_api_preflight_candidate(acct_domain *d, const acct_actor *a, const acct_view *v,
                                   acct_inventory *report)
{
    if (!report)
        return ACCT_INVALID;
    *report = (acct_inventory){0};
    if (!d || !a || !v)
        return ACCT_INVALID;
    if (v->domain != d || !v->image || !empty(&v->id) || v->scope.mask)
        return ACCT_DENIED;
    acct_actor who;
    acct_rc rc = ac_api_authorize(d, a, ACCT_MIGRATE, &who);
    if (rc)
        return rc;
    if (!same(&who, &v->who) || who.allowed || who.now >= v->who.expires)
        return ACCT_DENIED;
    if (!d->cfg.supported_schemes)
        return ACCT_UNSUPPORTED;

    ac_image *image = malloc(sizeof(*image));
    if (!image)
        return ACCT_LIMIT;
    /* The file reader checks that no byte of the trusted identity and
     * history objects was replaced, including their unused storage. */
    memcpy(image, v->image, sizeof(*image));
    ad_candidate_files *proof = NULL;
    acct_inventory projected = {0};
    rc = ad_candidate_pin(v, image, &proof);
    if (!rc)
        rc = ac_api_preflight(d, &who, v, image, 2 * AC_ROWS, &projected, NULL);
    /* Re-read the original physical projection after the last external
     * monitor callback. Do not expose a stale result, even an aggregate. */
    if (!rc)
        rc = ad_candidate_current(v, proof);
    if (!rc && d->clock >= who.expires)
        rc = ACCT_DENIED;
    ad_candidate_drop(&proof);
    discard(image, sizeof(*image));
    if (!rc)
        *report = projected;
    return rc;
}

acct_rc acct_preflight(acct_domain *d, const acct_actor *a, const acct_view *v, acct_inventory *out)
{
    return ac_api_preflight(d, a, v, NULL, 2 * AC_ROWS, out, NULL);
}
