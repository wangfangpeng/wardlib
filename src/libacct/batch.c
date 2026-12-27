#include "batch.h"
#include "batch_failure.h"
#include "domain_internal.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    const acct_view *snapshot;
    ac_batch_clock clock;
    const ac_batch_monitor *monitor;
    const ac_batch_item *items;
    size_t count;
    ac_credential *plans[ACCT_BATCH_MAX];
    ac_batch_result *out;
} work;

static acct_rc source_for(work *w, size_t i, const ac_image *image, const acct_execution *who,
                          const acct_id *id, ac_credential_source *src, size_t *index)
{
    ac_span name = w->items[i].name;
    ac_id_snapshot target;
    if (ac_id_read(&image->ids, name, &target))
        return ACCT_NOT_FOUND;
    size_t k = 0;
    while (k < image->ids.count && image->ids.rows[k].owner.account != target.target.owner.account)
        ++k;
    if (k == image->ids.count)
        return ACCT_FORMAT;
    *index = k;
    *src = (ac_credential_source){0};
    acct_rc rc = w->monitor->resolve(w->monitor->ctx, who, id, &target, src);
    if (rc)
        return rc;
    const ac_history_row *h = &image->history[k];
    ac_record passwd, shadow;
    if (!h->length || h->length > sizeof(h->data) || h->data[h->length - 1] != '\n' ||
        ac_image_find(image, AC_PASSWD, name, &passwd, NULL) ||
        ac_image_find(image, AC_SHADOW, name, &shadow, &src->view.shadow))
        return ACCT_FORMAT;
    src->history = (ac_span){h->data, h->length - 1};
    src->history_owner = h->owner;
    src->gecos = passwd.fields[4];
    src->view.ids = &image->ids;
    src->view.name = name;
    src->view.actor = who->grant;
    src->view.session = who->session;
    src->view.service = who->service;
    src->view.operation = id->number.number;
    src->view.change = AC_BATCH;
    src->view.now = who->now;
    /* A successful replacement must not accidentally write the forced
     * change sentinel to shadow when the clock has not been established. */
    if (src->view.today <= 0)
        return ACCT_RECOVERY;
    return ac_batch_failure(w->snapshot, k, &target, who, src, &w->clock);
}

static acct_rc translate(work *w, ac_cred_rc reason)
{
    w->out->reason = reason;
    switch (reason) {
    case AC_CRED_OK:
        return ACCT_OK;
    case AC_CRED_CONFLICT:
        return ACCT_CONFLICT;
    case AC_CRED_UNSUPPORTED:
        return ACCT_UNSUPPORTED;
    case AC_CRED_INTERNAL:
        return ACCT_IO;
    case AC_CRED_RECORD:
        return ACCT_FORMAT;
    default:
        return ACCT_DENIED;
    }
}

static acct_rc prepare(void *ctx, const ac_image *image, const acct_execution *who,
                       const acct_id *id, ac_image *candidate)
{
    (void)candidate;
    work *w = ctx;
    const ac_batch_item *items = w->items;
    size_t count = w->count;
    ac_batch_result *out = w->out;
    for (size_t i = 0; i < count; ++i) {
        out->failed = i + 1;
        ac_span name = items[i].name;
        if (name.size > AC_ID_NAME_MAX || !ac_name_valid(name))
            return ACCT_INVALID;
        ac_span value = items[i].value;
        if (!value.data || !value.size)
            return ACCT_INVALID;
        if (value.size > WARD_INPUT_MAX)
            return ACCT_LIMIT;
        if (memchr(value.data, 0, value.size))
            return ACCT_FORMAT;
        for (size_t j = 0; j < i; ++j)
            if (items[j].name.size == name.size &&
                !memcmp(items[j].name.data, name.data, name.size))
                return ACCT_CONFLICT;
    }
    out->failed = 0;

    for (size_t i = 0; i < w->count; ++i) {
        w->out->failed = i + 1;
        const ac_batch_item *item = &w->items[i];
        ac_credential_source src;
        size_t k;
        acct_rc rc = source_for(w, i, image, who, id, &src, &k);
        if (rc)
            return rc;
        ac_cred_rc reason = ac_cred_prepare(&src, (ac_span){0}, item->value, &w->plans[i]);
        if (reason)
            return translate(w, reason);
        if (i && !ac_cred_same_policy(w->plans[0], w->plans[i]))
            return translate(w, AC_CRED_CONFLICT);
    }
    w->out->failed = 0;
    return ACCT_OK;
}

/* Edit only a private candidate. The domain rechecks all cross-table and
 * history projections before it is eligible for publication. */
static acct_rc install(ac_image *candidate, ac_span name, size_t k, int64_t today,
                       const ac_replacement *next)
{
    ac_record r;
    ac_id_snapshot target;
    if (ac_id_read(&candidate->ids, name, &target) ||
        ac_image_find(candidate, AC_SHADOW, name, &r, NULL) ||
        candidate->ids.rows[k].owner.account != target.target.owner.account)
        return ACCT_CONFLICT;
    ac_table *table = &candidate->tables[AC_SHADOW];
    char day[24];
    int n = snprintf(day, sizeof(day), "%lld", (long long)today);
    if (n <= 0 || (size_t)n >= sizeof(day))
        return ACCT_LIMIT;
    size_t start = (size_t)(r.fields[1].data - table->bytes);
    size_t end = (size_t)(r.fields[2].data - table->bytes) + r.fields[2].size;
    size_t length = next->next.length + 1 + (size_t)n;
    size_t remaining = table->length - (end - start);
    if (length > sizeof(table->bytes) - remaining)
        return ACCT_LIMIT;
    size_t total = remaining + length;
    int append_lf = table->length && table->bytes[table->length - 1] != '\n';
    if (append_lf && total == sizeof(table->bytes))
        return ACCT_LIMIT;
    memmove(table->bytes + start + length, table->bytes + end, table->length - end);
    memcpy(table->bytes + start, next->next.data, next->next.length);
    table->bytes[start + next->next.length] = ':';
    memcpy(table->bytes + start + next->next.length + 1, day, (size_t)n);
    if (total < table->length)
        (void)ward_memzero(table->bytes + total, table->length - total);
    table->length = total;
    if (append_lf)
        table->bytes[table->length++] = '\n';
    ac_history_row *h = &candidate->history[k];
    (void)ward_memzero(h->data, sizeof(h->data));
    memcpy(h->data, next->row, next->length);
    h->length = next->length;
    ac_id_result rc = ac_id_apply(&candidate->ids, &target, (ac_id_edit){.op = AC_CREDENTIAL});
    return rc == AC_ID_OK ? ACCT_OK : ACCT_CONFLICT;
}

static acct_rc finish(void *ctx, const ac_image *image, const acct_execution *who,
                      const acct_id *id, ac_image *candidate)
{
    work *w = ctx;
    int64_t today = 0;
    for (size_t i = 0; i < w->count; ++i) {
        w->out->failed = i + 1;
        ac_credential_source src;
        size_t k;
        acct_rc rc = source_for(w, i, image, who, id, &src, &k);
        if (rc)
            return rc;
        if (i && today != src.view.today)
            return translate(w, AC_CRED_CONFLICT);
        today = src.view.today;
        ac_replacement next;
        rc = translate(w, ac_cred_take(&w->plans[i], &src, &next));
        if (!rc && !next.old_skipped)
            rc = translate(w, AC_CRED_INTERNAL);
        if (!rc)
            rc = install(candidate, w->items[i].name, k, src.view.today, &next);
        ac_replacement_clear(&next);
        if (rc)
            return rc;
    }
    w->out->failed = 0;
    return ACCT_OK;
}

acct_rc acct_batch_update(acct_domain *domain, const acct_view *snapshot,
                          const ac_batch_monitor *monitor, const ac_batch_item *items, size_t count,
                          ac_batch_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_batch_result){0};
    if (!domain || !snapshot || !monitor || !monitor->resolve || !items || !count)
        return ACCT_INVALID;
    ac_span names[ACCT_BATCH_MAX];
    if (count > ACCT_BATCH_MAX)
        return ACCT_LIMIT;
    for (size_t i = 0; i < count; ++i)
        names[i] = items[i].name;
    work w = {.snapshot = snapshot, .monitor = monitor, .items = items, .count = count, .out = out};
    acct_rc rc = acct_checked_update(domain, snapshot, names, count, &w, prepare, finish,
                                     &w.clock.limits, &out->receipt);
    for (size_t i = 0; i < count; ++i)
        ac_cred_drop(&w.plans[i]);
    return rc;
}
