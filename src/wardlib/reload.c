#include "internal.h"
#include <stdlib.h>

/* A sole writer owns all currently uncharged bytes. Readers may release
 * retired groups during staging, never consume new resident bytes. */
static ward_err_t stage(ward_snapshot_t *next, int initial, size_t available, ward_loader_t load,
                        void *arg, ward_report_t *report)
{
    ward_ctx_t *ctx = next->owner;
    size_t remaining = WARD_GROUP_BYTES;
    for (size_t i = 0; i < ctx->count; i++) {
        const ward_registration_t *r = &ctx->registered[i];
        ward_resource_t *entry = &next->entries[i];
        size_t space = available - next->bytes;
        ward_leaf_t leaf = {r->name, r->length};
        ward_err_t e = load ? load(arg, leaf, space, remaining, entry) : WARD_UNAVAILABLE;
        if (e == WARD_OK) {
            if (!entry->object || !entry->release || !entry->payload ||
                entry->bytes < entry->payload)
                e = WARD_INTERNAL;
            else if (entry->payload > remaining)
                e = WARD_RESOURCE_LIMIT;
            else if (entry->bytes > space)
                e = WARD_BUSY;
        } else if (entry->object)
            e = WARD_INTERNAL;
        report->attempted = i + 1;
        report->status[i] = e;
        if (initial && r->optional && e == WARD_NOENT)
            continue;
        if (e != WARD_OK)
            return e;
        next->bytes += entry->bytes;
        remaining -= entry->payload;
        report->loaded++;
    }
    if (ctx->policy.dictcheck && !report->loaded)
        return WARD_UNAVAILABLE;
    return WARD_OK;
}

static ward_err_t publish(ward_ctx_t *ctx, int initial, ward_loader_t load, void *arg,
                          ward_report_t *report)
{
    if (!report)
        return WARD_INVALID;
    *report = (ward_report_t){0};
    if (!ctx)
        return WARD_INVALID;
    pthread_mutex_lock(&ctx->mutex);
    ward_snapshot_t *old = ctx->current;
    if (old)
        report->generation = old->generation;
    ward_err_t e = WARD_OK;
    size_t available = ctx->budget - ctx->resident;
    if (ctx->busy)
        e = WARD_BUSY;
    else if (initial && ctx->sealed)
        e = WARD_INVALID;
    else if (!initial && !old)
        e = WARD_UNAVAILABLE;
    else if (report->generation == UINT64_MAX)
        e = WARD_OVERFLOW;
    else if (available < sizeof(ward_snapshot_t) ||
             (ctx->retired >= WARD_RETIRED_MAX && old && old->readers))
        e = WARD_BUSY;
    if (e != WARD_OK) {
        pthread_mutex_unlock(&ctx->mutex);
        return e;
    }
    ctx->sealed = 1;
    ctx->busy = 1;
    pthread_mutex_unlock(&ctx->mutex);

    ward_snapshot_t *next = calloc(1, sizeof(*next));
    if (!next)
        e = WARD_NOMEM;
    else {
        next->owner = ctx;
        next->provider = load;
        next->bytes = sizeof(*next);
        next->generation = report->generation + 1;
        e = stage(next, initial, available, load, arg, report);
    }
    if (e == WARD_OK) {
        pthread_mutex_lock(&ctx->mutex);
        /* A reader may have pinned the current generation while we staged. */
        if (old && old->readers && ctx->retired >= WARD_RETIRED_MAX) {
            pthread_mutex_unlock(&ctx->mutex);
            ward_snapshot_dispose(next);
            e = WARD_BUSY;
        } else {
            ctx->current = next;
            ctx->resident += next->bytes;
            report->generation = next->generation;
            if (old && old->readers) {
                ctx->retired++;
                old = NULL;
            }
            if (old)
                ctx->resident -= old->bytes;
            pthread_mutex_unlock(&ctx->mutex);
            ward_snapshot_dispose(old);
        }
    } else
        ward_snapshot_dispose(next);
    pthread_mutex_lock(&ctx->mutex);
    ctx->busy = 0;
    pthread_mutex_unlock(&ctx->mutex);
    return e;
}
ward_err_t ward_ctx_finalize_load(ward_ctx_t *ctx, ward_loader_t load, void *arg,
                                  ward_report_t *report)
{
    return publish(ctx, 1, load, arg, report);
}
ward_err_t ward_reload(ward_ctx_t *ctx, ward_loader_t load, void *arg, ward_report_t *report)
{
    return publish(ctx, 0, load, arg, report);
}
