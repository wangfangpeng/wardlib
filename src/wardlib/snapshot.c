#include "internal.h"
#include <stdlib.h>

void ward_snapshot_dispose(ward_snapshot_t *snapshot)
{
    if (!snapshot)
        return;
    for (size_t i = 0; i < snapshot->owner->count; i++) {
        ward_resource_t *item = &snapshot->entries[i];
        if (item->object && item->release)
            item->release(item->object);
    }
    free(snapshot);
}

ward_err_t ward_snapshot_acquire(ward_ctx_t *ctx, const ward_snapshot_t **out)
{
    if (!out)
        return WARD_INVALID;
    *out = NULL;
    if (!ctx)
        return WARD_INVALID;
    pthread_mutex_lock(&ctx->mutex);
    ward_snapshot_t *s = ctx->current;
    ward_err_t e = WARD_OK;
    if (!s)
        e = WARD_UNAVAILABLE;
    else if (s->readers == SIZE_MAX)
        e = WARD_RESOURCE_LIMIT;
    else {
        s->readers++;
        *out = s;
    }
    pthread_mutex_unlock(&ctx->mutex);
    return e;
}

void ward_snapshot_release(const ward_snapshot_t *view)
{
    if (!view)
        return;
    ward_ctx_t *ctx = view->owner;
    pthread_mutex_lock(&ctx->mutex);
    ward_snapshot_t *s = (ward_snapshot_t *)view;
    int reclaim = --s->readers == 0 && s != ctx->current;
    pthread_mutex_unlock(&ctx->mutex);
    if (reclaim) {
        /* Retain the charge and block destruction through the last destructor. */
        size_t bytes = s->bytes;
        ward_snapshot_dispose(s);
        pthread_mutex_lock(&ctx->mutex);
        ctx->resident -= bytes;
        ctx->retired--;
        pthread_mutex_unlock(&ctx->mutex);
    }
}

const ward_policy_t *ward_snapshot_policy(const ward_snapshot_t *view)
{
    return view ? &view->owner->policy : NULL;
}
uint64_t ward_snapshot_generation(const ward_snapshot_t *view)
{
    return view ? view->generation : 0;
}
const void *ward_snapshot_dict(const ward_snapshot_t *view, size_t index)
{
    return view && index < view->owner->count ? view->entries[index].object : NULL;
}
