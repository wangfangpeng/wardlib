#include "internal.h"
#include <stdlib.h>
#include <string.h>

ward_err_t ward_ctx_create(const ward_policy_t *policy, size_t budget, ward_ctx_t **out)
{
    if (!out)
        return WARD_INVALID;
    *out = NULL;
    ward_err_t e = ward_policy_validate(policy);
    if (e != WARD_OK)
        return e;
    if (budget < sizeof(ward_ctx_t) + sizeof(ward_snapshot_t))
        return WARD_RESOURCE_LIMIT;
    ward_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return WARD_NOMEM;
    if (pthread_mutex_init(&ctx->mutex, NULL) != 0) {
        free(ctx);
        return WARD_INTERNAL;
    }
    ctx->policy = *policy;
    ctx->policy.size = sizeof(ctx->policy);
    ctx->budget = budget;
    ctx->resident = sizeof(*ctx);
    *out = ctx;
    return WARD_OK;
}

ward_err_t ward_ctx_add_dict(ward_ctx_t *ctx, ward_leaf_t leaf, int optional, size_t *index)
{
    if (!index)
        return WARD_INVALID;
    *index = SIZE_MAX;
    if (!ctx || !leaf.data || !leaf.length || (optional != 0 && optional != 1))
        return WARD_INVALID;
    ward_registration_t r = {.optional = optional};
    ward_err_t e = ward_str_copy(r.name, sizeof(r.name), leaf.data, leaf.length, &r.length);
    if (e != WARD_OK)
        return e;
    if (strchr(r.name, '/') || !strcmp(r.name, ".") || !strcmp(r.name, ".."))
        return WARD_INVALID;
    pthread_mutex_lock(&ctx->mutex);
    if (ctx->sealed)
        e = WARD_INVALID;
    else if (ctx->count == WARD_DICT_MAX)
        e = WARD_RESOURCE_LIMIT;
    else {
        for (size_t i = 0; i < ctx->count; i++)
            if (!strcmp(ctx->registered[i].name, r.name))
                e = WARD_INVALID;
        if (e == WARD_OK) {
            *index = ctx->count;
            ctx->registered[ctx->count++] = r;
        }
    }
    pthread_mutex_unlock(&ctx->mutex);
    return e;
}

ward_err_t ward_ctx_destroy(ward_ctx_t **handle)
{
    if (!handle || !*handle)
        return WARD_INVALID;
    ward_ctx_t *ctx = *handle;
    pthread_mutex_lock(&ctx->mutex);
    ward_snapshot_t *last = ctx->current;
    if (ctx->busy || ctx->retired || (last && last->readers)) {
        pthread_mutex_unlock(&ctx->mutex);
        return WARD_BUSY;
    }
    ctx->busy = 1;
    ctx->sealed = 1;
    ctx->current = NULL;
    pthread_mutex_unlock(&ctx->mutex);
    ward_snapshot_dispose(last);
    pthread_mutex_destroy(&ctx->mutex);
    free(ctx);
    *handle = NULL;
    return WARD_OK;
}
