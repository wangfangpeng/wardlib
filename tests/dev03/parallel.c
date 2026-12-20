#include "engine.h"
#include "ward_test.h"
#include <pthread.h>
#include <stdlib.h>

static ward_err_t load(void *arg, ward_leaf_t name, size_t space, size_t limit,
                       ward_resource_t *out)
{
    (void)name;
    if (space < sizeof(uint64_t) || !limit)
        return WARD_BUSY;
    uint64_t *v = malloc(sizeof(*v));
    if (!v)
        return WARD_NOMEM;
    *v = *(const uint64_t *)arg;
    *out = (ward_resource_t){NULL, sizeof(*v), 1, free};
    out->object = v;
    return WARD_OK;
}

static void *reader(void *arg)
{
    for (size_t i = 0; i < 5000; i++) {
        const ward_snapshot_t *s;
        if (ward_snapshot_acquire(arg, &s))
            return arg;
        uint64_t g = ward_snapshot_generation(s);
        const uint64_t *a = ward_snapshot_dict(s, 0), *b = ward_snapshot_dict(s, 1);
        int fail = !a || !b || *a != g || *b != g;
        ward_snapshot_release(s);
        if (fail)
            return arg;
    }
    return NULL;
}

int main(void)
{
    ward_policy_t policy;
    ward_ctx_t *ctx;
    ward_report_t report;
    size_t index;
    WARD_CHECK(!ward_policy_init_default(&policy, 1, sizeof(policy)));
    WARD_CHECK(!ward_ctx_create(&policy, 100000, &ctx));
    WARD_CHECK(!ward_ctx_add_dict(ctx, (ward_leaf_t){"a", 1}, 0, &index));
    WARD_CHECK(!ward_ctx_add_dict(ctx, (ward_leaf_t){"b", 1}, 0, &index));
    uint64_t g = 1;
    WARD_CHECK(!ward_ctx_finalize_load(ctx, load, &g, &report));
    pthread_t t[6];
    for (int i = 0; i < 6; i++)
        WARD_CHECK(!pthread_create(&t[i], NULL, reader, ctx));
    for (int i = 0; i < 2000; i++) {
        g = report.generation + 1;
        ward_err_t e = ward_reload(ctx, load, &g, &report);
        WARD_CHECK(e == WARD_OK || e == WARD_BUSY);
    }
    for (int i = 0; i < 6; i++) {
        void *ret = NULL;
        WARD_CHECK(!pthread_join(t[i], &ret) && !ret);
    }
    WARD_CHECK(report.generation > 1 && !ward_ctx_destroy(&ctx));
    return 0;
}
