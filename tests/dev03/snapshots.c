#include "internal.h"
#include "ward_test.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    ward_ctx_t *ctx;
    size_t obtained, released;
    int gen;
    ward_err_t second;
    int pin;
    const ward_snapshot_t *late;
} fixture;
typedef struct {
    fixture *f;
    int gen;
} object;
static void drop(void *obj)
{
    object *o = obj;
    o->f->released++;
    const ward_snapshot_t *s = NULL;
    if (ward_snapshot_acquire(o->f->ctx, &s) == WARD_OK)
        ward_snapshot_release(s);
    free(o);
}
static ward_err_t provider(void *arg, ward_leaf_t name, size_t budget, size_t cap,
                           ward_resource_t *out)
{
    fixture *f = arg;
    ward_report_t report;
    if (ward_reload(f->ctx, NULL, NULL, &report) != WARD_BUSY ||
        ward_ctx_destroy(&f->ctx) != WARD_BUSY)
        return WARD_INTERNAL;
    if (name.length != 1 || (name.data[0] != 'a' && name.data[0] != 'b'))
        return WARD_INVALID;
    if (name.data[0] == 'b' && f->second)
        return f->second;
    if (f->pin && !f->late && ward_snapshot_acquire(f->ctx, &f->late))
        return WARD_INTERNAL;
    if (budget < sizeof(object) || !cap)
        return WARD_BUSY;
    object *o = malloc(sizeof(*o));
    if (!o)
        return WARD_NOMEM;
    *o = (object){f, f->gen};
    f->obtained++;
    *out = (ward_resource_t){NULL, sizeof(*o), 1, drop};
    out->object = o;
    return WARD_OK;
}
static int check_view(const ward_snapshot_t *view, int gen)
{
    const object *first = ward_snapshot_dict(view, 0), *second = ward_snapshot_dict(view, 1);
    WARD_CHECK(first && first->gen == gen);
    WARD_CHECK(gen == 1 ? !second : second && second->gen == gen);
    WARD_CHECK(!ward_snapshot_dict(view, WARD_DICT_MAX));
    WARD_CHECK(ward_snapshot_generation(view) == (uint64_t)gen);
    return 0;
}
int main(void)
{
    ward_policy_t p;
    ward_report_t report;
    fixture f = {.gen = 1, .second = WARD_NOENT};
    size_t index;
    ward_leaf_t second = {"b", 1};
    const ward_snapshot_t *view = NULL;
    WARD_CHECK(!ward_policy_init_default(&p, WARD_ABI, sizeof(p)));
    WARD_CHECK(ward_ctx_create(&p, 0, &f.ctx) == WARD_RESOURCE_LIMIT && !f.ctx);
    for (int i = 0; i < 3; i++) {
        WARD_CHECK(!ward_ctx_create(&p, 100000, &f.ctx));
        if (i)
            WARD_CHECK(!ward_ctx_add_dict(f.ctx, second, i == 2, &index));
        WARD_CHECK(ward_ctx_finalize_load(f.ctx, provider, &f, &report) ==
                   (i == 1 ? WARD_NOENT : WARD_UNAVAILABLE));
        WARD_CHECK(ward_snapshot_acquire(f.ctx, &view) == WARD_UNAVAILABLE && !view);
        WARD_CHECK(ward_ctx_finalize_load(f.ctx, provider, &f, &report) == WARD_INVALID);
        WARD_CHECK(ward_reload(f.ctx, provider, &f, &report) == WARD_UNAVAILABLE);
        WARD_CHECK(!ward_ctx_destroy(&f.ctx) && !f.ctx);
    }
    WARD_CHECK(!ward_ctx_create(&p, 100000, &f.ctx));
    p.minlen = 100;
    char name[] = "a";
    WARD_CHECK(ward_ctx_add_dict(f.ctx, (ward_leaf_t){"..", 2}, 0, &index) == WARD_INVALID);
    WARD_CHECK(ward_ctx_add_dict(f.ctx, (ward_leaf_t){"a/b", 3}, 0, &index) == WARD_INVALID);
    WARD_CHECK(ward_ctx_add_dict(f.ctx, (ward_leaf_t){"a\0", 2}, 0, &index) == WARD_EMBEDDED_NUL);
    WARD_CHECK(!ward_ctx_add_dict(f.ctx, (ward_leaf_t){name, 1}, 0, &index) && !index);
    name[0] = 'x';
    WARD_CHECK(!ward_ctx_add_dict(f.ctx, second, 1, &index) && index == 1);
    WARD_CHECK(ward_ctx_add_dict(f.ctx, second, 1, &index) == WARD_INVALID && index == SIZE_MAX);
    WARD_CHECK(!ward_ctx_finalize_load(f.ctx, provider, &f, &report));
    WARD_CHECK(report.attempted == 2 && report.loaded == 1 && report.status[1] == WARD_NOENT);
    WARD_CHECK(ward_ctx_add_dict(f.ctx, second, 0, &index) == WARD_INVALID);
    WARD_CHECK(!ward_snapshot_acquire(f.ctx, &view) && ward_snapshot_policy(view)->minlen == 8);
    WARD_CHECK(ward_ctx_destroy(&f.ctx) == WARD_BUSY && f.ctx);
    f.gen = 2;
    WARD_CHECK(ward_reload(f.ctx, provider, &f, &report) == WARD_NOENT && report.generation == 1);
    f.second = WARD_IO;
    WARD_CHECK(ward_reload(f.ctx, provider, &f, &report) == WARD_IO && report.generation == 1);
    WARD_CHECK(f.obtained == 3 && f.released == 2);
    f.second = WARD_OK;
    const ward_snapshot_t *pinned[4] = {view};
    for (int g = 2; g <= 5; g++) {
        f.gen = g;
        WARD_CHECK(!ward_reload(f.ctx, provider, &f, &report));
        WARD_CHECK(!check_view(pinned[g - 2], g - 1));
        WARD_CHECK(!ward_snapshot_acquire(f.ctx, &view) && !check_view(view, g));
        if (g < 5)
            pinned[g - 1] = view;
    }
    WARD_CHECK(ward_reload(f.ctx, provider, &f, &report) == WARD_BUSY && !report.attempted);
    ward_snapshot_release(view);
    f.pin = 1;
    WARD_CHECK(ward_reload(f.ctx, provider, &f, &report) == WARD_BUSY && report.attempted == 2 &&
               report.generation == 5);
    WARD_CHECK(!check_view(f.late, 5));
    view = f.late;
    f.pin = 0;
    ward_snapshot_release(pinned[0]);
    f.gen = 6;
    WARD_CHECK(!ward_reload(f.ctx, provider, &f, &report) && report.generation == 6);
    WARD_CHECK(!check_view(view, 5));
    ward_snapshot_release(view);
    for (int i = 3; i > 0; i--)
        ward_snapshot_release(pinned[i]);
    WARD_CHECK(!ward_ctx_destroy(&f.ctx) && f.obtained == f.released);
    WARD_CHECK(!ward_ctx_create(
        &p, sizeof(ward_ctx_t) + 2 * sizeof(ward_snapshot_t) + 2 * sizeof(object) - 1, &f.ctx));
    WARD_CHECK(!ward_ctx_add_dict(f.ctx, second, 0, &index));
    WARD_CHECK(!ward_ctx_finalize_load(f.ctx, provider, &f, &report));
    WARD_CHECK(ward_reload(f.ctx, provider, &f, &report) == WARD_BUSY && report.generation == 1 &&
               report.attempted == 1);
    f.ctx->current->generation = UINT64_MAX;
    WARD_CHECK(ward_reload(f.ctx, provider, &f, &report) == WARD_OVERFLOW);
    f.ctx->current->readers = SIZE_MAX;
    WARD_CHECK(ward_snapshot_acquire(f.ctx, &view) == WARD_RESOURCE_LIMIT && !view);
    f.ctx->current->readers = 0;
    WARD_CHECK(!ward_ctx_destroy(&f.ctx) && f.obtained == f.released);
    WARD_CHECK(!ward_ctx_create(&p, 100000, &f.ctx));
    WARD_CHECK(!ward_ctx_add_dict(f.ctx, second, 1, &index));
    f.second = WARD_NOMEM;
    WARD_CHECK(ward_ctx_finalize_load(f.ctx, provider, &f, &report) == WARD_NOMEM &&
               !report.generation);
    WARD_CHECK(!ward_ctx_destroy(&f.ctx));
    p.dictcheck = 0;
    WARD_CHECK(!ward_ctx_create(&p, sizeof(ward_ctx_t) + sizeof(ward_snapshot_t), &f.ctx));
    WARD_CHECK(!ward_ctx_finalize_load(f.ctx, NULL, NULL, &report));
    WARD_CHECK(ward_reload(f.ctx, NULL, NULL, &report) == WARD_BUSY && report.generation == 1);
    WARD_CHECK(!ward_ctx_destroy(&f.ctx));
    return 0;
}
