#include "strength.h"
#include "ward_test.h"
#include <string.h>
#include <pthread.h>

ward_err_t limited_generate(ward_ctx_t *, const ward_generation_t *, char *, size_t, size_t *);
ward_err_t controlled_bytes(void *, size_t);
ward_err_t observed_check(const ward_snapshot_t *, const ward_input_t *, ward_result_t *,
                          ward_counts_t *);
enum { LAST_DRAW, NO_DRAW, LAST_TRY, NO_TRY, FAILED, SINGLE, RELOAD };
ward_err_t controlled_wipe(void *, size_t);
static int force_wipe;
ward_err_t controlled_wipe(void *buf, size_t n)
{
    if (force_wipe && (force_wipe == 1 || n > 8))
        return WARD_INTERNAL;
    return ward_memzero(buf, n);
}
static int mode;
static unsigned fills, checks;
static ward_ctx_t *ctx;

static void *reload_worker(void *handle)
{
    ward_report_t result;
    if (ward_reload(handle, NULL, NULL, &result) || result.generation != 2)
        return handle;
    return NULL;
}
ward_err_t controlled_bytes(void *data, size_t n)
{
    if (n != 64 * sizeof(uint32_t))
        return WARD_INTERNAL;
    uint32_t *v = data;
    fills++;
    if (mode == FAILED)
        return WARD_ENTROPY;
    if (mode == RELOAD) {
        pthread_t writer;
        void *error = NULL;
        if (pthread_create(&writer, NULL, reload_worker, ctx) || pthread_join(writer, &error) ||
            error)
            return WARD_INTERNAL;
    }
    for (unsigned i = 0; i < 64; i++)
        v[i] = mode == LAST_DRAW || mode == NO_DRAW ? 0u : 3u;
    if (mode == LAST_DRAW && fills == 2)
        v[0] = 4;
    if (mode == LAST_DRAW && fills == 3)
        v[63] = 5;
    if (mode == LAST_TRY || mode == RELOAD) {
        v[mode == LAST_TRY ? 1 : 63] = 4;
        v[mode == LAST_TRY ? 0 : 62] = 5;
    }
    if (mode == SINGLE)
        v[63] = 4;
    return WARD_OK;
}
ward_err_t observed_check(const ward_snapshot_t *s, const ward_input_t *in, ward_result_t *out,
                          ward_counts_t *c)
{
    checks++;
    if (ward_snapshot_generation(s) != 1)
        return WARD_INTERNAL;
    return ward_check_view(s, in, out, c);
}
int main(void)
{
    ward_policy_t p;
    ward_report_t report;
    WARD_CHECK(!ward_policy_init_default(&p, 1, sizeof(p)));
    p.minlen = 1;
    p.minclass = 0;
    p.usercheck = 0;
    p.dictcheck = 0;
    p.difok = 0;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx) &&
               !ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    const ward_text_t banned = {"a", 1};
    ward_generation_t r = {.context = {.flags = 1, .badword_count = 1, .badwords = &banned},
                           .length = 1,
                           .alphabet = {"abc", 3}};
    const ward_err_t errors[] = {WARD_OK,      WARD_RESOURCE_LIMIT,    WARD_OK, WARD_GEN_EXHAUSTED,
                                 WARD_ENTROPY, WARD_POLICY_INFEASIBLE, WARD_OK};
    const unsigned tries[] = {2, 0, 64, 64, 0, 64, 2};
    for (mode = LAST_DRAW; mode <= RELOAD; mode++) {
        char buf[8];
        memset(buf, 1, sizeof(buf));
        size_t length = 9;
        checks = fills = 0;
        WARD_CHECK(limited_generate(ctx, &r, buf, sizeof(buf), &length) == errors[mode]);
        WARD_CHECK(checks == tries[mode] && fills == (mode == LAST_DRAW ? 3u
                                                      : mode == NO_DRAW ? 2u
                                                                        : 1u));
        if (errors[mode]) {
            WARD_CHECK(!length);
            for (size_t i = 0; i < sizeof(buf); i++)
                WARD_CHECK(!buf[i]);
        } else
            WARD_CHECK(length == 1 && buf[0] == 'b' && !buf[1]);
        WARD_CHECK(!ward_memzero(buf, sizeof(buf)));
    }
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx) &&
               !ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    mode = LAST_TRY;
    char bytes[8] = {1, 1, 1, 1, 1, 1, 1, 1};
    size_t used = 1;
    for (force_wipe = 1; force_wipe <= 2; force_wipe++) {
        checks = fills = 0;
        WARD_CHECK(limited_generate(ctx, &r, bytes, sizeof(bytes), &used) == WARD_INTERNAL);
        WARD_CHECK(checks == (force_wipe == 1 ? 0u : 64u));
        WARD_CHECK(fills == (force_wipe == 1 ? 0u : 1u));
        WARD_CHECK(!used);
        for (size_t i = 0; i < sizeof(bytes); i++)
            WARD_CHECK(!bytes[i]);
    }
    force_wipe = 0;
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    p.palindrome = 0;
    r.alphabet = (ward_text_t){"0a", 2};
    r.context.badword_count = 0;
    mode = FAILED;
    fills = 0;
    for (int k = 1; k <= 3; k++) {
        r.length = k == 1 ? 1 : 2;
        p.dcredit = k == 3 ? 2 : -k;
        p.minlen = k == 3 ? 4 : 1;
        WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx) &&
                   !ward_ctx_finalize_load(ctx, NULL, NULL, &report));
        memset(bytes, 1, sizeof(bytes));
        WARD_CHECK(limited_generate(ctx, &r, bytes, sizeof(bytes), &used) ==
                   WARD_POLICY_INFEASIBLE);
        WARD_CHECK(!fills && !used);
        for (size_t j = 0; j < sizeof(bytes); j++)
            WARD_CHECK(!bytes[j]);
        WARD_CHECK(!ward_ctx_destroy(&ctx));
    }
    p.dcredit = 0;
    p.minlen = 1;
    r.alphabet = (ward_text_t){"abc", 3};
    p.lcredit = -1;
    p.maxclassrepeat = 1;
    p.ocredit = 2;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx) &&
               !ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    r.context.channel.byte_limit = 3;
    r.length = 2;
    WARD_CHECK(limited_generate(ctx, &r, bytes, sizeof(bytes), &used) == WARD_POLICY_INFEASIBLE);
    r.alphabet = (ward_text_t){"abcX", 4};
    mode = FAILED;
    WARD_CHECK(limited_generate(ctx, &r, bytes, sizeof(bytes), &used) == WARD_ENTROPY);
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    p.lcredit = -4;
    p.maxclassrepeat = 1;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx) &&
               !ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    r.length = 5;
    r.context.channel.byte_limit = 5;
    WARD_CHECK(limited_generate(ctx, &r, bytes, sizeof(bytes), &used) == WARD_POLICY_INFEASIBLE);
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    return 0;
}
