#include "check.h"
#include "legacy.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

ward_err_t test_lookup(const char *, compat_user_t *);
ward_err_t test_init(ward_policy_t *, unsigned, size_t);
ward_err_t test_create(const ward_policy_t *, size_t, ward_ctx_t **);
ward_err_t test_add(ward_ctx_t *, ward_leaf_t, int, size_t *);
ward_err_t test_destroy(ward_ctx_t **);
ward_err_t test_check(ward_ctx_t *, const ward_input_t *, ward_result_t *);
ward_err_t test_wipe(void *, size_t);
int test_close_cli(int);
int test_close(int);

static int inject(const char *name)
{
    const char *mode = getenv("WARD_TEST_FAULT");
    return mode && !strcmp(name, mode);
}

ward_err_t test_lookup(const char *name, compat_user_t *out)
{
    return inject("lookup") ? WARD_IO : compat_lookup(name, out);
}

ward_err_t test_init(ward_policy_t *p, unsigned abi, size_t n)
{
    return inject("init") ? WARD_INVALID : ward_policy_init_default(p, abi, n);
}

ward_err_t test_create(const ward_policy_t *p, size_t budget, ward_ctx_t **ctx)
{
    return inject("create") ? WARD_NOMEM : ward_ctx_create(p, budget, ctx);
}

ward_err_t test_add(ward_ctx_t *ctx, ward_leaf_t leaf, int optional, size_t *index)
{
    return inject("add") ? WARD_NOMEM : ward_ctx_add_dict(ctx, leaf, optional, index);
}

ward_err_t test_destroy(ward_ctx_t **ctx)
{
    ward_err_t rc = ward_ctx_destroy(ctx);
    return inject("destroy") ? WARD_INTERNAL : rc;
}

ward_err_t test_check(ward_ctx_t *ctx, const ward_input_t *in, ward_result_t *out)
{
    return inject("check") ? WARD_IO : ward_check(ctx, in, out);
}

ward_err_t test_wipe(void *buf, size_t n)
{
    return inject("wipe") ? WARD_INTERNAL : ward_memzero(buf, n);
}

int test_close_cli(int fd)
{
    int rc = close(fd);
    return inject("close") ? -1 : rc;
}

int test_close(int fd)
{
    return close(fd);
}
