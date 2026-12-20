#include "check.h"
#include "paths.h"
#include "quality.h"
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
ward_err_t memory_read(ward_dir_t, ward_leaf_t, size_t, ward_blob_t *);
ward_err_t memory_parent(const char *, ward_dir_t *, ward_leaf_t *);
ward_err_t no_fragments(int, const char *, ward_dir_t *);
int memory_close(int);

/* One synthetic main file per callback. Never read host configuration. */
static ward_text_t source;
static unsigned reads;
static const ward_leaf_t leaf = {"sample.conf", 11};
static const ward_dir_t root = {-1, 0};

ward_err_t memory_read(ward_dir_t dir, ward_leaf_t name, size_t limit, ward_blob_t *out)
{
    if (dir.fd != root.fd || name.length != leaf.length ||
        memcmp(name.data, leaf.data, leaf.length))
        abort();
    reads++;
    if (source.length > limit)
        return WARD_TOO_LARGE;
    char *p = malloc(source.length + 1);
    if (!p)
        abort();
    memcpy(p, source.data, source.length);
    p[source.length] = 0;
    *out = (ward_blob_t){.block = {p, source.length + 1}, .length = source.length};
    return WARD_OK;
}

ward_err_t memory_parent(const char *path, ward_dir_t *dir, ward_leaf_t *name)
{
    if (strcmp(path, leaf.data))
        abort();
    *dir = root;
    *name = leaf;
    return WARD_OK;
}

ward_err_t no_fragments(int fd, const char *path, ward_dir_t *dir)
{
    (void)dir;
    if (fd != root.fd || strcmp(path, "sample.conf.d"))
        abort();
    return WARD_NOENT;
}

int memory_close(int fd)
{
    if (fd != root.fd)
        abort();
    return 0;
}

static void configs(void)
{
    reads = 0;
    ward_config_t cfg;
    memset(&cfg, 0xa5, sizeof(cfg));
    unsigned char before[sizeof(cfg)];
    memcpy(before, &cfg, sizeof(cfg));
    ward_err_t rc = ward_config_read(&cfg, root, leaf, NULL);
    if (rc ? memcmp(&cfg, before, sizeof(cfg)) != 0 : ward_policy_validate(&cfg.policy) != WARD_OK)
        abort();
    pwquality_settings_t *s = pwquality_default_settings();
    if (!s || pwquality_read_config(s, leaf.data, NULL) > 0)
        abort();
    pwquality_free_settings(s);
    if (reads != 2)
        abort();
}

static void check_input(void)
{
    ward_policy_t p;
    ward_ctx_t *ctx = NULL;
    ward_report_t report;
    if (ward_policy_init_default(&p, WARD_ABI, sizeof(p)))
        abort();
    p.dictcheck = 0;
    if (ward_ctx_create(&p, 65536, &ctx) || ward_ctx_finalize_load(ctx, NULL, NULL, &report))
        abort();
    ward_input_t in = {.value = source, .user = {"sample", 6}, .flags = WARD_IN_NO_OLD_PW_CONTEXT};
    ward_result_t out;
    ward_err_t rc = ward_check(ctx, &in, &out);
    if (rc ? (out.passed || out.message || out.generation) : out.generation != 1)
        abort();
    if (ward_ctx_destroy(&ctx))
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n > WARD_DEFAULT_FILE)
        return 0;
    ward_dictionary_t dictionary;
    if (!ward_dictionary_open(data, n, &dictionary)) {
        int found;
        if (ward_dictionary_find(&dictionary, (ward_text_t){"sample", 6}, 1, 0, &found))
            abort();
    }
    if (n <= 8192) {
        source = (ward_text_t){n ? (const char *)data : "", n};
        configs();
        check_input();
        source = (ward_text_t){0};
    }
    return 0;
}
