#include "pack.h"
#include "check.h"
#include "ward_test.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { RAW = 1, FOLD = 2, REV = 4, TRIM = 8, LEET = 16, SUFFIX = 32, SUB = 64 };
static int create(ward_dir_t dir, const char *name, const char *words)
{
    ward_text_t source = {words, strlen(words)};
    ward_block_t block;
    ward_pack_stats_t stats;
    WARD_CHECK(!ward_pack_build(&source, 1, 3, 5000, &block, &stats));
    ward_publish_result_t result;
    ward_publish_t options = {.group = getgid(), .mode = 0600};
    WARD_CHECK(!ward_fs_atomic_write(dir, (ward_leaf_t){name, 1}, block.data, block.capacity,
                                     options, &result));
    free(block.data);
    return 0;
}

typedef struct {
    const char *s;
    unsigned mask;
    int unique, derived, starts;
    ward_err_t error;
    int hit;
    size_t count;
} sample_t;

static int exercise(ward_dir_t dir, sample_t sample)
{
    ward_ctx_t *ctx;
    ward_policy_t p;
    ward_report_t report;
    WARD_CHECK(!ward_policy_init_default(&p, 1, sizeof(p)));
    p.minlen = 1;
    p.maxlen = 4096;
    p.minclass = 0;
    p.palindrome = 0;
    p.usercheck = 0;
    p.maxsequence = 0;
    p.maxrepeat = 0;
    p.exact = !!(sample.mask & RAW);
    p.fold = !!(sample.mask & FOLD);
    p.reverse = !!(sample.mask & REV);
    p.trim = !!(sample.mask & TRIM);
    p.leet = !!(sample.mask & LEET);
    p.suffix = !!(sample.mask & SUFFIX);
    p.substring = !!(sample.mask & SUB);
    if (sample.unique)
        p.unique_limit = sample.unique;
    if (sample.derived)
        p.derived_limit = sample.derived;
    if (sample.starts)
        p.start_limit = sample.starts;
    WARD_CHECK(!ward_ctx_create(&p, 100000, &ctx));
    size_t id;
    WARD_CHECK(!ward_ctx_add_dict(ctx, (ward_leaf_t){"a", 1}, 0, &id));
    WARD_CHECK(!ward_ctx_add_dict(ctx, (ward_leaf_t){"b", 1}, 0, &id));
    WARD_CHECK(!ward_ctx_finalize_load(ctx, ward_dictionary_load, &dir, &report));
    const ward_snapshot_t *view;
    WARD_CHECK(!ward_snapshot_acquire(ctx, &view));
    ward_result_t result;
    ward_counts_t counts;
    ward_input_t in = {.value = {sample.s, strlen(sample.s)}, .flags = 1};
    WARD_CHECK(ward_check_view(view, &in, &result, &counts) == sample.error);
    WARD_CHECK(counts.unique == sample.count);
    WARD_CHECK(ward_check(ctx, &in, &result) == sample.error);
    if (sample.error)
        WARD_CHECK(!result.passed && !result.message);
    else
        WARD_CHECK(result.passed == !sample.hit &&
                   result.finding.reason == (sample.hit ? WARD_DICTIONARY : WARD_NONE));
    ward_snapshot_release(view);
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    return 0;
}
int main(void)
{
    char path[] = "rules-XXXXXX";
    WARD_CHECK(mkdtemp(path));
    ward_dir_t dir = {open(path, O_RDONLY | O_DIRECTORY), getuid()};
    WARD_CHECK(dir.fd >= 0 && !create(dir, "a", "Abc\nabc\n中甲乙丙\n") &&
               !create(dir, "b", "RoW\nlilt\nqrsx\n"));
    const sample_t cases[] = {{"row", RAW, 0, 0, 0, WARD_OK, 0, 1},
                              {"row", RAW | FOLD, 0, 0, 0, WARD_OK, 1, 1},
                              {"1cba2", RAW | REV | TRIM, 4, 0, 0, WARD_OK, 1, 4},
                              {"1cba2", RAW | REV | TRIM, 3, 0, 0, WARD_RESOURCE_LIMIT, 0, 3},
                              {"1cba2", RAW | TRIM, 0, 0, 0, WARD_OK, 0, 2},
                              {"xyx", RAW | REV, 1, 2, 0, WARD_OK, 0, 1},
                              {"xyx", RAW | REV, 1, 1, 0, WARD_RESOURCE_LIMIT, 0, 1},
                              {"11111111", LEET, 0, 0, 0, WARD_OK, 0, 256},
                              {"111111111", LEET, 0, 0, 0, WARD_RESOURCE_LIMIT, 0, 256},
                              {"1117", LEET, 0, 0, 0, WARD_OK, 1, 6},
                              {"#abcs#", TRIM | SUFFIX, 0, 0, 0, WARD_OK, 1, 2},
                              {"#abcs#", SUFFIX, 0, 0, 0, WARD_OK, 0, 0},
                              {"#abcs#", TRIM, 0, 0, 0, WARD_OK, 0, 1},
                              {"abcES", SUFFIX | FOLD, 0, 0, 0, WARD_OK, 1, 2},
                              {"丙乙甲中", REV, 0, 0, 0, WARD_OK, 1, 1},
                              {"!!中甲乙丙", SUB, 0, 0, 3, WARD_OK, 1, 0},
                              {"!!中甲乙丙", SUB, 0, 0, 2, WARD_RESOURCE_LIMIT, 0, 0},
                              {"ZZQRSX!", SUB | FOLD, 0, 0, 0, WARD_OK, 1, 1},
                              {"ZZqrsx!", SUB, 0, 0, 0, WARD_OK, 1, 0},
                              {"#l1lt!", SUB | LEET, 0, 0, 0, WARD_OK, 1, 2},
                              {"#1ilt!", SUB | LEET, 0, 0, 0, WARD_OK, 1, 2},
                              {"1230457$@", SUB | LEET, 0, 0, 0, WARD_OK, 0, 2},
                              {"random", SUB | LEET, 0, 0, 0, WARD_OK, 0, 0},
                              {"34zz", SUB | LEET, 0, 0, 0, WARD_OK, 0, 1},
                              {" @? ", TRIM, 0, 0, 0, WARD_OK, 0, 0},
                              {"abc", TRIM | LEET, 0, 0, 0, WARD_OK, 0, 0},
                              {"cba", REV, 0, 0, 0, WARD_OK, 1, 1},
                              {"@bcs", LEET | SUFFIX, 0, 0, 0, WARD_OK, 1, 3},
                              {"AbCing", FOLD | SUFFIX, 0, 0, 0, WARD_OK, 1, 2},
                              {"zzs", SUFFIX, 0, 0, 0, WARD_OK, 0, 0},
                              {"abcZZ", RAW | SUB, 0, 0, 0, WARD_OK, 0, 1},
                              {"abcs", RAW | SUFFIX, 1, 0, 0, WARD_RESOURCE_LIMIT, 0, 1},
                              {"1cba2", RAW | REV | TRIM, 0, 2, 0, WARD_RESOURCE_LIMIT, 0, 2},
                              {"1abc3", TRIM | REV, 0, 0, 0, WARD_OK, 1, 2},
                              {"abc", RAW | FOLD, 0, 0, 0, WARD_OK, 1, 1}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (exercise(dir, cases[i])) {
            char label[48];
            int count = snprintf(label, sizeof(label), "case %zu\n", i);
            if (count > 0 && (size_t)count < sizeof(label))
                fputs(label, stderr);
            return 1;
        }
    }
    char large[4097];
    memset(large, '!', sizeof(large));
    memcpy(large + 4092, "abc", 3);
    large[4096] = 0;
    WARD_CHECK(!exercise(dir, (sample_t){large, RAW | TRIM, 0, 0, 0, WARD_OK, 1, 1}));
    memset(large, 'x', 2052);
    large[2051] = 0;
    WARD_CHECK(!exercise(dir, (sample_t){large, SUB, 0, 0, 0, WARD_OK, 0, 0}));
    large[2051] = 'x';
    large[2052] = 0;
    WARD_CHECK(!exercise(dir, (sample_t){large, SUB, 0, 0, 0, WARD_RESOURCE_LIMIT, 0, 0}));
    WARD_CHECK(!unlinkat(dir.fd, "a", 0) && !unlinkat(dir.fd, "b", 0) && !close(dir.fd) &&
               !rmdir(path));
    return 0;
}
