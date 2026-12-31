/* E05, opt-in HOST measurements only. Fixed synthetic inputs, no CLI data.
 * The controller starts a new process in a private directory for each run. */
#include "check.h"
#include "pack.h"
#include "ward_test.h"
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

enum { N = 1000, WARM = 100, MAX_THREADS = 16 };
#define HIT "Hub!Qk6V.rZ_"
#define TEXT(s) ((ward_text_t){s, sizeof(s) - 1})

/* WDICT01 2112-byte header/index, one 32-byte hit block, 999 4000-byte
 * blocks, then 1856 bytes. Always verify with the real packer and loader. */
static int fixture(void)
{
    char *buf = malloc(5000000);
    WARD_CHECK(buf);
    memcpy(buf, HIT "\n", sizeof(HIT));
    size_t pos = sizeof(HIT);
    for (unsigned group = 0; group < 1000; group++) {
        unsigned rows = group < 999 ? 64u : 29u;
        for (unsigned i = 0; i < rows; i++) {
            size_t length = group == 999 && i == 28 ? 100 : 66;
            WARD_CHECK(pos + length + 1 <= 5000000);
            WARD_CHECK(snprintf(buf + pos, 8, "X%04u%02u", group, i) == 7);
            memset(buf + pos + 7, 'q', length - 7);
            pos += length;
            buf[pos++] = '\n';
        }
    }
    ward_pack_stats_t stats;
    ward_text_t source = {buf, pos};
    ward_block_t block;
    ward_err_t rc = ward_pack_build(&source, 1, 3, WARD_DEFAULT_FILE, &block, &stats);
    free(buf);
    WARD_CHECK(!rc && block.capacity == 4000000 && stats.words == 63966 && stats.blocks == 1001);
    int fd = open("sample.wd", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    WARD_CHECK(fd >= 0);
    FILE *file = fdopen(fd, "wb");
    WARD_CHECK(file);
    int complete = fwrite(block.data, 1, block.capacity, file) == block.capacity;
    free(block.data);
    WARD_CHECK(!fclose(file) && complete);
    return 0;
}

static uint64_t now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        abort();
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

typedef struct {
    ward_ctx_t *ctx;
    ward_input_t input;
    int hit;
    unsigned threads, ready;
    int start;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    uint64_t duration[N];
} run;

typedef struct {
    run *group;
    unsigned id, errors;
    uint64_t end;
} worker;

static int check_result(const run *r, ward_err_t rc, const ward_result_t *result)
{
    return rc || !result->message || result->old_skipped || result->generation != 1 ||
           result->passed != !r->hit ||
           result->finding.reason != (r->hit ? WARD_DICTIONARY : WARD_NONE);
}

static void sync_ok(int rc)
{
    if (rc)
        abort();
}

static void *collect(void *data)
{
    worker *w = data;
    run *r = w->group;
    ward_result_t result;
    for (unsigned i = w->id; i < WARM; i += r->threads) {
        ward_err_t rc = ward_check(r->ctx, &r->input, &result);
        w->errors += (unsigned)check_result(r, rc, &result);
    }
    sync_ok(pthread_mutex_lock(&r->lock));
    ++r->ready;
    sync_ok(pthread_cond_broadcast(&r->cond));
    while (!r->start)
        sync_ok(pthread_cond_wait(&r->cond, &r->lock));
    sync_ok(pthread_mutex_unlock(&r->lock));
    for (unsigned i = w->id; i < N; i += r->threads) {
        uint64_t begin = now();
        ward_err_t rc = ward_check(r->ctx, &r->input, &result);
        w->end = now();
        r->duration[i] = w->end - begin;
        w->errors += (unsigned)check_result(r, rc, &result);
    }
    return NULL;
}

static int measure(run *r)
{
    const unsigned count = r->threads;
    WARD_CHECK(count && count <= MAX_THREADS);
    pthread_t threads[MAX_THREADS] = {0};
    worker workers[MAX_THREADS] = {0};
    for (unsigned i = 0; i < count; ++i) {
        workers[i].group = r;
        workers[i].id = i;
        sync_ok(pthread_create(&threads[i], NULL, collect, &workers[i]));
    }
    sync_ok(pthread_mutex_lock(&r->lock));
    while (r->ready != count)
        sync_ok(pthread_cond_wait(&r->cond, &r->lock));
    r->start = 1;
    uint64_t begin = now(), end = begin;
    sync_ok(pthread_cond_broadcast(&r->cond));
    sync_ok(pthread_mutex_unlock(&r->lock));
    unsigned errors = 0;
    for (unsigned i = 0; i < count; ++i) {
        sync_ok(pthread_join(threads[i], NULL));
        if (workers[i].end > end)
            end = workers[i].end;
        errors += workers[i].errors;
    }
    struct rusage usage;
    WARD_CHECK(!getrusage(RUSAGE_SELF, &usage) && usage.ru_maxrss > 0 && end > begin);
    uint64_t rss = (uint64_t)usage.ru_maxrss;
#if defined(__linux__)
    rss *= 1024;
#elif !defined(__APPLE__)
    return 1; /* Other platforms require verification of ru_maxrss units. */
#endif
    printf("%" PRIu64 " %" PRIu64 " %u\n", end - begin, rss, errors);
    for (unsigned i = 0; i < N; i++)
        printf("%" PRIu64 "\n", r->duration[i]);
    WARD_CHECK(!errors && !fflush(stdout));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--prepare"))
        return fixture();
    WARD_CHECK(argc == 3);
    run r = {.lock = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER};
    const char *counts[] = {"1", "2", "4", "8", "16"};
    for (unsigned i = 0; i < sizeof(counts) / sizeof(*counts); ++i)
        if (!strcmp(argv[2], counts[i]))
            r.threads = 1u << i;
    WARD_CHECK(r.threads && r.threads <= MAX_THREADS);
    r.input.user = TEXT("fixture-subject");
    r.input.gecos = TEXT("Offline Sample");
    r.input.old = TEXT("Earlier.Field.78");
    char value[512];
    if (!strcmp(argv[1], "hit")) {
        r.hit = 1;
        r.input.value = TEXT(HIT);
    } else if (!strcmp(argv[1], "miss")) {
        r.input.value = TEXT("Vq#jKm.cH_rx");
    } else {
        int multi = !strcmp(argv[1], "utf8");
        WARD_CHECK(multi || !strcmp(argv[1], "max"));
        const char *unit = multi ? "甲Q#乙k丙_z" : "Vq#jKm.c";
        size_t width = strlen(unit);
        WARD_CHECK(width * 16 <= sizeof(value));
        for (unsigned i = 0; i < 16; ++i)
            memcpy(value + width * i, unit, width);
        r.input.value = (ward_text_t){value, width * 16};
    }
    ward_policy_t p;
    ward_report_t report;
    WARD_CHECK(!ward_policy_init_default(&p, WARD_ABI, sizeof(p)));
    WARD_CHECK(p.maxlen == 128 && p.dictcheck && p.exact && p.fold && p.reverse && p.trim &&
               p.leet && p.suffix && p.substring);
    p.gecoscheck = 1;
    ward_dir_t dir = {open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC), getuid()};
    WARD_CHECK(dir.fd >= 0);
    size_t id;
    uint64_t start = now();
    WARD_CHECK(!ward_ctx_create(&p, 8000000, &r.ctx));
    WARD_CHECK(!ward_ctx_add_dict(r.ctx, (ward_leaf_t){"sample.wd", 9}, 0, &id));
    WARD_CHECK(!ward_ctx_finalize_load(r.ctx, ward_dictionary_load, &dir, &report));
    uint64_t loaded = now();
    ward_result_t result;
    ward_err_t rc = ward_check(r.ctx, &r.input, &result);
    uint64_t first = now();
    WARD_CHECK(!check_result(&r, rc, &result));
    printf("%" PRIu64 " %" PRIu64 " ", loaded - start, first - loaded);
    WARD_CHECK(!measure(&r));
    WARD_CHECK(!ward_ctx_destroy(&r.ctx) && !close(dir.fd));
    WARD_CHECK(!pthread_cond_destroy(&r.cond) && !pthread_mutex_destroy(&r.lock));
    return 0;
}
