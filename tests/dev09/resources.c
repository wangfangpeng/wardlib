#include "pack.h"
#include "ward_test.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

ward_err_t checked_store(void *, size_t, size_t, size_t, uint64_t);
int resource_close(int);
void *resource_calloc(size_t, size_t);

void *resource_map(void *, size_t, int, int, int, off_t);
ward_err_t resource_read(const ward_file_t *, ward_blob_t *);
ward_err_t resource_wipe(ward_block_t *);

static unsigned stores, fail_store, read_calls, wipe_calls;
static int fallback, fail_read;
static int fail_allocation;

ward_err_t checked_store(void *dst, size_t size, size_t offset, size_t width, uint64_t value)
{
    if (++stores == fail_store)
        return WARD_INVALID;
    return ward_store_le(dst, size, offset, width, value);
}

int resource_close(int fd)
{
    if (close(fd))
        abort();
    return -1;
}

void *resource_calloc(size_t count, size_t size)
{
    return fail_allocation ? NULL : calloc(count, size);
}

void *resource_map(void *addr, size_t length, int prot, int flags, int fd, off_t offset)
{
    return fallback ? MAP_FAILED : mmap(addr, length, prot, flags, fd, offset);
}

ward_err_t resource_read(const ward_file_t *file, ward_blob_t *out)
{
    read_calls++;
    return fail_read ? WARD_NOMEM : ward_fs_read_opened(file, out);
}

ward_err_t resource_wipe(ward_block_t *block)
{
    if (!block->data || !block->capacity)
        abort();
    wipe_calls++;
    return WARD_INTERNAL; /* Caller retains the allocation for fallback cleanup. */
}

static int contexts(void)
{
    ward_ctx_t *ctx = NULL;
    const ward_snapshot_t *view;
    ward_report_t report;
    ward_leaf_t leaf = {"sample", 6};
    size_t index;
    WARD_CHECK(ward_ctx_create(NULL, 65536, &ctx) == WARD_INVALID && !ctx);
    WARD_CHECK(ward_ctx_create(NULL, 65536, NULL) == WARD_INVALID);
    WARD_CHECK(ward_ctx_destroy(NULL) == WARD_INVALID);
    WARD_CHECK(ward_ctx_destroy(&ctx) == WARD_INVALID);
    WARD_CHECK(ward_snapshot_acquire(NULL, &view) == WARD_INVALID && !view);
    WARD_CHECK(ward_snapshot_acquire(NULL, NULL) == WARD_INVALID);
    WARD_CHECK(!ward_snapshot_policy(NULL) && !ward_snapshot_generation(NULL));
    WARD_CHECK(!ward_snapshot_dict(NULL, 0));
    ward_snapshot_release(NULL);
    WARD_CHECK(ward_reload(NULL, NULL, NULL, &report) == WARD_INVALID);
    WARD_CHECK(ward_reload(NULL, NULL, NULL, NULL) == WARD_INVALID);
    WARD_CHECK(ward_ctx_add_dict(NULL, leaf, 0, &index) == WARD_INVALID && index == SIZE_MAX);
    ward_policy_t policy;
    WARD_CHECK(!ward_policy_init_default(&policy, WARD_ABI, sizeof(policy)));
    WARD_CHECK(!ward_ctx_create(&policy, 65536, &ctx));
    WARD_CHECK(ward_ctx_add_dict(ctx, leaf, 0, NULL) == WARD_INVALID);
    WARD_CHECK(ward_ctx_add_dict(ctx, leaf, 2, &index) == WARD_INVALID);
    WARD_CHECK(ward_ctx_add_dict(ctx, (ward_leaf_t){0}, 0, &index) == WARD_INVALID);
    WARD_CHECK(ward_ctx_add_dict(ctx, (ward_leaf_t){"", 0}, 0, &index) == WARD_INVALID);
    WARD_CHECK(ward_ctx_add_dict(ctx, (ward_leaf_t){".", 1}, 0, &index) == WARD_INVALID);
    WARD_CHECK(ward_ctx_add_dict(ctx, (ward_leaf_t){"..", 2}, 0, &index) == WARD_INVALID);
    for (size_t i = 0; i < WARD_DICT_MAX; i++) {
        char name[32];
        int n = snprintf(name, sizeof(name), "sample%zu", i);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(name));
        WARD_CHECK(!ward_ctx_add_dict(ctx, (ward_leaf_t){name, (size_t)n}, 0, &index) &&
                   index == i);
    }
    WARD_CHECK(ward_ctx_add_dict(ctx, leaf, 0, &index) == WARD_RESOURCE_LIMIT && index == SIZE_MAX);
    WARD_CHECK(!ward_ctx_destroy(&ctx) && !ctx);
    return 0;
}

int main(void)
{
    char work[] = "resources-XXXXXX";
    umask(0077);
    WARD_CHECK(mkdtemp(work) && !chdir(work));
    WARD_CHECK(!contexts());
    ward_text_t input = {"alpha\nalphabet\nbeta\n", 20};
    ward_pack_stats_t stats;
    ward_block_t image;
    WARD_CHECK(!ward_pack_build(&input, 1, 3, 4000, &image, &stats));
    unsigned fields = stores;
    WARD_CHECK(fields && stats.words == 3);
    FILE *f = fopen("sample", "wb");
    WARD_CHECK(f && fwrite(image.data, 1, image.capacity, f) == image.capacity && !fclose(f));
    free(image.data);
    /* Every failed field write must discard the entire candidate. */
    for (fail_store = 1; fail_store <= fields; fail_store++) {
        stores = 0;
        WARD_CHECK(ward_pack_build(&input, 1, 3, 4000, &image, &stats) == WARD_INTERNAL);
        WARD_CHECK(!image.data && !image.capacity && stores == fail_store);
    }
    ward_dir_t dir = {open(".", O_RDONLY | O_DIRECTORY), geteuid()};
    ward_leaf_t leaf = {"sample", 6};
    ward_resource_t item;
    WARD_CHECK(dir.fd >= 0);
    WARD_CHECK(ward_dictionary_load(NULL, leaf, 5000, 4000, &item) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_load(&dir, leaf, 5000, 4000, NULL) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_load(&dir, leaf, 5000, WARD_GROUP_BYTES + 1, &item) == WARD_INVALID);
    fail_allocation = 1;
    WARD_CHECK(ward_dictionary_load(&dir, leaf, 5000, 4000, &item) == WARD_NOMEM && !item.object);
    fail_allocation = 0;
    WARD_CHECK(ward_dictionary_load(&dir, leaf, 5000, 4000, &item) == WARD_IO && !item.object);
    /* The first read error wins over close, and a late close failure must
     * discard the entire buffered dictionary even if its initial wipe fails. */
    unsigned before = read_calls;
    unsigned wiped = wipe_calls;
    fallback = 1;
    fail_read = 1;
    WARD_CHECK(ward_dictionary_load(&dir, leaf, 5000, 4000, &item) == WARD_NOMEM && !item.object);
    WARD_CHECK(read_calls == before + 1 && wipe_calls == wiped);
    fail_read = 0;
    WARD_CHECK(ward_dictionary_load(&dir, leaf, 5000, 4000, &item) == WARD_IO && !item.object);
    WARD_CHECK(read_calls == before + 2 && wipe_calls == wiped + 1);
    WARD_CHECK(!close(dir.fd) && !unlink("sample"));
    WARD_CHECK(!chdir("..") && !rmdir(work));
    return 0;
}
