#include "pack.h"
#include "ward_test.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int publish(ward_dir_t dir, const char *word, int corrupt)
{
    ward_block_t image;
    ward_pack_stats_t stats;
    ward_text_t input = {word, strlen(word)};
    WARD_CHECK(!ward_pack_build(&input, 1, 3, 4000, &image, &stats));
    if (corrupt)
        ((char *)image.data)[0] = 0;
    ward_leaf_t name = {"data", 4};
    ward_file_t file;
    ward_err_t e = ward_fs_open_file(dir, name, 4000, &file);
    ward_publish_t opts = {.group = getgid(), .mode = 0600};
    if (!e) {
        opts.expected = &file.info;
        WARD_CHECK(!close(file.fd));
    } else
        WARD_CHECK(e == WARD_NOENT);
    ward_publish_result_t result;
    WARD_CHECK(!ward_fs_atomic_write(dir, name, image.data, image.capacity, opts, &result));
    free(image.data);
    return 0;
}
static int lookup(const ward_snapshot_t *s, const char *word)
{
    int found = 0;
    WARD_CHECK(!ward_dictionary_find(ward_snapshot_dict(s, 0), (ward_text_t){word, strlen(word)}, 0,
                                     0, &found));
    WARD_CHECK(found);
    return 0;
}

int main(void)
{
    char path[] = "dict-XXXXXX";
    WARD_CHECK(mkdtemp(path));
    ward_dir_t dir = {open(path, O_RDONLY | O_DIRECTORY), getuid()};
    WARD_CHECK(dir.fd >= 0 && !publish(dir, "alpha", 0));
    ward_leaf_t name = {"data", 4};
    ward_resource_t resource;
    WARD_CHECK(ward_dictionary_load(&dir, name, 1, 50, NULL) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_load(NULL, name, 1, 50, &resource) == WARD_INVALID);
    WARD_CHECK(ward_dictionary_load(&dir, name, 1, WARD_GROUP_BYTES + 1, &resource) ==
               WARD_INVALID);
    WARD_CHECK(ward_dictionary_load(&dir, (ward_leaf_t){"ghost", 5}, 5000, 5000, &resource) ==
               WARD_NOENT);
    int empty = openat(dir.fd, "empty", O_WRONLY | O_CREAT | O_EXCL, 0600);
    WARD_CHECK(empty >= 0 && !close(empty));
    WARD_CHECK(ward_dictionary_load(&dir, (ward_leaf_t){"empty", 5}, 5000, 5000, &resource) ==
               WARD_CORRUPT);
    WARD_CHECK(!unlinkat(dir.fd, "empty", 0));
    WARD_CHECK(!ward_dictionary_load(&dir, name, 5000, 5000, &resource));
    size_t charge = resource.bytes;
    resource.release(resource.object);
    WARD_CHECK(ward_dictionary_load(&dir, name, charge - 1, 5000, &resource) == WARD_BUSY);
    WARD_CHECK(!ward_dictionary_load(&dir, name, charge, 5000, &resource));
    resource.release(resource.object);
    WARD_CHECK(ward_dictionary_load(&dir, name, 1, 3000, &resource) == WARD_BUSY &&
               !resource.object);
    WARD_CHECK(ward_dictionary_load(&dir, name, 5000, 20, &resource) == WARD_RESOURCE_LIMIT);
    ward_policy_t p;
    ward_ctx_t *ctx = NULL;
    ward_report_t report;
    size_t id;
    WARD_CHECK(!ward_policy_init_default(&p, 1, sizeof(p)));
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx));
    WARD_CHECK(!ward_ctx_add_dict(ctx, name, 0, &id));
    WARD_CHECK(!ward_ctx_finalize_load(ctx, ward_dictionary_load, &dir, &report));
    const ward_snapshot_t *old, *now;
    WARD_CHECK(!ward_snapshot_acquire(ctx, &old));
    WARD_CHECK(!publish(dir, "bravo", 1));
    WARD_CHECK(ward_reload(ctx, ward_dictionary_load, &dir, &report) == WARD_CORRUPT &&
               report.generation == 1);
    WARD_CHECK(!ward_snapshot_acquire(ctx, &now) && !lookup(now, "alpha"));
    ward_snapshot_release(now);
    WARD_CHECK(!publish(dir, "bravo", 0));
    WARD_CHECK(!ward_reload(ctx, ward_dictionary_load, &dir, &report) && report.generation == 2);
    WARD_CHECK(!ward_snapshot_acquire(ctx, &now) && !lookup(now, "bravo") && !lookup(old, "alpha"));
    ward_snapshot_release(now);
    ward_snapshot_release(old);
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    WARD_CHECK(!unlinkat(dir.fd, "data", 0) && !close(dir.fd) && !rmdir(path));
    return 0;
}
