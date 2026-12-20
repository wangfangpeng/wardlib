#include "pack.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Offline utility. Caller controls ancestor paths and serializes publication.
 * Only trusted regular files in trusted directories, no implicit stdin. */
static ward_err_t locate(const char *path, ward_dir_t *dir, ward_leaf_t *name)
{
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    if (!*base)
        return WARD_INVALID;
    *name = (ward_leaf_t){base, strlen(base)};
    char *parent = slash ? strndup(path, slash == path ? 1u : (size_t)(slash - path)) : NULL;
    if (slash && !parent)
        return WARD_NOMEM;
    int fd = open(slash ? parent : ".", O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
    free(parent);
    if (fd < 0)
        return WARD_IO;
    *dir = (ward_dir_t){fd, geteuid()};
    return WARD_OK;
}

static ward_err_t compile_files(const char *output, char **paths, size_t count)
{
    ward_dir_t dst;
    ward_leaf_t target;
    ward_err_t e = locate(output, &dst, &target);
    if (e)
        return e;
    ward_file_t existing;
    e = ward_fs_open_file(dst, target, WARD_GROUP_BYTES, &existing);
    ward_publish_t plan = {.group = getegid(), .mode = 0600};
    if (e == WARD_NOENT)
        e = WARD_OK;
    else if (!e) {
        plan.expected = &existing.info;
        if (close(existing.fd))
            e = WARD_IO;
    }
    ward_text_t inputs[PACK_SOURCES] = {0};
    ward_blob_t buffers[PACK_SOURCES] = {0};
    size_t left = PACK_INPUT_BYTES;
    for (size_t i = 0; !e && i < count; i++) {
        ward_dir_t dir;
        ward_leaf_t name;
        e = locate(paths[i], &dir, &name);
        if (e)
            break;
        e = ward_fs_read_file(dir, name, left, &buffers[i]);
        if (close(dir.fd) && !e)
            e = WARD_IO;
        if (e)
            break;
        if (plan.expected && existing.info.st_ino == buffers[i].info.st_ino &&
            existing.info.st_dev == buffers[i].info.st_dev) {
            e = WARD_INVALID;
            break;
        }
        left -= buffers[i].length;
        inputs[i] = (ward_text_t){buffers[i].block.data, buffers[i].length};
    }
    ward_block_t image = {0};
    ward_pack_stats_t stats = {0};
    if (!e)
        e = ward_pack_build(inputs, count, 3, WARD_DEFAULT_FILE, &image, &stats);
    for (size_t i = 0; i < count; i++) {
        ward_block_t *block = &buffers[i].block;
        ward_err_t wipe = ward_free_zero(block);
        if (wipe) {
            volatile unsigned char *bytes = block->data;
            for (size_t j = 0; j < block->capacity; j++)
                bytes[j] = 0;
            free(block->data);
            if (!e)
                e = wipe;
        }
    }
    ward_publish_result_t result = {0};
    if (!e)
        e = ward_fs_atomic_write(dst, target, image.data, image.capacity, plan, &result);
    if (result.state == WARD_VERIFY)
        e = WARD_UNCERTAIN;
    if (close(dst.fd) && !e)
        e = WARD_UNCERTAIN;
    if (result.cleanup_errno)
        fputs("ward-pack: cleanup required\n", stderr);
    if (!e)
        printf("version=1 inputs=%zu lines=%zu short=%zu long=%zu duplicates=%zu words=%zu "
               "blocks=%zu bytes=%zu\n",
               count, stats.lines, stats.short_words, stats.long_words, stats.duplicates,
               stats.words, stats.blocks, image.capacity);
    free(image.data);
    return e;
}

int main(int argc, char **argv)
{
    if (argc < 4 || argc > 3 + PACK_SOURCES || strcmp(argv[1], "-o")) {
        fputs("usage: ward-pack -o OUT INPUT...\n", stderr);
        return 2;
    }
    ward_err_t e = compile_files(argv[2], argv + 3, (size_t)argc - 3u);
    if (e) {
        fputs("ward-pack: ", stderr);
        fputs(ward_err_name(e), stderr);
        fputc('\n', stderr);
    }
    return e == WARD_OK ? 0 : e == WARD_UNCERTAIN ? 3 : 1;
}
