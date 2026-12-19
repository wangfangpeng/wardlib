#include "fixture.h"

#include <stdio.h>

static int reads(ward_dir_t dir)
{
    ward_blob_t b;
    ward_file_t file;
    const char raw[] = {'v', 'a', 'l'};
    ward_leaf_t leaf = {raw, sizeof(raw)};
    WARD_CHECK(ward_fs_read_file(dir, leaf, 8, &b) == WARD_NOENT);
    WARD_CHECK(seed_file(dir, "val", "first"));
    WARD_CHECK(ward_fs_read_file(dir, leaf, 4, &b) == WARD_TOO_LARGE && !b.block.data);
    WARD_CHECK(ward_fs_open_file(dir, leaf, 5, &file) == WARD_OK);
    WARD_CHECK((fcntl(file.fd, F_GETFD) & FD_CLOEXEC) != 0);
    WARD_CHECK(lseek(file.fd, 4, SEEK_SET) == 4);
    WARD_CHECK(ward_fs_read_opened(&file, &b) == WARD_OK && b.length == 5);
    WARD_CHECK(b.info.st_ino == file.info.st_ino && memcmp(b.block.data, "first", 6) == 0);
    WARD_CHECK(ward_free_zero(&b.block) == WARD_OK);
    WARD_CHECK(seed_file(dir, "next", "other"));
    WARD_CHECK(renameat(dir.fd, "next", dir.fd, "val") == 0);
    ward_err_t status = ward_fs_read_opened(&file, &b);
    WARD_CHECK(status == WARD_CONCURRENT_MOD ||
               (status == WARD_OK && b.length == 5 && memcmp(b.block.data, "first", 6) == 0));
    WARD_CHECK(ward_free_zero(&b.block) == WARD_OK && close(file.fd) == 0);
    WARD_CHECK(matches(dir, leaf, "other"));
    WARD_CHECK(ward_fs_open_file(dir, leaf, 5, &file) == WARD_OK);
    int fd = openat(dir.fd, "val", O_WRONLY | O_TRUNC | O_CLOEXEC);
    WARD_CHECK(fd >= 0 && close(fd) == 0);
    WARD_CHECK(ward_fs_read_opened(&file, &b) == WARD_CONCURRENT_MOD && !b.block.data);
    WARD_CHECK(close(file.fd) == 0 && matches(dir, leaf, ""));
    WARD_CHECK(unlinkat(dir.fd, "val", 0) == 0);
    return 0;
}

static int invalid(ward_dir_t dir)
{
    ward_blob_t b;
    ward_file_t file;
    ward_leaf_t names[] = {LEAF("."), LEAF(".."), LEAF("/x"), LEAF("a/b"), LEAF(""), {NULL, 1}};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        file.fd = 12;
        WARD_CHECK(ward_fs_open_file(dir, names[i], 1, &file) == WARD_INVALID && file.fd == -1);
    }
    WARD_CHECK(ward_fs_open_file(dir, LEAF("x"), 0, NULL) == WARD_INVALID);
    WARD_CHECK(ward_fs_read_opened(NULL, &b) == WARD_INVALID);
    WARD_CHECK(ward_fs_read_opened(NULL, NULL) == WARD_INVALID);
    WARD_CHECK(ward_fs_read_opened(&(ward_file_t){.fd = -1}, &b) == WARD_INVALID);
    WARD_CHECK(ward_fs_read_opened(&(ward_file_t){.fd = dir.fd}, &b) == WARD_INVALID);
    WARD_CHECK(ward_fs_list_conf_d(dir, 0, 0, NULL) == WARD_INVALID);
    ward_names_t list;
    WARD_CHECK(ward_fs_list_conf_d((ward_dir_t){-1, 0}, 0, 0, &list) == WARD_INVALID);
    WARD_CHECK(ward_fs_list_conf_d((ward_dir_t){dir.fd, (uid_t)-1}, 0, 0, &list) == WARD_INVALID);
    WARD_CHECK(ward_fs_read_file(dir, LEAF("x"), 0, NULL) == WARD_INVALID);
    WARD_CHECK(ward_fs_open_file(dir, LEAF("a\0b"), 1, &file) == WARD_EMBEDDED_NUL);
    WARD_CHECK(ward_fs_open_file(dir, (ward_leaf_t){"x", SIZE_MAX}, 1, &file) == WARD_TOO_LARGE);
    WARD_CHECK(ward_fs_read_file((ward_dir_t){-1, 0}, LEAF("x"), 1, &b) == WARD_INVALID);
    WARD_CHECK(ward_fs_read_file((ward_dir_t){dir.fd, dir.owner ^ 1u}, LEAF("x"), 1, &b) ==
               WARD_TRUST);
    WARD_CHECK(fchmod(dir.fd, 0777) == 0);
    WARD_CHECK(ward_fs_read_file(dir, LEAF("x"), 1, &b) == WARD_TRUST);
    WARD_CHECK(fchmod(dir.fd, 0700) == 0);
    return 0;
}

static int fragments(ward_dir_t dir)
{
    ward_names_t list;
    WARD_CHECK(ward_fs_list_conf_d(dir, 0, 0, &list) == WARD_OK && list.count == 0);
    WARD_CHECK(seed_file(dir, "z.conf", "later") && seed_file(dir, "A.conf", "first"));
    WARD_CHECK(seed_file(dir, ".conf", ""));
    WARD_CHECK(seed_file(dir, ".ward-abc", "") && seed_file(dir, "z.conf.bak", ""));
    WARD_CHECK(ward_fs_list_conf_d(dir, 1, 14, &list) == WARD_TOO_LARGE && !list.names);
    WARD_CHECK(ward_fs_list_conf_d(dir, 2, 13, &list) == WARD_TOO_LARGE && !list.names);
    for (int i = 0; i < 2; ++i) {
        WARD_CHECK(ward_fs_list_conf_d(dir, 2, 14, &list) == WARD_OK);
        WARD_CHECK(list.count == 2 && list.bytes == 14);
        WARD_CHECK(strcmp(list.names[0], "A.conf") == 0 && strcmp(list.names[1], "z.conf") == 0);
        ward_fs_free_names(&list);
        ward_fs_free_names(&list);
        WARD_CHECK(!list.names && !list.count && !list.bytes);
    }
    WARD_CHECK(fchmodat(dir.fd, "z.conf", 0666, 0) == 0);
    WARD_CHECK(ward_fs_list_conf_d(dir, 3, 90, &list) == WARD_TRUST && !list.names);
    WARD_CHECK(unlinkat(dir.fd, "z.conf", 0) == 0);
    WARD_CHECK(symlinkat("A.conf", dir.fd, "z.conf") == 0);
    ward_blob_t b;
    WARD_CHECK(ward_fs_read_file(dir, LEAF("z.conf"), 100, &b) == WARD_TRUST);
    WARD_CHECK(ward_fs_list_conf_d(dir, 3, 90, &list) == WARD_TRUST && !list.names);
    WARD_CHECK(unlinkat(dir.fd, "z.conf", 0) == 0);
    WARD_CHECK(mkfifoat(dir.fd, "z.conf", 0600) == 0);
    WARD_CHECK(ward_fs_read_file(dir, LEAF("z.conf"), 100, &b) == WARD_TRUST);
    WARD_CHECK(ward_fs_list_conf_d(dir, 3, 90, &list) == WARD_TRUST && !list.names);
    WARD_CHECK(unlinkat(dir.fd, "z.conf", 0) == 0 && unlinkat(dir.fd, "A.conf", 0) == 0);
    WARD_CHECK(unlinkat(dir.fd, ".conf", 0) == 0);
    WARD_CHECK(unlinkat(dir.fd, ".ward-abc", 0) == 0 && unlinkat(dir.fd, "z.conf.bak", 0) == 0);
    return 0;
}

static int multi_chunk(ward_dir_t dir)
{
    const size_t length = 65537;
    unsigned char *data = malloc(length);
    WARD_CHECK(data != NULL);
    memset(data, 0xa5, length);
    data[length - 1] = 0x7e;
    ward_publish_t opt = {NULL, getegid(), 0600};
    ward_publish_result_t r;
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("big"), data, length, opt, &r) == WARD_OK);
    ward_blob_t b;
    WARD_CHECK(ward_fs_read_file(dir, LEAF("big"), length, &b) == WARD_OK);
    WARD_CHECK(b.length == length && b.block.capacity == length + 1);
    WARD_CHECK(memcmp(b.block.data, data, length) == 0 &&
               ((unsigned char *)b.block.data)[length] == 0);
    free(data);
    WARD_CHECK(ward_free_zero(&b.block) == WARD_OK && unlinkat(dir.fd, "big", 0) == 0);
    return 0;
}

static int publish(ward_dir_t dir)
{
    ward_publish_t opt = {NULL, getegid(), 0640};
    ward_publish_result_t r;
    ward_leaf_t leaf = LEAF("out");
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, NULL, 1, opt, &r) == WARD_INVALID &&
               r.state == WARD_UNPUBLISHED);
    WARD_CHECK(ward_fs_atomic_write(dir, LEAF("../out"), NULL, 0, opt, &r) == WARD_INVALID);
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, NULL, 0, opt, NULL) == WARD_INVALID);
    ward_publish_t invalid_group = {NULL, (gid_t)-1, 0600};
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, NULL, 0, invalid_group, &r) == WARD_INVALID);
    opt.mode = 0666;
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, NULL, 0, opt, &r) == WARD_INVALID);
    opt.mode = 0640;
    ward_dir_t wrong = {dir.fd, dir.owner ^ 1u};
    WARD_CHECK(ward_fs_atomic_write(wrong, leaf, NULL, 0, opt, &r) == WARD_TRUST &&
               r.state == WARD_UNPUBLISHED);
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, NULL, 0, opt, &r) == WARD_OK &&
               r.state == WARD_DURABLE);
    WARD_CHECK(r.cause_errno == 0 && r.cleanup_errno == 0 && matches(dir, leaf, ""));
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, "X", 1, opt, &r) == WARD_CONCURRENT_MOD);
    ward_blob_t b;
    WARD_CHECK(ward_fs_read_file(dir, leaf, 0, &b) == WARD_OK);
    WARD_CHECK((b.info.st_mode & 07777) == 0640 && b.info.st_gid == getegid());
    opt.expected = &b.info;
    WARD_CHECK(ward_free_zero(&b.block) == WARD_OK);
    const char data[] = {'A', 0, 'B'};
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, data, sizeof(data), opt, &r) == WARD_OK &&
               r.state == WARD_DURABLE);
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, NULL, 0, opt, &r) == WARD_CONCURRENT_MOD &&
               r.state == WARD_UNPUBLISHED);
    WARD_CHECK(ward_fs_read_file(dir, leaf, 3, &b) == WARD_OK && b.length == 3 &&
               b.block.capacity == 4);
    WARD_CHECK(memcmp(b.block.data, "A\0B", 4) == 0 && ward_free_zero(&b.block) == WARD_OK);
    WARD_CHECK(unlinkat(dir.fd, "out", 0) == 0);
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, NULL, 0, opt, &r) == WARD_CONCURRENT_MOD);
    WARD_CHECK(symlinkat("other", dir.fd, "out") == 0);
    WARD_CHECK(ward_fs_atomic_write(dir, leaf, NULL, 0, opt, &r) == WARD_TRUST);
    WARD_CHECK(unlinkat(dir.fd, "out", 0) == 0);
    return 0;
}

int main(void)
{
    char path[] = "files-XXXXXX";
    WARD_CHECK(mkdtemp(path) != NULL);
    ward_dir_t dir = {open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC), geteuid()};
    WARD_CHECK(dir.fd >= 0 && fchmod(dir.fd, 0700) == 0);
    WARD_CHECK(invalid(dir) == 0 && reads(dir) == 0 && fragments(dir) == 0 && publish(dir) == 0);
    WARD_CHECK(multi_chunk(dir) == 0);
    WARD_CHECK(close(dir.fd) == 0 && rmdir(path) == 0);
    return 0;
}
