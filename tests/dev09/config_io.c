#include "paths.h"
#include "quality.h"
#include "ward_test.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int test_close(int fd);
ward_err_t test_read(ward_dir_t, ward_leaf_t, size_t, ward_blob_t *);
ward_err_t test_list(ward_dir_t, size_t, size_t, ward_names_t *);
ward_err_t test_free(ward_block_t *);
void test_release(void *);

enum { NORMAL, READ_OOM, LIST_OOM, LIST_IO, FREE_ERROR };
static int fault, close_at, calls, releases;
static ward_block_t retained;

int test_close(int fd)
{
    int rc = close(fd);
    if (++calls != close_at)
        return rc;
    errno = EIO;
    return -1;
}

ward_err_t test_read(ward_dir_t dir, ward_leaf_t name, size_t limit, ward_blob_t *out)
{
    return fault == READ_OOM ? WARD_NOMEM : ward_fs_read_file(dir, name, limit, out);
}

ward_err_t test_list(ward_dir_t dir, size_t count, size_t bytes, ward_names_t *out)
{
    if (fault == LIST_OOM || fault == LIST_IO)
        return fault == LIST_OOM ? WARD_NOMEM : WARD_IO;
    return ward_fs_list_conf_suffix(dir, count, bytes, out);
}

ward_err_t test_free(ward_block_t *block)
{
    if (fault != FREE_ERROR)
        return ward_free_zero(block);
    retained = *block;
    return WARD_INTERNAL;
}

void test_release(void *data)
{
    if (!data || retained.data != data || !retained.capacity)
        abort();
    const unsigned char *p = data;
    for (size_t i = 0; i < retained.capacity; i++)
        if (p[i])
            abort();
    releases++;
    retained = (ward_block_t){0};
    free(data);
}

static int paths(void)
{
    ward_dir_t dir;
    ward_leaf_t leaf;
    char large[WARD_INPUT_MAX + 2];
    memset(large, 'x', sizeof(large));
    large[sizeof(large) - 1] = 0;
    WARD_CHECK(compat_parent(NULL, &dir, &leaf) == WARD_INVALID);
    WARD_CHECK(compat_parent(large, &dir, &leaf) == WARD_INVALID);
    large[WARD_NAME_CAP] = 0;
    WARD_CHECK(compat_parent(large, &dir, &leaf) == WARD_INVALID);
    WARD_CHECK(!mkdir("ab", 0700));
    calls = 0;
    close_at = 1;
    WARD_CHECK(compat_parent("ab/main", &dir, &leaf) == WARD_IO && calls == 2);
    calls = 0;
    WARD_CHECK(compat_parent("missing/main", &dir, &leaf) == WARD_NOENT && calls == 1);
    close_at = 0;
    WARD_CHECK(!compat_parent("ab/main", &dir, &leaf) && leaf.length == 4);
    WARD_CHECK(!close(dir.fd) && !rmdir("ab"));
    return 0;
}

static int config(pwquality_settings_t *s, int mode, int fail_close)
{
    fault = mode;
    calls = 0;
    close_at = fail_close;
    return pwquality_read_config(s, "main", NULL);
}

static int write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    WARD_CHECK(f);
    int rc = fputs(text, f);
    WARD_CHECK(!fclose(f) && rc >= 0);
    return 0;
}

static int check_config(int code, int expected)
{
    pwquality_settings_t *s = pwquality_default_settings();
    WARD_CHECK(s && !pwquality_set_int_value(s, PWQ_SETTING_MIN_LENGTH, 9));
    WARD_CHECK(config(s, NORMAL, 0) == code);
    int value = 0;
    WARD_CHECK(!pwquality_get_int_value(s, PWQ_SETTING_MIN_LENGTH, &value) && value == expected);
    pwquality_free_settings(s);
    return 0;
}

static int fragments(void)
{
    WARD_CHECK(!mkdir("main.d", 0700));
    WARD_CHECK(!write_file("main.d/.conf", "minlen=13\n"));
    ward_dir_t dir;
    ward_leaf_t leaf;
    ward_names_t list;
    WARD_CHECK(!compat_parent("main.d/.conf", &dir, &leaf));
    WARD_CHECK(!ward_fs_list_conf_d(dir, 1, 6, &list) && !list.count && !list.bytes);
    ward_fs_free_names(&list);
    WARD_CHECK(ward_fs_list_conf_suffix(dir, 0, 6, &list) == WARD_TOO_LARGE && !list.names);
    WARD_CHECK(ward_fs_list_conf_suffix(dir, 1, 5, &list) == WARD_TOO_LARGE && !list.names);
    WARD_CHECK(!ward_fs_list_conf_suffix(dir, 1, 6, &list) && list.count == 1 && list.bytes == 6 &&
               !strcmp(list.names[0], ".conf"));
    ward_fs_free_names(&list);
    WARD_CHECK(!close(dir.fd));
    WARD_CHECK(!write_file("main.d/-.conf", "minlen=11\n"));
    WARD_CHECK(!write_file("main.d/a.conf.conf", "minlen=21\n"));
    WARD_CHECK(!write_file("main.d/b.config.conf", "minlen=23\n"));
    /* Missing explicit main leaves earlier assignments in place. */
    WARD_CHECK(!check_config(PWQ_ERROR_CFGFILE_OPEN, 13));
    WARD_CHECK(!write_file("main", "# fragments only\n") && !check_config(0, 13));
    WARD_CHECK(!write_file("main.d/0.conf", "minlen=15\n") && !check_config(0, 15));
    WARD_CHECK(!write_file("main", "minlen=17\n") && !check_config(0, 17));
    WARD_CHECK(!write_file("main.d/0.conf", "minlen=19\n=bad\n"));
    WARD_CHECK(!check_config(PWQ_ERROR_UNKNOWN_SETTING, 19));
    WARD_CHECK(!unlink("main.d/0.conf") && !unlink("main.d/b.config.conf"));
    /* Reject unsafe suffix candidates before applying any fragment, even
     * if the compatibility filter would skip its contents. */
    WARD_CHECK(!unlink("main.d/a.conf.conf") && !symlink("-.conf", "main.d/a.conf.conf"));
    WARD_CHECK(!check_config(PWQ_ERROR_CFGFILE_OPEN, 9) && !unlink("main.d/a.conf.conf"));
    WARD_CHECK(!unlink("main.d/.conf") && !symlink("-.conf", "main.d/.conf"));
    WARD_CHECK(!check_config(PWQ_ERROR_CFGFILE_OPEN, 9) && !unlink("main.d/.conf"));
    WARD_CHECK(!unlink("main.d/-.conf") && !rmdir("main.d"));
    WARD_CHECK(!mkdir("other", 0700) && !symlink("other", "main.d"));
    WARD_CHECK(!check_config(PWQ_ERROR_CFGFILE_OPEN, 9));
    WARD_CHECK(!unlink("main.d") && !rmdir("other") && !unlink("main"));
    return 0;
}

int main(void)
{
    char work[] = "io-XXXXXX";
    umask(0077);
    WARD_CHECK(mkdtemp(work) && !chdir(work));
    WARD_CHECK(!paths() && !fragments());
    pwquality_settings_t *s = pwquality_default_settings();
    WARD_CHECK(s && !mkdir("main.d", 0700));
    WARD_CHECK(!write_file("main", "\tminlen\t= 15\r\nlocal_users_only\n"));
    WARD_CHECK(!config(s, NORMAL, 0) && calls == 2);
    int minlen = 0;
    WARD_CHECK(!pwquality_get_int_value(s, PWQ_SETTING_MIN_LENGTH, &minlen) && minlen == 15);
    WARD_CHECK(config(s, READ_OOM, 0) == PWQ_ERROR_MEM_ALLOC);
    WARD_CHECK(config(s, LIST_OOM, 1) == PWQ_ERROR_MEM_ALLOC && calls == 2);
    WARD_CHECK(config(s, LIST_IO, 0) == PWQ_ERROR_CFGFILE_OPEN);
    WARD_CHECK(config(s, NORMAL, 1) == PWQ_ERROR_CFGFILE_OPEN && calls == 2);
    WARD_CHECK(config(s, NORMAL, 2) == PWQ_ERROR_CFGFILE_OPEN && calls == 2);
    WARD_CHECK(config(s, FREE_ERROR, 0) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(releases == 1 && !retained.data);
    WARD_CHECK(!write_file("main", "=oops\nminlen=30\n"));
    WARD_CHECK(config(s, FREE_ERROR, 2) == PWQ_ERROR_UNKNOWN_SETTING);
    WARD_CHECK(!pwquality_get_int_value(s, PWQ_SETTING_MIN_LENGTH, &minlen) && minlen == 15);
    WARD_CHECK(releases == 2 && !retained.data);
    char text[Q_OPTION_MAX + 2];
    memset(text, 'x', sizeof(text));
    text[sizeof(text) - 1] = 0;
    WARD_CHECK(!write_file("main", text) && config(s, NORMAL, 0) == PWQ_ERROR_CFGFILE_MALFORMED);
    pwquality_free_settings(s);
    WARD_CHECK(!unlink("main") && !rmdir("main.d"));
    WARD_CHECK(!chdir("..") && !rmdir(work));
    return 0;
}
