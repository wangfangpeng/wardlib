#include <pwquality.h>
#include "ward_test.h"
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_file(const char *path, const char *data, size_t length)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return 1;
    size_t n = fwrite(data, 1, length, f);
    return fclose(f) || n != length;
}
#define WRITE(p, d) WARD_CHECK(!write_file(p, d, sizeof(d) - 1))

static int get(pwquality_settings_t *s, int key)
{
    int value;
    return pwquality_get_int_value(s, key, &value) ? INT_MAX : value;
}

static int check_diagnostic(pwquality_settings_t *s)
{
    WARD_CHECK(!pwquality_set_option(s, "minlen=8"));
    WARD_CHECK(!pwquality_set_option(s, "dictcheck=0"));
    WARD_CHECK(!pwquality_set_option(s, "usercheck=0"));
    const char *expected = "The password is shorter than 8 characters";
    char guard[] = "XYZ";
    const struct {
        char *buffer;
        size_t capacity;
    } cases[] = {{guard + 1, 0}, {NULL, 1}};
    void *aux = NULL;
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        int code = pwquality_check(s, "aaaa", NULL, NULL, &aux);
        WARD_CHECK(code == PWQ_ERROR_MIN_LENGTH && aux);
        const char *text = pwquality_strerror(cases[i].buffer, cases[i].capacity, code, aux);
        aux = NULL;
        WARD_CHECK(!memcmp(guard, "XYZ", sizeof(guard)));
        WARD_CHECK(text && text != guard + 1 && !strcmp(text, expected));
    }
    const char *literal = pwquality_strerror(guard + 1, 0, PWQ_ERROR_MIN_LENGTH, NULL);
    WARD_CHECK(!memcmp(guard, "XYZ", sizeof(guard)));
    WARD_CHECK(literal && literal != guard + 1 && !strcmp(literal, "The password is too short"));
    return 0;
}

static int read_config(pwquality_settings_t *s)
{
    void *aux = s;
    WARD_CHECK(pwquality_read_config(s, "missing", &aux) == PWQ_ERROR_CFGFILE_OPEN && !aux);
    WARD_CHECK(!mkdir("test.conf.d", 0700));
    WRITE("test.conf.d/20.conf", "minlen=25\n");
    WRITE("test.conf.d/10.conf", "minlen=20\n");
    WRITE("test.conf.d/other", "minlen=30\n");
    WRITE("test.conf", "minlen=15");
    WARD_CHECK(!chmod("test.conf.d", 0777));
    WARD_CHECK(pwquality_read_config(s, "test.conf", NULL) == -3);
    WARD_CHECK(!chmod("test.conf.d", 0700));
    WARD_CHECK(!chmod("test.conf.d/10.conf", 0666));
    WARD_CHECK(pwquality_read_config(s, "test.conf", NULL) == -3);
    WARD_CHECK(!chmod("test.conf.d/10.conf", 0600));
    WARD_CHECK(!symlink("test.conf.d", "alias"));
    const char *invalid[] = {
        "alias/20.conf",        "./test.conf",           "test.conf.d/../test.conf",
        "test.conf.d//20.conf", "test.conf.d/./20.conf", "test.conf.d/"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++)
        WARD_CHECK(pwquality_read_config(s, invalid[i], NULL) == -3);
    WARD_CHECK(!unlink("alias"));
    WARD_CHECK(!pwquality_read_config(s, "test.conf.d/10.conf", NULL) && get(s, 3) == 20);
    WARD_CHECK(!mkdir("tree", 0700) && !mkdir("tree/sub", 0700));
    WRITE("tree/sub/main", "retry=2");
    WARD_CHECK(!chmod("tree", 0777) && pwquality_read_config(s, "tree/sub/main", NULL) == -3);
    WARD_CHECK(!chmod("tree", 0700) && !unlink("tree/sub/main") && !rmdir("tree/sub") &&
               !rmdir("tree"));
    WRITE("test.conf", "unknown=4\n");
    WARD_CHECK(pwquality_read_config(s, "test.conf", &aux) == -5 && aux && get(s, 3) == 25);
    char buf[256];
    WARD_CHECK(!strcmp(pwquality_strerror(buf, sizeof(buf), -5, aux), "Unknown setting - unknown"));
    aux = NULL;
    WRITE("test.conf", " MINLEN = 9 # comment\r\nminclass=bad");
    WARD_CHECK(pwquality_read_config(s, "test.conf", &aux) == -2 && aux && get(s, 3) == 9);
    WARD_CHECK(
        !strcmp(pwquality_strerror(NULL, 0, -2, aux), "Bad integer value of setting - minclass"));
    aux = NULL;
    const char expected[] = "Bad integer value of setting - minclass";
    const size_t caps[] = {0, 1, 2, 3, sizeof(expected) - 1, sizeof(expected)};
    for (size_t i = 0; i < sizeof(caps) / sizeof(*caps); i++) {
        size_t cap = caps[i];
        WARD_CHECK(pwquality_read_config(s, "test.conf", &aux) == -2 && aux);
        memset(buf, 'X', sizeof(buf));
        const char *message = pwquality_strerror(buf + 1, cap, -2, aux);
        aux = NULL;
        WARD_CHECK(buf[0] == 'X' && buf[cap + 1] == 'X');
        if (cap)
            WARD_CHECK(message == buf + 1 && !buf[cap] && !memcmp(message, expected, cap - 1));
        else
            WARD_CHECK(message && message != buf + 1 && !strcmp(message, expected));
    }
    WRITE("test.conf", "\n# data\nminlen 13\nenforce_for_root=0\nlocal_users_only=0");
    WARD_CHECK(!pwquality_read_config(s, "test.conf", &aux) && !aux && get(s, 3) == 13 &&
               get(s, 19) == 1 && get(s, 20) == 1);
    WRITE("test.conf", "minlen=14\0\n");
    WARD_CHECK(pwquality_read_config(s, "test.conf", NULL) == -4);
    WRITE("test.conf", "=bad");
    WARD_CHECK(pwquality_read_config(s, "test.conf", &aux) == PWQ_ERROR_UNKNOWN_SETTING && aux);
    WARD_CHECK(!strcmp(pwquality_strerror(buf, sizeof(buf), PWQ_ERROR_UNKNOWN_SETTING, aux),
                       "Unknown setting - "));
    aux = NULL;
    WARD_CHECK(!unlink("test.conf") && !symlink("test.conf.d/20.conf", "test.conf"));
    WARD_CHECK(pwquality_read_config(s, "test.conf", NULL) == -3);
    WARD_CHECK(!unlink("test.conf") && !unlink("test.conf.d/20.conf") &&
               !unlink("test.conf.d/10.conf") && !unlink("test.conf.d/other") &&
               !rmdir("test.conf.d"));
    return 0;
}

int main(void)
{
    pwquality_settings_t *a = pwquality_default_settings(), *b = pwquality_default_settings();
    WARD_CHECK(a && b && a != b);
    int defaults[] = {-1, 1, -1, 8, 0, 0, 0, 0, 0, 0, -1, 0, 0, -1, 0, 1, 1, 1, 1, 0, 0, 0, -1};
    for (int k = 0; k <= 22; k++) {
        int val = 100;
        if (defaults[k] < 0) {
            WARD_CHECK(pwquality_get_int_value(a, k, &val) == -6 && val == 100);
            WARD_CHECK(pwquality_set_int_value(a, k, 0) == -6);
        } else {
            WARD_CHECK(get(a, k) == defaults[k]);
            WARD_CHECK(!pwquality_set_int_value(a, k, -8) && get(a, k) == (k == 3 ? 6 : -8));
            WARD_CHECK(!pwquality_set_int_value(a, k, 5000) && get(a, k) == (k == 8 ? 4 : 5000));
            WARD_CHECK(get(b, k) == defaults[k]);
        }
    }
    WARD_CHECK(!pwquality_set_option(a, "MINLEN=+09") && get(a, 3) == 9);
    WARD_CHECK(!pwquality_set_option(a, "minlen= 12") && get(a, 3) == 12);
    WARD_CHECK(pwquality_set_option(a, "minlen=8 ") == -2 && get(a, 3) == 12);
    WARD_CHECK(pwquality_set_option(a, "minlen=2147483647") == -2);
    WARD_CHECK(pwquality_set_option(a, "minlen=0x10") == -2);
    WARD_CHECK(pwquality_set_option(a, "minlen") == -2);
    WARD_CHECK(pwquality_set_option(a, "minlen = 4") == -5);
    WARD_CHECK(!pwquality_set_option(a, "dictpath=") &&
               !pwquality_set_option(a, "badwords=one two"));
    WARD_CHECK(!pwquality_set_option(a, "local_users_only=no") && get(a, 20) == 1);
    WARD_CHECK(!pwquality_set_option(a, "usersubstr=3") && get(a, 21) == 3);
    WARD_CHECK(!strcmp(pwquality_strerror(NULL, 0, INT_MIN, NULL), "Unknown error"));
    WARD_CHECK(!strcmp(pwquality_strerror(NULL, 0, -29, NULL),
                       "The password contains too long of a monotonic character sequence"));
    WARD_CHECK(!read_config(b));
    WARD_CHECK(!check_diagnostic(b));
    pwquality_free_settings(a);
    pwquality_free_settings(b);
    return 0;
}
