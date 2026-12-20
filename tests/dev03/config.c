#include "engine.h"
#include "ward_test.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int write_text(int root, const char *name, const char *data, size_t length)
{
    int fd = openat(root, name, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    WARD_CHECK(fd >= 0 && write(fd, data, length) == (ssize_t)length);
    WARD_CHECK(close(fd) == 0);
    return 0;
}
#define WRITE(dir, name, data) WARD_CHECK(!write_text(dir, name, data, sizeof(data) - 1))

int main(void)
{
    ward_policy_t p;
    WARD_CHECK(ward_policy_init_default(&p, 2, sizeof(p)) == WARD_INVALID);
    WARD_CHECK(ward_policy_init_default(&p, 1, sizeof(p) - 1) == WARD_INVALID);
    WARD_CHECK(ward_policy_init_default(&p, 1, sizeof(p)) == WARD_OK);
    WARD_CHECK(p.minlen == 8 && p.maxlen == 128 && p.minclass == 3 && p.difok == 3 &&
               p.maxrepeat == 3 && p.maxsequence == 4 && p.usercheck && p.dictcheck && !p.language);
    WARD_CHECK(ward_policy_validate(&p) == WARD_OK);
#define SETTING(key, lo, hi, init)                                                                 \
    p.key = (lo) - 1;                                                                              \
    WARD_CHECK(ward_policy_validate(&p) == WARD_CONFIG);                                           \
    p.key = (hi) + 1;                                                                              \
    WARD_CHECK(ward_policy_validate(&p) == WARD_CONFIG);                                           \
    p.key = init;
#include "settings.def"
#undef SETTING
    p.dcredit = -127;
    WARD_CHECK(ward_policy_validate(&p) == WARD_CONFIG);
    p.dcredit = -126;
    WARD_CHECK(ward_policy_validate(&p) == WARD_OK);
    p.size--;
    WARD_CHECK(ward_policy_validate(&p) == WARD_INVALID);

    char path[] = "native-XXXXXX";
    WARD_CHECK(mkdtemp(path));
    ward_dir_t root = {open(path, O_RDONLY | O_DIRECTORY), getuid()};
    WARD_CHECK(root.fd >= 0 && mkdirat(root.fd, "d", 0700) == 0);
    ward_dir_t parts = {openat(root.fd, "d", O_RDONLY | O_DIRECTORY), getuid()};
    WARD_CHECK(parts.fd >= 0);
    WRITE(parts.fd, "20.conf", "dcredit=-2\nminlen=14\n");
    WRITE(parts.fd, "10.conf", "dcredit=3\nminlen=16\n");
    WRITE(parts.fd, "30.tmp", "invalid");
    WRITE(root.fd, "main", "# comment\r\n  minlen \t= 10 # final\r\n \nmaxlen=12");
    ward_config_t result = {0};
    ward_leaf_t main_file = {"main", 4};
    WARD_CHECK(ward_config_read(&result, root, main_file, &parts) == WARD_OK);
    ward_origin_t last = result.origin[WARD_KEY_minlen];
    WARD_CHECK(result.policy.minlen == 10 && result.policy.dcredit == -2 &&
               result.policy.maxlen == 12);
    WARD_CHECK(!last.fragment && last.line == 2 && last.order == 5 && !strcmp(last.leaf, "main"));
    last = result.origin[WARD_KEY_dcredit];
    WARD_CHECK(last.fragment && last.line == 1 && last.order == 3 && !strcmp(last.leaf, "20.conf"));
    const char *bad[] = {"x=1",
                         "minlen",
                         "minlen=001z",
                         "minlen -2",
                         "minlen=-",
                         "maxlen=7",
                         "minlen=999999999999999",
                         "minlen=0\nminlen=9",
                         "dictcheck=2",
                         "minlen=2\r"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        WARD_CHECK(!write_text(root.fd, "main", bad[i], strlen(bad[i])));
        WARD_CHECK(ward_config_read(&result, root, main_file, NULL) == WARD_CONFIG);
        WARD_CHECK(result.policy.minlen == 10 && result.origin[WARD_KEY_minlen].order == 5);
    }
    WRITE(root.fd, "main", "minlen=10\0x=0");
    WARD_CHECK(ward_config_read(&result, root, main_file, NULL) == WARD_EMBEDDED_NUL);
    char line[4097];
    memset(line, ' ', sizeof(line));
    WARD_CHECK(!write_text(root.fd, "main", line, sizeof(line)));
    WARD_CHECK(ward_config_read(&result, root, main_file, NULL) == WARD_TOO_LARGE);
    static const struct {
        const char *key;
        int lo, hi, initial;
    } keys[] = {
#define SETTING(key, lo, hi, init) {#key, lo, hi, init},
#include "settings.def"
#undef SETTING
    };
    for (size_t i = 0; i < WARD_KEY_COUNT; i++) {
        int values[] = {keys[i].initial, keys[i].lo - 1, keys[i].hi + 1};
        for (size_t j = 0; j < 3; j++) {
            int length = snprintf(line, sizeof(line), "%s=%d", keys[i].key, values[j]);
            WARD_CHECK(length > 0 && (size_t)length < sizeof(line));
            WARD_CHECK(!write_text(root.fd, "main", line, (size_t)length));
            WARD_CHECK(ward_config_read(&result, root, main_file, NULL) ==
                       (j ? WARD_CONFIG : WARD_OK));
            WARD_CHECK(result.origin[i].order == 1);
        }
    }
    WARD_CHECK(ward_config_read(NULL, root, main_file, NULL) == WARD_INVALID);
    WARD_CHECK(ward_config_read(&result, root, (ward_leaf_t){NULL, 1}, NULL) == WARD_INVALID);
    WARD_CHECK(unlinkat(root.fd, "main", 0) == 0);
    WARD_CHECK(ward_config_read(&result, root, main_file, NULL) == WARD_NOENT);
    WARD_CHECK(unlinkat(parts.fd, "10.conf", 0) == 0 && unlinkat(parts.fd, "20.conf", 0) == 0 &&
               unlinkat(parts.fd, "30.tmp", 0) == 0);
    WARD_CHECK(close(parts.fd) == 0 && unlinkat(root.fd, "d", AT_REMOVEDIR) == 0 &&
               close(root.fd) == 0 && rmdir(path) == 0);
    return 0;
}
