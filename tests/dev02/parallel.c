#include "fixture.h"

#include <pthread.h>

static void *reader(void *input)
{
    const ward_dir_t dir = *(const ward_dir_t *)input;
    for (size_t i = 0; i < 100; ++i) {
        ward_names_t names;
        if (ward_fs_list_conf_d(dir, 2, 14, &names) != WARD_OK) {
            return input;
        }
        int ok = names.count == 2 && strcmp(names.names[0], "a.conf") == 0 &&
                 strcmp(names.names[1], "b.conf") == 0;
        ward_fs_free_names(&names);
        unsigned char data[32];
        if (!ok || !matches(dir, LEAF("b.conf"), "value") ||
            ward_rand_bytes(data, sizeof(data)) != WARD_OK ||
            ward_memzero(data, sizeof(data)) != WARD_OK) {
            return input;
        }
    }
    return NULL;
}

int main(void)
{
    char path[] = "parallel-XXXXXX";
    WARD_CHECK(mkdtemp(path) != NULL);
    ward_dir_t dir = {open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC), geteuid()};
    WARD_CHECK(dir.fd >= 0 && fchmod(dir.fd, 0700) == 0);
    WARD_CHECK(seed_file(dir, "b.conf", "value") && seed_file(dir, "a.conf", "value"));
    pthread_t workers[6];
    for (size_t i = 0; i < 6; ++i) {
        WARD_CHECK(pthread_create(&workers[i], NULL, reader, &dir) == 0);
    }
    for (size_t i = 0; i < 6; ++i) {
        void *failure = NULL;
        WARD_CHECK(pthread_join(workers[i], &failure) == 0 && failure == NULL);
    }
    WARD_CHECK(unlinkat(dir.fd, "a.conf", 0) == 0 && unlinkat(dir.fd, "b.conf", 0) == 0);
    WARD_CHECK(close(dir.fd) == 0 && rmdir(path) == 0);
    return 0;
}
