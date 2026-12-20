#include "legacy.h"
#include "ward_test.h"
#include <errno.h>
#include <string.h>
#include <unistd.h>

static int mode;
static size_t calls;
int fake_uid(uid_t uid, struct passwd *record, char *data, size_t size, struct passwd **result)
{
    calls++;
    if (uid != getuid() || size != (1024u << (calls - 1)))
        return EINVAL;
    if (mode == 1)
        return EACCES;
    if (mode == 2)
        return 0;
    if (mode == 3 || size < 4096)
        return ERANGE;
    memcpy(data, "test", 5);
    record->pw_name = data;
    *result = record;
    return 0;
}

int main(void)
{
    const int expected[] = {WARD_OK, WARD_PERM, WARD_NOENT, WARD_RESOURCE_LIMIT};
    const size_t attempts[] = {3, 1, 1, 5};
    for (mode = 0; mode < 4; mode++) {
        calls = 0;
        compat_user_t u;
        WARD_CHECK((int)compat_lookup(NULL, &u) == expected[mode] && calls == attempts[mode]);
        if (!mode)
            WARD_CHECK(u.buffer && !strcmp(u.record.pw_name, "test"));
        else
            WARD_CHECK(!u.buffer);
        compat_release(&u);
        WARD_CHECK(!u.buffer);
    }
    return 0;
}
