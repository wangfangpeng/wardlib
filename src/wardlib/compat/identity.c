#include "legacy.h"
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

void compat_release(compat_user_t *user)
{
    if (user->buffer) {
        if (ward_memzero(user->buffer, user->size)) {
            volatile char *data = user->buffer;
            for (size_t i = 0; i < user->size; i++)
                data[i] = 0;
        }
        free(user->buffer);
    }
    *user = (compat_user_t){0};
}

ward_err_t compat_lookup(const char *name, compat_user_t *user)
{
    *user = (compat_user_t){0};
    uid_t uid = getuid();
    for (size_t capacity = 1024; capacity <= 16384; capacity *= 2) {
        user->buffer = malloc(capacity);
        if (!user->buffer)
            return WARD_NOMEM;
        user->size = capacity;
        struct passwd *found = NULL;
        int rc = name ? getpwnam_r(name, &user->record, user->buffer, capacity, &found)
                      : getpwuid_r(uid, &user->record, user->buffer, capacity, &found);
        if (!rc && found && user->record.pw_name && *user->record.pw_name)
            return WARD_OK;
        compat_release(user);
        if (!rc)
            return found ? WARD_IO : WARD_NOENT;
        if (rc != ERANGE)
            return rc == EACCES || rc == EPERM ? WARD_PERM : WARD_IO;
    }
    return WARD_RESOURCE_LIMIT;
}
