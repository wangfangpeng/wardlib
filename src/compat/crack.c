#include "crack.h"
#include "legacy.h"

const char *GetDefaultCracklibDict(void)
{
    return WARD_COMPAT_DICTIONARY;
}

const char *FascistCheckUser(const char *value, const char *path, const char *user,
                             const char *gecos)
{
    if (!user)
        return "missing user context";
    return compat_assess(value, path, user, gecos);
}

const char *FascistCheck(const char *value, const char *path)
{
    compat_user_t user;
    ward_err_t e = compat_lookup(NULL, &user);
    if (e != WARD_OK && e != WARD_NOENT)
        return "error reading user information";
    const char *answer = compat_assess(value, path, user.record.pw_name, user.record.pw_gecos);
    compat_release(&user);
    return answer;
}
