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
    return compat_assess_current(value, path);
}
