#ifndef WARD_LEGACY_H
#define WARD_LEGACY_H
#include "dictionary.h"
#include <pwd.h>

#ifndef WARD_COMPAT_DICTIONARY
#define WARD_COMPAT_DICTIONARY "/usr/share/wardlib/baseline.wdict"
#endif
#ifndef WARD_COMPAT_PREFIX
#define WARD_COMPAT_PREFIX "/usr/share/cracklib/pw_dict"
#endif

typedef struct {
    struct passwd record;
    char *buffer;
    size_t size;
} compat_user_t;
/* On OK the user owns the buffer until compat_release. NOENT indicates a
 * completed lookup with no record. All other errors must fail closed. */
ward_err_t compat_lookup(const char *name, compat_user_t *user);
void compat_release(compat_user_t *user);
const char *compat_dictionary_path(const char *request);
/* K01 alone requests the real UID. A NULL user in compat_assess means no context. */
const char *compat_assess_current(const char *value, const char *path);
const char *compat_assess(const char *value, const char *path, const char *user, const char *gecos);
#endif
