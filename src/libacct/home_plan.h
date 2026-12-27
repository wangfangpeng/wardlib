#ifndef WARD_ACCT_HOME_PLAN_H
#define WARD_ACCT_HOME_PLAN_H

#include "command.h"
#include "user_defaults.h"

/* Non-executable HOST projection of an immutable useradd request. All paths
 * are byte strings, never NUL-terminated filenames for system calls. The
 * trusted executor must independently bind the domain, reserved subject,
 * full command, both configuration snapshots and directory handles. */
typedef struct {
    uint64_t source, login_source;
    int create, system;
    unsigned mode;
    size_t name_size, home_size, skel_size;
    char name[AC_ID_NAME_MAX], home[AC_LINE_BYTES], skel[AC_LINE_BYTES];
} ac_home_plan;

/* Caller provides disjoint storage. Success copies the complete projection.
 * When create is false, skel and mode are empty, not a filesystem request.
 * No configuration reads outside src, no authority or effects. */
acct_rc ac_home_resolve(const ac_user_source *src, const ac_span *argv, size_t argc,
                        ac_home_plan *out);

#endif
