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

/* Trusted, immutable inputs from the same account domain and generation.
 * The optional group index must cover any referenced explicit group. */
typedef struct {
    ac_span login, user;
    uint64_t login_source, user_source;
    const ac_scratch *index;
    ac_user_mail mail_default;
} ac_home_config;

typedef enum {
    AC_HOME_NO_ISSUE,
    AC_HOME_OPTIONS,
    AC_HOME_LOGIN_FILE,
    AC_HOME_USER_FILE,
    AC_HOME_PROJECTION
} ac_home_origin;

typedef struct {
    ac_home_origin origin;
    ac_def_rc reason; /* Original parser code for a file error only. */
    uint64_t source;
    ac_def_issue login;
    ac_user_issue user;
} ac_home_issue;

/* Check syntax, login.defs, useradd defaults, then projection, in order.
 * Report only the first error. Clear plan on failure. issue is optional.
 * All outputs disjoint. No file operations, reservations or editing. */
acct_rc ac_home_preflight(const ac_home_config *config, const ac_span *argv, size_t argc,
                          ac_home_plan *out, ac_home_issue *issue);

/* AH-04 only. Returns a static key name or NULL, never the configured value.
 * The first line is login.other_line or user.previous, the repeat is line. */
const char *ac_home_duplicate_key(const ac_home_issue *issue);

#endif
