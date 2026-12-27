#ifndef WARD_ACCT_OPTION_POLICY_H
#define WARD_ACCT_OPTION_POLICY_H

#include "command.h"

/* Diagnostic categories for the private HOST fixtures. No input value
 * or reference into the argument vector is exposed in this projection. */
typedef enum { AC_OPTION_NONE, AC_OPTION_REFUSED, AC_OPTION_DISABLED } ac_option_class;
typedef enum {
    AC_OPTION_NO_REASON,
    AC_OPTION_BADNAME,
    AC_OPTION_NON_UNIQUE,
    AC_OPTION_FORCE_DELETE,
    AC_OPTION_MD5,
    AC_OPTION_SUBIDS,
    AC_OPTION_SELINUX
} ac_option_reason;

typedef struct {
    const char *id; /* static commands.tsv ID or NULL */
    size_t index;   /* first policy option in argv, starting at 1 */
    ac_option_class kind;
    ac_option_reason reason;
    int exit_code, malformed;
} ac_option_result;

/* Lexical preflight only. Never returns ACCT_OK, grants authority, reads
 * stdin, emits an edit or selects a filesystem. A match gives DENIED or
 * UNSUPPORTED and a HOST-only exit code of 2. A repeated policy option,
 * multiple policy options, or a missing or empty required policy value
 * gives FORMAT with the first match and malformed set.
 *
 * A miss (including a standalone help route) returns NOT_FOUND and
 * requires independent parsing. Do not treat a miss as authorization.
 * Unrecognized or malformed surrounding options have no mapped exit.
 * Validate all spans before scanning. Output must not overlap the input. */
acct_rc ac_option_policy(const ac_span *argv, size_t argc, ac_option_result *out);

#endif
