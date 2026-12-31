#ifndef WARD_ACCT_USER_DEFAULTS_H
#define WARD_ACCT_USER_DEFAULTS_H

#include "defaults.h"

/* Private HOST model. No implied authorization, file access or user creation.
 * All input snapshots are immutable, independently trusted, and disjoint from
 * outputs. The executor must recheck authority, source versions, the group
 * index and path bindings before applying a candidate in a transaction. */
typedef enum {
    AC_UD_GROUP,
    AC_UD_GROUPS,
    AC_UD_HOME,
    AC_UD_INACTIVE,
    AC_UD_EXPIRE,
    AC_UD_SHELL,
    AC_UD_SKEL,
    AC_UD_CREATE_MAIL,
    AC_UD_LOG_INIT,
    AC_UD_USRSKEL, /* Display only. A source line does not grant template access. */
    AC_UD_KEYS
} ac_user_key;

typedef enum { AC_UD_MAIL_UNSET, AC_UD_MAIL_NO, AC_UD_MAIL_YES } ac_user_mail;
typedef struct {
    ac_span file;
    uint64_t source;
    const ac_defaults *login;  /* Validated login.defs for the same domain. */
    const ac_scratch *index;   /* Same-generation ac_index_files for explicit groups. */
    ac_user_mail mail_default; /* Required if CREATE_MAIL_SPOOL is absent. */
} ac_user_source;

typedef struct {
    uint64_t source, login_source;
    ac_span values[AC_UD_KEYS]; /* Borrowed from file or static defaults. */
    size_t lines[AC_UD_KEYS];   /* One-based. Zero for a documented or supplied default. */
    size_t warnings, first_unknown;
    /* Explicit groups have a unique name <-> GID mapping in the source
     * index. The fallback 1000 still needs an existence check at creation. */
    uint32_t group, groups[AC_MEMBERS];
    size_t group_count;
    int64_t inactive;
    int create_mail, log_init;
    unsigned mask, home_mode; /* Effective UMASK and HOME_MODE from login.defs. */
    size_t mask_line, mode_line;
} ac_user_defaults;

typedef struct {
    ac_user_key key;                 /* AC_UD_KEYS for an unrecognized key or general failure. */
    size_t line, previous, argument; /* One-based file lines or argv position. */
} ac_user_issue;

ac_def_rc ac_user_defaults_read(const ac_user_source *src, ac_user_defaults *out,
                                ac_user_issue *issue);

typedef enum { AC_UD_NONE, AC_UD_SHOW, AC_UD_EDIT } ac_user_action;
typedef struct {
    ac_user_action action;
    uint64_t source, login_source;
    unsigned selected; /* One bit per explicitly changed ac_user_key. */
    size_t length;
} ac_user_result;

/* argv includes the bare command name. SHOW emits known effective defaults
 * only. EDIT emits a candidate file preserving unrelated lines. Both are
 * explicit byte sequences without a terminating NUL. On error the destination
 * remains untouched, the result is empty and the optional issue locates the
 * failure. No implicit transition to creation mode. */
ac_def_rc ac_user_defaults_command(const ac_user_source *src, const ac_span *argv, size_t argc,
                                   char *destination, size_t capacity, ac_user_result *out,
                                   ac_user_issue *issue);
#endif
