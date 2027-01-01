#ifndef WARD_CLI_H
#define WARD_CLI_H

#include "age_adapter.h"
#include "image.h"
#include "user_defaults.h"
#include "api_force.h"
#include "api_ranges.h"

/* Only this projection crosses from the command grammar into the new executor.
 * No domain, authority, reservation or private command object crosses with it. */
enum { CLI_BATCH = 16, CLI_FIRST = AC_HOST_FIRST, CLI_LAST = AC_HOST_LAST };

/* All source spans expire with the read snapshot. The executor keeps only the
 * generation and the owned/argv-backed projection across reservation. */
typedef struct {
    uint64_t generation;
    int has_user;
    ac_defaults login;
    ac_user_source source;
    ac_user_defaults user;
    const ac_force_policy *force;
    int allow_no_log;     /* Monitor decision, never from a defaults file. */
    int allow_same_login; /* A no-op login edit still requires rename authority. */
} cli_config;
typedef enum {
    CLI_EDIT,
    CLI_UNCHANGED,
    CLI_CHECK,
    CLI_SHOW_DEFAULTS,
    CLI_EDIT_DEFAULTS,
    CLI_AGE,
    CLI_FAIL_QUERY,
    CLI_FAIL_CLEAR
} cli_mode;
typedef enum { CLI_HOME_NONE, CLI_HOME_CREATE, CLI_HOME_MOVE, CLI_HOME_REMOVE } cli_home_op;
/* A bounded error detail for ordinary admin commands. Never carry a span
 * from the account tables or a pointer into argv across monitor callbacks. */
typedef enum {
    CLI_ERROR_NONE,
    CLI_GROUP_DUPLICATE,
    CLI_GROUP_MISSING,
    CLI_GROUP_MEMBER,
    CLI_GROUP_OCCUPIED,
    CLI_GROUP_EXHAUSTED,
    CLI_BAD_KEY_PAIR,
    CLI_BAD_HOME,
    CLI_BAD_SHELL,
    CLI_BAD_INACTIVE,
    CLI_BAD_DATE,
    CLI_BAD_FIELD,
    CLI_MISSING_ACCOUNT,
    CLI_DUPLICATE_USER,
    CLI_UID_OCCUPIED,
    CLI_MISSING_MEMBER,
    CLI_NOT_MEMBER,
    CLI_NO_TTY,
    CLI_HELP_ONLY,
    CLI_USAGE_GROUP,
    CLI_USAGE_HOME,
    CLI_RELATIVE_HOME,
    CLI_USAGE_NONE,
    CLI_USAGE_APPEND,
    CLI_USAGE_REMOVE,
    CLI_MISSING_TARGET,
    CLI_MISSING_AGE,
    CLI_HOME_PARENT,
    CLI_HOME_TEMPLATE,
    CLI_HOME_TAKEN,
    CLI_HOME_UNAVAILABLE
} cli_error_cause;
typedef struct {
    uint64_t gid;
    cli_error_cause cause;
    char name[65];
    char group[65];
    int usage;
} cli_error_info;
typedef struct {
    cli_mode mode;
    cli_home_op home_op;
    int iso;
    ac_span target, rendered, skel, rejected_home;
    size_t count;
    ac_change changes[CLI_BATCH];
    char days[6][20];
    char members[AC_MEMBERS * (AC_ID_NAME_MAX + 1)];
    char home[4096], shell[4096];
    uint64_t requested_gid;
    int system_force;
    int no_log_init;
    cli_error_info issue;
} cli_request;

int cli_allowed_operand(ac_span value);
int cli_bad_age_word(ac_span value);
int cli_home_path(ac_span value, int skel);
int cli_member_command(char *const *args, size_t n, ac_change *change);
/* Consume only request-local age overrides. With days == NULL this
 * normalizes the separate -D grammar, which never writes age overrides. */
typedef struct {
    int64_t values[3];
    unsigned keys;
} cli_age_keys;
int cli_user_options(ac_span *argv, size_t *count, const cli_config *cfg, cli_request *out,
                     cli_age_keys *days);

/* Parse against one read snapshot (NULL only for targeted failure operations).
 * On success keep argv and out alive
 * and fixed in memory through preparation. Errors never become edits.
 * Nonempty rejected_home identifies a fully translated but unsupported
 * creation path, valid only for a read-only check before dropping the view.
 * All diagnostics require renewed authorization. */
int cli_parse(const char *tool, char *const *args, size_t n, const ac_scratch *index,
              const cli_config *config, cli_request *out);
#endif
