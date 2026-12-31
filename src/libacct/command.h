#ifndef WARD_ACCT_COMMAND_H
#define WARD_ACCT_COMMAND_H

#include "domain.h"

/* Private offline command grammar. No process entry point or authorization.
 * A successful parse represents an intent, never proof of access or execution. */
enum { AC_CMD_ARGS = 40 };
typedef enum {
    AC_CMD_NONE,
    AC_CMD_HELP,
    AC_CMD_EDIT,
    AC_CMD_CHECK_USERS,
    AC_CMD_CHECK_GROUPS,
    AC_CMD_LIST_AGE,
    AC_CMD_QUERY_FAILURE,
    AC_CMD_RESET_FAILURE
} ac_cmd_kind;

typedef enum {
    AC_TOOL_USERADD,
    AC_TOOL_USERMOD,
    AC_TOOL_USERDEL,
    AC_TOOL_GROUPADD,
    AC_TOOL_GROUPMOD,
    AC_TOOL_GROUPDEL,
    AC_TOOL_CHAGE,
    AC_TOOL_GPASSWD,
    AC_TOOL_PWCK,
    AC_TOOL_GRPCK,
    AC_TOOL_FAILLOCK,
    AC_TOOL_BOUND
} ac_cmd_tool;

typedef struct {
    ac_cmd_kind kind;
    ac_cmd_tool tool;
    acct_scope scope;
    /* Minimum executor role only. Also verify owner and operation-specific
     * rights separately, especially for chage and the two faillock requests. */
    acct_role role;
    ac_span target;
    int iso8601, quiet, sort; /* sort is a standalone edit, with count zero */
    size_t count;
    ac_change changes[ACCT_BATCH_MAX];
    char days[2][20]; /* Converted UTC day strings for shadow columns 3 and 8. */
} ac_cmd_request;

/* argv[0] must be the bare command name. Each span is a complete token,
 * without a trailing NUL. Output is empty on error. Keep argv and out alive,
 * immutable and at stable addresses while using the resulting spans. The
 * caller must not dispatch a partial batch or substitute an account name. */
acct_rc ac_cmd_parse(const ac_span *argv, size_t argc, ac_cmd_request *out);

/* Provisioning-aware parse only. The caller must resolve all pending
 * fields against the authorized write snapshot before preparation. */
typedef struct {
    int next, default_group;
    int system, no_home, no_group, own_group, base, no_log_init, group_force;
    uint32_t range_min, range_max; /* Zero means no command override, never an ID. */
    /* Filled only for workspace creation, never for archive dispatch. */
    unsigned age_keys;
    int64_t age[3];
    size_t length;
    char group[AC_ID_NAME_MAX];
} ac_cmd_binding;
acct_rc ac_cmd_parse_bound(const ac_span *argv, size_t argc, ac_cmd_request *out,
                           ac_cmd_binding *binding);
/* Dispatcher-only projection of one explicit group member list. Keep
 * the original value as an upper bound for pinning. Before use, join the
 * borrowed names below into the dispatcher's private input copy. The
 * standalone parse APIs continue to require already canonical lists. */
typedef struct {
    size_t count;
    ac_span items[AC_MEMBERS];
} ac_cmd_list;
acct_rc ac_cmd_parse_dispatch(const ac_span *argv, size_t argc, ac_cmd_request *out,
                              ac_cmd_binding *binding, ac_cmd_list *list, ac_group_error *error);

/* For the archive dispatcher with a mandatory creation participant only. */
acct_rc ac_cmd_parse_creation(const ac_span *argv, size_t argc, ac_cmd_request *out,
                              ac_cmd_binding *binding, ac_cmd_list *list);

/* Separate, non-executable projection for useradd. These spans borrow argv.
 * No edit request, permissions, filesystem handles or issued ID are returned. */
typedef struct {
    ac_span name, directory, base, skel;
    int make_home, no_home, system;
} ac_home_intent;
/* Parse the private workspace creation request and its home options in
 * a single pass. Only this consumer applies per-request aging defaults. */
acct_rc ac_cmd_workspace_creation(const ac_span *argv, size_t argc, ac_cmd_request *out,
                                  ac_cmd_binding *binding, ac_cmd_list *list, ac_home_intent *home);
acct_rc ac_cmd_home_options(const ac_span *argv, size_t argc, ac_home_intent *out);

/* Attach a validated, nonempty default expiry to a creation request
 * after checking that an explicit expiry was not present. */
acct_rc ac_cmd_add_expiry(ac_cmd_request *r, ac_span text);
/* All argv spans must stay immutable during lexical checks. */
acct_rc ac_cmd_validate_argv(const ac_span *argv, size_t argc);
/* Restrict the private group help combinations to regular target spellings. */
int ac_cmd_group_target(ac_span target);
/* Narrow diagnostic for an already rejected group command. */
int ac_cmd_numeric_group_name(const ac_span *argv, size_t argc);
/* Lexical lookup of one exact bare option, without an attached argument.
 * Returns -1 for an unknown flag, 0 for a switch, 1 for a required value.
 * It does not recognize the separate adapters' extra options. */
int ac_cmd_option_arity(ac_span tool, ac_span flag);
/* For the help scanner, after validating all argv slices. */
int ac_cmd_takes_next(ac_span tool, ac_span flag);
#endif
