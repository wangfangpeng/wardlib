#ifndef WARD_ACCT_API_INTERNAL_H
#define WARD_ACCT_API_INTERNAL_H

/* Trusted execution boundary, never the public or installed account ABI. */
#include <ward/acct.h>
#include "api_force.h"
#include "api_delegate.h"
#include "image.h"
#include "failure.h"

enum { AC_API_BATCH = 16 };
#define AC_API_BIT(kind) (UINT64_C(1) << (kind))
#define AC_API_IMPORT AC_API_BIT(AC_EDIT_BOUND)
typedef enum {
    AC_API_SORT_USERS = AC_EDIT_BOUND + 1,
    AC_API_SORT_GROUPS,
    AC_API_USER_LOCK,
    AC_API_USER_UNLOCK,
    AC_API_GROUP_CLEAR,
    AC_API_GROUP_RESTRICT,
    AC_API_ADMIN_END
} ac_api_action;
#define AC_API_ALL ((AC_API_BIT(AC_API_ADMIN_END) - UINT64_C(2)) & ~AC_API_IMPORT)
#define AC_API_HOME AC_API_BIT(AC_API_ADMIN_END)
#define AC_API_DEFAULTS AC_API_BIT(AC_API_ADMIN_END + 1)
#define AC_API_LEGACY (AC_API_ALL | AC_API_HOME)
#define AC_API_V2 (AC_API_LEGACY | AC_API_DEFAULTS)
#define AC_API_RESET_ALL AC_API_BIT(AC_API_ADMIN_END + 4)
#define AC_API_SYSTEM_FORCE AC_API_BIT(AC_API_ADMIN_END + 5)
#define AC_API_MOVE AC_API_BIT(AC_API_ADMIN_END + 2)
#define AC_API_REMOVE AC_API_BIT(AC_API_ADMIN_END + 3)
#define AC_API_DIRECTORIES (AC_API_HOME | AC_API_MOVE | AC_API_REMOVE)
#define AC_API_NO_LOG AC_API_BIT(AC_API_ADMIN_END + 6)
#define AC_API_MEMBER_ADD AC_API_BIT(AC_API_ADMIN_END + 7)
#define AC_API_MEMBER_REMOVE AC_API_BIT(AC_API_ADMIN_END + 8)
#define AC_API_COMMANDS (AC_API_V2 | AC_API_MOVE | AC_API_REMOVE)
static inline int ac_member_mask(uint64_t mask)
{
    return mask == AC_API_MEMBER_ADD || mask == AC_API_MEMBER_REMOVE;
}
static inline int ac_api_allowed_valid(uint64_t mask)
{
    if (mask == AC_API_RESET_ALL || mask == AC_API_SYSTEM_FORCE || ac_member_mask(mask))
        return 1;
    if ((mask & AC_API_NO_LOG) && (!(mask & AC_API_BIT(AC_USER_CREATE)) || (mask & AC_API_IMPORT)))
        return 0;
    if (mask & ~(AC_API_COMMANDS | AC_API_IMPORT | AC_API_NO_LOG))
        return 0;
    if ((mask & AC_API_MOVE) && !(mask & AC_API_BIT(AC_USER_HOME)))
        return 0;
    if ((mask & AC_API_REMOVE) && !(mask & AC_API_BIT(AC_USER_DROP)))
        return 0;
    if ((mask & AC_API_DIRECTORIES) && (mask & AC_API_IMPORT))
        return 0;
    return !(mask & AC_API_HOME) ||
           ((mask & AC_API_BIT(AC_USER_CREATE)) && !(mask & AC_API_IMPORT));
}
static inline int ac_api_scope_valid(uint64_t mask)
{
    if (mask & AC_API_NO_LOG) {
        uint64_t creation = AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_GROUP_CREATE) |
                            AC_API_BIT(AC_USER_HOME) | AC_API_BIT(AC_USER_SHELL) |
                            AC_API_BIT(AC_USER_COMMENT) | AC_API_BIT(AC_USER_AGE) |
                            AC_API_BIT(AC_USER_GROUPS) | AC_API_HOME | AC_API_NO_LOG;
        return !(mask & ~creation) && ac_api_allowed_valid(mask);
    }
    if (mask & AC_API_MOVE)
        return mask == (AC_API_MOVE | AC_API_BIT(AC_USER_HOME));
    if (mask & AC_API_REMOVE)
        return (mask & ~AC_API_BIT(AC_GROUP_DROP)) == (AC_API_REMOVE | AC_API_BIT(AC_USER_DROP));
    return mask == AC_API_IMPORT || mask == AC_API_DEFAULTS ||
           (mask && !(mask & (AC_API_IMPORT | AC_API_DEFAULTS)) && ac_api_allowed_valid(mask));
}
acct_rc ac_api_admin_plan(const acct_view *v, ac_api_action action, ac_span name, acct_plan **out);

typedef enum {
    ACCT_INSPECT = 1,
    ACCT_ADMIN,
    ACCT_DELIVER,
    ACCT_MAINTAIN,
    ACCT_MIGRATE,
    ACCT_FAIL_ADMIN,
    ACCT_FINALIZE,
    ACCT_VERIFY_ONLY,
    ACCT_FAIL_LIST,
    ACCT_FAIL_RESET,
    ACCT_SELF_AGE,
    ACCT_GROUP_ADMIN
} acct_role;

/* A monitor supplies this binding independently of the requested name.
 * The grant must change when the principal or their rights change. */
typedef struct {
    ac_owner owner;
    uint64_t grant, session, service;
    uint32_t real_uid, effective_uid;
} ac_api_self;
acct_rc ac_api_self_age(acct_domain *d, const acct_actor *a, ac_span name, int64_t days[6]);

typedef struct {
    uint64_t account;
    ac_fail_view view;
} ac_api_fail_item;
typedef struct {
    size_t count;
    ac_api_fail_item rows[AC_ROWS];
} ac_api_fail_report;
acct_rc ac_api_fail_list(acct_domain *d, const acct_actor *a, ac_api_fail_report *out);
acct_rc ac_api_fail_reset_all(acct_domain *d, const acct_actor *a, const acct_id *id,
                              acct_result *out);
struct acct_actor {
    uint64_t grant, session, service, now, expires, allowed, recipient;
    acct_role role;
};
/* The monitor context must remain alive and non-reentrant until close.
 * fd is borrowed at open only. The store keeps its own pinned reference.
 * The monitor replaces grant on principal, rights or credential change.
 * now is a conservative nondecreasing age bound. Deadlines are exclusive. */
typedef struct ac_api_profile ac_api_profile;
typedef struct {
    uint64_t domain, grant, session, service;
} ac_no_log_policy;
/* Trusted, per-recipient monitor registration. The callback must durably
 * commit its effect and duplicate marker together before returning OK. */
acct_rc ac_api_deliver_one(acct_domain *d, const acct_actor *actor);
struct acct_config {
    int fd, gshadow;
    void *context;
    acct_rc (*current)(void *context, acct_actor *out);
    uint64_t retention, recipients; /* count, 1 through 64 */
    unsigned supported_schemes;     /* 1u << AC_SCHEME_*, migration only */
    ac_fail_policy failure_policy;
    /* Borrowed through close, if supplied by the workspace monitor. */
    const struct ac_api_fail_settings *failure_settings;
    ac_no_log_policy no_log;      /* trusted executor, zero disables the exception */
    ac_force_policy system_force; /* zero-initialized disables this authority */
    acct_rc (*clock)(void *context, ac_fail_time *out);
    acct_rc (*compare)(void *context, ac_scheme scheme, ac_span encoded, acct_secret_span input,
                       acct_verdict *out);
    /* Pinned migration authority, includes an audit of unavailable plaintext
     * checks. No implicit exceptions or client-controlled policy flags. */
    acct_rc (*approve_seed)(void *context, const acct_id *operation, const ac_id_snapshot *target,
                            ac_scheme scheme, uint32_t rounds);
    acct_rc (*profile)(void *context, const ac_id_snapshot *target, ac_api_profile *out);
    uint64_t delivery_recipient;
    acct_rc (*deliver)(void *context, uint64_t domain, const acct_event *event);
    acct_rc (*self_identity)(void *context, const acct_actor *actor, ac_api_self *out);
    ac_member_grant member;
    acct_rc (*member_current)(void *context, const acct_actor *actor, ac_member_grant *out);
};
struct acct_scope {
    uint64_t request, until, mask;
};
struct acct_query {
    acct_id id;      /* all zero for a read-only snapshot */
    ac_span subject; /* required only for ACCT_VERIFY_ONLY */
};
struct acct_intent {
    acct_id id;
    uint64_t epoch;
    const ac_change *changes;
    size_t count;
};
int ac_api_force_allowed(const acct_domain *d, const acct_actor *a);
int ac_api_member_allowed(const acct_domain *d, const acct_actor *a);
acct_rc ac_api_member_current(acct_domain *d, const acct_actor *a, acct_actor *who);
acct_rc ac_api_member_plan(acct_domain *d, const acct_actor *a, const ac_change *request,
                           acct_id *issued, acct_plan **out);
acct_rc ac_api_force_check(const acct_view *v, const acct_intent *in, uint64_t requested);
acct_rc ac_api_force_noop(const acct_view *v);
acct_rc ac_api_force_prepare(acct_domain *d, const acct_actor *a, const acct_view *v,
                             const acct_intent *in, uint64_t requested, acct_plan **out);

struct acct_failure {
    acct_id id;
    ac_fail_ticket ticket;
    ac_fail_outcome outcome;
};

acct_rc ac_api_fail_query(acct_domain *d, const acct_actor *a, ac_span name, ac_fail_view *out);
/* Targeted administration only. A missing row, a reservation, or an effective
 * zero after aging is not a confirmed empty ledger. No event data is exposed. */
acct_rc ac_api_fail_observe(acct_domain *d, const acct_actor *a, ac_span name, ac_fail_view *out,
                            int *settled_empty);
acct_rc ac_api_fail_reserve(acct_domain *d, const acct_actor *a, ac_span name, uint64_t request,
                            uint64_t until, acct_failure *event);
acct_rc ac_api_fail_checkpoint(acct_domain *d, const acct_actor *a, ac_span name);

/* Executor projection. Names, dates and indexes expire with the view. */
acct_rc ac_api_read_index(const acct_view *v, ac_scratch *out);
acct_rc ac_api_age(const acct_view *v, ac_span name, ac_span fields[6]);
int ac_api_plan_unchanged(const acct_plan *p);
acct_rc ac_api_validate(const ac_image *image, uint64_t epoch, acct_summary *summary,
                        acct_issues *issues);

/* One-based, local positions only. This optional projection is confined to
 * the trusted migration executor and never printed by the command client.
 * A separate immutable candidate must already carry the complete trusted
 * owner map and one history row per owner (including explicit empty rows).
 * NULL selects the active view. Capacity counts both sets of locations. */
typedef struct {
    size_t shadow[AC_ROWS], history[AC_ROWS];
    size_t shadow_count, history_count;
} ac_api_locations;
acct_rc ac_api_preflight_candidate(acct_domain *d, const acct_actor *a, const acct_view *v,
                                   acct_inventory *report);
acct_rc ac_api_preflight(acct_domain *d, const acct_actor *a, const acct_view *v,
                         const ac_image *candidate, size_t capacity, acct_inventory *out,
                         ac_api_locations *where);

#endif
