#ifndef WARD_ACCT_FAILURE_H
#define WARD_ACCT_FAILURE_H

#include "identity.h"

/* Private, serial HOST reducer. The trusted executor owns all values, checks
 * authorization and identity under the mode and owner locks, and publishes a
 * successful candidate only with its audit and receipt. No result grants
 * access. On error the candidate is unchanged. Inputs and outputs are disjoint.
 * No pointers are retained. These types are not a wire or storage format. */
enum { AC_FAIL_CAP = 64 };

typedef enum {
    AC_FAIL_OK,
    AC_FAIL_ARGUMENT,
    AC_FAIL_CORRUPT,
    AC_FAIL_LIMIT,
    AC_FAIL_CONFLICT,
    AC_FAIL_REPEAT,
    AC_FAIL_STALE,
    AC_FAIL_LOCKED,
    AC_FAIL_RESTRICT,
    AC_FAIL_IGNORED
} ac_fail_rc;

typedef struct {
    uint32_t deny; /* 1..AC_FAIL_CAP for this model */
    uint8_t persistent, even_deny_root, root_override;
    uint64_t interval, duration, root_duration; /* seconds, zero duration means permanent */
    /* Explicit B4 test inputs, not device defaults. */
    uint64_t max_boots, max_wait, tolerance;
} ac_fail_policy;

typedef enum {
    AC_TIME_UNKNOWN,
    AC_TIME_TRUSTED,
    AC_TIME_RESTORED,
    AC_TIME_INVALID
} ac_fail_quality;
typedef struct {
    /* boot is a verified increasing generation. mono is seconds since boot.
     * Across boots the platform must reject anomalous RTC readings itself.
     * RESTORED denotes an independently reconfirmed clock, not just a sample. */
    uint64_t boot, mono, wall; /* wall in UTC seconds, zero when unknown */
    ac_fail_quality quality;
} ac_fail_time;

typedef struct {
    ac_owner owner;
    /* binding changes for rename, UID or authorization mutations, not for
     * concurrent final failure reports. No username or secret is retained. */
    uint64_t binding, credential, config;
    uint32_t uid;
    uint8_t disabled, marked, expired;
} ac_fail_target;

typedef enum { AC_FINAL_RESULT, AC_RESET_FAILURE, AC_CHANGE_MODE } ac_fail_scope;

typedef struct {
    ac_fail_scope scope;
    ac_fail_target target; /* captured by the executor before the check */
    uint64_t boot, revision, request, source;
} ac_fail_ticket;

typedef struct {
    uint64_t request, source, boot, age, wall;
} ac_fail_entry;

typedef struct {
    ac_owner owner;
    ac_fail_policy policy;
    ac_fail_time at;
    uint64_t config, revision, barrier;
    uint64_t highest, seen; /* monotonically issued requests, 64-position replay window */
    uint64_t remaining, last_wall, unknown_boots, waited;
    uint8_t root, fallback, restricted;
    uint32_t count;
    ac_fail_entry entries[AC_FAIL_CAP];
} ac_fail_state;

typedef struct {
    uint64_t revision, remaining;
    uint32_t count;
    uint8_t locked, permanent, exempt, disabled, marked, expired, clock_alert, restricted;
} ac_fail_view;

typedef enum { AC_FAIL_NEUTRAL, AC_FAIL_WRONG, AC_FAIL_SUCCESS, AC_FAIL_INVALID } ac_fail_outcome;

/* Fresh owner only. A missing/corrupt existing record is never initialized here.
 * Only checkpoint may advance the boot generation or release a B4 restriction. */
ac_fail_rc ac_fail_init(ac_fail_state *empty, const ac_fail_target *target,
                        const ac_fail_policy *policy, ac_fail_time now);
ac_fail_rc ac_fail_checkpoint(ac_fail_state *s, ac_fail_time now);

/* Pure preauth/query. On error view is empty. Use view.revision for tickets,
 * including a logically expired lock. A restricted view blocks authentication
 * until a trusted checkpoint. Surface clock alerts separately. */
ac_fail_rc ac_fail_query(const ac_fail_state *s, const ac_fail_target *current, ac_fail_time now,
                         ac_fail_view *view);

/* Exactly one designated finalizer. Its request ID is shared across entry
 * points, strictly increasing at issue time per owner. Older out-of-window
 * requests fail closed. The executor retains full request bindings and results. */
ac_fail_rc ac_fail_step(ac_fail_state *s, const ac_fail_target *current, ac_fail_time now,
                        const ac_fail_ticket *ticket, ac_fail_outcome outcome);

/* Restricted executor paths only, after independent, operation-specific checks.
 * Neither action can be selected through the authentication outcome argument.
 * A clear affects failure state only. Migration toggles persistence and binds
 * a newer configuration without changing the other policy parameters. */
ac_fail_rc ac_fail_clear(ac_fail_state *s, const ac_fail_target *current, ac_fail_time now,
                         const ac_fail_ticket *ticket);
ac_fail_rc ac_fail_migrate(ac_fail_state *s, const ac_fail_target *current, ac_fail_time now,
                           const ac_fail_ticket *ticket, uint64_t next_config);

#endif
