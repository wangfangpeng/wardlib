#ifndef WARD_ACCT_POLICY_H
#define WARD_ACCT_POLICY_H

#include "identity.h"

/* Private, read-only HOST model. All identifiers are local fixtures. The caller
 * owns inputs, keeps them immutable and supplies disjoint output storage.
 * No routine grants authority, verifies a credential or performs a write. */
typedef enum {
    AC_POLICY_OK,
    AC_POLICY_ARGUMENT,
    AC_POLICY_RECORD,
    AC_POLICY_DATE,
    AC_POLICY_FUTURE,
    AC_POLICY_RANGE,
    AC_POLICY_OVERFLOW,
    AC_POLICY_CONFIG,
    AC_POLICY_CONFLICT,
    AC_POLICY_LIMIT,
    AC_POLICY_ENCODING,
    AC_POLICY_CHARSET,
    AC_POLICY_READ_ONLY,
    AC_POLICY_DENIED,
    AC_POLICY_TOO_SOON,
    AC_POLICY_STALE
} ac_policy_result;

enum { AC_DAY_NONE = -1 }; /* Internal only. Textual negatives are not sentinels. */
typedef struct {
    int64_t last, minimum, maximum, warning, inactive, expire;
    unsigned marked, password_disabled;
} ac_age;

typedef enum {
    AC_LIFE_UNKNOWN,
    AC_LIFE_NORMAL,
    AC_LIFE_WARNING,
    AC_LIFE_CHANGE,
    AC_LIFE_EXPIRED,
    AC_LIFE_INVALID,
    AC_LIFE_LOCKED
} ac_life_state;

enum {
    AC_REASON_ACCOUNT_END = 1u << 0,
    AC_REASON_ZERO_END = 1u << 1,
    AC_REASON_ADMIN = 1u << 2,
    AC_REASON_MARKER = 1u << 3,
    AC_REASON_FAILURE = 1u << 4,
    AC_REASON_FIRST = 1u << 5,
    AC_REASON_INACTIVE = 1u << 6,
    AC_REASON_MAXIMUM = 1u << 7,
    AC_REASON_WARNING = 1u << 8,
    AC_REASON_MINIMUM = 1u << 9,
    AC_REASON_PASSWORD_DISABLED = 1u << 10
};

typedef struct {
    ac_life_state state; /* Password lifecycle only, never an authorization verdict. */
    unsigned reasons;    /* All facts, including channel-specific failure state. */
    /* Intrinsic account restrictions only. Other channels must independently
     * enforce their own authorization and applicable failure-lock rules. */
    unsigned account_reasons;
} ac_life;

/* Parse exactly one synthetic shadow row for the expected local account.
 * today is a trusted UTC day since the epoch. Negative means unavailable. */
ac_policy_result ac_age_read(ac_span shadow, ac_span name, ac_age *out);
ac_policy_result ac_lifecycle(const ac_age *age, int64_t today, unsigned disabled,
                              unsigned failure_locked, ac_life *out);

/* Input already resolved by the trusted configuration reader. Locations and
 * modes are canonical opaque IDs. A source ID identifies file, line and layer.
 * All keys below must agree across services of the same domain. */
typedef enum {
    AC_HISTORY_LOCATION,
    AC_HISTORY_COUNT,
    AC_HISTORY_TRIM,
    AC_LOCK_LOCATION,
    AC_LOCK_PERSIST,
    AC_LOCK_THRESHOLD,
    AC_LOCK_INTERVAL,
    AC_LOCK_DURATION,
    AC_LOCK_ROOT_EXEMPT,
    AC_LOCK_ROOT_OVERRIDE,
    AC_LOCK_ROOT_DURATION,
    AC_LOCK_CLOCK,
    AC_LOCK_BOOT_LIMIT,
    AC_LOCK_WAIT_LIMIT,
    AC_LOCK_TOLERANCE,
    AC_RULES
} ac_rule;

typedef struct {
    uint64_t value, source;
} ac_rule_value;

typedef struct {
    ac_domain domain;
    uint64_t config, service;
    ac_rule_value rules[AC_RULES];
} ac_service_policy;

typedef struct {
    ac_rule rule;
    uint64_t first_service, second_service;
    ac_rule_value first, second;
} ac_policy_conflict;

ac_policy_result ac_policy_resolve(const ac_service_policy *services, size_t count,
                                   uint64_t service, ac_service_policy *out,
                                   ac_policy_conflict *conflict);

enum { AC_CHANNELS = 8, AC_OWN_PAM = 0, AC_IPMI = 1 };
typedef enum { AC_MEASURE_UNKNOWN, AC_CODEPOINTS, AC_BYTES } ac_measure;
typedef enum { AC_CHARSET_UNKNOWN, AC_UTF8, AC_ASCII, AC_PRINTABLE, AC_CHARSET_END } ac_charset;
typedef struct {
    size_t bytes;
    ac_charset charset;
} ac_channel;

/* required is a nonempty bit mask. Slot 0 is the built-in PAM path, slot 1
 * reserved for disabled IPMI, remaining slots are measured external inputs. */
typedef struct {
    ac_owner owner;
    uint64_t config;
    size_t maxlen;
    ac_measure measure;
    unsigned required;
    ac_channel slots[AC_CHANNELS];
} ac_channel_map;

typedef ac_channel ac_input_cap;

/* For new nonempty plaintext values only. Does not apply strength or history.
 * The output describes the effective channel cap, not the value or its length. */
ac_policy_result ac_policy_input(const ac_channel_map *channels, ac_span value, ac_input_cap *out);

typedef enum {
    AC_ACTION_NONE,
    AC_SELF,
    AC_FORCED,
    AC_RESET,
    AC_INITIAL,
    AC_BATCH,
    AC_ACTION_END
} ac_policy_action;

/* Obtained from a trusted issuer, never decoded from caller input. operation
 * binds one immutable request. boot and ticks belong to a monotonic clock. */
typedef struct {
    ac_id_snapshot target;
    uint64_t actor, session, service, operation, boot, issued, expires;
    ac_policy_action change;
} ac_policy_grant;

typedef struct {
    const ac_id_map *ids;
    ac_span name, shadow;
    const ac_service_policy *services;
    size_t service_count;
    const ac_channel_map *channels;
    const ac_policy_grant *grant;
    /* Current execution scope, checked against the independently issued grant. */
    uint64_t actor, session, service, operation;
    ac_policy_action change;
    uint64_t boot, now;
    int64_t today;
    unsigned writable, failure_locked;
} ac_policy_view;

/* No input bytes, borrowed references or credential fields survive preparation.
 * Recheck consumes no substitute input. The caller must bind the original
 * request to its operation and enforce single use outside this pure model. */
typedef struct {
    ac_policy_grant grant;
    ac_service_policy policy;
    ac_channel_map channels;
    ac_age age;
    ac_life life;
    uint64_t tick;
    int64_t day;
} ac_policy_plan;

ac_policy_result ac_policy_prepare(const ac_policy_view *view, ac_span value, ac_policy_plan *out);
ac_policy_result ac_policy_recheck(const ac_policy_plan *plan, const ac_policy_view *current);

#endif
