#ifndef WARD_ACCT_INVENTORY_H
#define WARD_ACCT_INVENTORY_H

#include "identity.h"

/* Strict offline import profile. Classification is not proof of a credential
 * match or of support by a particular runtime. No data pointers in reports. */
typedef enum {
    AC_SCHEME_NONE,
    AC_SCHEME_DES,
    AC_SCHEME_MD5,
    AC_SCHEME_SHA256,
    AC_SCHEME_SHA512,
    AC_SCHEME_SM3,
    AC_SCHEME_END
} ac_scheme;
typedef enum {
    AC_EMPTY_VALUE,
    AC_PROHIBITED,
    AC_MARKED,
    AC_RECOGNIZED,
    AC_UNSUPPORTED,
    AC_DAMAGED,
    AC_CATEGORIES
} ac_category;
enum {
    AC_ENCODED_MAX = 128,
    AC_HISTORY_MAX = 32,
    AC_HISTORY_BYTES = AC_ID_NAME_MAX + 40 + AC_HISTORY_MAX * (AC_ENCODED_MAX + 1)
};
typedef struct {
    ac_category category;
    ac_scheme scheme;
    uint32_t rounds;
    size_t salt_length;
} ac_format;
typedef struct {
    size_t counts[AC_CATEGORIES], blocked_count;
    size_t blocked_lines[AC_ROWS];
} ac_inventory;

/* Legacy values can be recognized during migration only. */
ac_format ac_classify(ac_span field);
ac_id_result ac_inventory_read(ac_span shadow, unsigned supported, ac_inventory *out);

/* Borrowed views into a single legacy history record. Owner is resolved by
 * trusted metadata, never reconstructed from name and UID. Newest is last. */
typedef struct {
    ac_owner owner;
    size_t count;
    ac_span entries[AC_HISTORY_MAX];
} ac_history;
ac_id_result ac_history_read(ac_span row, const ac_subject *subject, ac_owner owner,
                             ac_history *out);
/* Review only. Unknown methods are counted among unsupported entries, never
 * exposed as usable history. A malformed entry invalidates the whole row. */
typedef struct {
    size_t entries, unsupported, unknown;
} ac_history_stats;
ac_id_result ac_history_review(ac_span row, const ac_subject *subject, ac_owner owner,
                               unsigned supported, ac_history_stats *out);
ac_id_result ac_history_write(const ac_subject *subject, const ac_history *history, char *out,
                              size_t capacity, size_t *length);
#endif
