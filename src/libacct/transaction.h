#ifndef WARD_ACCT_TRANSACTION_H
#define WARD_ACCT_TRANSACTION_H

#include "identity.h"

/* Private persistent-domain coordinator. These bounded HOST evidence views are
 * neither a disk format nor a public authorization interface. No payloads. */
enum { AC_TX_SLOTS = 8, AC_TX_LIMIT_ITEMS = 16 };
typedef enum {
    AC_TX_PASSWD = 1,
    AC_TX_SHADOW,
    AC_TX_GROUP,
    AC_TX_GSHADOW,
    AC_TX_META,
    AC_TX_HISTORY,
    AC_TX_FAILURE,
    AC_TX_CONFIG,
    AC_TX_CHANNEL,
    AC_TX_PASSWD_BACKUP,
    AC_TX_SHADOW_BACKUP,
    AC_TX_GROUP_BACKUP,
    AC_TX_GSHADOW_BACKUP,
    AC_TX_AUDIT,
    AC_TX_OUTBOX,
    AC_TX_END
} ac_tx_target;

typedef enum {
    AC_TX_OK,
    AC_TX_INVALID,
    AC_TX_UNKNOWN,
    AC_TX_CONFLICT,
    AC_TX_LIMIT,
    AC_TX_BUSY,
    AC_TX_RESTRICT,
    AC_TX_MAINTENANCE
} ac_tx_rc;
typedef enum { AC_TX_EMPTY, AC_TX_RESERVED, AC_TX_PENDING, AC_TX_OLD, AC_TX_NEW } ac_tx_outcome;

/* The trusted issuer supplies domain-wide monotonically increasing request
 * numbers. actor and scope are nonzero immutable authorization bindings. */
typedef struct {
    ac_domain domain;
    uint64_t request, actor, scope;
} ac_tx_request;
typedef struct {
    uint64_t domain, number;
} ac_tx_id;
typedef struct {
    ac_tx_id id;
    ac_tx_outcome outcome;
    uint64_t epoch, pending;
} ac_tx_result;

/* Opaque authenticated file-version references. Zero means absent (including
 * a deletion tombstone), never an unverified version. Targets strictly sorted. */
typedef struct {
    ac_tx_target target;
    uint64_t mount, before, after;
} ac_tx_item;
typedef struct {
    ac_tx_id id;
    ac_tx_request owner;
    uint64_t epoch, manifest, recipients;
    size_t count;
    ac_tx_item items[AC_TX_LIMIT_ITEMS];
} ac_tx_plan;
typedef struct {
    ac_tx_request owner;
    ac_tx_result result;
    uint64_t until, recipients;
} ac_tx_slot;
typedef enum { AC_TX_NONE, AC_TX_PUBLISHED, AC_TX_DURABLE } ac_tx_marker;
typedef enum { AC_TX_IDLE, AC_TX_ACTIVE, AC_TX_RETIRED } ac_tx_area;
typedef struct {
    ac_tx_area area;
    ac_tx_marker marker;
    ac_tx_id id;
    ac_tx_request owner;
    ac_tx_plan plan;
    uint32_t staged; /* per-target redo evidence, including tombstones */
    int ready;       /* all P resources and containing directories synced */
} ac_tx_log;
typedef struct {
    uint64_t mount, version;
} ac_tx_image;
typedef struct {
    ac_domain domain;
    uint64_t epoch, page; /* zero page is BUSY, never a stable generation */
    uint64_t issued, last_request, checkpoint;
    int needs_sync;                /* visible rename/write, durability still unproven */
    ac_tx_image images[AC_TX_END]; /* indexed by ac_tx_target */
    ac_tx_slot slots[AC_TX_SLOTS];
    ac_tx_log log; /* one unresolved record per serialized domain */
} ac_tx_state;

typedef enum {
    AC_TX_RESERVE,
    AC_TX_BEGIN,
    AC_TX_STAGE,
    AC_TX_PREPARE,
    AC_TX_BUSY_PAGE,
    AC_TX_PUBLISH,
    AC_TX_SYNC,
    AC_TX_REPLACE,
    AC_TX_EPOCH,
    AC_TX_RECEIPT,
    AC_TX_RETIRE,
    AC_TX_STABLE_PAGE,
    AC_TX_CLEAN_STAGE,
    AC_TX_CLEAN_PREPARE,
    AC_TX_CLEAN_MARKER,
    AC_TX_CLEAN_DIR,
    AC_TX_ACK,
    AC_TX_RESYNC
} ac_tx_step;

/* Internal storage primitives only. The trusted executor holds the domain's
 * exclusive writer and ordered state locks, revalidates authority, and pins
 * the clock and mount set. Read-only calls use a coherent read snapshot.
 * Storage must authenticate the domain, independent issuance watermark,
 * bindings (including manifest, receipt, commit), page and complete images.
 * Return RESTRICT on transient unavailability, MAINTENANCE on invalid proof.
 * persist executes ONE step, does not serialize this struct. Except PUBLISH,
 * success includes its file and directory barriers. PUBLISH only exposes an
 * already staged marker. SYNC must verify it and sync its parent. PREPARE
 * preallocates both receipts, pages, indexes, marker and cleanup space.
 * REPLACE and STAGE address the item at index. RESYNC uses AC_TX_SLOTS
 * and confirms all ambiguous file and directory barriers before resuming.
 * Other steps use a slot index. A read must either prove durability, report
 * needs_sync, or return RESTRICT. Uncertain decisions use PUBLISHED.
 * Re-read evidence after ambiguous failure, never infer rollback from errno.
 * Successor proof must also authenticate all current target/backup versions.
 * No external service, delivery, re-entry, or user callback inside this lock. */
typedef struct {
    void *context;
    ac_domain domain;
    uint64_t now, retention; /* verified nondecreasing age floor, not wall time */
    ac_tx_rc (*read)(void *context, ac_tx_state *out);
    ac_tx_rc (*persist)(void *context, ac_tx_step step, size_t index, const ac_tx_state *next);
    ac_tx_rc (*successor)(void *context, const ac_tx_state *evidence);
} ac_tx_store;

/* Disjoint, non-NULL arguments. Reservation expiry is exclusive. The caller
 * hands off the id before constructing a one-shot immutable plan. */
ac_tx_rc ac_tx_reserve(const ac_tx_store *store, ac_tx_request owner, uint64_t until,
                       ac_tx_result *out);
/* Same protocol, excluding one still-needed operation from slot reuse.
 * A zero pin is equivalent to ac_tx_reserve. */
ac_tx_rc ac_tx_reserve_pinned(const ac_tx_store *store, ac_tx_request owner, uint64_t until,
                              ac_tx_id pin, ac_tx_result *out);
ac_tx_rc ac_tx_apply(const ac_tx_store *store, ac_tx_request owner, ac_tx_id id,
                     const ac_tx_plan *plan, ac_tx_result *out);
ac_tx_rc ac_tx_cancel(const ac_tx_store *store, ac_tx_request owner, ac_tx_id id,
                      ac_tx_result *out);
ac_tx_rc ac_tx_lookup(const ac_tx_store *store, ac_tx_request owner, ac_tx_id id,
                      ac_tx_result *out);
ac_tx_rc ac_tx_visible(const ac_tx_store *store, uint64_t *epoch);
ac_tx_rc ac_tx_recover(const ac_tx_store *store);
/* Trusted delivery worker only. A single registered recipient bit identifies
 * one deduplicated event per committed operation. Delivery is outside the lock. */
ac_tx_rc ac_tx_next(const ac_tx_store *store, uint64_t recipient, ac_tx_id *id);
ac_tx_rc ac_tx_ack(const ac_tx_store *store, uint64_t recipient, ac_tx_id id);

#endif
