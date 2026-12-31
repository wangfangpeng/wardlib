#ifndef WARD_ACCT_API_STORE_H
#define WARD_ACCT_API_STORE_H

#include "api_internal.h"
#include "api_home.h"
#include "api_config_io.h"

/* Domain-private store. No caller-supplied pathname or operating-system root.
 * Each call receives the verified current monitor value, never client claims. */
typedef struct ac_api_store ac_api_store;
acct_rc ac_api_store_init(int fd, int gshadow);
acct_rc ac_api_store_readonly(int fd, ac_image *out, uint64_t *epoch, size_t *rows);
acct_rc ac_api_store_open(const acct_config *cfg, ac_api_store **out);
void ac_api_store_close(ac_api_store **store);
acct_rc ac_api_store_load(ac_api_store *store, ac_image *out, uint64_t *epoch, ad_sources *sources,
                          size_t *rows);
acct_rc ac_api_store_reserve(ac_api_store *store, const acct_actor *actor, const acct_scope *scope,
                             acct_id *out);
acct_rc ac_api_store_lookup(ac_api_store *store, const acct_actor *actor, const acct_id *id,
                            acct_result *out, acct_scope *reserved);
acct_rc ac_api_store_cancel(ac_api_store *store, const acct_actor *actor, const acct_id *id,
                            acct_result *out);
acct_rc ac_api_store_commit(ac_api_store *store, const acct_actor *actor, const acct_id *id,
                            uint64_t expected_epoch, const ac_image *candidate,
                            unsigned changed_tables, size_t changes, acct_result *out,
                            const ac_api_home *home, const ad_config *cfg);
acct_rc ac_api_store_recover(ac_api_store *store, const acct_actor *actor, acct_result *out);
acct_rc ac_api_store_notify_next(ac_api_store *store, const acct_actor *actor, acct_event *out);
acct_rc ac_api_store_notify_ack(ac_api_store *store, const acct_actor *actor,
                                const acct_event_id *id);

#endif
