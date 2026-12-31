#ifndef WARD_ACCT_API_MANAGED_H
#define WARD_ACCT_API_MANAGED_H
#include "api_home.h"

/* Stored with the account generation. An older workspace has no ownership
 * records and its pre-existing directories cannot be adopted by a command.
 * A retirement is evidence for a retained object, never permission to erase. */
enum { AD_HOMES_BYTES = 65536, AD_RETIRED = 64, AD_MANAGED = AC_ROWS + AD_RETIRED };
enum ad_home_action { AD_HOME_NONE, AD_HOME_CREATE, AD_HOME_MOVE, AD_HOME_REMOVE };
typedef struct {
    uint64_t serial, account, origin, number, epoch;
    uint64_t device, parent, root, mode, action;
    ad_tree tree;
    char leaf[AC_ID_NAME_MAX + 1];
} ad_home_claim;
typedef struct {
    size_t count;
    ad_home_claim rows[AD_MANAGED];
} ad_home_book;

acct_rc ad_homes_encode(const struct ac_api_store *s, unsigned char *bytes, size_t capacity,
                        size_t *used);
acct_rc ad_homes_decode(struct ac_api_store *s, const unsigned char *bytes, size_t length,
                        size_t *used);
acct_rc ad_homes_project(struct ac_api_store *s, const ac_image *candidate, uint64_t number,
                         const unsigned char *home_bytes);
int ad_homes_bound(const struct ac_api_store *s, uint64_t number, const unsigned char *home_bytes);

acct_rc ac_api_managed_plan(struct ac_api_store *s, const acct_view *v, const ac_image *after,
                            const acct_intent *intent, ac_api_home *out);
int ad_managed_layout(int dir, const ac_api_home *h, int before, int deliver);
int ad_home_matches(int dir, const ad_home_claim *r);
int ad_home_decode(const unsigned char *p, ac_api_home *h);
int ad_home_fixed(const char *name);
int ad_home_exact(ac_span path, const char *leaf);
int ad_home_overlap(ac_span path, const char *leaf);
#endif
