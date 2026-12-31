#ifndef WARD_ACCT_API_HOME_H
#define WARD_ACCT_API_HOME_H
#include "api_internal.h"

struct ac_api_store;
typedef struct {
    uint64_t device, parent, templates, skel, account, staged;
    char name[AC_ID_NAME_MAX + 1];
} ac_api_home;
enum { AD_HOME_BYTES = 6 * 8 + AC_ID_NAME_MAX + 1 };
acct_rc ac_api_home_plan(struct ac_api_store *s, const ac_image *before, const ac_image *after,
                         const acct_intent *intent, ac_api_home *out);
int ad_home_prepare(int dir, const ac_api_home *home, unsigned char *bytes);
int ad_home_confirm(int dir, const unsigned char *bytes, int deliver);
int ad_home_discard(int dir, const unsigned char *prepared);
int ad_home_prepared(int dir, const unsigned char *bytes);
int ad_home_binding(const unsigned char *bytes, const ac_image *image, const acct_scope *scope);
#endif
