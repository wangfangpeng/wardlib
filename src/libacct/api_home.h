#ifndef WARD_ACCT_API_HOME_H
#define WARD_ACCT_API_HOME_H
#include "api_internal.h"
#include "api_tree.h"

struct ac_api_store;
typedef struct {
    uint64_t device, parent, templates, skel, account, staged;
    uint64_t action, serial, previous, number;
    char name[AC_ID_NAME_MAX + 1];
    ad_tree tree;
    unsigned mode;
    char template_name[AC_ID_NAME_MAX + 1];
} ac_api_home;
enum {
    AD_HOME_LEGACY_BYTES = 304,
    AD_HOME_V2_BYTES = AD_HOME_LEGACY_BYTES + 6 * 8 + AC_ID_NAME_MAX + 1,
    AD_HOME_BYTES = AD_HOME_V2_BYTES + 4 * 8
};
/* One safe component beneath either of the private pre-created parents.
 * No absolute path reaches the filesystem. An absent override consults
 * the snapshot's configuration. The public entry never takes an override. */
int ac_api_home_path(ac_span value, int skel);
/* The only explicit secondary source eligible for single-tree delivery
 * is the exact built-in line with a proven missing workspace counterpart. */
#define AD_SECONDARY_LINE "USRSKEL=/usr/etc/skel"
int ac_api_single_template(const acct_view *v, size_t line);
int ad_secondary_absent(int dir);
/* A prepare-time observation, never a commit outcome. The normal CLI can
 * report it only after proving OLD and rechecking the same authorization. */
typedef enum {
    AC_API_HOME_GENERIC,
    AC_API_HOME_PARENT_MISSING,
    AC_API_HOME_TEMPLATE_MISSING,
    AC_API_HOME_OCCUPIED,
    AC_API_HOME_PARENT_UNAVAILABLE
} ac_api_home_note;
/* Read-only AH-05 diagnosis of two fixed, unsupported multi-level layouts.
 * No reservation or candidate. Even a valid chain cannot enable delivery. */
ac_api_home_note ac_api_home_parent_check(const acct_view *view, ac_span user, ac_span path,
                                          ac_span selected);
acct_rc ac_api_prepare_home_note(acct_domain *d, const acct_actor *a, const acct_view *v,
                                 const acct_intent *in, ac_span selected, acct_plan **out,
                                 ac_api_home_note *note);
acct_rc ac_api_prepare_home(acct_domain *d, const acct_actor *a, const acct_view *v,
                            const acct_intent *in, ac_span selected, acct_plan **out);
acct_rc ac_api_home_plan(struct ac_api_store *s, const acct_view *v, const ac_image *after,
                         const acct_intent *intent, ac_span selected, ac_api_home *out,
                         ac_api_home_note *note);
int ad_home_prepare(int dir, const ac_api_home *home, unsigned char *bytes);
int ad_home_confirm(int dir, const unsigned char *bytes, int deliver);
int ad_home_discard(int dir, const unsigned char *prepared);
int ad_home_prepared(int dir, const unsigned char *bytes);
int ad_home_binding(const unsigned char *bytes, const ac_image *image, const acct_scope *scope);
#endif
