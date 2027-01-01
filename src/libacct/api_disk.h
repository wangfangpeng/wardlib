#ifndef WARD_ACCT_API_DISK_H
#define WARD_ACCT_API_DISK_H

#include "api_store.h"
#include "api_failure.h"
#include "api_managed.h"

enum { AD_FAILURES = 1u << 6 };
enum { AD_SLOTS = 1024, AD_WIRE = 1048576, AD_FILES = AC_TABLES * 2 + 1 };
typedef struct {
    uint64_t number, grant, session, service, allowed;
    acct_scope scope;
    uint64_t epoch, keep_until, outstanding, changes, tables;
    acct_phase phase;
    uint64_t failure_basis;
    ac_member_stamp member;
} ad_receipt;

/* Stateless between calls except for the private descriptor, domain key and
 * frozen configuration. No borrowed caller storage or process-global handles. */
struct ac_api_store {
    int dir, gshadow;
    ac_domain key;
    ac_member_grant member;
    uint64_t retention, recipients;
    uint64_t serial, watermark;
    ad_receipt slots[AD_SLOTS];
    ac_api_fail_book failures;
    ad_home_book homes;
    ac_image active; /* single logical row for each group */
    ac_table packed_groups;
    unsigned group_limit;
    size_t physical_rows;
    uint64_t before[AD_FILES];
    unsigned char wire[AD_WIRE];
};

/* Local, versioned, bounded encoding. This preview checks accidental damage,
 * not authenticity against a writer with access to the private workspace. */
uint64_t ad_checksum(const void *bytes, size_t length);
void ad_pack(unsigned char *out, uint64_t n);
uint64_t ad_unpack(const unsigned char *in);
size_t ad_encode(ac_api_store *s, const ac_image *image);
int ad_decode(ac_api_store *s, size_t length);
acct_rc ad_attach(int fd, int initialize, int gshadow, ac_api_store **out);
acct_rc ad_bootstrap(ac_api_store *s);
acct_rc ad_enter(ac_api_store *s, int write);
acct_rc ad_leave(ac_api_store *s, acct_rc rc);
acct_rc ad_load(ac_api_store *s, int recover);
/* Diagnosis only, never a substitute for loading a committed image. */
ac_issue ad_primary_issue(acct_domain *domain, const acct_actor *actor, int users);
/* Read-only candidate pair, closed set of literal filenames. */
acct_rc ad_candidate(const acct_view *v, int users, ac_issue *issue);
/* Joint read-only preflight. image must be a disjoint deep copy of v->image.
 * Keep v alive and immutable until proof is dropped. Revalidate after the
 * upper-layer checks, before publishing any aggregate to the caller. */
typedef struct ad_candidate_files ad_candidate_files;
acct_rc ad_candidate_pin(const acct_view *v, ac_image *image, ad_candidate_files **proof);
acct_rc ad_candidate_current(const acct_view *v, const ad_candidate_files *proof);
void ad_candidate_drop(ad_candidate_files **proof);
acct_rc ad_reset_failures(ac_api_store *s, const acct_actor *a, const ac_fail_policy *policy,
                          ac_fail_time now, ac_api_fail_call *call);
acct_rc ad_failure_rows(ac_api_store *s, const acct_actor *a, const ac_fail_policy *policy,
                        ac_fail_time now, ac_api_fail_report *out, int clear);
acct_rc ad_save(ac_api_store *s);
acct_rc ad_publish(ac_api_store *s, const ac_image *candidate, uint64_t number,
                   const ac_api_home *home, const ad_config *config);
#endif
