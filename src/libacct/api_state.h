#ifndef WARD_ACCT_API_STATE_H
#define WARD_ACCT_API_STATE_H

#include "api_store.h"
#include "api_home.h"
#include <pthread.h>
#include <sys/types.h>

struct acct_domain {
    ac_api_store *store;
    acct_config cfg;
    pthread_t thread;
    pid_t process;
    uint64_t clock;
    size_t children;
    int sampling;
};

struct acct_view {
    acct_domain *domain;
    acct_actor who;
    acct_id id;
    acct_scope scope;
    acct_summary summary;
    size_t subject;
    ac_format format;
    char encoded[AC_ENCODED_MAX];
    size_t encoded_size;
    ac_image *image; /* never retained in an ordinary inspect view */
    ad_sources *sources;
};

struct acct_plan {
    acct_domain *domain;
    acct_actor who;
    acct_id id;
    acct_scope scope;
    uint64_t epoch;
    size_t count;
    unsigned changed;
    ac_image *image;
    ac_api_home home;
    ad_config config;
};

acct_rc ac_api_view_current(const acct_view *v);
acct_rc ac_api_view_epoch(const acct_view *v);
acct_rc ac_api_authorize(acct_domain *d, const acct_actor *a, acct_role role, acct_actor *who);

#endif
