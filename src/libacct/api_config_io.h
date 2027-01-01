#ifndef WARD_ACCT_API_CONFIG_IO_H
#define WARD_ACCT_API_CONFIG_IO_H

#include "api_settings.h"

struct ac_api_store;
enum { AD_DEFAULTS = 1u << 5, AD_CONFIG_BYTES = 88 };
typedef struct {
    uint64_t inode;
    size_t size;
    char text[AC_LINE_BYTES];
} ad_source;
/* Fixed workspace/etc/security/faillock.conf only. Missing components have
 * zero inode. No descriptor escapes the read and no caller selects a leaf. */
typedef struct {
    uint64_t device, root, etc, security;
    ad_source conf;
} ad_fail_file;
int ad_fail_source(int dir, ad_fail_file *out);

typedef struct {
    uint64_t device, parent, generation;
    ad_source login, user;
} ad_sources;

typedef struct {
    unsigned group_limit, single_tree;
    ad_sources *pinned;
    ad_source *previous;
    char *next;
    size_t length;
} ad_config;

acct_rc ad_sources_read(int dir, ad_sources *out);
int ad_sources_current(int dir, const ad_sources *pinned);
int ad_config_current(int dir, const ad_config *config);
acct_rc ad_backup_pin(int dir, ad_config *config);
int ad_config_prepare(int dir, const ad_config *config, unsigned char *data);
typedef enum { AD_CHECK, AD_BACKUP, AD_INSTALL } ad_install;
int ad_config_check(int dir, const unsigned char *data, ad_install install);
int ad_config_clear(int dir, const unsigned char *data);
int ad_config_bound(const unsigned char *data, const acct_scope *scope, unsigned tables);
acct_rc ac_api_config_pin(const acct_view *v, acct_plan *plan);
void ac_api_config_clear(ad_config *config);

#endif
