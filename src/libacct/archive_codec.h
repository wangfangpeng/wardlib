#ifndef WARD_ACCT_ARCHIVE_CODEC_H
#define WARD_ACCT_ARCHIVE_CODEC_H

#include "domain_state.h"
#include "journal_io.h"

/* HOST v1. A complete image has bounded binary fields, no pointers or
 * implicit padding. The journal only contains scalar evidence. */
enum {
    AC_ARCHIVE_LIMIT = 512 + AC_TABLES * AC_TABLE_BYTES +
    AC_ROWS * (AC_ID_NAME_MAX + AC_HISTORY_BYTES + 128)
};
int ac_archive_encode(ac_image *image, const acct_config *cfg, uint64_t epoch,
                      uint64_t operation_id, unsigned char *buf, size_t *length);
int ac_archive_decode(ac_image *image, ac_id_map *expected, const acct_config *cfg, uint64_t epoch,
                      uint64_t operation_id, unsigned char *primary, unsigned char *copy,
                      size_t length);
int ac_archive_pack(acct_domain *d, const ac_tx_state *next, uint64_t operation_id,
                    uint64_t sequence, unsigned char frame[AC_ARCHIVE_FRAME]);
int ac_archive_unpack(acct_domain *d, uint64_t *operation_id, uint64_t *sequence,
                      unsigned char pair[2 * AC_ARCHIVE_FRAME]);
#endif
