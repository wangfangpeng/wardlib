#ifndef WARD_ACCT_ARCHIVE_CODEC_H
#define WARD_ACCT_ARCHIVE_CODEC_H

#include "archive_book.h"
#include "journal_io.h"

/* HOST v1 base plus a mandatory, versioned failure section once the journal
 * has advanced AC_TX_FAILURE. No pointers or implicit padding. */
enum {
    AC_ARCHIVE_LIMIT = 512 + AC_TABLES * AC_TABLE_BYTES +
    AC_ROWS * (AC_ID_NAME_MAX + AC_HISTORY_BYTES + 128 + AC_LEDGER_BYTES + 8) +
    AC_BOOK_RECEIPTS * (AC_LEDGER_KEY + 24)
};
enum {
    AC_RELEASE_BYTES = 14 * 8,
    AC_RELEASE_LIMIT = 16 + AC_RELEASE_BYTES * AC_HOME_HISTORY,
    AC_ARCHIVE_IMAGE_LIMIT = AC_ARCHIVE_LIMIT + AC_RELEASE_LIMIT
};
/* Bind the selected generation to its release history. When reading,
 * verify and consume both tails before the unextended v1 payload check. */
int ac_archive_release_image(const acct_domain *d, uint64_t epoch, unsigned char *data,
                             const unsigned char *copy, size_t *length);
int ac_archive_encode(ac_image *image, const acct_config *cfg, uint64_t epoch,
                      uint64_t operation_id, ac_archive_book *book, unsigned char *buf,
                      size_t *length);
int ac_archive_decode(ac_image *image, ac_id_map *expected, const acct_config *cfg, uint64_t epoch,
                      uint64_t operation_id, ac_archive_book *book, unsigned char *primary,
                      unsigned char *copy, size_t length);
int ac_archive_pack(acct_domain *d, const ac_tx_state *next, uint64_t operation_id,
                    uint64_t sequence, unsigned char frame[AC_ARCHIVE_FRAME]);
int ac_archive_unpack(acct_domain *d, uint64_t *operation_id, uint64_t *sequence,
                      unsigned char pair[2 * AC_ARCHIVE_FRAME]);
#endif
