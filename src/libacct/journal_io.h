#ifndef WARD_ACCT_JOURNAL_IO_H
#define WARD_ACCT_JOURNAL_IO_H

#include "journal.h"

/* Private, fixed-size primary + inverse frames. Both journals use the
 * same guarded descriptor discipline. Callers must supply a complete
 * two-frame buffer for reads, or exactly one frame for writes. */
#define AC_ARCHIVE_NAME ".archive-journal"
enum { AC_ARCHIVE_PAGE = 4096, AC_ARCHIVE_FRAME = 2 * AC_ARCHIVE_PAGE };
typedef struct {
    const ac_storage_guard *guard;
    int fd;
    int archive;
} ac_checkpoint_file;
int ac_checkpoint_pinned(ac_checkpoint_file file);
ac_tx_rc ac_checkpoint_load(ac_checkpoint_file file, unsigned char *bytes, size_t size);
ac_tx_rc ac_checkpoint_save(ac_checkpoint_file file, const unsigned char *frame, size_t size,
                            uint64_t sequence, ac_tx_step step);

#endif
