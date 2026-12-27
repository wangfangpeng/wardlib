#ifndef WARD_ACCT_ARCHIVE_BOOK_H
#define WARD_ACCT_ARCHIVE_BOOK_H
#include "archive_ledger.h"
#include "domain_state.h"
#include "ledger_internal.h"

/* Each book follows one snapshot's account order. Generation zero is the
 * explicit uninitialized state. The anchor image is read from replica B.
 * Receipts survive slot reuse and account deletion but never transfer to
 * a new generation. At capacity new settlements fail closed. */
enum { AC_BOOK_RECEIPTS = 64 };
typedef struct {
    ac_ledger_image image;
    ac_ledger_anchor anchor;
} ac_book_row;
typedef struct {
    uint64_t epoch, operation_id, request;
    ac_ledger_receipt key;
} ac_book_entry;
typedef struct {
    uint64_t version;
    ac_book_row rows[AC_ROWS];
    size_t used;
    ac_book_entry entries[AC_BOOK_RECEIPTS];
} ac_archive_book;

acct_rc ac_book_capture(const acct_domain *d, ac_fail_state states[AC_ROWS]);
/* Archive command bridge only. The caller already holds the owner lock. */
ac_ledger_rc ac_archive_bound(acct_domain *domain, const ac_id_snapshot *subject,
                              const acct_execution *who, uint64_t epoch,
                              const acct_ledger_source *source, const ac_exec_intent *intent,
                              ac_failure_effect *effect, ac_fail_view *query, acct_id *prior);
ac_archive_book *ac_archive_books(const acct_domain *d);
unsigned ac_book_project(acct_domain *d, const ac_image *candidate);
int ac_book_bound(const ac_archive_book *book, const acct_domain *d, uint64_t epoch,
                  uint64_t operation_id);
int ac_book_valid(const ac_archive_book *book, const ac_id_map *map, uint64_t epoch);
const ac_book_entry *ac_book_lookup(const ac_archive_book *book, ac_owner owner, uint64_t boot,
                                    uint64_t request, uint64_t operation_id);
ac_fail_target ac_book_target(const ac_subject *subject, ac_id_version version);
#endif
