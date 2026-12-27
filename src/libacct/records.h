#ifndef WARD_ACCT_RECORDS_H
#define WARD_ACCT_RECORDS_H

#include <stddef.h>
#include <stdint.h>

/* Private HOST model. Limits bound the synthetic verifier, not a target ABI. */
enum { AC_LINE_BYTES = 65535, AC_FIELDS = 9, AC_ROWS = 64, AC_MEMBERS = 64 };
typedef enum { AC_PASSWD, AC_SHADOW, AC_GROUP, AC_GSHADOW, AC_TABLES } ac_kind;
typedef enum {
    AC_OK,
    AC_ARGUMENT,
    AC_LIMIT,
    AC_EMPTY,
    AC_SEPARATOR,
    AC_COLUMNS,
    AC_NAME,
    AC_NUMBER,
    AC_LIST,
    AC_DUPLICATE,
    AC_ROOT,
    AC_REFERENCE,
    AC_DISABLED,
    AC_MEMBER_MISMATCH /* Both member lists resolve, but their sets differ. */
} ac_error;

typedef struct {
    const char *data;
    size_t size;
} ac_span;

typedef struct {
    ac_error error;
    ac_kind table;
    size_t line, field; /* One-based, zero for a missing row or table-level error. */
} ac_issue;

typedef struct {
    ac_span fields[AC_FIELDS];
    uint64_t number[AC_FIELDS]; /* Only meaningful for a nonempty numeric field. */
} ac_record;

/* Shared structural name check. This does not enforce device naming policy. */
int ac_name_valid(ac_span name);
/* Metadata only. A successful lexical check cannot authorize path access. */
int ac_account_path(ac_span path);

/* Single line without LF. Inputs are borrowed, valid for their stated byte length,
 * and disjoint from out. On success, views expire with the input. On failure out
 * is empty. No copies of field contents, allocation, I/O or shared mutable state. */
ac_issue ac_parse(ac_kind kind, ac_span input, size_t line, ac_record *out);

/* Only references needed for local joins. No credential field is copied. */
typedef struct {
    ac_span name;
    uint64_t id;
    uint64_t primary;
    uint64_t member_bits, admin_bits;
    int split_marker;
} ac_ref;

typedef struct {
    ac_ref rows[AC_TABLES][AC_ROWS];
    size_t used[AC_TABLES];
} ac_scratch;

/* Same parser and joins as ac_check_files. On success the caller must clear the
 * index before releasing the files. On error scratch is cleared. */
ac_issue ac_index_files(const ac_span files[AC_TABLES], int gshadow, int split,
                        ac_scratch *scratch);

/* Complete synthetic LF-separated files. A disabled gshadow must be empty.
 * Scratch belongs exclusively to this call, cannot alias inputs, and is reset
 * before return. Callers retain ownership of all input bytes, including erasure. */
ac_issue ac_check_files(const ac_span files[AC_TABLES], int gshadow, int split,
                        ac_scratch *scratch);

#endif
