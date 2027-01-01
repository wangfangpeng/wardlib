#ifndef WARD_ACCT_IMAGE_H
#define WARD_ACCT_IMAGE_H

#include "inventory.h"

/* Bounded, non-installed working image. No C string or on-disk ABI. */
enum { AC_TABLE_BYTES = 131072 };
typedef struct {
    char bytes[AC_TABLE_BYTES];
    size_t length;
} ac_table;

typedef struct {
    ac_owner owner;
    size_t length;
    char data[AC_HISTORY_BYTES]; /* canonical LF-terminated internal row */
} ac_history_row;

typedef struct {
    ac_table tables[AC_TABLES];
    ac_history_row history[AC_ROWS]; /* same row order as ids */
    ac_id_map ids;
    int gshadow, split;
} ac_image;

typedef enum {
    AC_CHANGE_NONE,
    AC_USER_CREATE,
    AC_USER_DROP,
    AC_USER_NAME,
    AC_USER_ID,
    AC_USER_PRIMARY,
    AC_USER_AGE,
    AC_USER_COMMENT,
    AC_USER_HOME,
    AC_USER_SHELL,
    AC_USER_GROUPS,
    AC_USER_APPEND_GROUPS,
    AC_USER_REMOVE_GROUPS,
    AC_GROUP_CREATE,
    AC_GROUP_DROP,
    AC_GROUP_NAME,
    AC_GROUP_ID,
    AC_GROUP_MEMBERS,
    AC_GROUP_ADMINS,
    AC_GROUP_ADD_MEMBER,
    AC_GROUP_REMOVE_MEMBER,
    AC_GROUP_APPEND_MEMBERS,
    AC_EDIT_BOUND
} ac_change_kind;

typedef struct {
    ac_change_kind kind;
    ac_span name;
    ac_span value;    /* new name, comment, member, list or single age value */
    uint64_t id;      /* new UID or GID */
    uint64_t primary; /* AC_USER_CREATE only */
    unsigned field;   /* AC_USER_AGE only, one-based shadow column 3 to 8 */
} ac_change;

/* All inputs/output/scratch are disjoint. A rejected rewrite leaves the input
 * untouched and clears the disposable output. Synthetic fixtures only. */
/* New synthetic domain only, with independently confirmed empty history. */
ac_id_result ac_image_import(ac_image *out, ac_domain key, const ac_span files[AC_TABLES],
                             int gshadow, int split, ac_scratch *scratch);
ac_id_result ac_image_check(const ac_image *image, const ac_id_map *checkpoint,
                            ac_scratch *scratch);
ac_id_result ac_image_rewrite(const ac_image *src, const ac_change *change, ac_image *out,
                              ac_scratch *scratch);
/* Preview tables are logical, before physical group packing. Renaming a
 * row or a user in a list places the replacement last, as in shadow. */
ac_id_result ac_image_rewrite_preview(const ac_image *src, const ac_change *change, ac_image *out,
                                      ac_scratch *scratch);
/* Internal cause at the point of rejection. Never stores names or table data.
 * Generic API status remains unchanged. No diagnostic may be published until
 * the caller has established the outcome of the original operation. */
typedef enum {
    AC_GERR_NONE,
    AC_GERR_USAGE,
    AC_GERR_GID_TAKEN,
    AC_GERR_GID_EXHAUSTED,
    AC_GERR_MISSING_GROUP,
    AC_GERR_PRIMARY,
    AC_GERR_NAME_TAKEN,
    AC_GERR_MISSING_MEMBER
} ac_group_error;

ac_id_result ac_image_rewrite_detail(const ac_image *src, const ac_change *change, ac_image *out,
                                     ac_scratch *scratch, ac_group_error *error);
/* For trusted transaction code. Values are borrowed from the image. */
ac_id_result ac_image_find(const ac_image *image, ac_kind kind, ac_span name, ac_record *out,
                           ac_span *line);
ac_span ac_image_table(const ac_image *image, ac_kind kind);
void ac_image_clear(ac_image *image);
#endif
