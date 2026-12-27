#ifndef WARD_ACCT_HOME_STAGE_H
#define WARD_ACCT_HOME_STAGE_H

#include "storage.h"
#include "transaction.h"

/* Serialized HOST fixture only. No external path, rename, ownership transfer,
 * deletion or account operations. The monitor fixes an immutable plan and
 * exclusively controls the fixture and its mounts for the entire call. */
enum {
    AC_STAGE_ENTRIES = 64, /* descendants, including directories */
    AC_STAGE_DEPTH = 8,    /* path components below skel */
    AC_STAGE_BYTES = 1048576
};

/* Fixed synthetic locations relative to the fixture. Their values are
 * the number of pre-existing components below the fixture root. */
typedef enum {
    AC_PARENT_BASE,
    AC_PARENT_PROJECTS,
    AC_PARENT_GROUP,
    AC_PARENT_COUNT
} ac_home_parent;

typedef struct {
    ac_tx_id operation;
    ac_owner subject;
    uint64_t epoch, config;
    unsigned home_mode; /* effective HOME_MODE, applied only at future delivery */
    size_t max_entries, max_bytes;
    ac_home_parent location;
} ac_home_stage_plan;

/* Positive evidence observed during prepare only. A generic error code
 * cannot distinguish the requested leaf from the private stage or a child.
 * UNCLASSIFIED also applies on success. Always inspect state separately. */
typedef enum {
    AC_STAGE_UNCLASSIFIED,
    AC_STAGE_OCCUPIED, /* An entry exists at the final leaf. */
    AC_STAGE_MISSING,  /* The selected template root was initially absent. */
    AC_STAGE_RESIDUE,  /* The staging name was already in use. */
    AC_STAGE_PARENT_MISSING,
    AC_STAGE_PARENT_LINK,
    AC_STAGE_PARENT_TYPE,
    AC_STAGE_PARENT_TRUST
} ac_home_stage_cause;

typedef struct ac_home_tree ac_home_tree;
typedef enum { AC_STAGE_NONE, AC_STAGE_REVIEW, AC_STAGE_READY } ac_home_stage_state;
typedef struct {
    ac_home_stage_state state;
    ac_home_stage_cause cause;
    size_t parent_level; /* First lookup only, one-based. Zero for all other causes. */
    size_t entries, bytes;
    ac_home_tree *evidence; /* private in-memory snapshot, never a durable seal */
} ac_home_stage_result;

/* Require AC_STORAGE_A and a pre-existing skel. The isolated .home-stage
 * remains 0700. "home" must be absent throughout. A pre-existing stage or
 * any failure after creation requires review. Never resume by name alone.
 * Use fresh output storage. No operation here releases an access hold. */
ward_err_t ac_home_stage_prepare(const ac_storage_guard *guard, const ac_home_stage_plan *plan,
                                 ac_home_stage_result *out);
ward_err_t ac_home_stage_verify(const ac_storage_guard *guard, const ac_home_stage_plan *plan,
                                const ac_home_stage_result *expected);
/* Physical observations only. Even two absent names are not a completion
 * proof. The coordinator independently validates the task and receipt. */
typedef enum { AC_TREE_STAGED, AC_TREE_INSTALLED, AC_TREE_ABSENT } ac_tree_image;
ward_err_t ac_home_stage_verify_nodes(const ac_storage_guard *guard, const ac_home_stage_plan *plan,
                                      const ac_home_stage_result *expected, uint64_t parent,
                                      uint64_t inode, ac_tree_image image);
/* Bind a receipt to the frozen pair without drawing any conclusion about
 * the current names. Only the subsequent physical check proves the image. */
int ac_home_stage_bound(const ac_home_stage_result *expected, uint64_t parent, uint64_t inode);
/* Read-only AH-06 check. A nonzero occupant is a foreign destination inode.
 * No acceptance of such an occupant on preparation, dispatch or retry. */
ward_err_t ac_home_stage_quarantined(const ac_storage_guard *guard, const ac_home_stage_plan *plan,
                                     const ac_home_stage_result *expected, uint64_t parent,
                                     uint64_t inode, uint64_t occupant);
/* Releases the pinned descriptors and private snapshot. Never deletes files. */
void ac_home_stage_drop(ac_home_stage_result *result);

#endif
