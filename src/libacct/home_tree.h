#ifndef WARD_ACCT_HOME_TREE_H
#define WARD_ACCT_HOME_TREE_H

#include "home_stage.h"

/* Private inspection material. Never write a struct stat or names from a
 * persisted record back to the filesystem. The archive compares canonical
 * bytes with a fresh bounded walk of the two fixed fixture slots. */
enum { STAGE_NAME = 255 };

typedef struct {
    size_t parent;
    char name[STAGE_NAME + 1];
    struct stat original, copy;
    ward_block_t data;
} entry;

typedef struct {
    int fd;
    struct stat pinned;
} component;

struct ac_home_tree {
    ac_home_stage_plan plan;
    const char *capture_root;
    dev_t device;
    ino_t root;
    int peer;
    int stage_fd; /* Pin through the external move. Prevent inode reuse. */
    size_t held;
    component chain[AC_PARENT_GROUP];
    size_t count, bytes;
    entry nodes[AC_STAGE_ENTRIES + 1]; /* index zero is the root */
};

typedef enum {
    AC_LEAF_STAGE,
    AC_LEAF_HOME,
    AC_LEAF_MOVED,
    AC_LEAF_RETIRED,
    AC_LEAF_RECYCLE,
    AC_LEAF_RECYCLE_1,
    AC_LEAF_RECYCLE_2,
    AC_LEAF_RECYCLE_3,
    AC_LEAF_RECYCLE_4,
    AC_LEAF_RECYCLE_5,
    AC_LEAF_RECYCLE_6,
    AC_LEAF_RECYCLE_7,
    AC_LEAF_LAST = AC_LEAF_RECYCLE_7
} ac_home_leaf;
const char *ac_home_leaf_name(ac_home_leaf leaf);
ward_err_t ac_home_tree_capture(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                ac_home_leaf leaf, uint64_t expected_parent,
                                uint64_t expected_inode, ac_home_stage_result *out);
ward_err_t ac_home_tree_capture_peer(const ac_storage_guard *g, const ac_home_stage_plan *plan,
                                     int installed, uint64_t expected_parent,
                                     uint64_t expected_inode, ac_home_stage_result *out);
ward_err_t ac_home_peer_copy(const ac_storage_guard *g, const ac_home_stage_result *source_tree,
                             ac_home_stage_result *out);
#endif
