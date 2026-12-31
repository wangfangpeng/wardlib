#ifndef WARD_ACCT_API_TREE_H
#define WARD_ACCT_API_TREE_H

#include <stdint.h>

/* Same limits as the HOST tree model. Entries exclude the root. Every call
 * receives a pinned, private root and borrows all supplied descriptors. */
enum { AD_TREE_ENTRIES = 64, AD_TREE_DEPTH = 8, AD_TREE_BYTES = 1048576 };
typedef struct {
    uint64_t count, bytes, contents, source, copy;
} ad_tree;

int ad_tree_mount(int parent, int child);
int ad_tree_source(int fd, ad_tree *seal);
int ad_tree_copy(int source, int stage, ad_tree *seal);
int ad_tree_check(int fd, const ad_tree *seal, int source);
int ad_tree_installed(int fd, const ad_tree *seal, unsigned mode);

#endif
