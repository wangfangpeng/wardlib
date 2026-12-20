#ifndef WARD_COMPAT_PATHS_H
#define WARD_COMPAT_PATHS_H
#include "engine.h"
ward_err_t compat_directory(int base, const char *component, ward_dir_t *dir);
/* All directory components and the caller-controlled cwd must be trusted.
 * The leaf borrows path. Caller closes the returned parent. */
ward_err_t compat_parent(const char *path, ward_dir_t *dir, ward_leaf_t *leaf);
#endif
