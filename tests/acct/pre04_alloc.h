#ifndef WARD_TEST_PRE04_ALLOC_H
#define WARD_TEST_PRE04_ALLOC_H

/* Only an extra, test-private build of domain.c uses these hooks. */
#include "ward_common.h"
#include <stdlib.h>

void *pre04_malloc(size_t size);
void *pre04_calloc(size_t count, size_t size);
ward_err_t pre04_release(ward_block_t *block);

#ifdef ACCT_PRE04_TRACE
#define malloc pre04_malloc
#define calloc pre04_calloc
#define ward_free_zero pre04_release
#endif
#endif
