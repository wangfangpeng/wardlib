#ifndef WARD_ACCT_SORT_H
#define WARD_ACCT_SORT_H

#include "image.h"

/* Private HOST candidate only. table must be AC_PASSWD or AC_GROUP. The
 * caller supplies a pinned image checked against an independent checkpoint
 * and must recheck authorization and transaction epoch before publication.
 * Source, result and scratch are disjoint. No IDs or history are reassigned.
 * The scratch index and any rejected candidate are cleared on return. */
ac_id_result ac_sort_image(const ac_image *src, ac_kind table, ac_image *out, ac_scratch *scratch);

#endif
