#ifndef WARD_ACCT_API_GROUPS_H
#define WARD_ACCT_API_GROUPS_H

#include "image.h"
#include <ward/acct.h>

/* Only group may have physical continuations. Zero disables splitting.
 * Tables and scratch must be disjoint. Optional rows reports physical
 * group lines on success, zero otherwise. No allocation, I/O or callbacks. */
acct_rc ad_groups_pack(const ac_table *logical, unsigned limit, ac_table *physical, size_t *rows);

/* Supply all configured standard tables. Identities and history are not
 * needed yet. Check canonical layout and joins before modifying the image.
 * Success leaves a single row per group and clears image->split. */
acct_rc ad_groups_unpack(ac_image *image, unsigned limit, ac_table *scratch, size_t *rows);

#endif
