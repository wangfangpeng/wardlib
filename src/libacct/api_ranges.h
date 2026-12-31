#ifndef WARD_ACCT_API_RANGES_H
#define WARD_ACCT_API_RANGES_H

#include "defaults.h"

/* Synthetic HOST ranges only. A settings pair may narrow a range but
 * cannot change its identity class. Commands and write plans share this
 * rule even if a caller invokes the private planner directly. */
enum {
    AC_HOST_SYS_FIRST = 995,
    AC_HOST_SYS_LAST = 999,
    AC_HOST_FIRST = 1000,
    AC_HOST_LAST = 60000
};

static inline int ac_host_ranges(ac_defaults *defs, size_t lines[2])
{
    for (int key = AC_DEF_UID_MIN; key <= AC_DEF_SYS_GID_MIN; key += 2) {
        int system = key >= AC_DEF_SYS_UID_MIN;
        uint64_t lo = system ? AC_HOST_SYS_FIRST : AC_HOST_FIRST;
        uint64_t hi = system ? AC_HOST_SYS_LAST : AC_HOST_LAST;
        ac_def_value *pair = &defs->values[key];
        if (!pair[0].origin && !pair[1].origin) {
            pair[0] = (ac_def_value){lo, 0, AC_DEF_PRODUCT};
            pair[1] = (ac_def_value){hi, 0, AC_DEF_PRODUCT};
        } else if (pair[0].value < lo || pair[1].value > hi) {
            if (lines) {
                lines[0] = pair[0].line;
                lines[1] = pair[1].line;
            }
            return 0;
        }
    }
    return ac_defaults_consistent(defs);
}

#endif
