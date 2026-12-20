#ifndef WARD_TEST_H
#define WARD_TEST_H

#include <stdio.h>

#define WARD_LINE_STR_IMPL(n) #n
#define WARD_LINE_STR(n) WARD_LINE_STR_IMPL(n)

/* Log the location only. Never print the expression or the values it examined. */
#define WARD_CHECK(expr)                                                                           \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            fputs("check failed at " __FILE__ ":" WARD_LINE_STR(__LINE__) "\n", stderr);           \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

#endif
