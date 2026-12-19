#ifndef WARD_TEST_H
#define WARD_TEST_H

#include <stdio.h>

/* Log the location only. Never print the expression or the values it examined. */
#define WARD_CHECK(expr)                                                                           \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            fprintf(stderr, "check failed at %s:%d\n", __FILE__, __LINE__);                        \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

#endif
