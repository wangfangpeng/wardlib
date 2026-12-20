#include "probe.h"
#include "ward_test.h"

/* Compiler-only probes. cppcheck does not model -U followed by -D,
 * optimization flags or the compiler's strict dialect macros. */
#ifndef WARD_CPPCHECK_MODEL
#if __STDC_VERSION__ != EXPECTED_STANDARD || !defined(__STRICT_ANSI__)
#error Unexpected C dialect
#endif

#if EXPECT_FORTIFY
#if !defined(__OPTIMIZE__) || _FORTIFY_SOURCE != 2
#error Expected optimized fortification
#endif
#elif defined(__OPTIMIZE__) || _FORTIFY_SOURCE != 0
#error Expected unoptimized Debug
#endif
#endif

int main(void)
{
#ifdef CHECK_HIDDEN
    WARD_CHECK(probe_private() == 42);
#else
    WARD_CHECK(probe_export() == 42);
#endif
    return 0;
}
