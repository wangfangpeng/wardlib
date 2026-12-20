#include "ward_common.h"
#include "ward_test.h"

#include <errno.h>
#include <string.h>

int main(void)
{
    static const struct {
        int number;
        ward_err_t code;
    } cases[] = {
        {0, WARD_OK},
        {EINVAL, WARD_INVALID},
        {EOVERFLOW, WARD_OVERFLOW},
        {E2BIG, WARD_TOO_LARGE},
        {EFBIG, WARD_TOO_LARGE},
        {ERANGE, WARD_TOO_LARGE},
        {ENAMETOOLONG, WARD_TOO_LARGE},
        {ENOMEM, WARD_NOMEM},
        {ENOENT, WARD_NOENT},
        {EACCES, WARD_PERM},
        {EPERM, WARD_PERM},
        {EIO, WARD_IO},
        {ENOSPC, WARD_NOSPC},
        {EBADF, WARD_INTERNAL},
        {-1, WARD_INTERNAL},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        WARD_CHECK(ward_err_from_errno(cases[i].number) == cases[i].code);
    }
    static const char *const names[] = {
        "OK",
        "INVALID",
        "EMBEDDED_NUL",
        "OVERFLOW",
        "TOO_LARGE",
        "NOMEM",
        "NOENT",
        "PERM",
        "TRUST",
        "CONCURRENT_MOD",
        "IO",
        "NOSPC",
        "UNCERTAIN",
        "ENTROPY",
        "SINK",
        "INTERNAL",
        "BUSY",
        "UNAVAILABLE",
        "CONFIG",
        "RESOURCE_LIMIT",
        "INVALID_UTF8",
        "CORRUPT",
        "INPUT_LIMIT",
        "CONTEXT_REQUIRED",
        "POLICY_INFEASIBLE",
        "GEN_EXHAUSTED",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        WARD_CHECK(strcmp(ward_err_name((ward_err_t)i), names[i]) == 0);
    }
    WARD_CHECK(strcmp(ward_err_name((ward_err_t)-1), "INTERNAL") == 0);
    WARD_CHECK(strcmp(ward_err_name((ward_err_t)999), "INTERNAL") == 0);

    ward_error_t first = {0};
    WARD_CHECK(ward_record_errno(NULL, EIO) == WARD_INVALID);
    ward_error_t missing = {0};
    WARD_CHECK(ward_record_errno(&missing, 0) == WARD_INTERNAL && missing.saved_errno == 0);
    WARD_CHECK(ward_record_errno(&missing, EIO) == WARD_INTERNAL && missing.saved_errno == 0);
    ward_error_t logical = {WARD_TRUST, 0};
    WARD_CHECK(ward_record_errno(&logical, ENOENT) == WARD_TRUST && logical.saved_errno == 0);
    errno = ENOMEM;
    int saved = errno;
    errno = EIO;
    WARD_CHECK(ward_record_errno(&first, saved) == WARD_NOMEM);
    WARD_CHECK(ward_record_errno(&first, errno) == WARD_NOMEM);
    WARD_CHECK(first.saved_errno == ENOMEM && first.code == WARD_NOMEM);
    ward_error_t unknown = {0};
    WARD_CHECK(ward_record_errno(&unknown, -1) == WARD_INTERNAL);
    WARD_CHECK(unknown.saved_errno == -1);
    return 0;
}
