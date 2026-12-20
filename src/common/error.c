#include "ward_common.h"

#include <errno.h>

ward_err_t ward_err_from_errno(int saved_errno)
{
    switch (saved_errno) {
    case 0:
        return WARD_OK;
    case EINVAL:
        return WARD_INVALID;
    case EOVERFLOW:
        return WARD_OVERFLOW;
    case E2BIG:
    case EFBIG:
    case ENAMETOOLONG:
    case ERANGE:
        return WARD_TOO_LARGE;
    case ENOMEM:
        return WARD_NOMEM;
    case ENOENT:
        return WARD_NOENT;
    case EACCES:
    case EPERM:
        return WARD_PERM;
    case EIO:
        return WARD_IO;
    case ENOSPC:
        return WARD_NOSPC;
    default:
        return WARD_INTERNAL;
    }
}

ward_err_t ward_record_errno(ward_error_t *first, int saved_errno)
{
    if (first == NULL) {
        return WARD_INVALID;
    }
    if (first->code == WARD_OK) {
        first->code = saved_errno == 0 ? WARD_INTERNAL : ward_err_from_errno(saved_errno);
        first->saved_errno = saved_errno;
    }
    return first->code;
}

const char *ward_err_name(ward_err_t code)
{
    static const char *const names[] = {
        [WARD_OK] = "OK",
        [WARD_INVALID] = "INVALID",
        [WARD_EMBEDDED_NUL] = "EMBEDDED_NUL",
        [WARD_OVERFLOW] = "OVERFLOW",
        [WARD_TOO_LARGE] = "TOO_LARGE",
        [WARD_NOMEM] = "NOMEM",
        [WARD_NOENT] = "NOENT",
        [WARD_PERM] = "PERM",
        [WARD_TRUST] = "TRUST",
        [WARD_CONCURRENT_MOD] = "CONCURRENT_MOD",
        [WARD_IO] = "IO",
        [WARD_NOSPC] = "NOSPC",
        [WARD_UNCERTAIN] = "UNCERTAIN",
        [WARD_ENTROPY] = "ENTROPY",
        [WARD_SINK] = "SINK",
        [WARD_INTERNAL] = "INTERNAL",
        [WARD_BUSY] = "BUSY",
        [WARD_UNAVAILABLE] = "UNAVAILABLE",
        [WARD_CONFIG] = "CONFIG",
        [WARD_RESOURCE_LIMIT] = "RESOURCE_LIMIT",
        [WARD_INVALID_UTF8] = "INVALID_UTF8",
        [WARD_CORRUPT] = "CORRUPT",
        [WARD_INPUT_LIMIT] = "INPUT_LIMIT",
        [WARD_CONTEXT_REQUIRED] = "CONTEXT_REQUIRED",
        [WARD_POLICY_INFEASIBLE]="POLICY_INFEASIBLE",
        [WARD_GEN_EXHAUSTED]="GEN_EXHAUSTED",
    };
    if ((unsigned)code >= sizeof(names) / sizeof(names[0])) {
        return "INTERNAL";
    }
    return names[code];
}
