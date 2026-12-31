#include "api_state.h"
#include <string.h>

/* Reopen the current epoch before and after calling a pinned provider.
 * Never expose the stored value to a client or hold a file lock across an
 * external call. A comparison result cannot replace final account policy. */
acct_rc acct_check_secret(const acct_view *v, acct_secret_span input, acct_verdict *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = ACCT_UNDECIDED;
    if (!v || !input.data || !input.size)
        return ACCT_INVALID;
    if (input.size > 4096)
        return ACCT_LIMIT;
    if (memchr(input.data, 0, input.size))
        return ACCT_INVALID;
    acct_rc rc = ac_api_view_current(v);
    if (rc)
        return rc;
    if (v->who.role != ACCT_VERIFY_ONLY || v->subject >= AC_ROWS)
        return ACCT_DENIED;
    ac_span field = {v->encoded, v->encoded_size};
    ac_format f = v->format;
    if (f.category == AC_DAMAGED)
        return ACCT_FORMAT;
    if (f.category == AC_UNSUPPORTED)
        return ACCT_UNSUPPORTED;
    if (f.category != AC_RECOGNIZED)
        return ACCT_DENIED;
    if (!field.size || field.size > sizeof(v->encoded))
        return ACCT_FORMAT;
    acct_domain *d = v->domain;
    if (!d->cfg.compare || !(d->cfg.supported_schemes & (1u << f.scheme)))
        return ACCT_UNSUPPORTED;
    rc = ac_api_view_epoch(v);
    if (rc)
        return rc;
    acct_verdict decision = ACCT_UNDECIDED;
    d->sampling = 1;
    rc = d->cfg.compare(d->cfg.context, f.scheme, field, input, &decision);
    d->sampling = 0;
    if (rc)
        return rc;
    if (decision != ACCT_MATCH && decision != ACCT_MISMATCH)
        return ACCT_UNKNOWN;
    rc = ac_api_view_epoch(v);
    if (!rc)
        *out = decision;
    return rc;
}
