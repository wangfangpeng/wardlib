#include "chpasswd.h"
#include "usage.h"
#include "ward_common.h"

#include <stdlib.h>
#include <string.h>

static void erase(void *p, size_t n)
{
    if (ward_memzero(p, n) != WARD_OK) {
        volatile unsigned char *q = p;
        for (size_t i = 0; i < n; ++i)
            q[i] = 0;
    }
}

static int equal(ac_span word, const char *text)
{
    size_t n = strlen(text);
    return word.size == n && !memcmp(word.data, text, n);
}

/* Exact option spelling, no prefixes or clusters. A long attached value
 * requires '='. Duplicate aliases are rejected, even when values match. */
static int option(ac_span token, char flag, const char *name, size_t *offset)
{
    if (token.size >= 2 && token.data[0] == '-' && token.data[1] == flag) {
        *offset = 2;
        return 1;
    }
    size_t n = strlen(name);
    if (token.size < n || memcmp(token.data, name, n) || (token.size > n && token.data[n] != '='))
        return 0;
    *offset = n;
    return 1;
}

static acct_rc method(ac_span value, ac_scheme expected)
{
    ac_scheme selected;
    if (equal(value, "SM3"))
        selected = AC_SCHEME_SM3;
    else if (equal(value, "SHA256"))
        selected = AC_SCHEME_SHA256;
    else if (equal(value, "SHA512"))
        selected = AC_SCHEME_SHA512;
    else
        return ACCT_UNSUPPORTED;
    return selected == expected ? ACCT_OK : ACCT_DENIED;
}

static acct_rc rounds(ac_span value, const ac_chpasswd_profile *p)
{
    if (p->scheme != AC_SCHEME_SHA256 && p->scheme != AC_SCHEME_SHA512)
        return ACCT_UNSUPPORTED;
    if (value.size < 4 || value.size > 9 || value.data[0] == '0')
        return ACCT_FORMAT;
    uint32_t n = 0;
    for (size_t i = 0; i < value.size; ++i) {
        unsigned char c = (unsigned char)value.data[i];
        if (c < '0' || c > '9')
            return ACCT_FORMAT;
        n = n * 10u + (unsigned)(c - '0');
    }
    return n == p->rounds ? ACCT_OK : ACCT_DENIED;
}

static acct_rc options(const ac_chpasswd_profile *p, const ac_span *argv, size_t argc)
{
    if (!argv || !argc)
        return ACCT_INVALID;
    if (argc > AC_CHPASSWD_ARGS)
        return ACCT_LIMIT;
    for (size_t i = 0; i < argc; ++i) {
        if (!argv[i].data)
            return ACCT_INVALID;
        if (argv[i].size > AC_LINE_BYTES)
            return ACCT_LIMIT;
        if (memchr(argv[i].data, 0, argv[i].size))
            return ACCT_FORMAT;
    }
    if (!equal(argv[0], "chpasswd"))
        return ACCT_UNSUPPORTED;
    ac_span m = {0}, r = {0};
    for (size_t i = 1; i < argc; ++i) {
        ac_span token = argv[i];
        ac_span *dest;
        size_t offset;
        if (option(token, 'c', "--crypt-method", &offset))
            dest = &m;
        else if (option(token, 's', "--sha-rounds", &offset))
            dest = &r;
        else
            return ACCT_UNSUPPORTED;
        if (dest->data)
            return ACCT_FORMAT;
        if (offset == token.size) {
            if (++i == argc)
                return ACCT_FORMAT;
            *dest = argv[i];
        } else {
            if (token.data[1] == '-')
                ++offset;
            *dest = (ac_span){token.data + offset, token.size - offset};
        }
        if (!dest->size)
            return ACCT_FORMAT;
    }
    acct_rc rc = m.data ? method(m, p->scheme) : ACCT_OK;
    return !rc && r.data ? rounds(r, p) : rc;
}

/* Split only on the first colon. No trimming, normalization or implicit
 * terminator. An unterminated final row is valid. A blank row is not. */
static acct_rc parse(ac_span bytes, ac_batch_item items[ACCT_BATCH_MAX], size_t *count,
                     size_t *failed)
{
    size_t start = 0;
    *count = 0;
    while (start < bytes.size) {
        *failed = *count + 1;
        if (*count == ACCT_BATCH_MAX)
            return ACCT_LIMIT;
        size_t end = start, split = bytes.size;
        while (end < bytes.size && bytes.data[end] != '\n') {
            char c = bytes.data[end];
            if (!c || c == '\r')
                return ACCT_FORMAT;
            if (c == ':' && split == bytes.size)
                split = end;
            ++end;
        }
        if (split >= end || split == start || split + 1 == end)
            return ACCT_FORMAT;
        ac_span name = {bytes.data + start, split - start};
        ac_span value = {bytes.data + split + 1, end - split - 1};
        if (name.size > AC_ID_NAME_MAX || value.size > WARD_INPUT_MAX)
            return ACCT_LIMIT;
        if (!ac_name_valid(name) || memchr(name.data, '/', name.size) || equal(name, ".") ||
            equal(name, ".."))
            return ACCT_FORMAT;
        for (size_t i = 0; i < *count; ++i)
            if (name.size == items[i].name.size &&
                !memcmp(name.data, items[i].name.data, name.size))
                return ACCT_CONFLICT;
        items[(*count)++] = (ac_batch_item){name, value};
        start = end + 1;
    }
    *failed = 0;
    return ACCT_OK;
}

/* Reached once for preflight and once under the domain lock for each target.
 * The independent monitor, never argv, supplies the authorized provider. */
static acct_rc resolve(void *ctx, const acct_execution *who, const acct_id *id,
                       const ac_id_snapshot *target, ac_credential_source *out)
{
    const ac_chpasswd_profile *p = ctx;
    acct_rc rc = p->monitor.resolve(p->monitor.ctx, who, id, target, out);
    if (rc)
        return rc;
    if (!out->provider)
        return ACCT_UNSUPPORTED;
    if (out->provider->scheme != p->scheme || out->provider->rounds != p->rounds)
        return ACCT_CONFLICT;
    return ACCT_OK;
}

static acct_rc settle(acct_domain *d, int attempted, acct_rc cause, ac_chpasswd_result *out)
{
    out->cause = cause;
    out->batch.receipt = (ac_tx_result){0};
    ac_tx_result result = {0};
    acct_rc rc = acct_lookup(d, out->id, &result);
    /* A per-row rejection is known to precede commit. A global I/O fault
     * after entering the batch is ambiguous, even on a reserved lookup. */
    if (!rc && result.outcome == AC_TX_RESERVED &&
        (!attempted || out->batch.failed || cause == ACCT_CONFLICT || cause == ACCT_LIMIT ||
         cause == ACCT_DENIED)) {
        rc = acct_cancel_op(d, out->id, &result);
        if (rc)
            rc = acct_lookup(d, out->id, &result);
    }
    if (rc)
        return ACCT_UNKNOWN;
    out->batch.receipt = result;
    if (result.outcome == AC_TX_NEW)
        return attempted ? ACCT_OK : ACCT_CONFLICT;
    if (result.outcome == AC_TX_OLD)
        return cause ? cause : ACCT_CONFLICT;
    return ACCT_UNKNOWN;
}

static acct_rc update(ac_chpasswd_profile *p, const ac_batch_item *items, size_t count,
                      uint64_t request, uint64_t until, ac_chpasswd_result *out)
{
    acct_rc rc = acct_issue_op(p->domain, request, ACCT_ACCOUNTS, until, &out->id);
    if (rc)
        return rc;
    rc = p->deliver(p->context, out->id);
    acct_view *v = NULL;
    if (!rc)
        rc = acct_snapshot(p->domain, &out->id, &v);
    if (rc)
        return settle(p->domain, 0, rc, out);
    ac_batch_monitor checked = {p, resolve};
    rc = acct_batch_update(p->domain, v, &checked, items, count, &out->batch);
    acct_view_drop(&v);
    if (!rc && out->batch.receipt.outcome == AC_TX_NEW)
        return ACCT_OK;
    return settle(p->domain, 1, rc, out);
}

static acct_rc process(const ac_chpasswd_profile *profile, const ac_span *argv, size_t argc,
                       ac_chpasswd_input *input, uint64_t request, uint64_t until,
                       ac_chpasswd_result *out)
{
    if (!profile || !profile->domain || !request || !until)
        return ACCT_INVALID;
    ac_chpasswd_profile p = *profile;
    if (!p.deliver || !p.monitor.resolve ||
        (p.scheme != AC_SCHEME_SM3 && p.scheme != AC_SCHEME_SHA256 && p.scheme != AC_SCHEME_SHA512))
        return ACCT_UNSUPPORTED;
    if (p.rounds < 1000 || p.rounds > 999999999)
        return ACCT_INVALID;
    acct_rc rc = options(&p, argv, argc);
    if (rc)
        return rc;
    size_t used = input->used;
    if (!used)
        return ACCT_FORMAT;
    if (used > sizeof(input->bytes))
        return ACCT_LIMIT;
    char *data = malloc(used);
    if (!data)
        return ACCT_LIMIT;
    memcpy(data, input->bytes, used);
    erase(input, sizeof(*input));
    ac_batch_item items[ACCT_BATCH_MAX] = {0};
    size_t count;
    rc = parse((ac_span){data, used}, items, &count, &out->batch.failed);
    if (!rc)
        rc = update(&p, items, count, request, until, out);
    erase(items, sizeof(items));
    erase(data, used);
    free(data);
    return rc;
}

acct_rc ac_chpasswd_run(const ac_chpasswd_profile *profile, const ac_span *argv, size_t argc,
                        ac_chpasswd_input *input, uint64_t request, uint64_t until,
                        ac_chpasswd_result *out)
{
    if (out)
        *out = (ac_chpasswd_result){0};
    acct_rc rc = out ? ac_usage(argv, argc, &out->help) : ACCT_INVALID;
    if (rc == ACCT_OK && (argv[0].size != sizeof("chpasswd") - 1 ||
                          memcmp(argv[0].data, "chpasswd", sizeof("chpasswd") - 1))) {
        out->help = (ac_span){0};
        rc = ACCT_UNSUPPORTED;
    } else if (rc == ACCT_NOT_FOUND) {
        rc = input ? process(profile, argv, argc, input, request, until, out) : ACCT_INVALID;
    }
    if (input)
        erase(input, sizeof(*input));
    if (out && !out->cause)
        out->cause = rc;
    return rc;
}
