#include "password.h"
#include "api_import.h"
#include "api_state.h"
#include "ward_io.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { CAP = AC_API_BATCH * (AC_ID_NAME_MAX + 2 + AC_ENCODED_MAX) };

static int input(char *buf, ac_api_seed *items, size_t *count)
{
    size_t used = 0;
    while (used <= CAP) {
        ssize_t got = read(STDIN_FILENO, buf + used, CAP + 1 - used);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            return 1;
        if (!got)
            break;
        used += (size_t)got;
    }
    if (!used || used > CAP || buf[used - 1] != '\n' || memchr(buf, 0, used))
        return 2;
    for (char *p = buf; p < buf + used;) {
        char *end = memchr(p, '\n', (size_t)(buf + used - p));
        char *sep = memchr(p, ':', (size_t)(end - p));
        if (*count == AC_API_BATCH || !sep || sep == p || sep + 1 == end ||
            (size_t)(sep - p) > AC_ID_NAME_MAX || (size_t)(end - sep - 1) > AC_ENCODED_MAX)
            return 2;
        items[*count] = (ac_api_seed){{p, (size_t)(sep - p)}, {sep + 1, (size_t)(end - sep - 1)}};
        ++*count;
        p = end + 1;
    }
    return 0;
}

static int uncertain(acct_id id)
{
    fputs("Unconfirmed import. Retain ID for lookup only: ", stderr);
    for (size_t i = 0; i < sizeof(id.bytes); ++i)
        fprintf(stderr, "%02x", (unsigned)id.bytes[i]);
    fputc('\n', stderr);
    return 1;
}

static int batch(acct_domain *d, const acct_actor *actor, const ac_api_seed *items, size_t count)
{
    if (!d->cfg.approve_seed || !d->cfg.compare || !d->cfg.supported_schemes) {
        fputs("No approved migration policy and provider for this workspace.\n", stderr);
        return 1;
    }
    if (fputs("Encoded import cannot verify plaintext length or quality.\n", stderr) < 0 ||
        fflush(stderr))
        return 1;
    acct_scope scope = {.mask = AC_API_IMPORT, .until = actor->expires};
    acct_query q = {0};
    if (ward_rand_bytes(&scope.request, sizeof(scope.request)) != WARD_OK || !scope.request ||
        acct_issue_op(d, actor, &scope, &q.id) != ACCT_OK)
        return 1;
    acct_result result;
    if (acct_lookup(d, actor, &q.id, &result) != ACCT_OK || result.phase != ACCT_RESERVED)
        return uncertain(q.id);
    acct_view *v = NULL;
    acct_plan *p = NULL;
    size_t line = 0;
    int fail = acct_snapshot(d, actor, &q, &v) != ACCT_OK ||
               ac_api_seed_plan(v, items, count, &line, &p) != ACCT_OK;
    acct_view_drop(&v);
    if (fail) {
        acct_plan_drop(&p);
        if (acct_cancel_op(d, actor, &q.id, &result) != ACCT_OK || result.phase != ACCT_OLD)
            return uncertain(q.id);
        if (line)
            fprintf(stderr, "Import rejected at line %zu.\n", line);
        return 1;
    }
    if (acct_apply(d, actor, &p, &result) != ACCT_OK || result.phase != ACCT_NEW)
        return uncertain(q.id);
    return 0;
}

int cli_password(acct_domain *d, const acct_actor *actor, char *const *args, size_t n)
{
    if (n != 1 || (strcmp(args[0], "-e") && strcmp(args[0], "--encrypted"))) {
        fputs("Only an authorized encoded migration batch is supported.\n", stderr);
        return 2;
    }
    char buf[CAP + 1];
    ac_api_seed items[AC_API_BATCH];
    size_t count = 0;
    int rc = input(buf, items, &count);
    if (rc)
        fputs("Invalid batch input.\n", stderr);
    else
        rc = batch(d, actor, items, count);
    (void)ward_memzero(buf, sizeof(buf));
    (void)ward_memzero(items, sizeof(items));
    return rc;
}
