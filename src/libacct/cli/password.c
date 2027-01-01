#include "password.h"
#include "output.h"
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
    (void)cli_print_id(stderr, &id);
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
            cli_message(stderr, "Import rejected at line %zu.\n", line);
        return 1;
    }
    if (acct_apply(d, actor, &p, &result) != ACCT_OK || result.phase != ACCT_NEW)
        return uncertain(q.id);
    return 0;
}

/* An empty non-import stream is a no-op. Validate the actual selectors
 * before inspecting stdin. No plaintext batch is accepted by this preview. */
static int plain_flags(char *const *args, size_t n)
{
    const char *method = NULL, *rounds = NULL;
    for (size_t i = 0; i < n; ++i) {
        const char *p = args[i], *value;
        const char **slot;
        if (!strncmp(p, "-c", 2) || !strncmp(p, "-s", 2)) {
            slot = p[1] == 'c' ? &method : &rounds;
            value = p + 2;
        } else {
            const char *eq = strchr(p, '=');
            size_t len = eq ? (size_t)(eq - p) : strlen(p);
            if (len == sizeof("--crypt-method") - 1 && !memcmp(p, "--crypt-method", len))
                slot = &method;
            else if (len == sizeof("--sha-rounds") - 1 && !memcmp(p, "--sha-rounds", len))
                slot = &rounds;
            else
                return 0;
            if (eq && !eq[1])
                return 0;
            value = eq ? eq + 1 : "";
        }
        if (*slot)
            return 0;
        if (!*value && ++i < n)
            value = args[i];
        if (!*value)
            return 0;
        *slot = value;
    }
    if (rounds && !method) {
        fputs("chpasswd: -s flag is only allowed with the -c flag\n", stderr);
        return 0;
    }
    const char *bad = NULL;
    if (method && strcmp(method, "SHA512") && strcmp(method, "SHA256"))
        bad = method;
    else if (rounds) {
        size_t len = strlen(rounds);
        if (len < 4 || len > 9 || rounds[0] == '0' || strspn(rounds, "0123456789") != len)
            bad = rounds;
    }
    if (!bad)
        return 1;
    size_t len = strlen(bad);
    if (len <= 32 && strspn(bad, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == len) {
        if (bad == method)
            cli_message(stderr, "chpasswd: unsupported crypt method: %s\n", bad);
        else
            cli_message(stderr, "chpasswd: invalid numeric argument '%s'\n", bad);
    }
    return 0;
}

/* Distinguish EOF before any line from an empty or malformed line.
 * Only inspect framing. Never collect names, values, or an import plan. */
static int empty_stream(acct_domain *d, const acct_actor *actor)
{
    if (isatty(STDIN_FILENO)) {
        fputs("Interactive batch input is unavailable.\n", stderr);
        return 1;
    }
    unsigned char bytes[256];
    size_t used = 0, lines = 0, width = 0;
    int invalid = 0;
    for (;;) {
        ssize_t got = read(STDIN_FILENO, bytes, sizeof(bytes));
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            invalid = got < 0;
            break;
        }
        used += (size_t)got;
        for (ssize_t i = 0; i < got; ++i) {
            if (bytes[i] == '\n') {
                ++lines;
                width = 0;
            } else if (!bytes[i] || bytes[i] == ':' || bytes[i] == '\r' || ++width > AC_ID_NAME_MAX)
                invalid = 1;
        }
        (void)ward_memzero(bytes, sizeof(bytes));
        if (invalid || lines > AC_API_BATCH)
            break;
    }
    (void)ward_memzero(bytes, sizeof(bytes));
    if (width)
        ++lines;
    if (invalid || lines > AC_API_BATCH) {
        fputs("Plaintext batch updates are unavailable.\n", stderr);
        return 1;
    }
    acct_view *view = NULL;
    int ready = actor && actor->role == ACCT_ADMIN && actor->allowed == AC_API_IMPORT &&
                acct_snapshot(d, actor, &(acct_query){0}, &view) == ACCT_OK &&
                ac_api_view_epoch(view) == ACCT_OK;
    acct_view_drop(&view);
    if (!ready) {
        fputs("Workspace check unavailable.\n", stderr);
        return 1;
    }
    if (!used)
        return 0;
    for (size_t i = 1; i <= lines; ++i)
        cli_message(stderr, "chpasswd: line %zu: missing new password\n", i);
    fputs("chpasswd: error detected, changes ignored\n", stderr);
    return 1;
}

int cli_password(acct_domain *d, const acct_actor *actor, char *const *args, size_t n)
{
    if (n != 1 || (strcmp(args[0], "-e") && strcmp(args[0], "--encrypted")))
        return plain_flags(args, n) ? empty_stream(d, actor) : CLI_BATCH_USAGE;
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
