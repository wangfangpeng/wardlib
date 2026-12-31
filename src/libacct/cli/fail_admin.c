#include "fail_admin.h"
#include "output.h"
#include "admin.h"
#include "api_fail_settings.h"
#include "cli.h"
#include "failure_config.h"
#include "ward_io.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    acct_actor who;
    ac_api_fail_settings *pin;
} monitor;

static acct_rc current(void *context, acct_actor *out)
{
    monitor *m = context;
    acct_rc rc = ac_api_fail_current(m->pin);
    if (rc != ACCT_OK)
        return rc;
    return cli_current(&m->who, out);
}

static acct_rc sampling(void *context, ac_fail_time *out)
{
    monitor *m = context;
    return cli_failure_clock(&m->who, out);
}

/* Strip only the two placement assertions. Preserve the existing parser
 * for targeted requests. An invalid target never becomes a global command. */
static int parse(char *const *args, size_t n, cli_request *op, monitor *m, int *explicit_file)
{
    m->who.role = ACCT_FAIL_ADMIN;
    m->who.allowed = 0;
#if ACCT_CORE
    (void)explicit_file;
    return cli_parse("faillock", args, n, NULL, NULL, op);
#else
    char *tail[4];
    size_t used = 0;
    int dir = 0;
    for (size_t i = 0; i < n; ++i) {
        char *arg = args[i];
        if (!strcmp(arg, "--"))
            return 2;
        int directory = !strncmp(arg, "--dir", 5) && (!arg[5] || arg[5] == '=');
        int config = !strncmp(arg, "--conf", 6) && (!arg[6] || arg[6] == '=');
        if (directory || config) {
            int *seen = directory ? &dir : explicit_file;
            if (*seen)
                return 2;
            *seen = 1;
            const char *value = arg + (directory ? 5 : 6);
            if (*value)
                ++value;
            else if (++i == n)
                return 2;
            else
                value = args[i];
            if (!ac_api_fail_selector((ac_span){value, strlen(value)}, directory))
                return 2;
        } else {
            if (used == sizeof(tail) / sizeof(*tail))
                return 2;
            tail[used++] = arg;
            if (!strcmp(arg, "--user")) {
                if (++i == n || used == sizeof(tail) / sizeof(*tail))
                    return 2;
                tail[used++] = args[i];
            }
        }
    }
    if (!used || (used == 1 && !strcmp(tail[0], "--reset"))) {
        m->who.role = used ? ACCT_FAIL_RESET : ACCT_FAIL_LIST;
        m->who.grant = used ? 3 : 2;
        m->who.allowed = used ? AC_API_RESET_ALL : 0;
        return 0;
    }
    return cli_parse("faillock", tail, used, NULL, NULL, op);
#endif
}

static int display(const ac_fail_view *v)
{
    return printf("count=%" PRIu32 " locked=%u remaining=%" PRIu64 " permanent=%u restricted=%u\n",
                  v->count, (unsigned)v->locked, v->remaining, (unsigned)v->permanent,
                  (unsigned)v->restricted) < 0;
}

static int execute(acct_domain *domain, const monitor *m, const cli_request *op)
{
    const acct_actor *actor = &m->who;
#if !ACCT_CORE
    if (actor->role == ACCT_FAIL_LIST) {
        ac_api_fail_report report;
        if (ac_api_fail_list(domain, actor, &report) != ACCT_OK || report.count > AC_ROWS ||
            ac_api_fail_current(m->pin) != ACCT_OK)
            return 1;
        for (size_t i = 0; i < report.count; ++i)
            if (printf("account=%" PRIu64 " ", report.rows[i].account) < 0 ||
                display(&report.rows[i].view))
                return 1;
        return fflush(stdout) != 0;
    }
#endif
    if (actor->role == ACCT_FAIL_ADMIN && op->mode == CLI_FAIL_QUERY) {
        ac_fail_view v;
        acct_rc rc = ac_api_fail_query(domain, actor, op->target, &v);
        if (rc != ACCT_OK)
            return rc == ACCT_NOT_FOUND ? 6 : 1;
        return ac_api_fail_current(m->pin) != ACCT_OK || display(&v) || fflush(stdout) != 0;
    }

    uint64_t request;
    if (ward_rand_bytes(&request, sizeof(request)) != WARD_OK || !request)
        return 1;
    acct_failure event = {0};
#if !ACCT_CORE
    if (actor->role == ACCT_FAIL_RESET) {
        acct_scope scope = {.request = request, .until = actor->expires, .mask = AC_API_RESET_ALL};
        if (acct_issue_op(domain, actor, &scope, &event.id) != ACCT_OK)
            return 1;
    } else
#endif
    {
        if (actor->role != ACCT_FAIL_ADMIN || op->mode != CLI_FAIL_CLEAR)
            return 2;
        acct_rc rc =
            ac_api_fail_reserve(domain, actor, op->target, request, actor->expires, &event);
        if (rc != ACCT_OK)
            return rc == ACCT_NOT_FOUND ? 6 : 1;
    }
    acct_result result = {0};
    if (acct_lookup(domain, actor, &event.id, &result) != ACCT_OK || result.phase != ACCT_RESERVED)
        return cli_uncertain(&event.id);
    acct_rc rc;
    int all = 0;
#if !ACCT_CORE
    all = actor->role == ACCT_FAIL_RESET;
    if (all)
        rc = ac_api_fail_reset_all(domain, actor, &event.id, &result);
    else
#endif
        rc = acct_merge_failure(domain, actor, &event, &result);
    if (rc == ACCT_OK && (result.phase == ACCT_NEW || (all && result.phase == ACCT_OLD)))
        return 0;
    /* Only definite pre-decision rejections may be cancelled. A lost or
     * uncertain decision must be recovered by its original operation ID. */
    if ((rc == ACCT_CONFLICT || rc == ACCT_LIMIT || rc == ACCT_INVALID || rc == ACCT_DENIED) &&
        acct_cancel_op(domain, actor, &event.id, &result) == ACCT_OK && result.phase == ACCT_OLD)
        return 1;
    return cli_uncertain(&event.id);
}

int cli_fail_admin(const acct_config *base, const acct_actor *owner, char *const *args, size_t n)
{
    monitor m = {.who = *owner};
    cli_request op = {0};
    int explicit_file = 0;
    if (parse(args, n, &op, &m, &explicit_file))
        return 2;
    acct_config cfg = *base;
    cli_failure_config(&cfg);
    cfg.context = &m;
    cfg.current = current;
    cfg.clock = sampling;
    size_t line;
    if (ac_api_fail_pin(cfg.fd, explicit_file, &cfg.failure_policy, &m.pin, &line) != ACCT_OK) {
        if (line)
            cli_message(stderr, "faillock.conf: invalid or conflicting setting at line %zu\n",
                        line);
        else
            fputs("faillock.conf: unavailable or changed.\n", stderr);
        return 1;
    }
    cfg.failure_settings = m.pin;
    acct_domain *domain = NULL;
    int code = acct_open(&cfg, &domain) != ACCT_OK ? 1 : execute(domain, &m, &op);
    acct_close(&domain);
    ac_api_fail_unpin(&m.pin);
    return code;
}
