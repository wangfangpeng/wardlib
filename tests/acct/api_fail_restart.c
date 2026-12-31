/* Simulated process exits inside the private, single-file publisher.
 * A process exit keeps this boot's filesystem view. It says nothing about
 * the durability of a rename in a power cut before directory sync. */
#include "api_disk.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define SPAN(s) ((ac_span){s, sizeof(s) - 1})
#define SUBJECT SPAN("worker")
enum action { ISSUE, RECORD, CLEAR };

static unsigned stop;
void ac_disk_interrupt(unsigned point);
void ac_disk_interrupt(unsigned point)
{
    if (point == stop)
        _exit((int)point);
}

static acct_rc current(void *ctx, acct_actor *out)
{
    *out = *(const acct_actor *)ctx;
    return ACCT_OK;
}

static acct_rc timestamp(void *ctx, ac_fail_time *out)
{
    const acct_actor *a = ctx;
    *out = (ac_fail_time){.boot = 1, .mono = a->now, .wall = a->now, .quality = AC_TIME_TRUSTED};
    return ACCT_OK;
}

static int create(const acct_config *cfg)
{
    acct_domain *d = NULL;
    acct_actor *a = cfg->context;
    acct_query query = {0};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_result r;
    acct_summary summary;
    acct_scope scope = {3, 100, AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_GROUP_CREATE)};
    const ac_change steps[] = {
        {.kind = AC_GROUP_CREATE, .name = SPAN("workers"), .id = 1750},
        {.kind = AC_USER_CREATE, .name = SUBJECT, .id = 1751, .primary = 1750}};
    WARD_CHECK(acct_open(cfg, &d) == ACCT_OK);
    WARD_CHECK(acct_issue_op(d, a, &scope, &query.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, a, &query, &v) == ACCT_OK && acct_status(v, &summary) == ACCT_OK);
    acct_intent in = {query.id, summary.epoch, steps, 2};
    WARD_CHECK(acct_prepare(d, a, v, &in, &p) == ACCT_OK);
    acct_view_drop(&v);
    WARD_CHECK(acct_apply(d, a, &p, &r) == ACCT_OK && r.phase == ACCT_NEW);
    acct_close(&d);
    a->role = ACCT_FINALIZE;
    a->allowed = 0;
    return 0;
}

static int interrupt(const acct_config *cfg, acct_failure event, enum action action, unsigned point)
{
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        acct_domain *d = NULL;
        acct_result result;
        if (acct_open(cfg, &d) != ACCT_OK)
            _exit(2);
        stop = point;
        if (action == ISSUE)
            (void)ac_api_fail_reserve(d, cfg->context, SUBJECT, 7, 100, &event);
        else
            (void)acct_merge_failure(d, cfg->context, &event, &result);
        _exit(3);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        WARD_CHECK(errno == EINTR);
    WARD_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == (int)point);
    return 0;
}

/* For an interrupted issue the client has no returned ID. Independent
 * readback must distinguish a genuinely absent receipt from an existing
 * reservation before attempting the same request. */
static int issued(const acct_config *cfg, int published, acct_id *known)
{
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK);
    WARD_CHECK(ad_load(s, 0) == ACCT_OK && s->failures.serial == (uint64_t)published);
    const ac_api_fail_receipt *r = &s->failures.receipts[0];
    if (published) {
        WARD_CHECK(r->request == 7 && r->phase == ACCT_RESERVED && r->ticket.request == 1);
        ad_pack(known->bytes, s->key.id);
        ad_pack(known->bytes + 8, (UINT64_C(1) << 63) | r->ticket.request);
    } else {
        WARD_CHECK(!r->request);
    }
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return 0;
}

static int recover(const acct_config *cfg)
{
    acct_domain *d = NULL;
    acct_actor *a = cfg->context;
    acct_role role = a->role;
    a->role = ACCT_MAINTAIN;
    acct_result r;
    WARD_CHECK(acct_open(cfg, &d) == ACCT_OK);
    WARD_CHECK(acct_recover(d, a, &r) == ACCT_OK && r.epoch == 3);
    acct_close(&d);
    a->role = role;
    return 0;
}

static int run(enum action action, int persistent, unsigned point)
{
    char path[] = "receipt.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, persistent) == ACCT_OK);
    acct_actor a = {.role = ACCT_ADMIN,
                    .session = 4,
                    .service = 5,
                    .grant = 6,
                    .allowed = AC_API_ALL,
                    .now = 50,
                    .expires = 250};
    acct_config cfg = {.fd = fd,
                       .gshadow = persistent,
                       .context = &a,
                       .retention = 600,
                       .recipients = 1,
                       .current = current,
                       .clock = timestamp,
                       .failure_policy = {.persistent = (uint8_t)persistent,
                                          .deny = 1,
                                          .duration = 0,
                                          .interval = 100,
                                          .max_boots = 5,
                                          .max_wait = 500,
                                          .tolerance = 5}};
    WARD_CHECK(!create(&cfg));
    acct_failure event = {0};
    acct_result result;
    acct_domain *d = NULL;
    if (action != ISSUE) {
        WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
        WARD_CHECK(ac_api_fail_reserve(d, &a, SUBJECT, 7, 100, &event) == ACCT_OK);
        event.outcome = AC_FAIL_WRONG;
        if (action == CLEAR) {
            WARD_CHECK(acct_merge_failure(d, &a, &event, &result) == ACCT_OK &&
                       result.phase == ACCT_NEW);
            a.role = ACCT_FAIL_ADMIN;
            WARD_CHECK(ac_api_fail_reserve(d, &a, SUBJECT, 8, 100, &event) == ACCT_OK);
        }
        acct_close(&d);
    }
    WARD_CHECK(!interrupt(&cfg, event, action, point));
    int published = point > 40;
    acct_id known = {0};
    if (action == ISSUE)
        WARD_CHECK(!issued(&cfg, published, &known));
    for (int i = 0; i < 2; ++i) {
        WARD_CHECK(!recover(&cfg));
        WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
        ac_fail_view view;
        int after = published || i;
        int locked = action == RECORD ? after : action == CLEAR ? !after : 0;
        WARD_CHECK(ac_api_fail_query(d, &a, SUBJECT, &view) == ACCT_OK && view.locked == locked &&
                   view.permanent == locked && view.count == (uint32_t)locked);
        if (action == ISSUE) {
            WARD_CHECK(ac_api_fail_reserve(d, &a, SUBJECT, 7, 100, &event) == ACCT_OK);
            WARD_CHECK(event.ticket.request == 1);
            if (!i && !published)
                known = event.id;
            WARD_CHECK(!memcmp(&known, &event.id, sizeof(known)));
        }
        acct_phase phase = action != ISSUE && after ? ACCT_NEW : ACCT_RESERVED;
        WARD_CHECK(acct_lookup(d, &a, &event.id, &result) == ACCT_OK && result.phase == phase);
        if (action != ISSUE) {
            WARD_CHECK(acct_merge_failure(d, &a, &event, &result) == ACCT_OK &&
                       result.phase == ACCT_NEW);
            WARD_CHECK(ac_api_fail_query(d, &a, SUBJECT, &view) == ACCT_OK &&
                       view.count == (uint32_t)(action == RECORD) &&
                       view.permanent == (action == RECORD));
        }
        acct_close(&d);
    }
    return close(fd);
}

int main(void)
{
    for (int mode = 0; mode <= 1; ++mode)
        for (unsigned point = 40; point <= 42; ++point) {
            WARD_CHECK(!run(ISSUE, mode, point));
            WARD_CHECK(!run(RECORD, mode, point));
            WARD_CHECK(!run(CLEAR, mode, point));
        }
    return 0;
}
