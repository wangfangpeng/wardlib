/* A private receiver whose effect is an immutable per-event directory.
 * mkdirat makes effect and duplicate marker one operation. No external calls. */
#include "api_disk.h"
#include "api_state.h"
#include "ward_test.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned cut;
void ac_disk_interrupt(unsigned step);
void ac_disk_interrupt(unsigned step)
{
    if (step == cut)
        _exit(64 + (int)step);
}

typedef struct {
    acct_actor actor;
    acct_domain *domain;
    int root, inbox;
    uint64_t key;
    unsigned action, calls, created, duplicates;
} receiver;

enum { STORE, FULL, DROP_RESPONSE, REVOKE, BREAK_BEFORE, BREAK_AFTER };

static acct_rc current(void *context, acct_actor *out)
{
    receiver *r = context;
    *out = r->actor;
    return ACCT_OK;
}

static int label(char buffer[128], uint64_t domain, const acct_event_id *id)
{
    char raw[33];
    for (size_t i = 0; i < sizeof(id->id.bytes); i++)
        if (snprintf(raw + 2 * i, 3, "%02x", (unsigned)id->id.bytes[i]) != 2)
            return 0;
    int n = snprintf(buffer, 128, "%016" PRIx64 ".%s.%" PRIu64 ".%" PRIu64, domain, raw, id->epoch,
                     id->recipient);
    return n > 0 && n < 128;
}

static acct_rc deliver(void *context, uint64_t domain, const acct_event *event)
{
    receiver *r = context;
    ++r->calls;
    acct_event nested;
    char key[128];
    if (domain != r->key || r->actor.recipient != event->id.recipient ||
        acct_notify_next(r->domain, &r->actor, &nested) != ACCT_BUSY ||
        flock(r->root, LOCK_EX | LOCK_NB) || flock(r->root, LOCK_UN) ||
        !label(key, domain, &event->id))
        return ACCT_DENIED;
    if (r->action == BREAK_BEFORE)
        _exit(7);
    if (r->action == FULL)
        return ACCT_LIMIT;
    if (!mkdirat(r->inbox, key, 0700))
        ++r->created;
    else {
        struct stat st;
        if (errno != EEXIST || fstatat(r->inbox, key, &st, AT_SYMLINK_NOFOLLOW) ||
            !S_ISDIR(st.st_mode) || (st.st_mode & 0777) != 0700 || st.st_uid != geteuid())
            return ACCT_IO;
        ++r->duplicates;
    }
    if (fsync(r->inbox))
        return ACCT_IO;
    if (r->action == BREAK_AFTER)
        _exit(8);
    if (r->action == DROP_RESPONSE)
        return ACCT_IO;
    if (r->action == REVOKE)
        ++r->actor.session;
    return ACCT_OK;
}

static int change(receiver *r, const acct_config *cfg, int cancel, uint64_t epoch, uint64_t now)
{
    unsigned calls = r->calls;
    r->actor = (acct_actor){.role = ACCT_ADMIN,
                            .allowed = epoch == 1 ? AC_API_BIT(AC_GROUP_CREATE)
                                                  : AC_API_BIT(AC_GROUP_NAME),
                            .session = 2,
                            .service = 3,
                            .grant = 11,
                            .now = now,
                            .expires = 300};
    acct_scope scope = {
        .request = cancel ? 11 : 11 + epoch, .until = now + 80, .mask = r->actor.allowed};
    acct_domain *d = NULL;
    acct_result result;
    acct_query q = {0};
    WARD_CHECK(acct_open(cfg, &d) == ACCT_OK &&
               acct_issue_op(d, &r->actor, &scope, &q.id) == ACCT_OK);
    if (cancel) {
        WARD_CHECK(acct_cancel_op(d, &r->actor, &q.id, &result) == ACCT_OK &&
                   result.phase == ACCT_OLD);
    } else {
        acct_view *v = NULL;
        acct_plan *plan = NULL;
        ac_change c = {.kind = AC_GROUP_CREATE, .name = {"orchard", 7}, .id = 4201};
        if (epoch > 1) {
            ac_span from = {"orchard", 7}, to = {"vine", 4};
            c = (ac_change){.kind = AC_GROUP_NAME,
                            .name = epoch % 2 ? to : from,
                            .value = epoch % 2 ? from : to};
        }
        acct_intent in = {.id = q.id, .epoch = epoch, .changes = &c, .count = 1};
        WARD_CHECK(acct_snapshot(d, &r->actor, &q, &v) == ACCT_OK &&
                   acct_prepare(d, &r->actor, v, &in, &plan) == ACCT_OK);
        acct_view_drop(&v);
        WARD_CHECK(acct_apply(d, &r->actor, &plan, &result) == ACCT_OK && result.phase == ACCT_NEW);
    }
    WARD_CHECK(r->calls == calls);
    r->key = d->store->key.id;
    acct_close(&d);
    r->actor = (acct_actor){.role = ACCT_DELIVER,
                            .recipient = 1,
                            .session = 5,
                            .service = 6,
                            .grant = 91,
                            .now = now,
                            .expires = 300};
    return 0;
}

static int interrupted(receiver *r, const acct_config *cfg, unsigned action, unsigned step)
{
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        cut = step;
        r->action = action;
        if (acct_open(cfg, &r->domain) == ACCT_OK)
            (void)ac_api_deliver_one(r->domain, &r->actor);
        _exit(1);
    }
    int status;
    int expected = step ? 64 + (int)step : action == BREAK_AFTER ? 8 : 7;
    WARD_CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
               WEXITSTATUS(status) == expected);
    return 0;
}

static int run(unsigned action, unsigned step)
{
    char path[] = "sender.XXXXXX", other[] = "receiver.XXXXXX";
    WARD_CHECK(mkdtemp(path) && mkdtemp(other));
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    receiver r = {.root = open(path, flags), .inbox = open(other, flags)};
    WARD_CHECK(r.root >= 0 && r.inbox >= 0 && ac_api_store_init(r.root, ACCT_GSHADOW) == ACCT_OK);
    acct_config cfg = {.fd = r.root,
                       .gshadow = ACCT_GSHADOW,
                       .context = &r,
                       .current = current,
                       .recipients = 2,
                       .retention = 30,
                       .deliver = deliver,
                       .delivery_recipient = 1};
    WARD_CHECK(!change(&r, &cfg, 1, 1, 10));
    WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK);
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_NOT_FOUND && !r.calls);
    acct_close(&r.domain);
    WARD_CHECK(!change(&r, &cfg, 0, 1, 10));
    WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK);
    acct_event e;
    WARD_CHECK(acct_notify_next(r.domain, &r.actor, &e) == ACCT_OK && e.id.epoch == 2 &&
               e.changes == 1 && (e.changed_tables & (1u << AC_GROUP)));
    char key[128];
    struct stat st;
    WARD_CHECK(label(key, r.key, &e.id));
    r.actor.recipient = 2;
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_DENIED && !r.calls);
    r.actor.recipient = 1;
    r.key ^= 1;
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_IO && !r.created && r.calls == 1);
    r.key ^= 1;
    r.action = FULL;
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_IO && !r.created && r.calls == 2);
    acct_close(&r.domain);
    WARD_CHECK(!interrupted(&r, &cfg, action, step));
    int saved = action != BREAK_BEFORE;
    WARD_CHECK((!fstatat(r.inbox, key, &st, AT_SYMLINK_NOFOLLOW)) == saved);
    r.actor.now = 150; /* pending deliveries outlive ordinary receipt retention */
    WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK);
    r.action = STORE;
    acct_rc expected = step == 41 || step == 42 ? ACCT_NOT_FOUND : ACCT_OK;
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == expected);
    WARD_CHECK(r.created == (unsigned)!saved &&
               r.duplicates == (unsigned)(saved && expected == ACCT_OK));
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_NOT_FOUND);
    WARD_CHECK(!fstatat(r.inbox, key, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
    acct_close(&r.domain);

    cfg.delivery_recipient = 2;
    r.actor.recipient = 2;
    WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK);
    unsigned before = r.created, repeated = r.duplicates;
    char other_key[128];
    e.id.recipient = 2;
    WARD_CHECK(label(other_key, r.key, &e.id) && strcmp(key, other_key) &&
               fstatat(r.inbox, other_key, &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT);
    r.action = DROP_RESPONSE;
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_IO && r.created == before + 1 &&
               r.duplicates == repeated && !fstatat(r.inbox, other_key, &st, AT_SYMLINK_NOFOLLOW) &&
               S_ISDIR(st.st_mode));
    unsigned written = r.created, duplicates = r.duplicates;
    r.action = REVOKE;
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_DENIED);
    --r.actor.session;
    r.action = STORE;
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_OK && r.created == written &&
               r.duplicates == duplicates + 2);
    WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_NOT_FOUND);
    acct_close(&r.domain);
    cfg.deliver = NULL;
    WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK &&
               ac_api_deliver_one(r.domain, &r.actor) == ACCT_DENIED);
    acct_close(&r.domain);
    acct_summary summary;
    WARD_CHECK(acct_workspace_status(r.root, &summary) == ACCT_OK && summary.epoch == 2 &&
               summary.group_rows == 2);
    WARD_CHECK(!close(r.inbox) && !close(r.root));
    return 0;
}

/* Delay a second recipient beyond retention while the first drains.
 * The oldest slot may be reused only after both have acknowledged. */
static int backlog(void)
{
    char path[] = "pending.XXXXXX", other[] = "effects.XXXXXX";
    WARD_CHECK(mkdtemp(path) && mkdtemp(other));
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    receiver r = {.root = open(path, flags), .inbox = open(other, flags)};
    WARD_CHECK(r.root >= 0 && r.inbox >= 0 && ac_api_store_init(r.root, ACCT_GSHADOW) == ACCT_OK);
    acct_config cfg = {.fd = r.root,
                       .gshadow = ACCT_GSHADOW,
                       .context = &r,
                       .current = current,
                       .recipients = 2,
                       .retention = 30,
                       .deliver = deliver,
                       .delivery_recipient = 1};
    for (uint64_t i = 1; i <= 3; ++i)
        WARD_CHECK(!change(&r, &cfg, 0, i, 10));
    acct_id first[3];
    for (unsigned pass = 0; pass < 3; ++pass) {
        if (pass == 1)
            WARD_CHECK(!change(&r, &cfg, 0, 4, 155));
        cfg.delivery_recipient = r.actor.recipient = pass == 1 ? 2 : 1;
        r.actor.now = 150u + 10u * pass;
        unsigned start = pass == 2 ? 5 : 2, end = pass ? 5 : 4;
        for (unsigned i = start; i <= end; ++i) {
            WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK);
            acct_event event;
            WARD_CHECK(acct_notify_next(r.domain, &r.actor, &event) == ACCT_OK &&
                       event.id.epoch == i && event.id.recipient == r.actor.recipient);
            if (!pass)
                first[i - 2] = event.id.id;
            else if (i < 5)
                WARD_CHECK(!memcmp(&first[i - 2], &event.id.id, sizeof(acct_id)));
            r.action = DROP_RESPONSE;
            WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_IO);
            acct_close(&r.domain);
            WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK);
            r.action = STORE;
            WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_OK);
            acct_close(&r.domain);
        }
        WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK &&
                   ac_api_deliver_one(r.domain, &r.actor) == ACCT_NOT_FOUND);
        acct_close(&r.domain);
    }
    WARD_CHECK(r.created == 8 && r.duplicates == 8);
    WARD_CHECK(!change(&r, &cfg, 0, 5, 180));
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK);
    WARD_CHECK(ad_load(s, 0) == ACCT_OK && s->slots[0].number == 5 && s->slots[0].epoch == 6 &&
               s->slots[0].outstanding == 3);
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    WARD_CHECK(!close(r.inbox) && !close(r.root));
    return 0;
}

int main(void)
{
    WARD_CHECK(!backlog());
    WARD_CHECK(!run(BREAK_BEFORE, 0) && !run(BREAK_AFTER, 0));
    for (unsigned i = 40; i <= 42; ++i)
        WARD_CHECK(!run(STORE, i));
    return 0;
}
