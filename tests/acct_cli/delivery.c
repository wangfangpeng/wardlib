/* A private receiver whose effect is an immutable per-event directory.
 * mkdirat makes effect and duplicate marker one operation. No external calls. */
#include "api_disk.h"
#include "api_import.h"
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

/* A synthetic initial field permits lock and unlock. It is never presented
 * for authentication and no comparison or account lookup leaves this test. */
static acct_rc no_verify(void *ctx, ac_scheme scheme, ac_span encoded, acct_secret_span input,
                         acct_verdict *out)
{
    (void)ctx;
    (void)scheme;
    (void)encoded;
    (void)input;
    (void)out;
    return ACCT_UNSUPPORTED;
}

static acct_rc allow_seed(void *ctx, const acct_id *id, const ac_id_snapshot *snapshot,
                          ac_scheme scheme, uint32_t rounds)
{
    (void)ctx;
    return id && snapshot->target.owner.account == 2 && snapshot->target.uid == 2100 &&
                   scheme == AC_SCHEME_SM3 && rounds == 5000
               ? ACCT_OK
               : ACCT_DENIED;
}

static int one_event(receiver *r, const acct_config *cfg, const acct_result *receipt,
                     unsigned tables)
{
    unsigned before = r->created;
    acct_actor consumer = {.role = ACCT_DELIVER,
                           .recipient = 1,
                           .session = 17,
                           .service = 18,
                           .grant = 33,
                           .now = r->actor.now,
                           .expires = r->actor.expires};
    r->actor = consumer;
    acct_event seen;
    WARD_CHECK(acct_open(cfg, &r->domain) == ACCT_OK);
    if (!tables) {
        WARD_CHECK(receipt->phase == ACCT_OLD &&
                   ac_api_deliver_one(r->domain, &r->actor) == ACCT_NOT_FOUND);
        acct_close(&r->domain);
        return 0;
    }
    WARD_CHECK(receipt->phase == ACCT_NEW &&
               acct_notify_next(r->domain, &r->actor, &seen) == ACCT_OK);
    WARD_CHECK(!memcmp(seen.id.id.bytes, receipt->id.bytes, sizeof(receipt->id.bytes)) &&
               seen.id.epoch == receipt->epoch && seen.id.recipient == 1 && seen.changes == 1 &&
               seen.changed_tables == tables);
    acct_event_id invalid = seen.id;
    ++invalid.epoch;
    WARD_CHECK(acct_notify_ack(r->domain, &r->actor, &invalid) == ACCT_NOT_FOUND);
    invalid = seen.id;
    ++invalid.recipient;
    WARD_CHECK(acct_notify_ack(r->domain, &r->actor, &invalid) == ACCT_DENIED);
    /* Both a full receiver and a committed-but-unconfirmed delivery must
     * leave the same ID pending, regardless of the next actor's session. */
    r->action = FULL;
    WARD_CHECK(ac_api_deliver_one(r->domain, &r->actor) == ACCT_IO && r->created == before);
    r->action = (before & 1u) ? REVOKE : DROP_RESPONSE;
    acct_rc rc = ac_api_deliver_one(r->domain, &r->actor);
    WARD_CHECK(rc == (r->action == REVOKE ? ACCT_DENIED : ACCT_IO) && r->created == before + 1);
    acct_close(&r->domain);
    consumer.session += 2;
    r->actor = consumer;
    acct_event again;
    WARD_CHECK(acct_open(cfg, &r->domain) == ACCT_OK &&
               acct_notify_next(r->domain, &r->actor, &again) == ACCT_OK &&
               !memcmp(again.id.id.bytes, seen.id.id.bytes, sizeof(seen.id.id.bytes)) &&
               again.id.epoch == seen.id.epoch && again.id.recipient == seen.id.recipient &&
               again.changes == 1 && again.changed_tables == tables);
    r->action = STORE;
    WARD_CHECK(ac_api_deliver_one(r->domain, &r->actor) == ACCT_OK && r->created == before + 1 &&
               r->duplicates == before + 1 &&
               acct_notify_ack(r->domain, &r->actor, &seen.id) == ACCT_OK &&
               ac_api_deliver_one(r->domain, &r->actor) == ACCT_NOT_FOUND);
    acct_close(&r->domain);
    return 0;
}

static int accounts(void)
{
    char path[] = "accounts.XXXXXX", other[] = "receipts.XXXXXX";
    WARD_CHECK(mkdtemp(path) && mkdtemp(other));
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    receiver r = {.root = open(path, flags), .inbox = open(other, flags)};
    WARD_CHECK(r.root >= 0 && r.inbox >= 0 && ac_api_store_init(r.root, ACCT_GSHADOW) == ACCT_OK);
    acct_config cfg = {.fd = r.root,
                       .gshadow = ACCT_GSHADOW,
                       .context = &r,
                       .current = current,
                       .recipients = 1,
                       .retention = 30,
                       .deliver = deliver,
                       .delivery_recipient = 1,
                       .compare = no_verify,
                       .approve_seed = allow_seed,
                       .supported_schemes = 1u << AC_SCHEME_SM3};
    const ac_span unit = {"unit", 4}, team = {"team", 4}, first = {"first", 5},
                  second = {"second", 6};
    const unsigned users = (1u << AC_PASSWD) | (1u << AC_SHADOW) | (1u << AC_TABLES);
    const unsigned groups = (1u << AC_GROUP) | (ACCT_GSHADOW ? (1u << AC_GSHADOW) : 0);
    const unsigned field = 1u << AC_SHADOW;
    enum {
        UNIT,
        TEAM,
        ADD,
        BAD_DROP,
        SEED,
        LOCK,
        LOCK_AGAIN,
        UNLOCK,
        JOIN,
        RENAME,
        LEAVE,
        DROP,
        RECREATE,
        DROP_AGAIN,
        REMOVE_GROUP,
        END
    };
    uint64_t epoch = 1;
    for (unsigned n = UNIT; n < END; ++n) {
        uint64_t mask = 0;
        unsigned expected = 0;
        ac_change c = {0};
        switch (n) {
        case UNIT:
        case TEAM:
            c = (ac_change){
                .kind = AC_GROUP_CREATE, .name = n == UNIT ? unit : team, .id = 2000u + n};
            expected = groups;
            break;
        case ADD:
        case RECREATE:
            c = (ac_change){.kind = AC_USER_CREATE,
                            .name = n == ADD ? first : second,
                            .id = 2100,
                            .primary = 2000};
            expected = users;
            break;
        case BAD_DROP:
        case REMOVE_GROUP:
            c = (ac_change){.kind = AC_GROUP_DROP, .name = unit};
            expected = n == BAD_DROP ? 0 : groups;
            break;
        case SEED:
            mask = AC_API_IMPORT;
            expected = field;
            break;
        case LOCK:
        case LOCK_AGAIN:
        case UNLOCK:
            mask = AC_API_BIT(n == UNLOCK ? AC_API_USER_UNLOCK : AC_API_USER_LOCK);
            expected = n == LOCK_AGAIN ? 0 : field;
            break;
        case JOIN:
        case LEAVE:
            c = (ac_change){.kind = n == JOIN ? AC_GROUP_ADD_MEMBER : AC_GROUP_REMOVE_MEMBER,
                            .name = team,
                            .value = n == JOIN ? first : second};
            expected = groups;
            break;
        case RENAME:
            c = (ac_change){.kind = AC_USER_NAME, .name = first, .value = second};
            expected = users | groups;
            break;
        case DROP:
        case DROP_AGAIN:
            c = (ac_change){.kind = AC_USER_DROP, .name = second};
            expected = users;
            break;
        }
        if (!mask)
            mask = AC_API_BIT(c.kind);
        r.actor = (acct_actor){.role = ACCT_ADMIN,
                               .service = 3,
                               .session = 4,
                               .grant = 5,
                               .allowed = mask,
                               .now = 864000u + n,
                               .expires = 865000};
        acct_actor admin = r.actor;
        acct_scope scope = {.request = n + 1u, .mask = mask, .until = 864900};
        acct_query q = {0};
        acct_view *v = NULL;
        acct_plan *p = NULL;
        acct_result result;
        WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK &&
                   acct_issue_op(r.domain, &r.actor, &scope, &q.id) == ACCT_OK &&
                   acct_snapshot(r.domain, &r.actor, &q, &v) == ACCT_OK);
        if (n == UNIT)
            r.key = r.domain->store->key.id;
        WARD_CHECK(r.key && r.key == r.domain->store->key.id);
        if (n == SEED) {
            static const char synthetic[] =
                "$sm3$synthetic$...........................................";
            ac_api_seed seed = {first, {synthetic, sizeof(synthetic) - 1}};
            size_t failed;
            WARD_CHECK(ac_api_seed_plan(v, &seed, 1, &failed, &p) == ACCT_OK && !failed);
        } else if (n == LOCK || n == LOCK_AGAIN || n == UNLOCK) {
            WARD_CHECK(ac_api_admin_plan(v, n == UNLOCK ? AC_API_USER_UNLOCK : AC_API_USER_LOCK,
                                         first, &p) == ACCT_OK);
        } else {
            if (n == DROP || n == DROP_AGAIN) {
                ac_id_snapshot snapshot;
                WARD_CHECK(!ac_id_read(&v->image->ids, second, &snapshot) &&
                           snapshot.target.owner.account == (n == DROP ? 2u : 3u));
            }
            acct_intent in = {q.id, epoch, &c, 1};
            acct_rc rc = acct_prepare(r.domain, &r.actor, v, &in, &p);
            WARD_CHECK(rc == (n == BAD_DROP ? ACCT_CONFLICT : ACCT_OK));
        }
        acct_view_drop(&v);
        unsigned calls = r.calls;
        if (n == BAD_DROP)
            WARD_CHECK(!p && acct_cancel_op(r.domain, &r.actor, &q.id, &result) == ACCT_OK);
        else
            WARD_CHECK(acct_apply(r.domain, &r.actor, &p, &result) == ACCT_OK && !p);
        WARD_CHECK(r.calls == calls && !memcmp(result.id.bytes, q.id.bytes, sizeof(q.id.bytes)) &&
                   (expected ? result.epoch > epoch : result.epoch == epoch));
        epoch = result.epoch;
        WARD_CHECK(ac_api_deliver_one(r.domain, &r.actor) == ACCT_DENIED && r.calls == calls);
        acct_close(&r.domain);
        WARD_CHECK(!one_event(&r, &cfg, &result, expected));
        r.actor = admin;
        acct_id replay;
        acct_result previous;
        WARD_CHECK(acct_open(&cfg, &r.domain) == ACCT_OK &&
                   acct_issue_op(r.domain, &r.actor, &scope, &replay) == ACCT_OK &&
                   !memcmp(q.id.bytes, replay.bytes, sizeof(q.id.bytes)) &&
                   acct_lookup(r.domain, &r.actor, &replay, &previous) == ACCT_OK &&
                   previous.epoch == epoch && previous.phase == result.phase);
        acct_close(&r.domain);
    }
    WARD_CHECK(r.created == END - 2 && r.duplicates == r.created && r.calls == 3 * r.created);
    WARD_CHECK(!close(r.inbox) && !close(r.root));
    return 0;
}

int main(void)
{
    WARD_CHECK(!accounts());
    WARD_CHECK(!backlog());
    WARD_CHECK(!run(BREAK_BEFORE, 0) && !run(BREAK_AFTER, 0));
    for (unsigned i = 40; i <= 42; ++i)
        WARD_CHECK(!run(STORE, i));
    return 0;
}
