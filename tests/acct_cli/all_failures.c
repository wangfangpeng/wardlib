/* Synthetic outcomes in isolated.py directories only. No password verifier,
 * system account service, or host account path participates in this test. */
#include "api_disk.h"
#include "api_fail_settings.h"
#include "api_import.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define S(s) ((ac_span){s, sizeof(s) - 1})
#define FIRST S("first")
#define SECOND S("second")
enum { START = 864000, UNTIL = START + 100 };
static unsigned stop;
void ac_disk_interrupt(unsigned point);
void ac_disk_interrupt(unsigned point)
{
    if (stop == point)
        _exit((int)point);
}

typedef struct {
    acct_actor a;
    acct_config cfg;
    ac_fail_time now;
    uint64_t request, age;
    int revoke;
} fixture;

static acct_rc current(void *ctx, acct_actor *out)
{
    *out = ((fixture *)ctx)->a;
    return ACCT_OK;
}

static acct_rc timestamp(void *ctx, ac_fail_time *out)
{
    fixture *f = ctx;
    *out = f->now;
    if (f->revoke)
        ++f->a.session;
    return ACCT_OK;
}

static acct_rc unused_compare(void *ctx, ac_scheme scheme, ac_span encoded, acct_secret_span input,
                              acct_verdict *out)
{
    (void)ctx;
    (void)scheme;
    (void)encoded;
    (void)input;
    (void)out;
    return ACCT_UNSUPPORTED;
}

static acct_rc approved(void *ctx, const acct_id *id, const ac_id_snapshot *target,
                        ac_scheme scheme, uint32_t rounds)
{
    (void)ctx;
    return id && target->target.owner.account == 2 && scheme == AC_SCHEME_SM3 && rounds == 5000
               ? ACCT_OK
               : ACCT_DENIED;
}

static void role(fixture *f, acct_role who)
{
    f->a = (acct_actor){.role = who,
                        .service = 17,
                        .grant = 9,
                        .session = 21,
                        .now = START + f->age,
                        .expires = UNTIL + 100,
                        .allowed = who == ACCT_ADMIN        ? AC_API_ALL
                                   : who == ACCT_FAIL_RESET ? AC_API_RESET_ALL
                                                            : 0,
                        .recipient = who == ACCT_DELIVER ? 1u : 0u};
}

static int issue(fixture *f, acct_domain *d, uint64_t mask, acct_id *out)
{
    acct_scope scope = {.request = ++f->request, .until = UNTIL, .mask = mask};
    WARD_CHECK(acct_issue_op(d, &f->a, &scope, out) == ACCT_OK);
    return 0;
}

enum edit { INITIAL, RENAME, IMPORT, MARK };
static int edit(fixture *f, acct_domain *d, enum edit act)
{
    role(f, ACCT_ADMIN);
    uint64_t mask = act == MARK ? AC_API_BIT(AC_API_USER_LOCK) : AC_API_ALL;
    if (act == IMPORT)
        mask = f->a.allowed = AC_API_IMPORT;
    acct_query q = {0};
    WARD_CHECK(!issue(f, d, mask, &q.id));
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_summary s;
    WARD_CHECK(acct_snapshot(d, &f->a, &q, &v) == ACCT_OK && acct_status(v, &s) == ACCT_OK);
    if (act == MARK) {
        WARD_CHECK(ac_api_admin_plan(v, AC_API_USER_LOCK, FIRST, &p) == ACCT_OK);
    } else if (act == IMPORT) {
        /* Structural fixture used in provider.c. It never reaches a verifier. */
        ac_api_seed seed = {.name = FIRST,
                            .encoded =
                                S("$sm3$synthetic$...........................................")};
        size_t failed;
        WARD_CHECK(ac_api_seed_plan(v, &seed, 1, &failed, &p) == ACCT_OK && !failed);
    } else {
        const size_t count = act == INITIAL ? 4u : 1u;
        ac_change *steps = calloc(count, sizeof(*steps));
        WARD_CHECK(steps);
        if (act == INITIAL) {
            steps[0] = (ac_change){.kind = AC_GROUP_CREATE, .name = S("workers"), .id = 1700};
            steps[1] =
                (ac_change){.kind = AC_USER_CREATE, .name = FIRST, .id = 1701, .primary = 1700};
            steps[2] = (ac_change){
                .kind = AC_USER_CREATE, .name = S("unused"), .id = 1702, .primary = 1700};
            steps[3] =
                (ac_change){.kind = AC_USER_CREATE, .name = SECOND, .id = 1703, .primary = 1700};
        } else {
            steps[0] = (ac_change){.kind = AC_USER_NAME, .name = SECOND, .value = S("other")};
        }
        acct_intent in = {q.id, s.epoch, steps, count};
        acct_rc rc = acct_prepare(d, &f->a, v, &in, &p);
        free(steps);
        WARD_CHECK(rc == ACCT_OK);
    }
    acct_view_drop(&v);
    acct_result r;
    WARD_CHECK(acct_apply(d, &f->a, &p, &r) == ACCT_OK && !p && r.phase == ACCT_NEW);
    return 0;
}

static int wrong(fixture *f, acct_domain *d, ac_span name)
{
    role(f, ACCT_FINALIZE);
    acct_failure event;
    acct_result r;
    WARD_CHECK(ac_api_fail_reserve(d, &f->a, name, ++f->request, UNTIL, &event) == ACCT_OK);
    event.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_merge_failure(d, &f->a, &event, &r) == ACCT_OK && r.phase == ACCT_NEW);
    return 0;
}

static int start(fixture *f, int persistent, int seed)
{
    char path[] = "failure-list.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, persistent) == ACCT_OK);
    role(f, ACCT_ADMIN);
    f->now = (ac_fail_time){.mono = 10, .wall = START, .boot = 1, .quality = AC_TIME_TRUSTED};
    f->cfg = (acct_config){.context = f,
                           .fd = fd,
                           .gshadow = persistent,
                           .current = current,
                           .clock = timestamp,
                           .retention = 500,
                           .recipients = 64,
                           .compare = unused_compare,
                           .approve_seed = approved,
                           .supported_schemes = 1u << AC_SCHEME_SM3,
                           .failure_policy = {.persistent = (uint8_t)persistent,
                                              .deny = 2,
                                              .duration = 0,
                                              .interval = 100,
                                              .max_boots = 5,
                                              .max_wait = 500,
                                              .tolerance = 5}};
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&f->cfg, &d) == ACCT_OK && !edit(f, d, INITIAL));
    /* Source order differs from creation order and skips an uninitialized
     * account. The report must remain in stable identity order. */
    if (seed)
        WARD_CHECK(!wrong(f, d, SECOND) && !wrong(f, d, FIRST) && !wrong(f, d, FIRST));
    acct_close(&d);
    return 0;
}

static int report(fixture *f, acct_domain *d, uint32_t first, uint32_t second, int flags)
{
    role(f, ACCT_FAIL_LIST);
    ac_api_fail_report list;
    WARD_CHECK(ac_api_fail_list(d, &f->a, &list) == ACCT_OK && list.count == 2);
    const ac_api_fail_item *a = &list.rows[0], *b = &list.rows[1];
    WARD_CHECK(a->account == 2 && b->account == 4 && a->view.count == first &&
               b->view.count == second);
    WARD_CHECK(a->view.locked == (first >= 2) && b->view.locked == (second >= 2) &&
               a->view.permanent == a->view.locked && b->view.permanent == b->view.locked);
    WARD_CHECK(a->view.marked == flags && !a->view.disabled && b->view.disabled == flags &&
               !b->view.marked);
    return 0;
}

static int reserve(fixture *f, acct_domain *d, acct_id *id)
{
    role(f, ACCT_FAIL_RESET);
    WARD_CHECK(!issue(f, d, AC_API_RESET_ALL, id));
    acct_result r;
    WARD_CHECK(acct_lookup(d, &f->a, id, &r) == ACCT_OK && r.phase == ACCT_RESERVED);
    return 0;
}

static int reset(fixture *f, acct_domain *d, acct_id id, acct_rc expected, acct_phase phase,
                 uint64_t epoch)
{
    role(f, ACCT_FAIL_RESET);
    acct_result r;
    memset(&r, 0xff, sizeof(r));
    WARD_CHECK(ac_api_fail_reset_all(d, &f->a, &id, &r) == expected);
    WARD_CHECK(r.phase == phase && r.epoch == epoch);
    if (!expected) {
        WARD_CHECK(!memcmp(&r.id, &id, sizeof(id)));
        WARD_CHECK(acct_lookup(d, &f->a, &id, &r) == ACCT_OK && r.phase == phase &&
                   r.epoch == epoch);
    }
    return 0;
}

static int cancel_stale(fixture *f, acct_domain *d, acct_id id, uint64_t epoch)
{
    WARD_CHECK(!reset(f, d, id, ACCT_CONFLICT, ACCT_PHASE_NONE, 0));
    acct_result r;
    WARD_CHECK(acct_cancel_op(d, &f->a, &id, &r) == ACCT_OK && r.phase == ACCT_OLD);
    WARD_CHECK(!reset(f, d, id, ACCT_OK, ACCT_OLD, epoch));
    return 0;
}

static int check_notifications(fixture *f, acct_domain *d, acct_id reset_id, uint64_t epoch,
                               size_t count, unsigned previous)
{
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK);
    WARD_CHECK(ad_load(s, 0) == ACCT_OK);
    unsigned matches = 0;
    for (size_t i = 0; i < AD_SLOTS; ++i) {
        const ad_receipt *r = &s->slots[i];
        if (r->number != ad_unpack(reset_id.bytes + 8))
            continue;
        WARD_CHECK(r->epoch == epoch && r->phase == ACCT_NEW && r->changes == count &&
                   r->tables == AD_FAILURES && r->outstanding == UINT64_MAX);
        ++matches;
    }
    WARD_CHECK(matches == 1 && ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    role(f, ACCT_DELIVER);
    for (uint64_t i = 1; i <= 64; i += 63) {
        f->a.recipient = i;
        acct_event event, again;
        for (unsigned j = 0; j <= previous; ++j) {
            WARD_CHECK(acct_notify_next(d, &f->a, &event) == ACCT_OK && event.id.recipient == i);
            if (j == previous) {
                WARD_CHECK(event.changed_tables == AD_FAILURES && event.changes == count &&
                           event.id.epoch == epoch &&
                           !memcmp(&event.id.id, &reset_id, sizeof(reset_id)));
                WARD_CHECK(acct_notify_next(d, &f->a, &again) == ACCT_OK &&
                           !memcmp(&event.id, &again.id, sizeof(event.id)));
            }
            WARD_CHECK(acct_notify_ack(d, &f->a, &event.id) == ACCT_OK);
        }
        WARD_CHECK(acct_notify_next(d, &f->a, &event) == ACCT_NOT_FOUND && !event.id.epoch);
    }
    return 0;
}

static int interrupt(fixture *f, acct_id id, unsigned point)
{
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        role(f, ACCT_FAIL_RESET);
        acct_domain *d = NULL;
        acct_result r;
        if (acct_open(&f->cfg, &d) != ACCT_OK)
            _exit(1);
        stop = point;
        (void)ac_api_fail_reset_all(d, &f->a, &id, &r);
        _exit(2);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        WARD_CHECK(errno == EINTR);
    WARD_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == (int)point);
    return 0;
}

static int recovery(unsigned point, int persistent)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, persistent, 1));
    acct_domain *d = NULL;
    acct_id id;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !report(&f, d, 2, 1, 0));
    WARD_CHECK(!reserve(&f, d, &id));
    acct_close(&d);
    WARD_CHECK(!interrupt(&f, id, point));
    /* Process termination observes the live rename. This never asserts
     * physical durability for a power cut before directory sync. */
    int published = point != 40;
    for (unsigned pass = 0; pass < 2; ++pass) {
        role(&f, ACCT_MAINTAIN);
        acct_result r;
        WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && acct_recover(d, &f.a, &r) == ACCT_OK &&
                   r.epoch == (published ? 6u : 5u));
        role(&f, ACCT_FAIL_RESET);
        WARD_CHECK(acct_lookup(d, &f.a, &id, &r) == ACCT_OK &&
                   r.phase == (published ? ACCT_NEW : ACCT_RESERVED));
        WARD_CHECK(!report(&f, d, published ? 0u : 2u, published ? 0u : 1u, 0));
        acct_close(&d);
    }
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !reset(&f, d, id, ACCT_OK, ACCT_NEW, 6));
    WARD_CHECK(!report(&f, d, 0, 0, 0) && !wrong(&f, d, SECOND));
    WARD_CHECK(!reset(&f, d, id, ACCT_OK, ACCT_NEW, 6) && !report(&f, d, 0, 1, 0));
    WARD_CHECK(!check_notifications(&f, d, id, 6, 2, 1));
    acct_close(&d);
    return close(f.cfg.fd);
}

static int markers(int persistent)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, persistent, 1));
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK);
    WARD_CHECK(!edit(&f, d, IMPORT) && !edit(&f, d, MARK));
    acct_close(&d);
    /* Only the independent disable flag lacks a preview command. Seed it
     * via the identity reducer, never forge a field in a protected table. */
    ac_api_store *s = NULL;
    ac_id_snapshot target;
    WARD_CHECK(ac_api_store_open(&f.cfg, &s) == ACCT_OK && ad_enter(s, 1) == ACCT_OK);
    WARD_CHECK(ad_load(s, 1) == ACCT_OK && ac_id_read(&s->active.ids, SECOND, &target) == AC_ID_OK);
    WARD_CHECK(ac_id_apply(&s->active.ids, &target, (ac_id_edit){.op = AC_DISABLE}) == AC_ID_OK);
    uint64_t epoch = s->active.ids.version.epoch;
    ac_span before = ac_image_table(&s->active, AC_SHADOW);
    uint64_t stamp = ad_checksum(before.data, before.size);
    WARD_CHECK(ad_save(s) == ACCT_OK && ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !report(&f, d, 2, 1, 1));
    acct_id first, next;
    WARD_CHECK(!reserve(&f, d, &first) && !reset(&f, d, first, ACCT_OK, ACCT_NEW, epoch + 1));
    WARD_CHECK(!report(&f, d, 0, 0, 1));
    /* Already zero rows still receive a new all-account reset barrier. */
    WARD_CHECK(!reserve(&f, d, &next) && !reset(&f, d, next, ACCT_OK, ACCT_NEW, epoch + 2));
    WARD_CHECK(!reset(&f, d, first, ACCT_OK, ACCT_NEW, epoch + 1));
    acct_close(&d);
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !report(&f, d, 0, 0, 1));
    acct_close(&d);
    WARD_CHECK(ac_api_store_open(&f.cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK);
    WARD_CHECK(ad_load(s, 0) == ACCT_OK && s->active.ids.version.epoch == epoch + 2);
    ac_span after = ac_image_table(&s->active, AC_SHADOW);
    WARD_CHECK(ad_checksum(after.data, after.size) == stamp && ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return close(f.cfg.fd);
}

static int conflict(int persistent)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, persistent, 1));
    acct_domain *d = NULL;
    acct_id id, stale, pending;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !reserve(&f, d, &id));
    role(&f, ACCT_FINALIZE);
    acct_failure held;
    WARD_CHECK(ac_api_fail_reserve(d, &f.a, SECOND, ++f.request, UNTIL, &held) == ACCT_OK);
    WARD_CHECK(!reset(&f, d, id, ACCT_CONFLICT, ACCT_PHASE_NONE, 0) && !report(&f, d, 2, 1, 0));
    /* Even a reset issued after the single-row reservation cannot proceed
     * while its outcome is unknown. The failure basis currently matches. */
    WARD_CHECK(!reserve(&f, d, &pending));
    WARD_CHECK(!reset(&f, d, pending, ACCT_CONFLICT, ACCT_PHASE_NONE, 0));
    role(&f, ACCT_FINALIZE);
    acct_result r;
    WARD_CHECK(acct_cancel_op(d, &f.a, &held.id, &r) == ACCT_OK && r.phase == ACCT_OLD);
    WARD_CHECK(!cancel_stale(&f, d, id, 5) && !cancel_stale(&f, d, pending, 5));
    WARD_CHECK(!reserve(&f, d, &stale));
    role(&f, ACCT_FAIL_ADMIN);
    WARD_CHECK(ac_api_fail_reserve(d, &f.a, SECOND, ++f.request, UNTIL, &held) == ACCT_OK);
    held.outcome = AC_FAIL_NEUTRAL;
    WARD_CHECK(acct_merge_failure(d, &f.a, &held, &r) == ACCT_OK && r.phase == ACCT_NEW);
    /* The targeted reset left the account epoch untouched. */
    WARD_CHECK(!cancel_stale(&f, d, stale, 5) && !report(&f, d, 2, 0, 0));
    WARD_CHECK(!reserve(&f, d, &stale) && !wrong(&f, d, SECOND));
    WARD_CHECK(!cancel_stale(&f, d, stale, 5) && !report(&f, d, 2, 1, 0));
    WARD_CHECK(!reserve(&f, d, &id));
    WARD_CHECK(!reset(&f, d, id, ACCT_OK, ACCT_NEW, 6) && !wrong(&f, d, SECOND));
    WARD_CHECK(!reserve(&f, d, &stale) && !edit(&f, d, RENAME));
    WARD_CHECK(!cancel_stale(&f, d, stale, 6) && !report(&f, d, 0, 1, 0));
    WARD_CHECK(!reset(&f, d, id, ACCT_OK, ACCT_NEW, 6) && !report(&f, d, 0, 1, 0));
    acct_close(&d);
    return close(f.cfg.fd);
}

static int boots(int persistent)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, persistent, 1));
    acct_domain *d = NULL;
    acct_id id;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !reserve(&f, d, &id));
    ++f.now.boot;
    f.now.mono = 1;
    ++f.now.wall;
    WARD_CHECK(!reset(&f, d, id, ACCT_CONFLICT, ACCT_PHASE_NONE, 0));
    role(&f, ACCT_FAIL_ADMIN);
    WARD_CHECK(ac_api_fail_checkpoint(d, &f.a, FIRST) == ACCT_OK);
    /* Mixed boot checkpoints must reject the whole operation. The list
     * must not expose a partial prefix from the already-current row. */
    role(&f, ACCT_FAIL_LIST);
    ac_api_fail_report out;
    memset(&out, 0xff, sizeof(out));
    WARD_CHECK(ac_api_fail_list(d, &f.a, &out) == ACCT_CONFLICT && !out.count &&
               !out.rows[0].account && !out.rows[0].view.revision);
    WARD_CHECK(!reset(&f, d, id, ACCT_CONFLICT, ACCT_PHASE_NONE, 0));
    acct_id mixed;
    WARD_CHECK(!reserve(&f, d, &mixed));
    WARD_CHECK(!reset(&f, d, mixed, ACCT_CONFLICT, ACCT_PHASE_NONE, 0));
    role(&f, ACCT_FAIL_ADMIN);
    WARD_CHECK(ac_api_fail_checkpoint(d, &f.a, SECOND) == ACCT_OK);
    WARD_CHECK(!report(&f, d, persistent ? 2u : 0u, persistent ? 1u : 0u, 0));
    WARD_CHECK(!cancel_stale(&f, d, id, 5) && !cancel_stale(&f, d, mixed, 5));
    WARD_CHECK(!reserve(&f, d, &id));
    WARD_CHECK(!reset(&f, d, id, ACCT_OK, ACCT_NEW, 6) && !report(&f, d, 0, 0, 0));
    acct_close(&d);
    return close(f.cfg.fd);
}

static int access_checks(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 1, 1));
    acct_domain *d = NULL;
    acct_id id;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !reserve(&f, d, &id));
    acct_result result;
    ac_api_fail_report out;
    WARD_CHECK(ac_api_fail_list(d, &f.a, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_api_fail_reset_all(d, &f.a, &id, NULL) == ACCT_INVALID);
    memset(&result, 0xff, sizeof(result));
    WARD_CHECK(ac_api_fail_reset_all(d, &f.a, NULL, &result) == ACCT_INVALID &&
               result.phase == ACCT_PHASE_NONE && !result.epoch);
    WARD_CHECK(!reset(&f, d, (acct_id){0}, ACCT_INVALID, ACCT_PHASE_NONE, 0));
    acct_id foreign = id;
    foreign.bytes[0] ^= 1u;
    WARD_CHECK(!reset(&f, d, foreign, ACCT_UNKNOWN, ACCT_PHASE_NONE, 0));
    static const acct_role wrong_roles[] = {ACCT_ADMIN,       ACCT_FAIL_ADMIN, ACCT_FINALIZE,
                                            ACCT_VERIFY_ONLY, ACCT_MAINTAIN,   ACCT_INSPECT,
                                            ACCT_DELIVER,     ACCT_MIGRATE};
    for (size_t i = 0; i < sizeof(wrong_roles) / sizeof(*wrong_roles); ++i) {
        role(&f, wrong_roles[i]);
        memset(&out, 0xff, sizeof(out));
        WARD_CHECK(ac_api_fail_list(d, &f.a, &out) != ACCT_OK && !out.count &&
                   !out.rows[0].account);
        memset(&result, 0xff, sizeof(result));
        WARD_CHECK(ac_api_fail_reset_all(d, &f.a, &id, &result) != ACCT_OK && !result.epoch &&
                   result.phase == ACCT_PHASE_NONE);
        WARD_CHECK(acct_lookup(d, &f.a, &id, &result) != ACCT_OK && !result.epoch);
    }
    role(&f, ACCT_FAIL_RESET);
    WARD_CHECK(ac_api_fail_list(d, &f.a, &out) != ACCT_OK && !out.count);
    f.a.allowed = 0;
    WARD_CHECK(ac_api_fail_reset_all(d, &f.a, &id, &result) != ACCT_OK && !result.epoch);
    role(&f, ACCT_FAIL_RESET);
    ++f.a.session;
    WARD_CHECK(ac_api_fail_reset_all(d, &f.a, &id, &result) != ACCT_OK && !result.epoch);
    role(&f, ACCT_FAIL_LIST);
    WARD_CHECK(ac_api_fail_reset_all(d, &f.a, &id, &result) != ACCT_OK && !result.epoch);
    f.revoke = 1;
    WARD_CHECK(ac_api_fail_list(d, &f.a, &out) != ACCT_OK && !out.count);
    WARD_CHECK(!reset(&f, d, id, ACCT_DENIED, ACCT_PHASE_NONE, 0));
    f.revoke = 0;
    WARD_CHECK(!report(&f, d, 2, 1, 0));
    role(&f, ACCT_FAIL_RESET);
    WARD_CHECK(acct_lookup(d, &f.a, &id, &result) == ACCT_OK && result.phase == ACCT_RESERVED);
    WARD_CHECK(!reset(&f, d, id, ACCT_OK, ACCT_NEW, 6));
    acct_close(&d);
    return close(f.cfg.fd);
}

/* One normal 16-user edit plus two already counted users. Reset-all is
 * a single operation over the ledger, not a sequence of edit batches. */
static int many(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 1, 1));
    acct_domain *d = NULL;
    role(&f, ACCT_ADMIN);
    acct_query q = {0};
    acct_view *v = NULL;
    acct_plan *p = NULL;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !issue(&f, d, AC_API_ALL, &q.id));
    WARD_CHECK(acct_snapshot(d, &f.a, &q, &v) == ACCT_OK);
    char names[AC_API_BATCH][2];
    ac_change *steps = calloc(AC_API_BATCH, sizeof(*steps));
    WARD_CHECK(steps);
    for (unsigned i = 0; i < AC_API_BATCH; ++i) {
        names[i][0] = 'x';
        names[i][1] = (char)('a' + i);
        steps[i] = (ac_change){
            .kind = AC_USER_CREATE, .name = {names[i], 2}, .id = 1800u + i, .primary = 1700};
    }
    acct_intent in = {q.id, 5, steps, AC_API_BATCH};
    acct_rc rc = acct_prepare(d, &f.a, v, &in, &p);
    free(steps);
    WARD_CHECK(rc == ACCT_OK);
    acct_view_drop(&v);
    acct_result r;
    WARD_CHECK(acct_apply(d, &f.a, &p, &r) == ACCT_OK && r.phase == ACCT_NEW &&
               r.epoch == 5 + AC_API_BATCH);
    for (size_t i = AC_API_BATCH; i; --i)
        WARD_CHECK(!wrong(&f, d, (ac_span){names[i - 1], 2}));
    acct_id id;
    for (unsigned pass = 0; pass < 2; ++pass) {
        role(&f, ACCT_FAIL_LIST);
        ac_api_fail_report out;
        WARD_CHECK(ac_api_fail_list(d, &f.a, &out) == ACCT_OK && out.count == AC_API_BATCH + 2);
        for (size_t i = 0; i < out.count; ++i) {
            WARD_CHECK(out.rows[i].account == (i ? i + 3 : 2));
            WARD_CHECK(out.rows[i].view.count == (pass ? 0u : i ? 1u : 2u));
        }
        if (!pass) {
            WARD_CHECK(!reserve(&f, d, &id) &&
                       !reset(&f, d, id, ACCT_OK, ACCT_NEW, 6 + AC_API_BATCH));
            acct_close(&d);
            WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK);
        }
    }
    WARD_CHECK(!check_notifications(&f, d, id, 6 + AC_API_BATCH, AC_API_BATCH + 2, 2));
    acct_close(&d);
    return close(f.cfg.fd);
}

static int empty(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 0, 0));
    acct_domain *d = NULL;
    acct_id id;
    role(&f, ACCT_FAIL_LIST);
    ac_api_fail_report out;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK);
    WARD_CHECK(ac_api_fail_list(d, &f.a, &out) == ACCT_OK && !out.count);
    WARD_CHECK(!reserve(&f, d, &id) && !reset(&f, d, id, ACCT_OK, ACCT_OLD, 5));
    WARD_CHECK(!wrong(&f, d, FIRST) && !reset(&f, d, id, ACCT_OK, ACCT_OLD, 5));
    role(&f, ACCT_FAIL_LIST);
    WARD_CHECK(ac_api_fail_list(d, &f.a, &out) == ACCT_OK && out.count == 1 &&
               out.rows[0].account == 2 && out.rows[0].view.count == 1);
    acct_close(&d);
    return close(f.cfg.fd);
}

static int config(int fd)
{
    static const char text[] = "deny=2\nfail_interval=100\nunlock_time=0\nlock_persist=yes\n";
    WARD_CHECK(!mkdirat(fd, "etc", 0700));
    WARD_CHECK(!mkdirat(fd, "etc/security", 0700));
    int file = openat(fd, "etc/security/faillock.conf",
                      O_CLOEXEC | O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    WARD_CHECK(file >= 0 && write(file, text, sizeof(text) - 1) == (ssize_t)(sizeof(text) - 1));
    return close(file);
}

static int settings(void)
{
    fixture f = {0}, other = {0};
    WARD_CHECK(!start(&f, 1, 1) && !start(&other, 1, 0));
    WARD_CHECK(!config(f.cfg.fd) && !config(other.cfg.fd));
    ac_api_fail_settings *local = NULL, *foreign = NULL;
    size_t line = 0;
    WARD_CHECK(ac_api_fail_pin(f.cfg.fd, 1, &f.cfg.failure_policy, &local, &line) == ACCT_OK &&
               !line);
    WARD_CHECK(ac_api_fail_pin(other.cfg.fd, 1, &f.cfg.failure_policy, &foreign, &line) ==
                   ACCT_OK &&
               !line);
    f.cfg.failure_settings = local;
    acct_domain *d = NULL;
    acct_id id;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !report(&f, d, 2, 1, 0) && !reserve(&f, d, &id));
    acct_close(&d);
    for (unsigned i = 0; i < 2; ++i) {
        /* First substitute a byte-identical file from another workspace.
         * Next alter this file after the pin, without changing policy values. */
        f.cfg.failure_settings = i ? local : foreign;
        WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK);
        if (i) {
            int file = openat(f.cfg.fd, "etc/security/faillock.conf",
                              O_CLOEXEC | O_WRONLY | O_APPEND | O_NOFOLLOW);
            WARD_CHECK(file >= 0 && write(file, "#\n", 2) == 2 && !close(file));
        }
        role(&f, ACCT_FAIL_LIST);
        ac_api_fail_report out;
        memset(&out, 0xff, sizeof(out));
        WARD_CHECK(ac_api_fail_list(d, &f.a, &out) == ACCT_CONFLICT && !out.count &&
                   !out.rows[0].account);
        WARD_CHECK(!reset(&f, d, id, ACCT_CONFLICT, ACCT_PHASE_NONE, 0));
        acct_result r;
        WARD_CHECK(acct_lookup(d, &f.a, &id, &r) == ACCT_OK && r.phase == ACCT_RESERVED &&
                   r.epoch == 5);
        acct_close(&d);
    }
    ac_api_fail_unpin(&foreign);
    ac_api_fail_unpin(&local);
    WARD_CHECK(ac_api_fail_pin(f.cfg.fd, 1, &f.cfg.failure_policy, &local, &line) == ACCT_OK &&
               !line);
    f.cfg.failure_settings = local;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK && !report(&f, d, 2, 1, 0));
    role(&f, ACCT_FAIL_RESET);
    acct_result r;
    WARD_CHECK(acct_cancel_op(d, &f.a, &id, &r) == ACCT_OK && r.phase == ACCT_OLD);
    WARD_CHECK(!reserve(&f, d, &id) && !reset(&f, d, id, ACCT_OK, ACCT_NEW, 6) &&
               !report(&f, d, 0, 0, 0));
    acct_close(&d);
    ac_api_fail_unpin(&local);
    WARD_CHECK(!close(other.cfg.fd));
    return close(f.cfg.fd);
}

static int deadlines(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f, 1, 1));
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&f.cfg, &d) == ACCT_OK);
    role(&f, ACCT_FINALIZE);
    acct_failure held;
    WARD_CHECK(ac_api_fail_reserve(d, &f.a, SECOND, ++f.request, START + 5, &held) == ACCT_OK);
    acct_id id;
    WARD_CHECK(!reserve(&f, d, &id) && !reset(&f, d, id, ACCT_CONFLICT, ACCT_PHASE_NONE, 0));
    f.age = 5;
    f.now.mono += 5;
    f.now.wall += 5;
    WARD_CHECK(!reset(&f, d, id, ACCT_OK, ACCT_NEW, 6) && !report(&f, d, 0, 0, 0));
    role(&f, ACCT_FINALIZE);
    acct_result r;
    held.outcome = AC_FAIL_WRONG;
    WARD_CHECK(acct_lookup(d, &f.a, &held.id, &r) == ACCT_OK && r.phase == ACCT_OLD);
    WARD_CHECK(acct_merge_failure(d, &f.a, &held, &r) == ACCT_OK && r.phase == ACCT_OLD);
    WARD_CHECK(!wrong(&f, d, FIRST) && !reserve(&f, d, &id));
    f.age = UNTIL - START;
    f.now.mono += 95;
    f.now.wall += 95;
    WARD_CHECK(!reset(&f, d, id, ACCT_OK, ACCT_OLD, 6) && !report(&f, d, 1, 0, 0));
    acct_close(&d);
    return close(f.cfg.fd);
}

int main(void)
{
    WARD_CHECK(!empty());
    WARD_CHECK(!many());
    WARD_CHECK(!settings());
    WARD_CHECK(!deadlines());
    WARD_CHECK(!access_checks());
    for (int p = 0; p <= 1; ++p) {
        WARD_CHECK(!markers(p));
        WARD_CHECK(!boots(p));
        WARD_CHECK(!conflict(p));
        for (unsigned i = 40; i <= 42; ++i)
            WARD_CHECK(!recovery(i, p));
    }
    return 0;
}
