/* Preview metadata capacity, not a throughput benchmark. One synthetic
 * frame seeds 1,023 still-reserved receipts; only the subsequent operations
 * use the ordinary issuer, editor, lookup and notification API. */
#include "api_disk.h"
#include "ward_test.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

_Static_assert(AD_SLOTS == 1024, "review workspace receipt capacity");
#define EDIT AC_API_BIT(AC_GROUP_CREATE)

static acct_rc sample(void *context, acct_actor *out)
{
    *out = *(const acct_actor *)context;
    return ACCT_OK;
}

static int same(acct_id a, acct_id b)
{
    return !memcmp(a.bytes, b.bytes, sizeof(a.bytes));
}

static int prefill(const acct_config *cfg, acct_id *first)
{
    ac_api_store *s = NULL;
    const acct_actor *a = cfg->context;
    WARD_CHECK(ac_api_store_open(cfg, &s) == ACCT_OK && ad_enter(s, 1) == ACCT_OK);
    WARD_CHECK(ad_load(s, 1) == ACCT_OK && !s->serial);
    for (size_t i = 0; i < AD_SLOTS - 1; ++i) {
        uint64_t number = ++s->serial;
        s->slots[i] = (ad_receipt){.number = number,
                                   .grant = a->grant,
                                   .session = a->session,
                                   .service = a->service,
                                   .allowed = a->allowed,
                                   .scope = {number, 1000, EDIT},
                                   .epoch = s->active.ids.version.epoch,
                                   .keep_until = 1000 + cfg->retention,
                                   .phase = ACCT_RESERVED};
    }
    s->watermark = a->now;
    ad_pack(first->bytes, s->key.id);
    ad_pack(first->bytes + 8, 1);
    WARD_CHECK(ad_save(s) == ACCT_OK && ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return 0;
}

static int full(acct_domain *d, acct_actor *a, acct_id first, acct_id *last)
{
    acct_scope scope = {1024, 20, EDIT};
    acct_scope extra = {1025, 30, EDIT};
    acct_result result;
    acct_id repeated;
    WARD_CHECK(acct_lookup(d, a, &first, &result) == ACCT_OK && result.phase == ACCT_RESERVED);
    WARD_CHECK(acct_issue_op(d, a, &scope, last) == ACCT_OK && ad_unpack(last->bytes + 8) == 1024);
    WARD_CHECK(acct_issue_op(d, a, &extra, &repeated) == ACCT_LIMIT &&
               same(repeated, (acct_id){0}));
    WARD_CHECK(acct_issue_op(d, a, &scope, &repeated) == ACCT_OK && same(repeated, *last));
    acct_query q = {.id = *last};
    acct_view *v = NULL;
    acct_plan *plan = NULL;
    acct_summary info;
    WARD_CHECK(acct_snapshot(d, a, &q, &v) == ACCT_OK && acct_status(v, &info) == ACCT_OK &&
               info.group_rows == 1 && info.epoch == 1);
    const ac_change group = {.kind = AC_GROUP_CREATE, .name = {"last", 4}, .id = 1570};
    const acct_intent in = {q.id, info.epoch, &group, 1};
    WARD_CHECK(acct_prepare(d, a, v, &in, &plan) == ACCT_OK);
    acct_view_drop(&v);
    WARD_CHECK(acct_apply(d, a, &plan, &result) == ACCT_OK && result.phase == ACCT_NEW &&
               result.epoch == 2);
    a->now = 19;
    WARD_CHECK(acct_issue_op(d, a, &scope, &repeated) == ACCT_OK && same(repeated, *last));
    WARD_CHECK(acct_lookup(d, a, last, &result) == ACCT_OK && result.phase == ACCT_NEW);
    a->now = 20;
    WARD_CHECK(acct_lookup(d, a, last, &result) == ACCT_UNKNOWN && !result.epoch);
    WARD_CHECK(acct_issue_op(d, a, &extra, &repeated) == ACCT_LIMIT &&
               same(repeated, (acct_id){0}));
    return 0;
}

static int deliver(acct_domain *d, acct_actor *a, acct_id id)
{
    acct_actor saved = *a;
    acct_actor delivery = {.role = ACCT_DELIVER,
                           .session = 7,
                           .grant = 8,
                           .service = 9,
                           .recipient = 65,
                           .now = a->now,
                           .expires = a->expires};
    *a = delivery;
    acct_event event;
    WARD_CHECK(acct_notify_next(d, a, &event) == ACCT_DENIED && !event.id.epoch);
    for (uint64_t recipient = 1; recipient <= 64; ++recipient) {
        a->recipient = recipient;
        WARD_CHECK(acct_notify_next(d, a, &event) == ACCT_OK && same(event.id.id, id) &&
                   event.id.epoch == 2 && event.id.recipient == recipient && event.changes == 1);
        if (recipient == 64) {
            /* Only bit 63 remains. An expired result is still pinned. */
            *a = saved;
            acct_id next;
            WARD_CHECK(acct_issue_op(d, a, &(acct_scope){1025, 30, EDIT}, &next) == ACCT_LIMIT);
            *a = delivery;
            a->recipient = 63;
            WARD_CHECK(acct_notify_ack(d, a, &event.id) == ACCT_DENIED);
            a->recipient = 64;
        }
        WARD_CHECK(acct_notify_ack(d, a, &event.id) == ACCT_OK);
        if (recipient == 1 || recipient == 64) {
            WARD_CHECK(acct_notify_ack(d, a, &event.id) == ACCT_OK);
            WARD_CHECK(acct_notify_next(d, a, &event) == ACCT_NOT_FOUND && !event.id.epoch);
        }
    }
    *a = saved;
    return 0;
}

int main(void)
{
    int fd = open(".", O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, ACCT_GSHADOW) == ACCT_OK);
    acct_actor a = {.role = ACCT_ADMIN,
                    .grant = 1,
                    .session = 2,
                    .service = 3,
                    .now = 10,
                    .expires = 1100,
                    .allowed = EDIT};
    acct_config cfg = {.fd = fd,
                       .context = &a,
                       .current = sample,
                       .retention = 5,
                       .recipients = 65,
                       .gshadow = ACCT_GSHADOW};
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_INVALID && !d);
    cfg.recipients = 64;
    acct_id first, last, next;
    WARD_CHECK(!prefill(&cfg, &first));
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && !full(d, &a, first, &last));
    acct_close(&d);
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK && !deliver(d, &a, last));
    acct_close(&d);
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    acct_result r;
    WARD_CHECK(acct_issue_op(d, &a, &(acct_scope){1025, 30, EDIT}, &next) == ACCT_OK &&
               ad_unpack(next.bytes + 8) == 1025 && !same(last, next));
    WARD_CHECK(acct_lookup(d, &a, &last, &r) == ACCT_UNKNOWN && !r.epoch);
    WARD_CHECK(acct_lookup(d, &a, &first, &r) == ACCT_OK && r.phase == ACCT_RESERVED);
    WARD_CHECK(acct_cancel_op(d, &a, &next, &r) == ACCT_OK && r.phase == ACCT_OLD);
    acct_scope final = {1026, 70, EDIT};
    a.now = 29;
    WARD_CHECK(acct_issue_op(d, &a, &final, &last) == ACCT_LIMIT);
    a.now = 30;
    WARD_CHECK(acct_issue_op(d, &a, &final, &last) == ACCT_OK && ad_unpack(last.bytes + 8) == 1026);
    WARD_CHECK(acct_lookup(d, &a, &next, &r) == ACCT_UNKNOWN);
    acct_close(&d);
    acct_summary info;
    WARD_CHECK(acct_workspace_status(fd, &info) == ACCT_OK && info.group_rows == 2 &&
               info.epoch == 2);
    return close(fd);
}
