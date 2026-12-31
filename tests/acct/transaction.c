#include "transaction.h"
#include "ward_test.h"
#include <stdio.h>

typedef struct {
    ac_tx_state state;
    size_t writes, cut;
    int before, verified;
    ac_tx_rc read_status;
    ac_tx_step trace[64];
    size_t indices[64];
    uint64_t successor_version;
} fixture;

static const ac_tx_request owner = {{3, 5, 7}, 42, 11, 13};
static const ac_tx_id first = {7, 1};

static ac_tx_plan sample(void)
{
    return (ac_tx_plan){.id = first,
                        .owner = owner,
                        .epoch = 9,
                        .manifest = 33,
                        .recipients = 5,
                        .count = 8,
                        .items = {{AC_TX_PASSWD, 1, 71, 80},
                                  {AC_TX_GROUP, 1, 72, 81},
                                  {AC_TX_META, 2, 73, 82},
                                  {AC_TX_HISTORY, 2, 0, 83},
                                  {AC_TX_FAILURE, 3, 74, 0},
                                  {AC_TX_PASSWD_BACKUP, 1, 75, 84},
                                  {AC_TX_GROUP_BACKUP, 1, 76, 85},
                                  {AC_TX_AUDIT, 2, 77, 86}}};
}

static ac_tx_plan plan(void)
{
    ac_tx_plan p = sample();
    p.items[p.count++] = (ac_tx_item){AC_TX_OUTBOX, 3, 0, 87};
    return p;
}

static fixture initial_for(ac_tx_plan p)
{
    fixture h = {.state = {.domain = {3, 5, 7}, .epoch = 9, .page = 9}};
    for (size_t i = 0; i < p.count; ++i) {
        ac_tx_item it = p.items[i];
        h.state.images[it.target] = (ac_tx_image){it.mount, it.before};
    }
    return h;
}

static fixture initial(void)
{
    return initial_for(plan());
}

static ac_tx_rc read_view(void *ctx, ac_tx_state *out)
{
    fixture *h = ctx;
    *out = h->state;
    return h->read_status;
}

static ac_tx_rc persist(void *ctx, ac_tx_step step, size_t index, const ac_tx_state *next)
{
    fixture *h = ctx;
    const ac_tx_state *s = &h->state;
    if (h->writes >= sizeof(h->trace) / sizeof(*h->trace))
        return AC_TX_MAINTENANCE;
    h->indices[h->writes] = index;
    h->trace[h->writes++] = step;
    if (h->before && h->cut == h->writes)
        return AC_TX_RESTRICT;
    if (step == AC_TX_STAGE) {
        if (index >= s->log.plan.count || index >= AC_TX_LIMIT_ITEMS)
            return AC_TX_MAINTENANCE;
        uint32_t added = UINT32_C(1) << index;
        if ((s->log.staged & added) || next->log.staged != (s->log.staged | added))
            return AC_TX_MAINTENANCE;
    }
    if (step == AC_TX_REPLACE) {
        if (s->page || s->log.marker != AC_TX_DURABLE || index >= s->log.plan.count)
            return AC_TX_MAINTENANCE;
        ac_tx_item item = s->log.plan.items[index];
        if (s->images[item.target].version != item.before ||
            next->images[item.target].version != item.after)
            return AC_TX_MAINTENANCE;
    }
    if (step == AC_TX_PUBLISH &&
        (s->page || !s->log.ready || s->log.staged != (UINT32_C(1) << s->log.plan.count) - 1u))
        return AC_TX_MAINTENANCE;
    if (step >= AC_TX_CLEAN_STAGE && step <= AC_TX_CLEAN_DIR &&
        (!s->page || s->log.area != AC_TX_RETIRED))
        return AC_TX_MAINTENANCE;
    h->state = *next;
    return h->cut == h->writes ? AC_TX_RESTRICT : AC_TX_OK;
}

static ac_tx_rc prove_successor(void *ctx, const ac_tx_state *s)
{
    fixture *h = ctx;
    if (!h->verified || s->epoch != 11)
        return AC_TX_MAINTENANCE;
    for (size_t i = 0; i < s->log.plan.count; i++) {
        ac_tx_item item = s->log.plan.items[i];
        ac_tx_image image = s->images[item.target];
        if (image.mount != item.mount || image.version != h->successor_version)
            return AC_TX_MAINTENANCE;
    }
    return AC_TX_OK;
}

static ac_tx_store backend(fixture *h)
{
    return (ac_tx_store){h, owner.domain, 100, 30, read_view, persist, prove_successor};
}

static int reserve(fixture *h)
{
    ac_tx_result out;
    ac_tx_store b = backend(h);
    WARD_CHECK(ac_tx_reserve(&b, owner, 120, &out) == AC_TX_OK);
    WARD_CHECK(out.outcome == AC_TX_RESERVED && out.id.number == 1 && out.id.domain == 7);
    h->writes = 0;
    return 0;
}

static int check_finished_for(fixture *h, int committed, ac_tx_plan p)
{
    ac_tx_store b = backend(h);
    ac_tx_result out;
    uint64_t epoch = 0;
    WARD_CHECK(ac_tx_visible(&b, &epoch) == AC_TX_OK && epoch == (committed ? 10u : 9u));
    WARD_CHECK(h->state.log.area == AC_TX_IDLE && h->state.page == epoch);
    for (size_t i = 0; i < p.count; ++i) {
        ac_tx_item it = p.items[i];
        WARD_CHECK(h->state.images[it.target].mount == it.mount);
        WARD_CHECK(h->state.images[it.target].version == (committed ? it.after : it.before));
    }
    size_t writes = h->writes;
    ac_tx_outcome expected = committed ? AC_TX_NEW : AC_TX_OLD;
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_OK && out.outcome == expected);
    WARD_CHECK(out.epoch == epoch && out.pending == (committed ? 5u : 0u));
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK);
    WARD_CHECK(ac_tx_cancel(&b, owner, first, &out) == AC_TX_OK && out.outcome == expected);
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_OK && out.outcome == expected);
    WARD_CHECK(ac_tx_reserve(&b, owner, 130, &out) == AC_TX_OK && out.outcome == expected);
    WARD_CHECK(h->writes == writes);
    return 0;
}

static int check_finished(fixture *h, int committed)
{
    return check_finished_for(h, committed, plan());
}

/* Retain an unsynced marker in a running process, or model the two permitted
 * restart results. A second interruption can lose the marker until SYNC. */
static void restart(fixture *h, int mode)
{
    if (h->state.log.marker == AC_TX_PUBLISHED && mode)
        h->state.log.marker = mode == 1 ? AC_TX_NONE : AC_TX_DURABLE;
    h->writes = h->cut = 0;
}

/* Verify the complete trace before using its cut positions as the oracle.
 * The reservation has a separate test. The final six steps retire the
 * transaction, publish its stable page and reclaim the four log components. */
static int forward_order(const fixture *h, size_t count)
{
    static const ac_tx_step tail[] = {AC_TX_EPOCH,        AC_TX_RECEIPT,     AC_TX_RETIRE,
                                      AC_TX_STABLE_PAGE,  AC_TX_CLEAN_STAGE, AC_TX_CLEAN_PREPARE,
                                      AC_TX_CLEAN_MARKER, AC_TX_CLEAN_DIR};
    WARD_CHECK(h->writes == 2 * count + 5 + sizeof(tail) / sizeof(*tail));
    WARD_CHECK(h->trace[0] == AC_TX_BEGIN);
    for (size_t i = 0; i < count; ++i) {
        WARD_CHECK(h->trace[i + 1] == AC_TX_STAGE && h->indices[i + 1] == i);
        WARD_CHECK(h->trace[count + 5 + i] == AC_TX_REPLACE && h->indices[count + 5 + i] == i);
    }
    WARD_CHECK(h->trace[count + 1] == AC_TX_PREPARE);
    WARD_CHECK(h->trace[count + 2] == AC_TX_BUSY_PAGE);
    WARD_CHECK(h->trace[count + 3] == AC_TX_PUBLISH);
    WARD_CHECK(h->trace[count + 4] == AC_TX_SYNC);
    for (size_t i = 0; i < sizeof(tail) / sizeof(*tail); ++i)
        WARD_CHECK(h->trace[2 * count + 5 + i] == tail[i]);
    return 0;
}

static int interruptions_for(ac_tx_plan p, const char *layout)
{
    ac_tx_result out;
    fixture base = initial_for(p);
    WARD_CHECK(!reserve(&base));
    fixture complete = base;
    ac_tx_store b = backend(&complete);
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_OK);
    WARD_CHECK(!forward_order(&complete, p.count));
    WARD_CHECK(!check_finished_for(&complete, 1, p));
    size_t cases = 0;
    for (size_t cut = 1; cut <= complete.writes; ++cut) {
        fixture partial = base;
        b = backend(&partial);
        partial.cut = cut;
        WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_RESTRICT);
        WARD_CHECK(out.outcome == AC_TX_EMPTY && partial.writes == cut);
        WARD_CHECK(partial.trace[cut - 1] == complete.trace[cut - 1]);
        WARD_CHECK(partial.indices[cut - 1] == complete.indices[cut - 1]);
        if (partial.state.log.area == AC_TX_ACTIVE || !partial.state.page) {
            uint64_t epoch = 1;
            WARD_CHECK(ac_tx_visible(&b, &epoch) == AC_TX_RESTRICT && !epoch);
            WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_OK);
            WARD_CHECK(out.outcome == AC_TX_PENDING && !out.epoch && !out.pending);
            ac_tx_id event;
            WARD_CHECK(ac_tx_next(&b, 1, &event) == AC_TX_RESTRICT && !event.number);
        }
        for (int mode = 0; mode <= 2; ++mode) {
            fixture start = partial;
            ac_tx_step point = complete.trace[cut - 1];
            int committed = point >= AC_TX_SYNC || (point == AC_TX_PUBLISH && mode != 1);
            restart(&start, mode);
            fixture done = start;
            b = backend(&done);
            WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK);
            WARD_CHECK(!check_finished_for(&done, committed, p));
            if (point == AC_TX_PUBLISH && !mode)
                WARD_CHECK(done.writes && done.trace[0] == AC_TX_SYNC);
            if (point >= AC_TX_STABLE_PAGE)
                for (size_t i = 0; i < done.writes; ++i)
                    WARD_CHECK(done.trace[i] >= AC_TX_CLEAN_STAGE &&
                               done.trace[i] <= AC_TX_CLEAN_DIR);
            ++cases;
            for (size_t second = 1; second <= done.writes; ++second) {
                for (int before = 0; before <= 1; ++before) {
                    fixture twice = start;
                    twice.before = before;
                    twice.cut = second;
                    b = backend(&twice);
                    WARD_CHECK(ac_tx_recover(&b) == AC_TX_RESTRICT);
                    for (int reboot = 0; reboot <= 2; ++reboot) {
                        fixture final = twice;
                        /* Only the original unsynced window can still lose the
                         * decision, before the first recovery sync succeeds. */
                        int unsynced = point == AC_TX_PUBLISH && !mode && second == 1 && before;
                        int expected = committed && !(unsynced && reboot == 1);
                        restart(&final, reboot);
                        b = backend(&final);
                        WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK);
                        WARD_CHECK(!check_finished_for(&final, expected, p));
                        ++cases;
                    }
                }
            }
        }
    }
    printf("layout=%s forward steps=%zu recovery checks=%zu\n", layout, complete.writes, cases);
    return 0;
}

static int interruptions(void)
{
    static const uint64_t mounts[] = {1, 1, 2, 2, 3, 1, 1, 2, 3};
    ac_tx_plan p = plan();
    WARD_CHECK(p.count == sizeof(mounts) / sizeof(*mounts));
    for (size_t i = 0; i < p.count; ++i)
        WARD_CHECK(p.items[i].mount == mounts[i]);
    WARD_CHECK(!interruptions_for(p, "cross"));
    for (size_t i = 0; i < p.count; ++i)
        p.items[i].mount = 1;
    WARD_CHECK(!interruptions_for(p, "same"));
    return 0;
}

static int stopped(fixture *h, ac_tx_step at)
{
    *h = initial();
    WARD_CHECK(!reserve(h));
    ac_tx_store b = backend(h);
    ac_tx_plan p = plan();
    ac_tx_result out;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_OK);
    size_t cut = 0;
    while (cut < h->writes && h->trace[cut] != at)
        ++cut;
    WARD_CHECK(cut < h->writes);
    *h = initial();
    WARD_CHECK(!reserve(h));
    h->cut = cut + 1;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_RESTRICT);
    h->cut = h->writes = 0;
    return 0;
}

static int blocked(fixture h, ac_tx_rc expected)
{
    ac_tx_store b = backend(&h);
    ac_tx_result out;
    ac_tx_request other = owner;
    other.request++;
    uint64_t epoch = 1;
    WARD_CHECK(ac_tx_visible(&b, &epoch) == expected && !epoch);
    WARD_CHECK(ac_tx_recover(&b) == expected);
    WARD_CHECK(ac_tx_reserve(&b, other, 140, &out) == expected && out.outcome == AC_TX_EMPTY);
    WARD_CHECK(!h.writes);
    return 0;
}

static int barriers(void)
{
    const ac_tx_step steps[] = {AC_TX_PREPARE, AC_TX_BUSY_PAGE, AC_TX_REPLACE,     AC_TX_EPOCH,
                                AC_TX_RECEIPT, AC_TX_RETIRE,    AC_TX_STABLE_PAGE, AC_TX_CLEAN_DIR};
    for (size_t i = 0; i < sizeof(steps) / sizeof(*steps); ++i) {
        fixture h;
        WARD_CHECK(!stopped(&h, steps[i]));
        h.state.needs_sync = 1;
        ac_tx_store b = backend(&h);
        uint64_t epoch = 1;
        ac_tx_result out;
        ac_tx_id id;
        WARD_CHECK(ac_tx_visible(&b, &epoch) == AC_TX_RESTRICT && !epoch);
        WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_RESTRICT && !out.id.number);
        WARD_CHECK(ac_tx_next(&b, 1, &id) == AC_TX_RESTRICT && !id.number);
        h.before = 1;
        h.cut = 1;
        WARD_CHECK(ac_tx_recover(&b) == AC_TX_RESTRICT && h.state.needs_sync);
        WARD_CHECK(h.trace[0] == AC_TX_RESYNC && h.writes == 1);
        WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK && h.trace[1] == AC_TX_RESYNC);
        WARD_CHECK(!check_finished(&h, steps[i] >= AC_TX_REPLACE));
    }
    return 0;
}

static int contradictions(void)
{
    fixture h;
    WARD_CHECK(!stopped(&h, AC_TX_SYNC));
    fixture bad = h;
    bad.state.slots[0] = (ac_tx_slot){0};
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.images[AC_TX_GROUP_BACKUP].mount = 0;
    WARD_CHECK(!blocked(bad, AC_TX_RESTRICT));
    bad.state.images[AC_TX_GROUP_BACKUP].mount = 9;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.log.staged &= ~UINT32_C(1);
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.log.staged &= ~(UINT32_C(1) << 4); /* missing deletion tombstone */
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    WARD_CHECK(!stopped(&bad, AC_TX_EPOCH));
    WARD_CHECK(!bad.state.images[AC_TX_FAILURE].version);
    bad.state.log.staged &= ~(UINT32_C(1) << 4); /* absent target alone proves nothing */
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.log.ready = 0;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.log.owner.actor++;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.log.plan.id.number++;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.log.area = AC_TX_RETIRED;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.epoch++;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.images[AC_TX_GROUP].version = 81;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.images[AC_TX_PASSWD].version = 111;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    bad = h;
    bad.state.images[AC_TX_PASSWD].version = 80;
    bad.state.log.staged &= ~UINT32_C(1); /* already installed, no second rename */
    ac_tx_store b = backend(&bad);
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK && !check_finished(&bad, 1));
    bad = h;
    bad.state.slots[0].result.outcome = AC_TX_OLD;
    bad.state.slots[0].result.epoch = 9;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    WARD_CHECK(!stopped(&h, AC_TX_PUBLISH));
    h.state.images[AC_TX_PASSWD].version = 80;
    WARD_CHECK(!blocked(h, AC_TX_MAINTENANCE));
    h.state.log.marker = AC_TX_NONE;
    WARD_CHECK(!blocked(h, AC_TX_MAINTENANCE));
    WARD_CHECK(!stopped(&h, AC_TX_STABLE_PAGE));
    h.state.epoch = h.state.page = 11;
    h.successor_version = 99;
    for (size_t i = 0; i < h.state.log.plan.count; ++i)
        h.state.images[h.state.log.plan.items[i].target].version = 99;
    WARD_CHECK(!blocked(h, AC_TX_MAINTENANCE));
    h.verified = 1;
    bad = h;
    bad.state.images[AC_TX_GROUP_BACKUP].version = 85;
    WARD_CHECK(!blocked(bad, AC_TX_MAINTENANCE));
    b = backend(&h);
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK && h.state.log.area == AC_TX_IDLE);
    WARD_CHECK(h.state.epoch == 11 && h.state.images[AC_TX_GROUP_BACKUP].version == 99);
    for (size_t i = 0; i < h.writes; i++)
        WARD_CHECK(h.trace[i] >= AC_TX_CLEAN_STAGE && h.trace[i] <= AC_TX_CLEAN_DIR);
    return 0;
}

static int reservations(void)
{
    fixture h = initial();
    ac_tx_store b = backend(&h);
    ac_tx_result out;
    h.cut = 1;
    WARD_CHECK(ac_tx_reserve(&b, owner, 120, &out) == AC_TX_RESTRICT && !out.id.number);
    WARD_CHECK(ac_tx_reserve(&b, owner, 140, &out) == AC_TX_OK && out.id.number == 1);
    b.retention = 0;
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_INVALID && !out.id.number);
    WARD_CHECK(ac_tx_cancel(&b, owner, first, &out) == AC_TX_INVALID && !out.id.number);
    b.retention = 30;
    WARD_CHECK(h.writes == 1 && h.state.page == 9 && h.state.slots[0].until == 120);
    fixture lost = h;
    lost.writes = 0;
    lost.state.slots[0] = (ac_tx_slot){0};
    WARD_CHECK(!blocked(lost, AC_TX_MAINTENANCE));
    ac_tx_request other = owner;
    ++other.actor;
    WARD_CHECK(ac_tx_lookup(&b, other, first, &out) == AC_TX_UNKNOWN && !out.id.number);
    WARD_CHECK(ac_tx_cancel(&b, other, first, &out) == AC_TX_UNKNOWN);
    WARD_CHECK(ac_tx_reserve(&b, other, 140, &out) == AC_TX_UNKNOWN);
    other = owner;
    ++other.scope;
    WARD_CHECK(ac_tx_lookup(&b, other, first, &out) == AC_TX_UNKNOWN);
    other = owner;
    ++other.domain.ns;
    WARD_CHECK(ac_tx_lookup(&b, other, first, &out) == AC_TX_UNKNOWN);
    WARD_CHECK(ac_tx_lookup(&b, owner, (ac_tx_id){7, 99}, &out) == AC_TX_UNKNOWN);
    WARD_CHECK(h.writes == 1);
    WARD_CHECK(ac_tx_cancel(&b, owner, first, &out) == AC_TX_OK && !check_finished(&h, 0));
    h = initial();
    WARD_CHECK(!reserve(&h));
    b.now = 119;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK && !h.writes);
    b.now = 120;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK && h.state.slots[0].result.outcome == AC_TX_OLD);
    b.now = 118;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_RESTRICT);
    b.now = 150;
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_UNKNOWN);
    WARD_CHECK(ac_tx_reserve(&b, owner, 180, &out) == AC_TX_UNKNOWN);
    other = owner;
    other.request++;
    WARD_CHECK(ac_tx_reserve(&b, other, 180, &out) == AC_TX_OK && out.id.number == 2);
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_UNKNOWN);
    WARD_CHECK(ac_tx_reserve(&b, owner, 180, &out) == AC_TX_UNKNOWN);
    return 0;
}

static int delayed_recovery(void)
{
    const ac_tx_step steps[] = {AC_TX_BEGIN,   AC_TX_STAGE, AC_TX_PREPARE, AC_TX_BUSY_PAGE,
                                AC_TX_PUBLISH, AC_TX_SYNC,  AC_TX_REPLACE, AC_TX_EPOCH};
    ac_tx_plan p = plan();
    ac_tx_result out;
    for (size_t i = 0; i < sizeof(steps) / sizeof(*steps); ++i) {
        fixture cut;
        WARD_CHECK(!stopped(&cut, steps[i]));
        for (int cancel = 0; cancel < 2; ++cancel) {
            fixture h = cut;
            ac_tx_store b = backend(&h);
            b.now = 120;
            WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_OK &&
                       out.outcome == AC_TX_PENDING);
            b.now = 900;
            WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_OK &&
                       out.outcome == AC_TX_PENDING && !h.writes);
            ac_tx_rc rc = cancel ? ac_tx_cancel(&b, owner, first, &out)
                                 : ac_tx_apply(&b, owner, first, &p, &out);
            ac_tx_outcome expected = steps[i] >= AC_TX_PUBLISH ? AC_TX_NEW : AC_TX_OLD;
            WARD_CHECK(rc == AC_TX_OK && out.outcome == expected && h.state.slots[0].until == 930);
            WARD_CHECK(h.state.log.area == AC_TX_IDLE);
            ac_tx_plan wrong = p;
            ++wrong.owner.actor;
            WARD_CHECK(ac_tx_apply(&b, owner, first, &wrong, &out) == AC_TX_CONFLICT);
            WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_OK && out.outcome == expected);
        }
    }
    fixture h = initial();
    ac_tx_store b = backend(&h);
    ac_tx_request who = owner;
    for (size_t i = 0; i < AC_TX_SLOTS; ++i) {
        WARD_CHECK(ac_tx_reserve(&b, who, 120, &out) == AC_TX_OK);
        ++who.request;
    }
    b.now = 149;
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_OK && out.outcome == AC_TX_PENDING);
    fixture within = h;
    ac_tx_store rebuilt = backend(&within);
    rebuilt.now = b.now;
    WARD_CHECK(ac_tx_recover(&rebuilt) == AC_TX_OK && within.state.slots[0].until == 150);
    WARD_CHECK(ac_tx_lookup(&rebuilt, owner, first, &out) == AC_TX_OK && out.outcome == AC_TX_OLD);
    b.now = 150;
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_UNKNOWN);
    b.now = 900;
    WARD_CHECK(ac_tx_reserve(&b, who, 940, &out) == AC_TX_OK && out.id.number == 9);
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_UNKNOWN);
    for (size_t i = 1; i < AC_TX_SLOTS; ++i)
        WARD_CHECK(h.state.slots[i].until == 150);
    h = initial();
    b.now = UINT64_MAX - 5;
    WARD_CHECK(ac_tx_reserve(&b, owner, UINT64_MAX - 4, &out) == AC_TX_OK);
    b.now = UINT64_MAX - 1;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_OK && h.state.slots[0].until == UINT64_MAX);
    return 0;
}

static int delivery(void)
{
    fixture h = initial();
    WARD_CHECK(!reserve(&h));
    ac_tx_store b = backend(&h);
    ac_tx_plan p = plan();
    ac_tx_result out;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_OK);
    ac_tx_request other = owner;
    for (size_t i = 1; i < AC_TX_SLOTS; ++i) {
        other.request++;
        WARD_CHECK(ac_tx_reserve(&b, other, 200, &out) == AC_TX_OK);
    }
    ++other.request;
    WARD_CHECK(ac_tx_reserve(&b, other, 200, &out) == AC_TX_LIMIT);
    b.now = 140;
    WARD_CHECK(ac_tx_reserve(&b, other, 200, &out) == AC_TX_LIMIT);
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_UNKNOWN && !out.id.number);
    ac_tx_id event;
    WARD_CHECK(ac_tx_next(&b, 3, &event) == AC_TX_INVALID && !event.number);
    WARD_CHECK(ac_tx_next(&b, 1, &event) == AC_TX_OK && event.number == 1);
    WARD_CHECK(ac_tx_next(&b, 1, &event) == AC_TX_OK && event.number == 1);
    WARD_CHECK(ac_tx_ack(&b, 2, first) == AC_TX_UNKNOWN);
    h.cut = h.writes + 1;
    WARD_CHECK(ac_tx_ack(&b, 1, first) == AC_TX_RESTRICT);
    WARD_CHECK(ac_tx_ack(&b, 1, first) == AC_TX_OK);
    WARD_CHECK(ac_tx_next(&b, 1, &event) == AC_TX_UNKNOWN && !event.number);
    WARD_CHECK(ac_tx_reserve(&b, other, 200, &out) == AC_TX_LIMIT);
    WARD_CHECK(ac_tx_ack(&b, 4, first) == AC_TX_OK);
    WARD_CHECK(ac_tx_reserve(&b, other, 200, &out) == AC_TX_OK && out.id.number == 9);
    WARD_CHECK(ac_tx_ack(&b, 4, first) == AC_TX_UNKNOWN);
    return 0;
}

static int preconditions(void)
{
    fixture h = initial();
    WARD_CHECK(!reserve(&h));
    ac_tx_store b = backend(&h);
    ac_tx_plan p = plan();
    ac_tx_result out;
    WARD_CHECK(ac_tx_apply(&b, owner, first, NULL, &out) == AC_TX_INVALID);
    p.items[0].target = AC_TX_GROUP;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_INVALID);
    p = plan();
    p.items[5].target = AC_TX_CHANNEL; /* backup missing */
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_INVALID);
    p = sample(); /* missing outbox */
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_INVALID);
    p = plan();
    p.count = AC_TX_LIMIT_ITEMS + 1;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_INVALID);
    p = plan();
    p.epoch = UINT64_MAX;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_INVALID);
    p.epoch = 8;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_CONFLICT);
    p = plan();
    ++p.owner.scope;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_CONFLICT);
    p = plan();
    ++p.id.number;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_CONFLICT);
    p = plan();
    ++p.items[0].before;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_CONFLICT);
    p = plan();
    h.state.images[AC_TX_PASSWD].mount = 0;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_RESTRICT);
    h.state.images[AC_TX_PASSWD].mount = 2;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_CONFLICT);
    h.read_status = AC_TX_BUSY;
    WARD_CHECK(ac_tx_apply(&b, owner, first, &p, &out) == AC_TX_BUSY && !h.writes);
    h.read_status = AC_TX_MAINTENANCE;
    WARD_CHECK(!blocked(h, AC_TX_MAINTENANCE));
    WARD_CHECK(!stopped(&h, AC_TX_BUSY_PAGE));
    WARD_CHECK(ac_tx_cancel(&b, owner, first, &out) == AC_TX_OK && !check_finished(&h, 0));
    WARD_CHECK(!stopped(&h, AC_TX_PUBLISH));
    WARD_CHECK(ac_tx_cancel(&b, owner, first, &out) == AC_TX_OK && !check_finished(&h, 1));
    WARD_CHECK(!stopped(&h, AC_TX_REPLACE));
    ac_tx_request other = owner;
    ++other.request;
    WARD_CHECK(ac_tx_reserve(&b, other, 130, &out) == AC_TX_OK && h.state.epoch == 10);
    p.id = out.id;
    p.owner = other;
    WARD_CHECK(ac_tx_apply(&b, other, p.id, &p, &out) == AC_TX_CONFLICT);
    return 0;
}

/* A malformed record is never a reason to manufacture an OLD receipt.
 * Exercise one contradiction at a time through read, recovery and issue. */
#define REJECT_STATE(member, value)                                                                \
    do {                                                                                           \
        fixture damaged = base;                                                                    \
        damaged.state.member = (value);                                                            \
        WARD_CHECK(!blocked(damaged, AC_TX_MAINTENANCE));                                          \
    } while (0)

static int slot_evidence(void)
{
    fixture base = initial();
    REJECT_STATE(domain.id, 1);
    REJECT_STATE(domain.root, 1);
    REJECT_STATE(domain.ns, 1);
    REJECT_STATE(epoch, 0);
    REJECT_STATE(page, 8);
    REJECT_STATE(needs_sync, 2);
    REJECT_STATE(issued, 1);
    REJECT_STATE(last_request, 1);

    /* Empty slots cannot carry fragments of a previous operation. */
    REJECT_STATE(slots[0].result.id.domain, 7);
    REJECT_STATE(slots[0].result.id.number, 1);
    REJECT_STATE(slots[0].result.epoch, 9);
    REJECT_STATE(slots[0].result.pending, 4);
    REJECT_STATE(slots[0].recipients, 4);
    REJECT_STATE(slots[0].until, 120);
    REJECT_STATE(slots[0].owner.request, 42);
    REJECT_STATE(slots[0].owner.actor, 11);
    REJECT_STATE(slots[0].owner.scope, 13);

    WARD_CHECK(!reserve(&base));
    REJECT_STATE(slots[0].until, 0);
    REJECT_STATE(slots[0].owner.request, 0);
    REJECT_STATE(slots[0].owner.actor, 0);
    REJECT_STATE(slots[0].owner.scope, 0);
    REJECT_STATE(slots[0].owner.request, owner.request + 1);
    REJECT_STATE(slots[0].owner.request, owner.request - 1);
    REJECT_STATE(slots[0].result.id.number, 0);
    REJECT_STATE(slots[0].result.id.number, 2);
    REJECT_STATE(slots[0].result.id.domain, 9);
    REJECT_STATE(slots[0].result.pending, 1);
    REJECT_STATE(slots[0].recipients, 1);
    REJECT_STATE(slots[0].result.epoch, 9);
    /* PENDING is a computed public view, not a persistable decision. */
    REJECT_STATE(slots[0].result.outcome, AC_TX_PENDING);
    REJECT_STATE(slots[0].result.outcome, AC_TX_NEW);
    ac_tx_store store = backend(&base);
    ac_tx_result out;
    WARD_CHECK(ac_tx_cancel(&store, owner, first, &out) == AC_TX_OK);
    ac_tx_request other = owner;
    ++other.request;
    WARD_CHECK(ac_tx_reserve(&store, other, 120, &out) == AC_TX_OK);
    base.writes = 0;
    REJECT_STATE(slots[0].result.epoch, 10);
    REJECT_STATE(slots[1].result.id.number, first.number);
    REJECT_STATE(slots[1].owner.request, owner.request);
    return 0;
}

static ac_tx_rc missing_successor(void *ctx, const ac_tx_state *s)
{
    (void)ctx;
    (void)s;
    return AC_TX_RESTRICT;
}

static int log_evidence(void)
{
    fixture base = initial();
    REJECT_STATE(page, 0);
    REJECT_STATE(log.id.number, 1);
    REJECT_STATE(log.id.domain, 7);
    REJECT_STATE(log.owner.request, 42);
    REJECT_STATE(log.ready, 1);
    REJECT_STATE(log.marker, AC_TX_PUBLISHED);
    REJECT_STATE(log.staged, 1);
    REJECT_STATE(log.plan.count, 1);
    REJECT_STATE(log.plan.manifest, 33);
    REJECT_STATE(log.plan.epoch, 9);

    WARD_CHECK(!stopped(&base, AC_TX_PREPARE));
    REJECT_STATE(log.id.number, 2);
    REJECT_STATE(log.owner.domain.root, 1);
    REJECT_STATE(log.owner.request, 43);
    REJECT_STATE(log.plan.manifest, 0);
    REJECT_STATE(log.plan.owner.scope, 0);
    REJECT_STATE(log.ready, 2);
    REJECT_STATE(log.staged, UINT32_C(1) << base.state.log.plan.count);
    REJECT_STATE(log.staged, 1);
    REJECT_STATE(log.marker, AC_TX_DURABLE); /* Still a visible old page. */
    REJECT_STATE(log.plan.epoch, 8);
    WARD_CHECK(!stopped(&base, AC_TX_BEGIN));
    REJECT_STATE(log.marker, AC_TX_PUBLISHED);
    WARD_CHECK(!stopped(&base, AC_TX_SYNC));
    REJECT_STATE(epoch, 11);
    WARD_CHECK(!stopped(&base, AC_TX_RECEIPT));
    REJECT_STATE(log.plan.recipients, 1);
    REJECT_STATE(log.marker, AC_TX_PUBLISHED);
    REJECT_STATE(log.marker, AC_TX_NONE);
    REJECT_STATE(slots[0].result.epoch, 9);
    REJECT_STATE(epoch, 11); /* Later epoch while the old operation is active. */
    REJECT_STATE(images[AC_TX_OUTBOX].version, 0);
    WARD_CHECK(!stopped(&base, AC_TX_RETIRE));
    REJECT_STATE(log.staged, 0); /* Tombstone still needed on the busy page. */
    WARD_CHECK(!stopped(&base, AC_TX_CLEAN_MARKER));
    REJECT_STATE(log.staged, 1);

    /* A newer epoch does not by itself prove a legitimate successor. */
    base.state.epoch = base.state.page = 11;
    ac_tx_store store = backend(&base);
    store.successor = NULL;
    WARD_CHECK(ac_tx_recover(&store) == AC_TX_MAINTENANCE && !base.writes);
    store.successor = missing_successor;
    WARD_CHECK(ac_tx_recover(&store) == AC_TX_RESTRICT && !base.writes);
    return 0;
}
#undef REJECT_STATE

static int participant_contract(void)
{
    fixture h = initial();
    WARD_CHECK(!reserve(&h));
    ac_tx_store store = backend(&h);
    ac_tx_result out;
#define REJECT_PLAN(member, value)                                                                 \
    do {                                                                                           \
        ac_tx_plan p = plan();                                                                     \
        p.member = (value);                                                                        \
        WARD_CHECK(ac_tx_apply(&store, owner, first, &p, &out) == AC_TX_INVALID);                  \
        WARD_CHECK(!out.id.number && !h.writes);                                                   \
    } while (0)
    REJECT_PLAN(epoch, 0);
    REJECT_PLAN(manifest, 0);
    REJECT_PLAN(count, 0);
    REJECT_PLAN(items[0], ((ac_tx_item){.mount = 1, .before = 71, .after = 80}));
    REJECT_PLAN(items[0].target, AC_TX_END);
    REJECT_PLAN(items[0].mount, 0);
    REJECT_PLAN(items[0].after, p.items[0].before);
    REJECT_PLAN(items[2].after, 0); /* No deletion of the metadata or audit. */
    REJECT_PLAN(items[7].after, 0);
    REJECT_PLAN(count, 7);      /* No audit entry. */
    REJECT_PLAN(recipients, 0); /* Outbox without any destination. */
#undef REJECT_PLAN
    ac_tx_plan p = sample();
    p.recipients = 0;
    /* A minimal plan still needs both metadata and audit. */
    p.count = 1;
    p.items[0] = (ac_tx_item){AC_TX_AUDIT, 2, 77, 86};
    WARD_CHECK(ac_tx_apply(&store, owner, first, &p, &out) == AC_TX_INVALID);
    WARD_CHECK(!h.writes);
    p = sample();
    p.recipients = 0;
    WARD_CHECK(ac_tx_apply(&store, owner, first, &p, &out) == AC_TX_OK);
    WARD_CHECK(out.outcome == AC_TX_NEW && !out.pending);
    return 0;
}

static int invalid_calls(void)
{
    fixture h = initial();
    ac_tx_store b = backend(&h);
    ac_tx_result out = {.id = first, .outcome = AC_TX_NEW};
    ac_tx_id event;
    WARD_CHECK(ac_tx_recover(NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_visible(&b, NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_reserve(NULL, owner, 120, &out) == AC_TX_INVALID && !out.id.number);
    WARD_CHECK(ac_tx_reserve(&b, owner, 120, NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_reserve(&b, owner, 100, &out) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_reserve(&b, (ac_tx_request){0}, 120, &out) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_lookup(&b, owner, first, NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_cancel(&b, owner, first, NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_apply(&b, owner, first, NULL, NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_lookup(NULL, owner, first, &out) == AC_TX_UNKNOWN);
    WARD_CHECK(ac_tx_cancel(NULL, owner, first, &out) == AC_TX_UNKNOWN);
    WARD_CHECK(ac_tx_cancel(&b, (ac_tx_request){0}, first, &out) == AC_TX_UNKNOWN);
    ac_tx_id invalid[] = {{first.domain, 0}, {99, first.number}};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        WARD_CHECK(ac_tx_lookup(&b, owner, invalid[i], &out) == AC_TX_UNKNOWN && !out.id.number);
        WARD_CHECK(ac_tx_cancel(&b, owner, invalid[i], &out) == AC_TX_UNKNOWN && !out.id.number);
    }
    WARD_CHECK(ac_tx_next(&b, 1, NULL) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_next(&b, 0, &event) == AC_TX_INVALID && !event.number);
    WARD_CHECK(ac_tx_ack(&b, 3, first) == AC_TX_INVALID);
    WARD_CHECK(ac_tx_ack(&b, 0, first) == AC_TX_INVALID);
    b.now = UINT64_MAX;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_INVALID);
    b = backend(&h);
    b.domain.id = 0;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_INVALID);
    b = backend(&h);
    b.domain.root = 0;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_INVALID);
    b = backend(&h);
    b.domain.ns = 0;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_INVALID);
    b = backend(&h);
    b.read = NULL;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_INVALID);
    b = backend(&h);
    b.persist = NULL;
    WARD_CHECK(ac_tx_reserve(&b, owner, 120, &out) == AC_TX_INVALID);
    WARD_CHECK(!h.writes);
    return 0;
}

static ac_tx_rc read_then_stop(void *ctx, ac_tx_state *out)
{
    fixture *h = ctx;
    ac_tx_rc rc = read_view(ctx, out);
    h->read_status = AC_TX_BUSY;
    return rc;
}

static ac_tx_rc stall_sync(void *ctx, ac_tx_step step, size_t index, const ac_tx_state *next)
{
    fixture *h = ctx;
    /* A permanently uncertain adapter must not induce an unbounded retry. */
    if (step != AC_TX_RESYNC || index != AC_TX_SLOTS || next->needs_sync)
        return AC_TX_MAINTENANCE;
    ++h->writes;
    return AC_TX_OK;
}

static int storage_faults(void)
{
    fixture h = initial();
    ac_tx_store b = backend(&h);
    ac_tx_result out;
    ac_tx_id event;
    b.read = read_then_stop;
    WARD_CHECK(ac_tx_reserve(&b, owner, 130, &out) == AC_TX_BUSY && !out.id.number);
    h.read_status = AC_TX_OK;
    WARD_CHECK(ac_tx_ack(&b, 1, first) == AC_TX_BUSY);
    WARD_CHECK(ac_tx_next(&b, 1, &event) == AC_TX_BUSY && !event.number);
    WARD_CHECK(ac_tx_ack(&b, 1, first) == AC_TX_BUSY && !h.writes);
    b = backend(&h);
    h.read_status = AC_TX_UNKNOWN;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_RESTRICT && !h.writes);
    h.read_status = AC_TX_OK;
    h.state.needs_sync = 1;
    b.persist = stall_sync;
    WARD_CHECK(ac_tx_recover(&b) == AC_TX_RESTRICT && h.writes > 1 && h.writes <= 64);

    h = initial();
    WARD_CHECK(!reserve(&h));
    b = backend(&h);
    h.cut = 1;
    WARD_CHECK(ac_tx_cancel(&b, owner, first, &out) == AC_TX_RESTRICT && !out.id.number);
    WARD_CHECK(ac_tx_lookup(&b, owner, first, &out) == AC_TX_OK && out.outcome == AC_TX_OLD);
    return 0;
}

static int ordered_delivery(void)
{
    /* A reused slot may put the newer event before the older one in the
     * table. Deliver the oldest operation first in both physical orders,
     * even after its ordinary receipt has expired. */
    for (int reuse = 0; reuse <= 1; ++reuse) {
        fixture h = initial();
        ac_tx_store b = backend(&h);
        ac_tx_request who = owner;
        ac_tx_result out;
        if (reuse) {
            WARD_CHECK(!reserve(&h));
            WARD_CHECK(ac_tx_cancel(&b, owner, first, &out) == AC_TX_OK);
            ++who.request;
        }
        WARD_CHECK(ac_tx_reserve(&b, who, 160, &out) == AC_TX_OK);
        ac_tx_plan p = plan();
        p.id = out.id;
        p.owner = who;
        p.recipients = UINT64_C(1) << 63;
        WARD_CHECK(ac_tx_apply(&b, who, p.id, &p, &out) == AC_TX_OK && out.pending == p.recipients);
        ac_tx_id prior = out.id;
        b.now = 131;
        ++who.request;
        WARD_CHECK(ac_tx_reserve(&b, who, 175, &out) == AC_TX_OK);
        WARD_CHECK(h.state.slots[reuse ? 0 : 1].result.id.number == prior.number + 1);
        h.writes = 0;
        p.id = out.id;
        p.owner = who;
        ++p.epoch;
        ++p.manifest;
        for (size_t i = 0; i < p.count; ++i) {
            p.items[i].before = p.items[i].after;
            p.items[i].after = 100 + i;
        }
        WARD_CHECK(ac_tx_apply(&b, who, p.id, &p, &out) == AC_TX_OK && out.pending == p.recipients);
        ac_tx_id event;
        WARD_CHECK(ac_tx_next(&b, p.recipients, &event) == AC_TX_OK &&
                   event.number == prior.number);
        WARD_CHECK(ac_tx_ack(&b, p.recipients, prior) == AC_TX_OK);
        WARD_CHECK(ac_tx_next(&b, p.recipients, &event) == AC_TX_OK && event.number == p.id.number);
        WARD_CHECK(ac_tx_ack(&b, p.recipients, p.id) == AC_TX_OK);
        WARD_CHECK(ac_tx_next(&b, p.recipients, &event) == AC_TX_UNKNOWN && !event.number);
    }
    return 0;
}

int main(void)
{
    WARD_CHECK(!slot_evidence());
    WARD_CHECK(!log_evidence());
    WARD_CHECK(!participant_contract());
    WARD_CHECK(!invalid_calls());
    WARD_CHECK(!storage_faults());
    WARD_CHECK(!ordered_delivery());
    WARD_CHECK(!reservations());
    WARD_CHECK(!delayed_recovery());
    WARD_CHECK(!preconditions());
    WARD_CHECK(!interruptions());
    WARD_CHECK(!barriers());
    WARD_CHECK(!contradictions());
    WARD_CHECK(!delivery());
    return 0;
}
