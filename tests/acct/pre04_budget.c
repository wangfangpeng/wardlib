/* Single-threaded synthetic workload. Measure allocation requests in domain.c
 * only, not allocator metadata, other modules, stacks, or resident memory. */
#include "pre04_alloc.h"
#include "archive_codec.h"
#include "ward_test.h"

#define SPAN(s) ((ac_span){(s), sizeof(s) - 1})

typedef struct {
    size_t live, peak, attempts, fail_at, open, read, snapshot, prepare, after, recovery;
} profile;
static profile bytes;

static int allow_allocation(size_t size)
{
    if (!size || size > SIZE_MAX - bytes.live)
        abort();
    return ++bytes.attempts != bytes.fail_at;
}

static void *record(void *p, size_t size)
{
    if (p) {
        bytes.live += size;
        if (bytes.live > bytes.peak)
            bytes.peak = bytes.live;
    }
    return p;
}

void *pre04_malloc(size_t size)
{
    return allow_allocation(size) ? record(malloc(size), size) : NULL;
}

void *pre04_calloc(size_t count, size_t size)
{
    if (!size || count > SIZE_MAX / size)
        abort();
    return allow_allocation(count * size) ? record(calloc(count, size), count * size) : NULL;
}

ward_err_t pre04_release(ward_block_t *block)
{
    if (!block || !block->data || block->capacity > bytes.live)
        abort();
    const size_t released = block->capacity;
    ward_err_t rc = ward_free_zero(block);
    if (rc != WARD_OK || block->data || block->capacity)
        abort();
    bytes.live -= released;
    return rc;
}

static acct_rc current(void *context, acct_execution *out)
{
    *out = *(const acct_execution *)context;
    return ACCT_OK;
}

static int exercise(size_t failure)
{
    const ac_span files[AC_TABLES] = {SPAN("root:x:0:0:::\n"), SPAN("root:!:::::::\n"),
                                      SPAN("root:x:0:\n"), SPAN("root:!::\n")};
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 500, .role = ACCT_ADMIN};
    acct_config cfg = {.key = {3, 5, 7},
                       .current = current,
                       .context = &actor,
                       .retention = 20,
                       .recipients = 1,
                       .gshadow = 1};
    ac_change group = {.kind = AC_GROUP_CREATE, .name = SPAN("team"), .id = 20};
    acct_domain *domain = NULL;
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    acct_id id = {0};
    ac_tx_result result;
    bytes = (profile){.fail_at = failure};
    acct_rc rc = acct_open(&cfg, files, &domain);
    if (rc)
        goto finish;
    bytes.open = bytes.live;
    rc = acct_snapshot(domain, NULL, &view);
    if (rc)
        goto finish;
    bytes.read = bytes.live;
    acct_view_drop(&view);
    WARD_CHECK(bytes.live == bytes.open);
    WARD_CHECK(acct_issue_op(domain, 1, ACCT_GROUPS, 200, &id) == ACCT_OK);
    rc = acct_snapshot(domain, &id, &view);
    if (rc)
        goto finish;
    bytes.snapshot = bytes.live;
    rc = acct_prepare(domain, view, &group, 1, &plan);
    if (rc)
        goto finish;
    bytes.prepare = bytes.live;
    acct_view_drop(&view);
    WARD_CHECK(acct_apply(domain, &plan, &result) == ACCT_OK && !plan);
    WARD_CHECK(result.outcome == AC_TX_NEW && result.pending == 1);
    bytes.after = bytes.live;
    WARD_CHECK(acct_recover(domain) == ACCT_OK);
    bytes.recovery = bytes.live;
    WARD_CHECK(acct_lookup(domain, id, &result) == ACCT_OK && result.outcome == AC_TX_NEW &&
               result.epoch == 2 && result.pending == 1);

finish:
    WARD_CHECK(!failure || (rc == ACCT_LIMIT && !plan && bytes.attempts >= failure));
    if (!failure)
        WARD_CHECK(rc == ACCT_OK && bytes.peak > bytes.snapshot);
    acct_view_drop(&view);
    acct_plan_drop(&plan);
    if (failure && domain) {
        if (id.number.number)
            WARD_CHECK(acct_cancel_op(domain, id, &result) == ACCT_OK &&
                       result.outcome == AC_TX_OLD);
        acct_summary summary;
        WARD_CHECK(acct_snapshot(domain, NULL, &view) == ACCT_OK);
        WARD_CHECK(acct_status(view, &summary) == ACCT_OK && summary.epoch == 1 &&
                   summary.group_rows == 1);
        acct_view_drop(&view);
    }
    acct_close(&domain);
    WARD_CHECK(!bytes.live);
    return 0;
}

int main(void)
{
    WARD_CHECK(!exercise(0));
    const profile observed = bytes;
    WARD_CHECK(observed.open == sizeof(acct_domain) + sizeof(ac_image));
    WARD_CHECK(observed.read > observed.open &&
               observed.snapshot >= observed.read + sizeof(ac_image));
    WARD_CHECK(observed.prepare >= observed.snapshot + sizeof(ac_image));
    WARD_CHECK(observed.peak >= observed.prepare + sizeof(ac_image));
    for (size_t n = 1; n <= observed.attempts; ++n)
        WARD_CHECK(!exercise(n));
    printf("domain.c requested bytes open=%zu with_read=%zu with_write=%zu with_plan=%zu "
           "peak=%zu after_apply=%zu after_idle_recover=%zu after_close=0 failures=%zu\n",
           observed.open, observed.read, observed.snapshot, observed.prepare, observed.peak,
           observed.after, observed.recovery, observed.attempts);
    printf("layout bytes image=%zu index=%zu history=%zu txn=%zu slots=%zu book=%zu "
           "receipt_index=%zu pair=%zu image_limit=%zu\n",
           sizeof(ac_image), sizeof(ac_id_map), sizeof(((ac_image *)0)->history),
           sizeof(ac_tx_state), sizeof(((ac_tx_state *)0)->slots), sizeof(ac_archive_book),
           sizeof(((ac_archive_book *)0)->entries), (size_t)2 * AC_ARCHIVE_FRAME,
           (size_t)AC_ARCHIVE_IMAGE_LIMIT);
    return 0;
}
