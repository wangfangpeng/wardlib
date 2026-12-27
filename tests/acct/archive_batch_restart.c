#include "archive_batch_fixture.h"

/* Stop only after the real backend records the checkpoint. No untrusted
 * callback enters the runtime. A separate process reopens without a seed. */
static ac_tx_rc (*save_checkpoint)(acct_domain *, ac_tx_step, const ac_tx_state *);
static ac_tx_step stop;
static unsigned skip;

static ac_tx_rc interrupt_batch(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    ac_tx_rc rc = save_checkpoint(d, step, next);
    if (!rc && stop == step) {
        if (!skip)
            _exit(76);
        --skip;
    }
    return rc;
}

static int writer(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    acct_id id;
    WARD_CHECK(
        !fixture_ledger(f.d, S("a"), &f.who, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(
        !fixture_ledger(f.d, S("b"), &f.who, 2, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(!check_group(f.d, 0));
    WARD_CHECK(!fixture_ledger(f.d, S("b"), &f.who, 4, 1, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG,
                               NULL, &id));
    WARD_CHECK(!acct_issue_op(f.d, 5, ACCT_ACCOUNTS, 900, &id) && id.number.number == 5);
    acct_view *view = NULL;
    WARD_CHECK(!acct_snapshot(f.d, &id, &view));
    const ac_batch_monitor monitor = {&f, resolve};
    const ac_batch_item items[] = {{S("a"), S("M*9vpTb#4Wg")}, {S("b"), S("X#3kdWq!5Fp")}};
    ac_batch_result out;
    save_checkpoint = f.d->save;
    f.d->save = interrupt_batch;
    (void)acct_batch_update(f.d, view, &monitor, items, 2, &out);
    acct_view_drop(&view);
    WARD_CHECK(!close_all(&f));
    return 1;
}

static int recover(int root)
{
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child)
        _exit(writer(root));
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 76);
    acct_execution actor = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    const acct_config cfg = {
        .key = {9, 8, 7}, .current = current, .context = &actor, .retention = 1, .gshadow = 1};
    const acct_id issued = {cfg.key, {cfg.key.id, 5}, 5, ACCT_ACCOUNTS};
    const unsigned applied = stop != AC_TX_BUSY_PAGE;
    for (unsigned i = 0; i < 2; ++i) {
        acct_domain *d = NULL;
        WARD_CHECK(!acct_archive_open(&cfg, root, NULL, &d));
        ac_tx_result receipt;
        WARD_CHECK(!acct_lookup(d, issued, &receipt) && receipt.epoch == 4u + applied &&
                   receipt.outcome == (applied ? AC_TX_NEW : AC_TX_OLD));
        WARD_CHECK(!check_users(d, receipt.epoch, 10));
        acct_audit_record audit;
        if (applied)
            WARD_CHECK(!acct_audit_lookup(d, issued, &audit) && audit.changes == 2 &&
                       audit.kind == ACCT_AUDIT_ADMIN_NO_OLD && audit.old_skipped == 2);
        else
            WARD_CHECK(acct_audit_lookup(d, issued, &audit) == ACCT_NOT_FOUND && !audit.kind);
        acct_view *view = NULL;
        WARD_CHECK(!acct_snapshot(d, NULL, &view));
        const ac_span names[] = {S("a"), S("b")};
        for (size_t j = 0; j < 2; ++j) {
            int64_t days[6];
            WARD_CHECK(!acct_age_summary(view, names[j], days) && days[0] == (applied ? 12 : 10));
            const ac_subject *user = &d->current->ids.rows[j + 1];
            const ac_history_row *raw = &d->current->history[j + 1];
            ac_history h;
            WARD_CHECK(
                user->credential == 1u + applied && raw->length &&
                !ac_history_read((ac_span){raw->data, raw->length - 1}, user, raw->owner, &h));
            WARD_CHECK(h.count == applied);
            const ac_span original = j ? S(INITIAL_B) : S(INITIAL_A);
            const ac_span expected = applied ? (j ? S(OUTPUT_B) : S(OUTPUT_A)) : original;
            ac_record shadow;
            WARD_CHECK(!ac_image_find(d->current, AC_SHADOW, names[j], &shadow, NULL));
            WARD_CHECK(shadow.fields[1].size == expected.size &&
                       !memcmp(shadow.fields[1].data, expected.data, expected.size));
            if (applied)
                WARD_CHECK(h.entries[0].size == original.size &&
                           !memcmp(h.entries[0].data, original.data, original.size));
            ac_fail_view state;
            acct_id out;
            WARD_CHECK(!fixture_ledger(d, names[j], &actor, 0, 30, 0, AC_EXEC_ADMIN_QUERY,
                                       AC_FAIL_NEUTRAL, &state, &out));
            WARD_CHECK(state.count == j && state.revision == j + 1);
        }
        acct_view_drop(&view);
        WARD_CHECK(!acct_archive_close(&d));
    }
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    const ac_tx_step stops[] = {AC_TX_BUSY_PAGE, AC_TX_PUBLISH, AC_TX_EPOCH, AC_TX_RECEIPT};
    for (size_t i = 0; i < sizeof(stops) / sizeof(*stops); ++i) {
        stop = stops[i];
        WARD_CHECK(!isolated(recover));
    }
    /* Shadow, identity metadata, history, shadow backup and audit. */
    stop = AC_TX_REPLACE;
    for (skip = 0; skip < 5; ++skip)
        WARD_CHECK(!isolated(recover));
    return 0;
}
