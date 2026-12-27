#include "archive_admin.h"
#include "archive_home_fixture.h"
#include "archive_ledger_fixture.h"
#include "option_probes.h"

/* These tokens are inert. The separate reference observations retain
 * only field categories. Never open a machine account file. */
static const struct {
    const char *id;
    acct_scope purpose;
    acct_audit_kind audit;
    const char *before, *after;
} modes[] = {{"usermod.10", ACCT_USER_LOCK, ACCT_AUDIT_USER_LOCK, "FIXTURE", "!FIXTURE"},
             {"usermod.19", ACCT_USER_UNLOCK, ACCT_AUDIT_USER_UNLOCK, "!FIXTURE", "FIXTURE"},
             {"gpasswd.05", ACCT_GROUP_CLEAR, ACCT_AUDIT_GROUP_CLEAR, "!", ""},
             {"gpasswd.06", ACCT_GROUP_RESTRICT, ACCT_AUDIT_GROUP_RESTRICT, "!FIXTURE", "!"}};
enum { MODE_COUNT = sizeof(modes) / sizeof(modes[0]) };
static size_t mode;
static const option_probe *row;
static unsigned with_failure;
static int stop_enabled;
static ac_tx_step stop;
static ac_tx_rc (*save)(acct_domain *, ac_tx_step, const ac_tx_state *);

static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *s)
{
    ac_tx_rc rc = save(d, step, s);
    if (!rc && step == stop)
        _exit(76);
    return rc;
}

static int equal(ac_span x, const char *y)
{
    return x.size == strlen(y) && (!x.size || !memcmp(x.data, y, x.size));
}

static int opening(home_case *f, int root, int initial)
{
    if (!initial)
        return home_open_from(f, root, NULL);
    const ac_span seed[] = {
        S("root:x:0:0::/root:/bin/sh\nouter:x:1000:1000::/home/outer:/bin/sh\n"),
        mode == 0 ? S("root:!:::::::\nouter:FIXTURE:::::::\n")
                  : S("root:!:::::::\nouter:!FIXTURE:::::::\n"),
        S("root:x:0:\nbase:x:1000:\naux:x:1002:\n"),
        mode == 3 ? S("root:!::\nbase:!::\naux:!FIXTURE::\n") : S("root:!::\nbase:!::\naux:!::\n")};
    return home_open_from(f, root, seed);
}

static int grant(home_case *f, ac_archive_admin_access *a)
{
    ac_id_snapshot selected;
    WARD_CHECK(!ac_id_read(&f->d->current->ids, S("outer"), &selected));
    *a = (ac_archive_admin_access){.key = f->cfg.key,
                                   .purpose = modes[mode].purpose,
                                   .target = mode < 2 ? S("outer") : S("aux"),
                                   .epoch = f->d->tx.epoch,
                                   .identity = mode < 2 ? 1000 : 1002,
                                   .config = selected.version.config,
                                   .grant = 1,
                                   .session = 2,
                                   .service = 3,
                                   .issued = 1,
                                   .expires = 1000};
    if (mode < 2)
        a->owner = selected.target.owner;
    return 0;
}

static acct_rc invoke(home_case *f, const ac_archive_admin_access *a, uint64_t request,
                      ac_archive_admin_result *out)
{
    ac_span args[AC_CMD_ARGS];
    size_t argc = probe_arguments(row, args);
    ac_dispatch_profile p = f->profile;
    p.edit_mask |= ac_admin_mask(a->purpose);
    return ac_archive_admin_run(&p, a, args, argc, request, 500, out);
}

static int writer(int root)
{
    home_case f;
    WARD_CHECK(!opening(&f, root, 1));
    if (with_failure) {
        acct_id id;
        WARD_CHECK(!fixture_ledger(f.d, S("outer"), &f.who, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                                   NULL, &id));
        for (unsigned j = 1; j <= with_failure; j++)
            WARD_CHECK(!fixture_ledger(f.d, S("outer"), &f.who, j + 1u, j + 10u, j,
                                       AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL, &id));
    }
    ac_archive_admin_access a;
    WARD_CHECK(!grant(&f, &a));
    if (stop_enabled) {
        save = f.d->save;
        f.d->save = checkpoint;
    }
    ac_archive_admin_result out;
    acct_rc rc = invoke(&f, &a, 51, &out);
    WARD_CHECK(!stop_enabled);
    if (row->code) {
        WARD_CHECK(row->code == 2 && rc == ACCT_FORMAT && out.exit_code == 2 &&
                   !out.edit.id.request && !f.issued.request && !f.d->tx.issued);
    } else {
        WARD_CHECK(!rc && out.exit_code == 0 && out.edit.id.request == 51 &&
                   f.issued.scope == a.purpose && f.issued.request == 51 &&
                   out.edit.receipt.outcome == AC_TX_NEW && !out.edit.unchanged);
        WARD_CHECK(!grant(&f, &a));
        f.issued = (acct_id){0};
        WARD_CHECK(!invoke(&f, &a, 52, &out) && out.edit.unchanged && !out.exit_code &&
                   !out.edit.id.request && !f.issued.request && f.d->tx.epoch == a.epoch);
    }
    return home_close(&f);
}

static int records(home_case *f, int applied)
{
    const ac_image *im = f->d->current;
    const char *column = applied ? modes[mode].after : modes[mode].before;
    ac_record account, group;
    WARD_CHECK(!ac_image_find(im, AC_SHADOW, S("outer"), &account, NULL));
    WARD_CHECK(!ac_image_find(im, AC_GSHADOW, S("aux"), &group, NULL));
    WARD_CHECK(equal(account.fields[1], mode < 2 ? column : "!FIXTURE"));
    WARD_CHECK(equal(group.fields[1], mode < 2 ? "!" : column));
    for (size_t j = 2; j < 9; j++)
        WARD_CHECK(!account.fields[j].size);
    WARD_CHECK(!group.fields[2].size && !group.fields[3].size);
    WARD_CHECK(equal(ac_image_table(im, AC_PASSWD),
                     "root:x:0:0::/root:/bin/sh\nouter:x:1000:1000::/home/outer:/bin/sh\n"));
    WARD_CHECK(equal(ac_image_table(im, AC_GROUP), "root:x:0:\nbase:x:1000:\naux:x:1002:\n"));
    ac_id_snapshot s;
    WARD_CHECK(!ac_id_read(&im->ids, S("outer"), &s) && s.target.uid == 1000 &&
               s.target.owner.serial == 2 && s.target.owner.account == 2 && !s.target.disabled &&
               s.target.credential == 1u + (unsigned)(applied && mode < 2) &&
               s.target.marked == (applied && mode == 0));
    const ac_history_row *h = &im->history[1];
    ac_history list;
    WARD_CHECK(h->length &&
               !ac_history_read((ac_span){h->data, h->length - 1}, &s.target, h->owner, &list) &&
               !list.count);
    if (with_failure) {
        ac_fail_view state;
        acct_id id;
        WARD_CHECK(!fixture_ledger(f->d, S("outer"), &f->who, 0, 30, 0, AC_EXEC_ADMIN_QUERY,
                                   AC_FAIL_NEUTRAL, &state, &id));
        WARD_CHECK(state.count == with_failure && state.revision == 1u + with_failure &&
                   state.locked == (with_failure == 5u));
    }
    return 0;
}

static int notice(home_case *f, acct_id id, int present)
{
    f->who.role = ACCT_DELIVER;
    f->who.recipient = 1;
    acct_event event;
    if (present) {
        WARD_CHECK(!acct_notify_next(f->d, &event) && event.operation == id.number.number &&
                   event.changes == 1 && event.epoch == 2 &&
                   event.changed_tables == (1u << (mode < 2 ? AC_SHADOW : AC_GSHADOW)));
        WARD_CHECK(!acct_notify_ack(f->d, &event));
    }
    WARD_CHECK(acct_notify_next(f->d, &event) == ACCT_UNKNOWN && !event.operation);
    f->who.role = ACCT_ADMIN;
    f->who.recipient = 0;
    return 0;
}

static int exercise(int root)
{
    pid_t p = fork();
    WARD_CHECK(p >= 0);
    if (!p)
        _exit(writer(root));
    int status;
    WARD_CHECK(waitpid(p, &status, 0) == p && WIFEXITED(status) &&
               WEXITSTATUS(status) == (stop_enabled ? 76 : 0));
    int applied = !row->code && (!stop_enabled || stop >= AC_TX_PUBLISH);
    for (int pass = 0; pass < 2; pass++) {
        home_case f;
        WARD_CHECK(!opening(&f, root, 0));
        const uint64_t base = with_failure ? with_failure + 2u : 1u;
        const acct_id id = {f.cfg.key, {f.cfg.key.id, base}, 51, modes[mode].purpose};
        WARD_CHECK(f.d->tx.epoch == base + (unsigned)applied &&
                   f.d->tx.issued == (row->code ? 0 : base));
        WARD_CHECK(!records(&f, applied));
        if (!row->code) {
            ac_dispatch_result lookup;
            WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &lookup));
            WARD_CHECK(lookup.receipt.outcome == (applied ? AC_TX_NEW : AC_TX_OLD) &&
                       !lookup.unchanged && lookup.receipt.epoch == f.d->tx.epoch);
            acct_audit_record audit;
            if (applied)
                WARD_CHECK(!acct_audit_lookup(f.d, id, &audit) && audit.kind == modes[mode].audit &&
                           audit.changes == 1 && !audit.old_skipped && audit.operation == base);
            else
                WARD_CHECK(acct_audit_lookup(f.d, id, &audit) == ACCT_NOT_FOUND);
        }
        if (!with_failure)
            WARD_CHECK(!notice(&f, id, applied && !pass));
        WARD_CHECK(!home_close(&f));
    }
    return 0;
}

/* Reuse one domain to ensure independent publications remain readable,
 * and acknowledgments do not disturb the retained account or ledger.
 * The longer failure history leaves only two slots for marker changes. */
static int sequence(int root)
{
    const size_t order[] = {0, 2, 1, 3};
    home_case f;
    mode = 0;
    WARD_CHECK(!opening(&f, root, 1));
    acct_id id;
    WARD_CHECK(!fixture_ledger(f.d, S("outer"), &f.who, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                               NULL, &id));
    for (unsigned n = 1; n <= with_failure; n++)
        WARD_CHECK(!fixture_ledger(f.d, S("outer"), &f.who, n + 1u, 10u + n, n, AC_EXEC_LOCAL_FINAL,
                                   AC_FAIL_WRONG, NULL, &id));
    WARD_CHECK(!home_close(&f));
    size_t count = with_failure == 5u ? 2u : 4u;
    acct_id original[MODE_COUNT];
    unsigned user = 0;
    for (size_t k = 0; k < count; k++) {
        mode = count == 2 ? k : order[k];
        row = NULL;
        for (size_t i = 0; i < PROBE_COUNT; i++)
            if (!strcmp(probes[i].id, modes[mode].id) && !strcmp(probes[i].probe, "primary"))
                row = &probes[i];
        WARD_CHECK(row && !opening(&f, root, 0));
        ac_archive_admin_access a;
        WARD_CHECK(!grant(&f, &a));
        ac_archive_admin_result out;
        WARD_CHECK(!invoke(&f, &a, 51 + k, &out) && !out.exit_code && !out.edit.unchanged &&
                   out.edit.receipt.outcome == AC_TX_NEW && f.issued.scope == a.purpose);
        original[k] = f.issued;
        WARD_CHECK(original[k].number.number == with_failure + 2u + k && !home_close(&f));
        WARD_CHECK(!opening(&f, root, 0));
        ac_fail_view state;
        WARD_CHECK(!fixture_ledger(f.d, S("outer"), &f.who, 0, 70 + k, 0, AC_EXEC_ADMIN_QUERY,
                                   AC_FAIL_NEUTRAL, &state, &id));
        if (mode < 2)
            ++user;
        WARD_CHECK(state.locked == (with_failure == 5u) && state.count == with_failure &&
                   state.revision == with_failure + 1u && state.marked == (user == 1u));
        WARD_CHECK(!home_close(&f));
    }
    WARD_CHECK(!opening(&f, root, 0));
    ac_record account, group;
    WARD_CHECK(!ac_image_find(f.d->current, AC_SHADOW, S("outer"), &account, NULL) &&
               equal(account.fields[1], "FIXTURE"));
    WARD_CHECK(!ac_image_find(f.d->current, AC_GSHADOW, S("aux"), &group, NULL) &&
               equal(group.fields[1], "!"));
    for (size_t k = 0; k < count; k++) {
        mode = count == 2 ? k : order[k];
        ac_dispatch_result lookup;
        acct_audit_record audit;
        WARD_CHECK(!ac_dispatch_lookup(&f.profile, original[k], &lookup) &&
                   lookup.receipt.outcome == AC_TX_NEW &&
                   lookup.receipt.epoch == with_failure + 3u + k && lookup.receipt.pending == 1);
        WARD_CHECK(!acct_audit_lookup(f.d, original[k], &audit) &&
                   audit.kind == modes[mode].audit && audit.epoch == lookup.receipt.epoch &&
                   audit.operation == original[k].number.number);
    }
    f.who.role = ACCT_DELIVER;
    f.who.recipient = 1;
    acct_event e;
    for (size_t k = 1; k <= with_failure + 1u + count; k++) {
        WARD_CHECK(!acct_notify_next(f.d, &e) && e.operation == k && e.epoch == k + 1);
        if (k <= with_failure + 1u)
            WARD_CHECK(e.changed_tables == ACCT_FAILURE_BIT);
        else {
            size_t n = k - (with_failure + 2u);
            size_t which = count == 2 ? n : order[n];
            WARD_CHECK(e.changed_tables == (1u << (which < 2 ? AC_SHADOW : AC_GSHADOW)));
        }
        WARD_CHECK(!acct_notify_ack(f.d, &e));
    }
    WARD_CHECK(!home_close(&f) && !opening(&f, root, 0) && !notice(&f, id, 0));
    for (size_t k = 0; k < count; k++) {
        ac_tx_result tx;
        WARD_CHECK(!acct_lookup(f.d, original[k], &tx) && tx.outcome == AC_TX_NEW && !tx.pending);
    }
    return home_close(&f);
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    (void)home_open;
    (void)home_create;
    (void)home_step;
    (void)home_inspect;
    unsigned runs = 0;
    for (mode = 0; mode < MODE_COUNT; mode++) {
        unsigned seen = 0;
        for (size_t i = 0; i < PROBE_COUNT; i++) {
            row = &probes[i];
            if (strcmp(row->id, modes[mode].id))
                continue;
            int alt = !strcmp(row->probe, "alternate");
            WARD_CHECK(row->code == (alt ? 2 : 0) && !strcmp(row->input, "empty") &&
                       !strcmp(row->target, "-"));
            WARD_CHECK(alt ? !strcmp(row->outer, "-")
                           : strstr(row->outer, mode < 2 ? "shadow," : "gshadow,") != NULL);
            seen |= alt ? 2u : 1u;
            ++runs;
            with_failure = 0;
            stop_enabled = 0;
            WARD_CHECK(!home_suite(exercise));
            if (alt)
                continue;
            with_failure = 1;
            WARD_CHECK(!home_suite(exercise));
            with_failure = 5;
            WARD_CHECK(!home_suite(exercise));
            with_failure = 0;
            stop_enabled = 1;
            const ac_tx_step cuts[] = {
                AC_TX_RESERVE, AC_TX_BEGIN,       AC_TX_STAGE,    AC_TX_PREPARE, AC_TX_BUSY_PAGE,
                AC_TX_PUBLISH, AC_TX_SYNC,        AC_TX_REPLACE,  AC_TX_EPOCH,   AC_TX_RECEIPT,
                AC_TX_RETIRE,  AC_TX_STABLE_PAGE, AC_TX_CLEAN_DIR};
            for (size_t k = 0; k < sizeof(cuts) / sizeof(*cuts); k++) {
                stop = cuts[k];
                WARD_CHECK(!home_suite(exercise));
            }
        }
        WARD_CHECK(seen == 3);
    }
    WARD_CHECK(runs == 8);
    with_failure = 1;
    WARD_CHECK(!home_suite(sequence));
    with_failure = 5;
    WARD_CHECK(!home_suite(sequence));
    return 0;
}
