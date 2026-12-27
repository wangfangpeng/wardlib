#include "archive_import.h"
#include "archive_home_fixture.h"
#include "archive_ledger_fixture.h"
#include "option_probes.h"

/* The public placeholders and fixed inert labels are all the input here.
 * Effects refer to anonymous fixture markers in adm_fields.tsv. */
#define BIT(n) (1u << (unsigned)(n))
typedef struct {
    const char *id, *target;
    acct_scope scope;
    acct_audit_kind audit;
    uint32_t identity;
    unsigned mask;
    size_t exceptions;
} ref_action;
static const ref_action actions[] = {
    {"useradd.19", "extra", ACCT_IMPORT_USERADD, ACCT_AUDIT_IMPORT_USERADD, 1001,
     BIT(AC_PASSWD) | BIT(AC_SHADOW) | BIT(AC_TABLES), 0},
    {"usermod.13", "outer", ACCT_IMPORT_USERMOD, ACCT_AUDIT_IMPORT_USERMOD, 1000, BIT(AC_SHADOW),
     1},
    {"groupadd.06", "extra", ACCT_IMPORT_GROUPADD, ACCT_AUDIT_IMPORT_GROUPADD, 1003,
     BIT(AC_GROUP) | BIT(AC_GSHADOW), 0},
    {"groupmod.06", "aux", ACCT_IMPORT_GROUPMOD, ACCT_AUDIT_IMPORT_GROUPMOD, 1002, BIT(AC_GSHADOW),
     0},
    {"chpasswd.02", "outer", ACCT_IMPORT_CHPASSWD, ACCT_AUDIT_IMPORT_CHPASSWD, 1000, BIT(AC_SHADOW),
     1}};
static const option_probe *row;
static const ref_action *op;
static int interrupting, multi;
static ac_tx_step stop;
static ac_tx_rc (*save)(acct_domain *, ac_tx_step, const ac_tx_state *);

static ac_tx_rc checkpoint(acct_domain *d, ac_tx_step step, const ac_tx_state *s)
{
    ac_tx_rc rc = save(d, step, s);
    if (!rc && step == stop)
        _exit(76);
    return rc;
}

static ac_span span(const char *s)
{
    return (ac_span){s, strlen(s)};
}

static int equal(ac_span x, const char *s)
{
    return x.size == strlen(s) && (!x.size || !memcmp(s, x.data, x.size));
}

static int opening(home_case *f, int root, int fresh)
{
    const ac_span seed[] = {
        multi ? S("root:x:0:0::/root:/bin/sh\nouter:x:1000:1000::/home/outer:/bin/"
                  "sh\npeer:x:1001:1000::/home/peer:/bin/sh\n")
              : S("root:x:0:0::/root:/bin/sh\nouter:x:1000:1000::/home/outer:/bin/sh\n"),
        multi ? S("root:!:::::::\nouter:!FIXTURE:::::::\npeer:!:8:1:90:7:::\n")
              : S("root:!:::::::\nouter:!FIXTURE:::::::\n"),
        S("root:x:0:\nbase:x:1000:\naux:x:1002:\n"), S("root:!::\nbase:!::\naux:!::\n")};
    WARD_CHECK(!home_open_from(f, root, fresh ? seed : NULL));
    f->creation.ceiling = 2000;
    f->creation.file = S("GROUP=base\nHOME=/home\nSKEL=/template\nLOG_INIT=no\n");
    f->setup.login = S(
        "UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\nCREATE_HOME no\nHOME_MODE 0700\n");
    return 0;
}

static int policy_for(home_case *f, ac_archive_import_policy *p)
{
    *p = (ac_archive_import_policy){.count = multi ? 2 : 1,
                                    .scheme = AC_SCHEME_SM3,
                                    .supported = BIT(AC_SCHEME_SM3),
                                    .allow_unverified = 1,
                                    .history_exception = 1,
                                    .day = 20000};
    if (op->scope == ACCT_IMPORT_USERADD || op->scope == ACCT_IMPORT_GROUPADD) {
        p->login = f->setup.login;
        p->login_source = f->setup.login_source;
    }
    if (op->scope == ACCT_IMPORT_USERADD)
        p->primary = 1000;
    for (size_t i = 0; i < p->count; i++) {
        ac_span name = i ? S("peer") : span(op->target);
        ac_archive_admin_access *a = &p->access[i];
        *a = (ac_archive_admin_access){.key = f->cfg.key,
                                       .purpose = op->scope,
                                       .target = name,
                                       .epoch = f->d->tx.epoch,
                                       .config = f->d->current->ids.version.config,
                                       .grant = 1,
                                       .session = 2,
                                       .service = 3,
                                       .issued = 1,
                                       .expires = 1000,
                                       .identity = i ? 1001 : op->identity};
        if (op->scope == ACCT_IMPORT_USERMOD || op->scope == ACCT_IMPORT_CHPASSWD) {
            ac_id_snapshot s;
            WARD_CHECK(!ac_id_read(&f->d->current->ids, name, &s));
            a->owner = s.target.owner;
        }
    }
    return 0;
}

static int wiped(const ac_import_input *in)
{
    if (in->used)
        return 0;
    for (size_t i = 0; i < sizeof(in->bytes); i++)
        if (in->bytes[i])
            return 0;
    return 1;
}

static int writer(int root)
{
    home_case f;
    WARD_CHECK(!opening(&f, root, 1));
    ac_archive_import_policy p;
    WARD_CHECK(!policy_for(&f, &p));
    ac_dispatch_profile profile = f.profile;
    profile.edit_mask |= ac_admin_mask(op->scope);
    ac_import_input input = {0};
    int batch = op->scope == ACCT_IMPORT_CHPASSWD;
    if (batch) {
        profile.edit_tools |= AC_IMPORT_CHPASSWD_TOOL;
        const char *data = multi ? "outer:@marker\npeer:@marker\n" : "outer:@marker\n";
        input.used = strlen(data);
        WARD_CHECK(input.used <= sizeof(input.bytes));
        memcpy(input.bytes, data, input.used);
    }
    ac_span args[AC_CMD_ARGS];
    size_t n = probe_arguments(row, args);
    WARD_CHECK(n > 1 && !strcmp(row->input, batch ? "outer-marker" : "empty"));
    if (interrupting) {
        save = f.d->save;
        f.d->save = checkpoint;
    }
    ac_archive_admin_result out;
    acct_rc rc = ac_archive_import_run(&profile, &p, args, n, batch ? &input : NULL, 51, 500, &out);
    WARD_CHECK(!interrupting && wiped(&input));
    if (row->code) {
        WARD_CHECK(row->code == 2 && rc && out.exit_code == 2 && !f.d->tx.issued &&
                   !f.issued.request && !out.edit.id.request && !out.notice.size);
    } else {
        WARD_CHECK(!rc && !out.exit_code && !out.edit.unchanged &&
                   out.edit.receipt.outcome == AC_TX_NEW && out.edit.id.request == 51 &&
                   f.issued.request == 51 && f.issued.scope == op->scope);
        WARD_CHECK(out.notice.data && out.notice.size &&
                   !memchr(out.notice.data, '@', out.notice.size) &&
                   !memchr(out.notice.data, '!', out.notice.size));
    }
    return home_close(&f);
}

static int user_fields(const ac_image *im, ac_span name, uint32_t uid, int imported, int added)
{
    ac_record a, s;
    WARD_CHECK(!ac_image_find(im, AC_PASSWD, name, &a, NULL) &&
               !ac_image_find(im, AC_SHADOW, name, &s, NULL));
    WARD_CHECK(a.number[2] == uid && a.number[3] == 1000 && equal(a.fields[1], "x"));
    const int peer = equal(name, "peer");
    WARD_CHECK(equal(s.fields[1], imported ? "!IMPORT" : peer ? "!" : "!FIXTURE"));
    WARD_CHECK(equal(s.fields[2], imported ? "20000" : peer ? "8" : ""));
    if (peer)
        WARD_CHECK(equal(s.fields[3], "1") && equal(s.fields[4], "90") && equal(s.fields[5], "7"));
    ac_id_snapshot subject;
    WARD_CHECK(!ac_id_read(&im->ids, name, &subject) && subject.target.uid == uid &&
               subject.target.owner.account == (uid == 1000 ? 2u : 3u) &&
               !subject.target.disabled &&
               subject.target.credential == (imported && !added ? 2u : 1u) &&
               subject.target.marked == imported);
    const ac_history_row *r = &im->history[uid == 1000 ? 1 : 2];
    ac_history h;
    WARD_CHECK(r->length &&
               !ac_history_read((ac_span){r->data, r->length - 1}, &subject.target, r->owner, &h) &&
               !h.count);
    return 0;
}

static int group_fields(const ac_image *im, ac_span name, uint32_t gid, int imported)
{
    ac_record a, s;
    WARD_CHECK(!ac_image_find(im, AC_GROUP, name, &a, NULL) &&
               !ac_image_find(im, AC_GSHADOW, name, &s, NULL));
    WARD_CHECK(a.number[2] == gid && equal(a.fields[1], "x") && !a.fields[3].size);
    WARD_CHECK(equal(s.fields[1], imported ? "!IMPORT" : "!") && !s.fields[2].size &&
               !s.fields[3].size);
    return 0;
}

static int fields(home_case *f, int applied)
{
    const ac_image *im = f->d->current;
    int add_user = applied && op->scope == ACCT_IMPORT_USERADD;
    int add_group = applied && op->scope == ACCT_IMPORT_GROUPADD;
    int modify = applied && (op->scope == ACCT_IMPORT_USERMOD || op->scope == ACCT_IMPORT_CHPASSWD);
    WARD_CHECK(!user_fields(im, S("outer"), 1000, modify, 0));
    WARD_CHECK(!group_fields(im, S("aux"), 1002, applied && op->scope == ACCT_IMPORT_GROUPMOD));
    if (multi)
        WARD_CHECK(!user_fields(im, S("peer"), 1001, modify, 0));
    if (add_user)
        WARD_CHECK(!user_fields(im, S("extra"), 1001, 1, 1));
    if (add_group)
        WARD_CHECK(!group_fields(im, S("extra"), 1003, 1));
    ac_scratch scratch;
    ac_span tables[AC_TABLES];
    for (size_t i = 0; i < AC_TABLES; i++)
        tables[i] = ac_image_table(im, (ac_kind)i);
    WARD_CHECK(!ac_index_files(tables, 1, 0, &scratch).error);
    size_t accounts = 2u + (unsigned)(multi || add_user);
    size_t groups = 3u + (unsigned)add_group;
    WARD_CHECK(im->ids.count == accounts && scratch.used[AC_PASSWD] == accounts &&
               scratch.used[AC_SHADOW] == accounts && scratch.used[AC_GROUP] == groups &&
               scratch.used[AC_GSHADOW] == groups);
    return 0;
}

static int result(home_case *f, int applied, int pass)
{
    acct_id id = {f->cfg.key, {f->cfg.key.id, 1}, 51, op->scope};
    size_t count = multi ? 2u : 1u;
    WARD_CHECK(f->d->tx.epoch == 1u + (unsigned)applied &&
               f->d->tx.issued == (row->code ? 0u : 1u));
    WARD_CHECK(!fields(f, applied));
    if (!row->code) {
        ac_dispatch_result out;
        acct_audit_record audit;
        WARD_CHECK(!ac_dispatch_lookup(&f->profile, id, &out) &&
                   out.receipt.outcome == (applied ? AC_TX_NEW : AC_TX_OLD) && !out.unchanged &&
                   out.receipt.pending == (uint64_t)(applied && !pass));
        if (applied) {
            WARD_CHECK(!acct_audit_lookup(f->d, id, &audit));
            WARD_CHECK(audit.kind == op->audit && audit.epoch == 2 && audit.operation == 1 &&
                       audit.changes == count && audit.old_skipped == count &&
                       audit.unverified == count && audit.exceptions == op->exceptions);
        } else {
            WARD_CHECK(acct_audit_lookup(f->d, id, &audit) == ACCT_NOT_FOUND);
        }
    }
    f->who.role = ACCT_DELIVER;
    f->who.recipient = 1;
    acct_event event;
    if (applied && !pass) {
        WARD_CHECK(!acct_notify_next(f->d, &event) && event.epoch == 2 && event.operation == 1 &&
                   event.changed_tables == op->mask && event.changes == count);
        WARD_CHECK(!acct_notify_ack(f->d, &event));
    }
    WARD_CHECK(acct_notify_next(f->d, &event) == ACCT_UNKNOWN && !event.operation);
    f->who.role = ACCT_ADMIN;
    f->who.recipient = 0;
    return 0;
}

static int replay(int root)
{
    if (interrupting) {
        pid_t p = fork();
        WARD_CHECK(p >= 0);
        if (!p)
            _exit(writer(root));
        int status;
        WARD_CHECK(waitpid(p, &status, 0) == p && WIFEXITED(status) && WEXITSTATUS(status) == 76);
    } else {
        WARD_CHECK(!writer(root));
    }
    for (int pass = 0; pass < 2; pass++) {
        home_case f;
        WARD_CHECK(!opening(&f, root, 0));
        WARD_CHECK(!result(&f, !row->code && (!interrupting || stop >= AC_TX_PUBLISH), pass));
        WARD_CHECK(!home_close(&f));
    }
    return 0;
}

static int replay_set(void)
{
    interrupting = 0;
    WARD_CHECK(!home_suite(replay));
    if (row->code)
        return 0;
    const ac_tx_step stops[] = {AC_TX_RESERVE, AC_TX_BEGIN, AC_TX_BUSY_PAGE, AC_TX_PUBLISH,
                                AC_TX_REPLACE, AC_TX_EPOCH, AC_TX_RECEIPT,   AC_TX_CLEAN_DIR};
    interrupting = 1;
    for (size_t j = 0; j < sizeof(stops) / sizeof(*stops); j++) {
        stop = stops[j];
        WARD_CHECK(!home_suite(replay));
    }
    return 0;
}

/* Original synthetic legacy rows from the existing batch fixture. No
 * hashing or authentication is performed by this test. */
#define TEN "aaaaaaaaaa"
#define BODY TEN TEN TEN TEN "aaa"
#define OLD_A "$5$row$" BODY
#define OLD_B "$5$alt$" BODY

static int legacy_submit(int root)
{
    home_case f;
    const ac_span files[] = {
        S("root:x:0:0::/root:/bin/sh\nouter:x:1000:1000::/home/outer:/bin/sh\npeer:x:1001:1000::/"
          "home/peer:/bin/sh\n"),
        S("root:!:::::::\nouter:" OLD_A ":8:1:90:7:::\npeer:" OLD_B ":8:1:90:7:::\n"),
        S("root:x:0:\nbase:x:1000:\naux:x:1002:\n"), S("root:!::\nbase:!::\naux:!::\n")};
    WARD_CHECK(!home_open_from(&f, root, files));
    acct_id id;
    WARD_CHECK(!fixture_ledger(f.d, S("outer"), &f.who, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                               NULL, &id));
    for (unsigned i = 1; i <= 5; i++)
        WARD_CHECK(!fixture_ledger(f.d, S("outer"), &f.who, i + 1u, i + 10u, i, AC_EXEC_LOCAL_FINAL,
                                   AC_FAIL_WRONG, NULL, &id));
    ac_archive_import_policy p;
    WARD_CHECK(!policy_for(&f, &p));
    p.supported |= BIT(AC_SCHEME_SHA256);
    ac_dispatch_profile profile = f.profile;
    profile.edit_mask |= ac_admin_mask(op->scope);
    profile.edit_tools |= AC_IMPORT_CHPASSWD_TOOL;
    ac_span args[AC_CMD_ARGS];
    size_t n = probe_arguments(row, args);
    const char payload[] = "outer:@marker\npeer:@marker\n";
    ac_archive_admin_result out;
    for (unsigned attempt = 0; attempt < 3; attempt++) {
        ac_import_input in = {.used = sizeof(payload) - 1};
        memcpy(in.bytes, payload, in.used);
        ac_archive_import_policy selected = p;
        if (!attempt)
            selected.history_exception = 0;
        else if (attempt == 1)
            ++selected.access[1].owner.serial;
        else {
            save = f.d->save;
            f.d->save = checkpoint;
        }
        acct_rc rc =
            ac_archive_import_run(&profile, &selected, args, n, &in, 51 + attempt, 500, &out);
        WARD_CHECK(attempt < 2 && rc && wiped(&in) && f.d->tx.epoch == 7 && f.d->tx.issued == 6 &&
                   !out.edit.id.request && !f.issued.request);
    }
    return 1;
}

static int legacy_recover(int root)
{
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child)
        _exit(legacy_submit(root));
    int status;
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 76);
    int applied = stop >= AC_TX_PUBLISH;
    const ac_span names[] = {S("outer"), S("peer")};
    const char *const prior[] = {OLD_A, OLD_B};
    for (int pass = 0; pass < 2; pass++) {
        home_case f;
        WARD_CHECK(!opening(&f, root, 0));
        const acct_id id = {f.cfg.key, {f.cfg.key.id, 7}, 53, ACCT_IMPORT_CHPASSWD};
        ac_dispatch_result receipt;
        WARD_CHECK(!ac_dispatch_lookup(&f.profile, id, &receipt) &&
                   receipt.receipt.outcome == (applied ? AC_TX_NEW : AC_TX_OLD));
        WARD_CHECK(f.d->tx.issued == 7 && f.d->tx.epoch == 7u + (unsigned)applied);
        const ac_image *im = f.d->current;
        for (size_t i = 0; i < 2; i++) {
            ac_id_snapshot s;
            ac_record record;
            WARD_CHECK(!ac_id_read(&im->ids, names[i], &s) && s.target.owner.account == i + 2 &&
                       s.target.owner.serial == i + 2 &&
                       s.target.credential == 1u + (unsigned)applied);
            WARD_CHECK(!ac_image_find(im, AC_SHADOW, names[i], &record, NULL) &&
                       equal(record.fields[1], applied ? "!IMPORT" : prior[i]) &&
                       equal(record.fields[2], applied ? "20000" : "8") &&
                       equal(record.fields[3], "1") && equal(record.fields[4], "90") &&
                       equal(record.fields[5], "7"));
            const ac_history_row *h = &im->history[i + 1];
            ac_history entries;
            WARD_CHECK(h->length && !ac_history_read((ac_span){h->data, h->length - 1}, &s.target,
                                                     h->owner, &entries));
            WARD_CHECK(entries.count == (unsigned)applied &&
                       (!applied || equal(entries.entries[0], prior[i])));
        }
        ac_fail_view state;
        acct_id checked;
        WARD_CHECK(!fixture_ledger(f.d, names[0], &f.who, 0, 101, 0, AC_EXEC_ADMIN_QUERY,
                                   AC_FAIL_NEUTRAL, &state, &checked));
        WARD_CHECK(state.count == 5 && state.revision == 6 && state.locked);
        acct_audit_record audit;
        if (applied)
            WARD_CHECK(!acct_audit_lookup(f.d, id, &audit) &&
                       audit.kind == ACCT_AUDIT_IMPORT_CHPASSWD && audit.changes == 2 &&
                       audit.exceptions == 2 && audit.unverified == 2 && audit.old_skipped == 2);
        else
            WARD_CHECK(acct_audit_lookup(f.d, id, &audit) == ACCT_NOT_FOUND);
        f.who.role = ACCT_DELIVER;
        f.who.recipient = 1;
        acct_event event;
        if (!pass) {
            for (unsigned i = 1; i <= 6u + (unsigned)applied; i++) {
                WARD_CHECK(!acct_notify_next(f.d, &event) && event.operation == i &&
                           event.changed_tables ==
                               (i == 7 ? (BIT(AC_SHADOW) | BIT(AC_TABLES)) : ACCT_FAILURE_BIT));
                WARD_CHECK(!acct_notify_ack(f.d, &event));
            }
        }
        WARD_CHECK(acct_notify_next(f.d, &event) == ACCT_UNKNOWN && !home_close(&f));
    }
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    (void)home_open;
    (void)home_create;
    (void)home_step;
    (void)home_inspect;
    _Static_assert(sizeof(actions) / sizeof(*actions) == 5, "import replay count");
    for (size_t k = 0; k < sizeof(actions) / sizeof(*actions); k++) {
        op = &actions[k];
        unsigned seen = 0;
        for (size_t i = 0; i < PROBE_COUNT; i++) {
            row = &probes[i];
            if (strcmp(row->id, op->id))
                continue;
            int alt = !strcmp(row->probe, "alternate");
            WARD_CHECK(row->code == (alt ? 2 : 0) && !strcmp(row->target, "-") &&
                       (alt ? !strcmp(row->outer, "-") : strstr(row->outer, "shadow,") != NULL));
            unsigned flag = alt ? 2u : 1u;
            WARD_CHECK(!(seen & flag));
            seen |= flag;
            multi = 0;
            WARD_CHECK(!replay_set());
            if (!alt && op->scope == ACCT_IMPORT_CHPASSWD) {
                multi = 1;
                WARD_CHECK(!replay_set());
                stop = AC_TX_BUSY_PAGE;
                WARD_CHECK(!home_suite(legacy_recover));
                stop = AC_TX_PUBLISH;
                WARD_CHECK(!home_suite(legacy_recover));
            }
        }
        WARD_CHECK(seen == 3);
    }
    return 0;
}
