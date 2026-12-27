#include "group_cli.h"
#include "domain_state.h"
#include "ward_test.h"

#include <string.h>

#define S(text) ((ac_span){text, sizeof(text) - 1})
#define BIT(value) (UINT32_C(1) << (value))
#define RUN(f, number, ...)                                                                        \
    ac_group_cli_run(&(f).p, (const ac_span[]){__VA_ARGS__},                                       \
                     sizeof((const ac_span[]){__VA_ARGS__}) / sizeof(ac_span), number, 500, &out)

typedef struct {
    ac_dispatch_profile p;
    ac_creation_policy policy;
    acct_execution who;
    acct_id delivered;
    unsigned calls, deliveries, revoke;
    acct_rc fake;
    int cancel, revise;
    char *mutable, *rename;
} fixture;

static acct_rc current(void *ctx, acct_execution *who)
{
    fixture *f = ctx;
    if (++f->calls == f->revoke)
        f->who.now = 500;
    if (f->rename) {
        memcpy(f->rename, "123", 3);
        return ACCT_FORMAT;
    }
    *who = f->who;
    return ACCT_OK;
}

static acct_rc deliver(void *ctx, acct_id id)
{
    fixture *f = ctx;
    f->delivered = id;
    ++f->deliveries;
    if (f->cancel) {
        ac_tx_result receipt;
        return acct_cancel_op(f->p.domain, id, &receipt);
    }
    if (f->mutable) {
        memcpy(f->mutable, "bad", 3);
        f->policy.grant++;
        f->p.domain = NULL;
    }
    if (f->revise)
        f->who.grant++;
    return f->fake;
}

static int start(fixture *f, int split)
{
    *f = (fixture){
        .who =
            {.grant = 1, .session = 2, .service = 3, .now = 4, .expires = 900, .role = ACCT_ADMIN},
        .policy = {.grant = 1}};
    acct_config cfg = {.key = {9, 8, 7},
                       .context = f,
                       .current = current,
                       .retention = 20,
                       .recipients = 1,
                       .split = split};
    const ac_span files[] = {S("root:x:0:0:::\na:x:1:10:::\nb:x:2:10:::"),
                             S("root:!:::::::\na:!:::::::\nb:!:::::::"),
                             split ? S("root:x:0:\nbase:x:10:\naux:x:11:a\naux:x:11:b")
                                   : S("root:x:0:\nbase:x:10:\naux:x:11:a\nhasroot:x:12:root"),
                             S("")};
    f->p = (ac_dispatch_profile){.creation = &f->policy,
                                 .context = f,
                                 .deliver = deliver,
                                 .edit_mask = BIT(AC_EDIT_BOUND) - 2,
                                 .edit_tools = BIT(AC_TOOL_GROUPADD) | BIT(AC_TOOL_GROUPMOD) |
                                               BIT(AC_TOOL_GROUPDEL)};
    WARD_CHECK(!acct_open(&cfg, files, &f->p.domain));
    f->calls = 0;
    return 0;
}

static int unknown(const ac_group_cli_result *o)
{
    return !o->has_exit && o->exit_code == -1 && !o->reason && !o->error.data && !o->error.size &&
           !o->output.data && !o->output.size;
}

static int expected(const ac_group_cli_result *o, int code, ac_group_reason why)
{
    return o->has_exit && o->exit_code == code && o->reason == why && o->error.size &&
           o->error.data && !o->output.size && o->error.data[o->error.size - 1] == '\n' &&
           !o->error.data[o->error.size] && strlen(o->error.data) == o->error.size;
}

static int grammar(void)
{
    fixture f;
    WARD_CHECK(!start(&f, 0));
    ac_group_cli_result out;
    WARD_CHECK(ac_group_cli_run(NULL, NULL, 0, 0, 0, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_group_cli_run(NULL, NULL, 0, 0, 0, &out) == ACCT_INVALID && unknown(&out));
    WARD_CHECK(RUN(f, 1, S("usermod"), S("-c"), S("hidden"), S("a")) == ACCT_UNSUPPORTED &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupdel"), S("-f"), S("absent")) == ACCT_UNSUPPORTED &&
               expected(&out, 2, AC_GROUP_CLI_POLICY) && !out.edit.group_error);
    WARD_CHECK(RUN(f, 1, S("groupadd"), S("-o"), S("-o"), S("next")) == ACCT_FORMAT &&
               expected(&out, 2, AC_GROUP_CLI_POLICY));
    WARD_CHECK(!RUN(f, 1, S("groupmod"), S("--help"), S("absent")) && out.has_exit &&
               !out.exit_code && out.output.size && out.output.data == out.edit.help.data &&
               !out.error.size && !out.edit.id.request);
    WARD_CHECK(!RUN(f, 1, S("groupmod"), S("-a"), S("-h"), S("missing")) &&
               out.edit.kind == AC_CMD_HELP);
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("--help"), S("a/b")) == ACCT_FORMAT && unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-a"), S("-h"), S("..")) == ACCT_FORMAT && unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-aU"), S("--help"), S("aux")) == ACCT_FORMAT &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("--help"), S("-n"), S("team"), S("aux")) == ACCT_FORMAT &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-a"), S("-h"), S("aux"), S("other")) == ACCT_FORMAT &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-a"), S("-h"), S("foo\0end")) == ACCT_FORMAT &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-n"), S("42"), S("aux")) == ACCT_FORMAT &&
               expected(&out, 3, AC_GROUP_CLI_NUMERIC_NAME));
    WARD_CHECK(RUN(f, 1, S("groupadd"), S("042")) == ACCT_FORMAT &&
               expected(&out, 3, AC_GROUP_CLI_NUMERIC_NAME));
    WARD_CHECK(RUN(f, 1, S("groupadd"), S("-g"), S("bad"), S("42")) == ACCT_FORMAT &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-n"), S("42"), S("-n"), S("43"), S("aux")) ==
                   ACCT_FORMAT &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-g"), S("14"), S("-g"), S("14"), S("aux")) ==
                   ACCT_FORMAT &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-aU"), S("-h"), S("-n")) != ACCT_OK && unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-aU"), S("-h"), S("sp ace")) == ACCT_FORMAT &&
               unknown(&out));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("--help"), S("sp ace")) == ACCT_FORMAT && unknown(&out));
    WARD_CHECK(!f.calls && !f.deliveries && !f.p.domain->tx.issued);
    acct_close(&f.p.domain);
    return 0;
}

static int members(void)
{
    fixture f;
    WARD_CHECK(!start(&f, 0));
    ac_group_cli_result out;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_NOT_FOUND &&
               expected(&out, 10, AC_GROUP_CLI_MISSING_MEMBER) && out.edit.id.request == 1 &&
               out.edit.receipt.outcome == AC_TX_OLD && f.deliveries == 1);
    ac_dispatch_result history;
    WARD_CHECK(!ac_dispatch_lookup(&f.p, out.edit.id, &history) &&
               history.receipt.outcome == AC_TX_OLD && ac_dispatch_group_exit(&history) == -1);
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_CONFLICT &&
               unknown(&out) && !out.edit.id.request && f.deliveries == 1);
    WARD_CHECK(RUN(f, 2, S("groupmod"), S("-U"), S("--help"), S("hasroot")) == ACCT_DENIED &&
               unknown(&out) && out.edit.receipt.outcome == AC_TX_OLD);
    WARD_CHECK(RUN(f, 3, S("groupmod"), S("-aU"), S("-h"), S("hasroot")) == ACCT_NOT_FOUND &&
               expected(&out, 10, AC_GROUP_CLI_MISSING_MEMBER));
    WARD_CHECK(RUN(f, 4, S("groupmod"), S("-aU"), S("-h"), S("root")) == ACCT_DENIED &&
               unknown(&out));
    WARD_CHECK(RUN(f, 5, S("groupmod"), S("-U"), S("--help"), S("absent")) == ACCT_NOT_FOUND &&
               expected(&out, 6, AC_GROUP_CLI_MISSING_GROUP));
    WARD_CHECK(f.p.domain->tx.epoch == 1 && f.p.domain->tx.issued == 5);
    acct_close(&f.p.domain);

    WARD_CHECK(!start(&f, 1));
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_CONFLICT &&
               unknown(&out) && out.edit.receipt.outcome == AC_TX_OLD);
    acct_close(&f.p.domain);
    return 0;
}

static int permission(void)
{
    fixture f;
    WARD_CHECK(!start(&f, 0));
    ac_group_cli_result out;
    ac_dispatch_profile original = f.p;
    f.p.edit_mask = BIT(AC_GROUP_MEMBERS);
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-aU"), S("-h"), S("aux")) == ACCT_UNSUPPORTED &&
               unknown(&out));
    f.p.edit_mask = BIT(AC_GROUP_APPEND_MEMBERS);
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_UNSUPPORTED &&
               unknown(&out));
    f.p.side_effect_mask = f.p.edit_mask;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-aU"), S("-h"), S("aux")) == ACCT_UNSUPPORTED &&
               unknown(&out));
    f.p = original;
    f.p.deliver = NULL;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_UNSUPPORTED &&
               unknown(&out));
    f.p = original;
    f.p.edit_tools = UINT32_MAX;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_INVALID &&
               unknown(&out));
    f.p = original;
    f.p.creation = NULL;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_DENIED &&
               unknown(&out));
    f.p = original;
    f.policy.grant = 0;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_DENIED &&
               unknown(&out));
    WARD_CHECK(RUN(f, 0, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_INVALID &&
               unknown(&out));
    WARD_CHECK(!f.calls && !f.deliveries && !f.p.domain->tx.issued);
    f.policy.grant = 2;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_DENIED &&
               unknown(&out));
    f.policy.grant = 1;
    f.who.role = ACCT_INSPECT;
    WARD_CHECK(RUN(f, 2, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_DENIED &&
               unknown(&out));
    acct_close(&f.p.domain);
    return 0;
}

static int callbacks(void)
{
    fixture f;
    ac_group_cli_result out;
    for (unsigned at = 1; at <= 5; at++) {
        WARD_CHECK(!start(&f, 0));
        f.revoke = at;
        WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) != ACCT_OK &&
                   unknown(&out));
        WARD_CHECK(f.calls >= at && f.p.domain->tx.epoch == 1);
        acct_close(&f.p.domain);
    }
    WARD_CHECK(!start(&f, 0));
    f.fake = ACCT_NOT_FOUND;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_NOT_FOUND &&
               unknown(&out) && out.edit.id.request == 1 && out.edit.receipt.outcome == AC_TX_OLD);
    f.fake = ACCT_FORMAT;
    WARD_CHECK(RUN(f, 2, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_FORMAT &&
               unknown(&out));
    f.fake = ACCT_OK;
    f.cancel = 1;
    WARD_CHECK(RUN(f, 3, S("groupmod"), S("-U"), S("-h"), S("aux")) != ACCT_OK && unknown(&out) &&
               out.edit.receipt.outcome == AC_TX_OLD);
    f.cancel = 0;
    f.revise = 1;
    WARD_CHECK(RUN(f, 4, S("groupmod"), S("-U"), S("-h"), S("aux")) == ACCT_UNKNOWN &&
               unknown(&out) && out.edit.id.request == 4);
    acct_close(&f.p.domain);
    WARD_CHECK(!start(&f, 0));
    acct_domain *d = f.p.domain;
    char original[] = "aux";
    f.mutable = original;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-U"), S("-h"), S(original)) == ACCT_NOT_FOUND &&
               expected(&out, 10, AC_GROUP_CLI_MISSING_MEMBER) && !f.p.domain &&
               !strcmp(original, "bad"));
    acct_close(&d);
    WARD_CHECK(!start(&f, 0));
    char next[] = "abc";
    f.rename = next;
    WARD_CHECK(RUN(f, 1, S("groupmod"), S("-n"), S(next), S("aux")) == ACCT_FORMAT &&
               unknown(&out) && !strcmp(next, "123") && !f.deliveries);
    acct_close(&f.p.domain);
    return 0;
}

int main(void)
{
    WARD_CHECK(!grammar());
    WARD_CHECK(!members());
    WARD_CHECK(!permission());
    WARD_CHECK(!callbacks());
    return 0;
}
