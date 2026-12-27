#include "dispatch.h"
#include "domain_internal.h"
#include "ward_test.h"

#include <string.h>

/* No system accounts, paths, command execution or environment-dependent data. */
#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define BIT(k) (UINT32_C(1) << (k))
enum variant { STD, REVERSE, EMPTY, SINGLE, NARROW, FULL };
typedef struct {
    const char *label;
    enum variant setup;
    int reference;
    acct_rc expected;
    unsigned base, aux, extra;
    const char *members, *companion, *added, *added_companion, *side_files;
    const char *args[12];
} example;

#define GROUP(id, var, code, result, base, aux, extra, m, h, n, s, files, ...)                     \
    {id, var, code, ACCT_##result, base, aux, extra, m, h, n, s, files, {__VA_ARGS__}},
static const example cases[] = {
#include "group_vectors.inc"
};
#undef GROUP

static acct_rc current(void *ctx, acct_execution *actor)
{
    (void)ctx;
    *actor = (acct_execution){
        .grant = 1, .session = 2, .service = 3, .now = 4, .expires = 1000, .role = ACCT_ADMIN};
    return ACCT_OK;
}

static acct_rc deliver(void *ctx, acct_id id)
{
    (void)ctx;
    return id.request == 1 ? ACCT_OK : ACCT_INVALID;
}

static int open_fixture(enum variant v, int paired, acct_domain **out, ac_creation_policy *policy)
{
    ac_span files[] = {
        S("root:x:0:0::/root:/bin/sh\nalice:x:1001:1000::/home/alice:/bin/sh\n"
          "bob:x:1002:1000::/home/bob:/bin/sh\ncara:x:1003:1000::/home/cara:/bin/sh\n"
          "dan:x:1004:1000::/home/dan:/bin/sh\n"),
        S("root:!:::::::\nalice:!:::::::\nbob:!:::::::\ncara:!:::::::\ndan:!:::::::\n"),
        S("root:x:0:\nbase:x:1000:\naux:x:1002:alice\n"),
        S("root:!::\nbase:!::\naux:!:dan:alice\n")};
    ac_span defs = S("GID_MIN 1000\nGID_MAX 1010\nSYS_GID_MIN 100\nSYS_GID_MAX 999\n");
    if (v == REVERSE) {
        files[AC_GROUP] = S("root:x:0:\nbase:x:1000:\naux:x:1002:cara,alice\n");
        files[AC_GSHADOW] = S("root:!::\nbase:!::\naux:!:dan:alice,cara\n");
    } else if (v == EMPTY) {
        files[AC_GROUP] = S("root:x:0:\nbase:x:1000:\naux:x:1002:\n");
        files[AC_GSHADOW] = S("root:!::\nbase:!::\naux:!:dan:\n");
    } else if (v == NARROW)
        defs = S("GID_MIN 1000\nGID_MAX 1002\n");
    else if (v == FULL)
        defs = S("GID_MIN 1002\nGID_MAX 1002\n");
    if (!paired)
        files[AC_GSHADOW] = (ac_span){0};
    *policy = (ac_creation_policy){.grant = 1,
                                   .ceiling = 65535,
                                   .row_limit = AC_ROWS,
                                   .probe_limit = AC_ROWS,
                                   .allow_narrow = 1,
                                   .allow_group_force = 1};
    WARD_CHECK(!ac_defaults_parse(defs, 7, &policy->login, NULL));
    acct_config cfg = {.key = {9, 8, 7}, .current = current, .retention = 100, .gshadow = paired};
    WARD_CHECK(!acct_open(&cfg, files, out));
    return 0;
}

static uint64_t bits(const char *s)
{
    uint64_t mask = 0;
    for (; *s; ++s) {
        if (*s < 'a' || *s > 'd')
            return UINT64_MAX;
        mask |= UINT64_C(2) << (unsigned)(*s - 'a');
    }
    return mask;
}

static int check_group(const ac_scratch *idx, size_t i, ac_span name, unsigned gid,
                       const char *members, const char *admins)
{
    for (int k = AC_GROUP; k <= AC_GSHADOW; ++k) {
        if (k == AC_GSHADOW && !idx->used[k])
            continue;
        WARD_CHECK(i < idx->used[k]);
        const ac_ref *r = &idx->rows[k][i];
        WARD_CHECK(name.size == r->name.size && !memcmp(name.data, r->name.data, name.size));
        WARD_CHECK(r->member_bits == bits(members));
        WARD_CHECK(k == AC_GROUP ? r->id == gid : r->admin_bits == bits(admins));
    }
    return 0;
}

/* Inspect the committed model via a separate authorized, cancelled reservation.
 * HOST keeps both lists consistent even when Linux left the companion stale. */
static int inspect(acct_domain *domain, const example *e, int paired)
{
    acct_id id;
    acct_view *view = NULL;
    ac_scratch idx;
    WARD_CHECK(!acct_issue_op(domain, 2, ACCT_GROUPS, 500, &id));
    WARD_CHECK(!acct_snapshot(domain, &id, &view));
    WARD_CHECK(!acct_write_index(view, 1, &idx));
    int ok = e->expected == ACCT_OK;
    unsigned base = ok ? e->base : 1000;
    unsigned aux = ok ? e->aux : 1002;
    unsigned extra = ok ? e->extra : 0;
    const char *initial = e->setup == REVERSE ? "ca" : e->setup == EMPTY ? "" : "a";
    size_t count = 2u + (aux != 0) + (extra != 0);
    WARD_CHECK(idx.used[AC_PASSWD] == 5 && idx.used[AC_GROUP] == count);
    WARD_CHECK(idx.used[AC_GSHADOW] == (paired ? count : 0));
    WARD_CHECK(idx.rows[AC_PASSWD][0].id == 0 && idx.rows[AC_PASSWD][0].primary == 0);
    for (size_t i = 1; i < idx.used[AC_PASSWD]; ++i)
        WARD_CHECK(idx.rows[AC_PASSWD][i].id == 1000 + i && idx.rows[AC_PASSWD][i].primary == base);
    WARD_CHECK(!check_group(&idx, 0, S("root"), 0, "", ""));
    WARD_CHECK(!check_group(&idx, 1, S("base"), base, "", ""));
    if (aux)
        WARD_CHECK(!check_group(&idx, 2, S("aux"), aux, ok ? e->members : initial, "d"));
    if (extra)
        WARD_CHECK(!check_group(&idx, count - 1, S("extra"), extra, e->added, aux ? "" : "d"));
    memset(&idx, 0, sizeof(idx));
    acct_view_drop(&view);
    ac_tx_result receipt;
    WARD_CHECK(!acct_cancel_op(domain, id, &receipt));
    return 0;
}

static int run(const example *e, int paired)
{
    ac_creation_policy policy;
    ac_dispatch_profile p = {.edit_tools = BIT(AC_TOOL_GROUPADD) | BIT(AC_TOOL_GROUPMOD) |
                                           BIT(AC_TOOL_GROUPDEL),
                             .edit_mask = BIT(AC_EDIT_BOUND) - 2u,
                             .creation = &policy,
                             .deliver = deliver};
    WARD_CHECK(!open_fixture(e->setup, paired, &p.domain, &policy));
    ac_span argv[12];
    size_t n = 0;
    while (n < sizeof(argv) / sizeof(*argv) && e->args[n]) {
        argv[n] = (ac_span){e->args[n], strlen(e->args[n])};
        ++n;
    }
    ac_dispatch_result out;
    WARD_CHECK(n >= 2 && n < sizeof(argv) / sizeof(*argv));
    acct_rc rc = ac_dispatch_run(&p, argv, n, 1, 500, &out);
    WARD_CHECK(rc == e->expected);
    if (rc != ACCT_OK) {
        WARD_CHECK(!out.unchanged && out.receipt.outcome != AC_TX_NEW);
    } else if (n == 2 && !strcmp(e->args[1], "--help")) {
        WARD_CHECK(out.kind == AC_CMD_HELP && out.help.size && !out.id.request);
    } else {
        int existing = !strcmp(e->args[0], "groupadd") && !strcmp(e->args[n - 1], "aux");
        WARD_CHECK(out.kind == AC_CMD_EDIT && out.id.request == 1 && out.unchanged == existing);
        WARD_CHECK(out.receipt.outcome == (existing ? AC_TX_OLD : AC_TX_NEW));
        WARD_CHECK(out.receipt.epoch == (existing ? 1u : 2u));
    }
    WARD_CHECK(!inspect(p.domain, e, paired));
    acct_close(&p.domain);
    return 0;
}

int main(void)
{
    size_t differ = 0, stale = 0, locks = 0, shared = 0, both = 0;
    WARD_CHECK(sizeof(cases) / sizeof(*cases) == 94);
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        const example *e = &cases[i];
        if (i)
            WARD_CHECK(strcmp(cases[i - 1].label, e->label) < 0);
        /* The second Linux build has no shadow groups. All the collected
         * non-companion fields, including command status, matched. Count
         * unique inputs only, irrespective of the number of profiles. */
        WARD_CHECK(!run(e, e->setup != SINGLE));
        WARD_CHECK(!run(e, 0));
        WARD_CHECK(!e->reference || e->expected != ACCT_OK);
        if (!e->reference && e->expected == ACCT_OK)
            ++both;
        differ += (e->reference == 0) != (e->expected == ACCT_OK);
        if (e->setup != SINGLE && (bits(e->members) != bits(e->companion) ||
                                   bits(e->added) != bits(e->added_companion))) {
            ++stale;
            if (e->expected == ACCT_OK)
                ++shared;
        }
        if (e->reference && strchr(e->side_files, 'L'))
            ++locks;
    }
    WARD_CHECK(differ == 23 && both == 50 && stale == 27 && shared == 19 && locks == 5);
    printf("Linux and HOST decision differences %zu, Linux member set differences %zu, "
           "Linux failures with lock %zu\n",
           differ, stale, locks);
    return 0;
}
