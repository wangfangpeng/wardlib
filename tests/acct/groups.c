#include "dispatch.h"
#include "domain_state.h"
#include "group_cli.h"
#include "ward_test.h"

#include <string.h>

/* No system accounts, paths, command execution or environment-dependent data. */
#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define BIT(k) (UINT32_C(1) << (k))
enum variant {
    STD,
    REVERSE,
    EMPTY,
    SINGLE,
    NARROW,
    FULL,
    RNG_STD,
    RNG_EDGE,
    RNG_FULL,
    RNG_SYSTEM,
    RNG_SYSFULL,
    NUM_NONE = 16,
    NUM_GID = NUM_NONE | 1,
    NUM_NAME = NUM_NONE | 2,
    NUM_BOTH = NUM_GID | NUM_NAME,
    NUM_PADDED = NUM_NONE | 4,
    NUM_ALIASES = NUM_BOTH | 8,
    NUM_ALL = NUM_ALIASES | NUM_PADDED,
    SYS_FIRST = 32,
    SYS_LAST = 63
};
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

#define LIST_CASE(id, code, gid, m, h, ...)                                                        \
    {.label = id,                                                                                  \
     .setup = STD,                                                                                 \
     .reference = code,                                                                            \
     .base = 1000,                                                                                 \
     .aux = 1002,                                                                                  \
     .extra = gid,                                                                                 \
     .members = m,                                                                                 \
     .companion = h,                                                                               \
     .args = {__VA_ARGS__}},
static const example lists[] = {
#include "group_list_vectors.inc"
};
#undef LIST_CASE

#define COMBINED(id, code, ...) {.label = id, .reference = code, .args = {__VA_ARGS__}},
static const example combined[] = {
#include "group_combined_vectors.inc"
};
static const example edits[] = {
#include "group_edit_vectors.inc"
};
#undef COMBINED

#define NUMERIC(id, var, code, ...)                                                                \
    {.label = id,                                                                                  \
     .setup = NUM_##var,                                                                           \
     .reference = code,                                                                            \
     .expected = (code) == 0   ? ACCT_OK                                                           \
                 : (code) == 6 ? ACCT_NOT_FOUND                                                    \
                               : ACCT_FORMAT,                                                      \
     .base = 1000,                                                                                 \
     .aux = 1002,                                                                                  \
     .members = "a",                                                                               \
     .args = {__VA_ARGS__}},
static const example numeric[] = {
#include "group_numeric_vectors.inc"
};
#define RENAME NUMERIC
static const example renames[] = {
#include "group_rename_vectors.inc"
};
#undef RENAME
#undef NUMERIC

/* The Linux result and target GID are observations, independent of the
 * decisions below. Only accepted creations use that GID as a postcondition. */
#define RANGE(id, var, code, gid, ...)                                                             \
    {.label = id,                                                                                  \
     .setup = RNG_##var,                                                                           \
     .reference = code,                                                                            \
     .base = 1000,                                                                                 \
     .aux = 1002,                                                                                  \
     .extra = gid,                                                                                 \
     .members = "a",                                                                               \
     .added = "",                                                                                  \
     .args = {__VA_ARGS__}},
static const example ranges[] = {
#include "group_range_vectors.inc"
};
#undef RANGE

/* Low five bits describe the set of occupied system GIDs, 995..999. */
#define SYS_GID(id, mask, code, gid, ...)                                                          \
    {.label = id,                                                                                  \
     .setup = (enum variant)(SYS_FIRST + (mask)),                                                  \
     .reference = code,                                                                            \
     .base = 1000,                                                                                 \
     .aux = 1002,                                                                                  \
     .extra = gid,                                                                                 \
     .members = "a",                                                                               \
     .added = "",                                                                                  \
     .args = {__VA_ARGS__}},
static const example systems[] = {
#include "group_sysgid_vectors.inc"
};
#undef SYS_GID

static const char *const sysnames[] = {"sys995", "sys996", "sys997", "sys998", "sys999"};

/* Place possible decimal/octal interpretations before the exact names. */
static const struct {
    enum variant mask;
    unsigned gid;
    const char *name, *users, *before, *appended;
} targets[] = {{NUM_GID, 42, "decimal", "cara", "c", "bc"},
               {NUM_ALIASES, 34, "octal", "alice", "a", "ab"},
               {NUM_NAME, 1004, "42", "alice", "a", "ab"},
               {NUM_PADDED, 1005, "042", "alice,cara", "ac", "abc"}};

static unsigned authorizations, deliveries;

static acct_rc current(void *ctx, acct_execution *actor)
{
    (void)ctx;
    ++authorizations;
    *actor = (acct_execution){
        .grant = 1, .session = 2, .service = 3, .now = 4, .expires = 1000, .role = ACCT_ADMIN};
    return ACCT_OK;
}

static acct_rc deliver(void *ctx, acct_id id)
{
    (void)ctx;
    ++deliveries;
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
    if (v == RNG_STD || v == RNG_EDGE || v == RNG_FULL)
        defs =
            v == RNG_FULL ? S("GID_MIN 1005\nGID_MAX 1005\n") : S("GID_MIN 1000\nGID_MAX 1010\n");
    if (v == RNG_EDGE || v == RNG_FULL) {
        files[AC_GROUP] = S("root:x:0:\nbase:x:1000:\naux:x:1002:alice\nedge:x:1005:\n");
        files[AC_GSHADOW] = S("root:!::\nbase:!::\naux:!:dan:alice\nedge:!::\n");
    } else if (v == RNG_SYSTEM || v == RNG_SYSFULL) {
        files[AC_GROUP] = S("root:x:0:\nbase:x:1000:\naux:x:1002:alice\nsysgrp:x:998:\n");
        files[AC_GSHADOW] = S("root:!::\nbase:!::\naux:!:dan:alice\nsysgrp:!::\n");
        defs = v == RNG_SYSFULL
                   ? S("GID_MIN 1000\nGID_MAX 1010\nSYS_GID_MIN 998\nSYS_GID_MAX 998\n")
                   : S("GID_MIN 1000\nGID_MAX 1010\nSYS_GID_MIN 995\nSYS_GID_MAX 999\n");
    }
    char group[256], companion[256];
    if (v >= SYS_FIRST) {
        defs = S("GID_MIN 1000\nGID_MAX 1010\nSYS_GID_MIN 995\nSYS_GID_MAX 999\n");
        size_t g = files[AC_GROUP].size, h = files[AC_GSHADOW].size;
        memcpy(group, files[AC_GROUP].data, g);
        memcpy(companion, files[AC_GSHADOW].data, h);
        for (unsigned i = 0; i < 5; ++i) {
            if (!(v & BIT(i)))
                continue;
            int a = snprintf(group + g, sizeof(group) - g, "%s:x:%u:\n", sysnames[i], 995 + i);
            int b = snprintf(companion + h, sizeof(companion) - h, "%s:!::\n", sysnames[i]);
            WARD_CHECK(a > 0 && (size_t)a < sizeof(group) - g);
            WARD_CHECK(b > 0 && (size_t)b < sizeof(companion) - h);
            g += (size_t)a;
            h += (size_t)b;
        }
        files[AC_GROUP] = (ac_span){group, g};
        files[AC_GSHADOW] = (ac_span){companion, h};
    } else if (v >= NUM_NONE) {
        size_t g = files[AC_GROUP].size, h = files[AC_GSHADOW].size;
        memcpy(group, files[AC_GROUP].data, g);
        memcpy(companion, files[AC_GSHADOW].data, h);
        for (size_t i = 0; i < sizeof(targets) / sizeof(*targets); ++i) {
            if ((v & targets[i].mask) != targets[i].mask)
                continue;
            int a = snprintf(group + g, sizeof(group) - g, "%s:x:%u:%s\n", targets[i].name,
                             targets[i].gid, targets[i].users);
            int b = snprintf(companion + h, sizeof(companion) - h, "%s:!:dan:%s\n", targets[i].name,
                             targets[i].users);
            WARD_CHECK(a > 0 && (size_t)a < sizeof(group) - g);
            WARD_CHECK(b > 0 && (size_t)b < sizeof(companion) - h);
            g += (size_t)a;
            h += (size_t)b;
        }
        files[AC_GROUP] = (ac_span){group, g};
        files[AC_GSHADOW] = (ac_span){companion, h};
    }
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
    if (e->setup == RNG_EDGE || e->setup == RNG_FULL) {
        WARD_CHECK(!check_group(&idx, 3, S("edge"), 1005, "", ""));
        ++count;
    } else if (e->setup == RNG_SYSTEM || e->setup == RNG_SYSFULL) {
        WARD_CHECK(!check_group(&idx, 3, S("sysgrp"), 998, "", ""));
        ++count;
    }
    if (e->setup >= SYS_FIRST) {
        size_t row = 3;
        for (unsigned i = 0; i < 5; ++i) {
            if (!(e->setup & BIT(i)))
                continue;
            ac_span name = {sysnames[i], strlen(sysnames[i])};
            WARD_CHECK(!check_group(&idx, row, name, 995 + i, "", ""));
            ++row;
            ++count;
        }
    } else if (e->setup >= NUM_NONE) {
        int modify = !strcmp(e->args[0], "groupmod");
        int rename = e->label[0] == 'v';
        size_t argc = 0;
        while (argc < sizeof(e->args) / sizeof(*e->args) && e->args[argc])
            ++argc;
        WARD_CHECK(argc >= 2);
        const char *operand = e->args[argc - 1];
        size_t matched = 0;
        for (size_t i = 0; i < sizeof(targets) / sizeof(*targets); ++i) {
            if ((e->setup & targets[i].mask) != targets[i].mask)
                continue;
            int change = ok && !strcmp(targets[i].name, operand);
            matched += (size_t)change;
            if (change && !modify)
                continue;
            ac_span name = {targets[i].name, strlen(targets[i].name)};
            if (change && rename) {
                WARD_CHECK(argc == 4 && e->args[1] && e->args[2]);
                WARD_CHECK(!strcmp(e->args[1], "-n") || !strcmp(e->args[1], "--new-name"));
                name = (ac_span){e->args[2], strlen(e->args[2])};
            }
            WARD_CHECK(!check_group(&idx, count, name, targets[i].gid,
                                    change && !rename ? targets[i].appended : targets[i].before,
                                    "d"));
            ++count;
        }
        WARD_CHECK(matched == (size_t)ok);
    }
    WARD_CHECK(idx.used[AC_PASSWD] == 5 && idx.used[AC_GROUP] == count);
    WARD_CHECK(idx.used[AC_GSHADOW] == (paired ? count : 0));
    WARD_CHECK(idx.rows[AC_PASSWD][0].id == 0 && idx.rows[AC_PASSWD][0].primary == 0);
    for (size_t i = 1; i < idx.used[AC_PASSWD]; ++i)
        WARD_CHECK(idx.rows[AC_PASSWD][i].id == 1000 + i && idx.rows[AC_PASSWD][i].primary == base);
    WARD_CHECK(!check_group(&idx, 0, S("root"), 0, "", ""));
    ac_span base_name = ok && !strcmp(e->label, "q12") ? S("mainteam") : S("base");
    ac_span aux_name = ok && !strcmp(e->label, "q08") ? S("team") : S("aux");
    const char *base_members = ok && !strcmp(e->label, "i07") ? "b" : "";
    WARD_CHECK(!check_group(&idx, 1, base_name, base, base_members, ""));
    if (aux)
        WARD_CHECK(!check_group(&idx, 2, aux_name, aux, ok ? e->members : initial, "d"));
    if (extra)
        WARD_CHECK(!check_group(&idx, count - 1, S("extra"), extra, e->added, aux ? "" : "d"));
    memset(&idx, 0, sizeof(idx));
    acct_view_drop(&view);
    ac_tx_result receipt;
    WARD_CHECK(!acct_cancel_op(domain, id, &receipt));
    return 0;
}

static int rejected_syntax(const example *e)
{
    static const char *const early[] = {"d04", "d05", "d08", "g01", "m06", "m07",
                                        "m24", "m27", "m28", "i21", "i22", "i23"};
    if (e->label[0] == 'q' || e->label[0] == 'k')
        return 1;
    if (e->label[0] == 'l' || e->label[0] == 'u') {
        unsigned item = (unsigned)(e->label[1] - '0') * 10 + (unsigned)(e->label[2] - '0');
        unsigned pos = (item - 1) % (e->label[0] == 'l' ? 12u : 16u) + 1;
        return pos == 8 || pos == 11 || pos == 12 || pos == 15 || pos == 16;
    }
    for (size_t i = 0; i < sizeof(early) / sizeof(*early); ++i)
        if (!strcmp(e->label, early[i]))
            return 1;
    return 0;
}

/* Exercise the stream-facing adapter separately from the original model
 * checks. Each failure uses a fresh domain, with and without gshadow. */
#define TRANSCRIPT(id, code, ...)                                                                  \
    {.label = id,                                                                                  \
     .setup = STD,                                                                                 \
     .reference = code,                                                                            \
     .expected = (code ? ACCT_NOT_FOUND : ACCT_OK),                                                \
     .args = {__VA_ARGS__}},
static const example transcripts[] = {
#include "group_help_vectors.inc"
};
#undef TRANSCRIPT
_Static_assert(sizeof(transcripts) / sizeof(*transcripts) == 15, "group help probes");

static int policy_case(const example *e)
{
    const char *const ids[] = {"d04", "d05", "d08", "g03", "g10", "f24"};
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++)
        if (!strcmp(e->label, ids[i]))
            return 1;
    return 0;
}

static int check_diagnostic(const ac_group_cli_result *out, int code, int policy)
{
    WARD_CHECK(out->has_exit && out->exit_code == code);
    if (code == 0) {
        WARD_CHECK(out->edit.kind == AC_CMD_HELP && !out->edit.id.request &&
                   out->reason == AC_GROUP_CLI_NONE && !out->error.size);
        WARD_CHECK(out->output.data && out->output.size &&
                   out->edit.help.size == out->output.size &&
                   !memcmp(out->edit.help.data, out->output.data, out->output.size));
        return 0;
    }
    WARD_CHECK(!out->output.size && out->error.data && out->error.size &&
               out->error.data[out->error.size - 1] == '\n' &&
               !memchr(out->error.data, 0, out->error.size));
    if (policy) {
        WARD_CHECK(code == 2 && out->reason == AC_GROUP_CLI_POLICY &&
                   ac_dispatch_group_exit(&out->edit) == -1 && !out->edit.id.request);
        return 0;
    }
    switch (code) {
    case 2:
        WARD_CHECK(out->reason == AC_GROUP_CLI_USAGE);
        break;
    case 3:
        WARD_CHECK(out->reason == AC_GROUP_CLI_NUMERIC_NAME);
        break;
    case 4:
        WARD_CHECK(out->reason == AC_GROUP_CLI_GID);
        break;
    case 6:
        WARD_CHECK(out->reason == AC_GROUP_CLI_MISSING_GROUP);
        break;
    case 8:
        WARD_CHECK(out->reason == AC_GROUP_CLI_PRIMARY);
        break;
    case 9:
        WARD_CHECK(out->reason == AC_GROUP_CLI_NAME_TAKEN);
        break;
    case 10:
        WARD_CHECK(out->reason == AC_GROUP_CLI_MISSING_MEMBER);
        break;
    default:
        return 1;
    }
    return 0;
}

static int transcript(const example *e, int paired)
{
    /* An in-process synthetic fixture. Only inspect raw table bytes while
     * single-threaded and with no callbacks or outstanding views. */
    ac_creation_policy policy;
    ac_dispatch_profile p = {.edit_tools = BIT(AC_TOOL_GROUPADD) | BIT(AC_TOOL_GROUPMOD) |
                                           BIT(AC_TOOL_GROUPDEL),
                             .edit_mask = BIT(AC_EDIT_BOUND) - 2u,
                             .creation = &policy,
                             .deliver = deliver};
    WARD_CHECK(!open_fixture(e->setup, paired, &p.domain, &policy));
    acct_domain *d = p.domain;
    char original[AC_TABLES][4096];
    size_t lengths[AC_TABLES];
    for (size_t i = 0; i < AC_TABLES; i++) {
        const ac_table *t = &d->current->tables[i];
        WARD_CHECK(t->length <= sizeof(original[i]));
        lengths[i] = t->length;
        memcpy(original[i], t->bytes, t->length);
    }
    ac_span argv[12];
    size_t n = 0;
    while (n < 12 && e->args[n]) {
        argv[n] = (ac_span){e->args[n], strlen(e->args[n])};
        ++n;
    }
    WARD_CHECK(n >= 2 && n < 12);
    ac_group_cli_result out;
    authorizations = deliveries = 0;
    acct_rc rc = ac_group_cli_run(&p, argv, n, 1, 500, &out);
    int refused = policy_case(e);
    int code = refused ? 2 : e->reference;
    WARD_CHECK(rc == e->expected && d->tx.epoch == 1 && d->tx.issued == deliveries);
    if (e->label[0] == 'k')
        WARD_CHECK(!out.has_exit && out.exit_code == -1 && !out.output.size && !out.error.size);
    else
        WARD_CHECK(!check_diagnostic(&out, code, refused));
    if (code < 4 || e->label[0] == 'k') {
        WARD_CHECK(!out.edit.id.request && !deliveries && !authorizations);
    } else {
        WARD_CHECK(authorizations && deliveries == 1 && out.edit.id.request == 1 &&
                   out.edit.receipt.outcome == AC_TX_OLD && !out.edit.receipt.pending);
        acct_audit_record audit;
        ac_dispatch_result replay;
        WARD_CHECK(acct_audit_lookup(d, out.edit.id, &audit) == ACCT_NOT_FOUND);
        WARD_CHECK(!ac_dispatch_lookup(&p, out.edit.id, &replay) &&
                   replay.receipt.outcome == AC_TX_OLD && !replay.receipt.pending &&
                   !replay.group_error && ac_dispatch_group_exit(&replay) == -1);
    }
    for (size_t i = 0; i < AC_TABLES; i++) {
        const ac_table *t = &d->current->tables[i];
        WARD_CHECK(lengths[i] == t->length && !memcmp(original[i], t->bytes, t->length));
    }
    acct_close(&p.domain);
    return 0;
}

static int exercise(const example *e, int paired, unsigned system_force, int use_cli)
{
    ac_creation_policy policy;
    ac_dispatch_profile p = {.edit_tools = BIT(AC_TOOL_GROUPADD) | BIT(AC_TOOL_GROUPMOD) |
                                           BIT(AC_TOOL_GROUPDEL),
                             .edit_mask = BIT(AC_EDIT_BOUND) - 2u,
                             .creation = &policy,
                             .deliver = deliver};
    WARD_CHECK(!open_fixture(e->setup, paired, &p.domain, &policy));
    policy.allow_system_group_force = system_force;
    ac_span argv[12];
    size_t n = 0;
    while (n < sizeof(argv) / sizeof(*argv) && e->args[n]) {
        argv[n] = (ac_span){e->args[n], strlen(e->args[n])};
        ++n;
    }
    ac_dispatch_result out;
    WARD_CHECK(n >= 2 && n < sizeof(argv) / sizeof(*argv));
    acct_rc rc;
    if (use_cli) {
        ac_group_cli_result cli;
        rc = ac_group_cli_run(&p, argv, n, 1, 500, &cli);
        out = cli.edit;
        if (!rc) {
            WARD_CHECK(cli.has_exit && !cli.exit_code && !cli.error.size &&
                       cli.reason == AC_GROUP_CLI_NONE);
            WARD_CHECK((out.kind == AC_CMD_HELP) == (cli.output.size != 0));
        } else if (policy_case(e) || e->reference) {
            WARD_CHECK(!check_diagnostic(&cli, policy_case(e) ? 2 : e->reference, policy_case(e)));
        } else {
            WARD_CHECK(!cli.has_exit && cli.exit_code == -1 && !cli.output.size && !cli.error.size);
        }
    } else {
        rc = ac_dispatch_run(&p, argv, n, 1, 500, &out);
    }
    WARD_CHECK(rc == e->expected);
    /* Only verified reference reasons are mapped. d08 is a product
     * rejection of -f, even if that group does not exist. The unchanged
     * system profile may reject before any allocation was tried. */
    int status = ac_dispatch_group_exit(&out);
    if (out.group_error == AC_GERR_USAGE)
        WARD_CHECK(status == 2 && !out.id.request && out.kind == AC_CMD_NONE);
    if (out.group_error)
        WARD_CHECK(status > 0 && rc && status == e->reference);
    else
        WARD_CHECK(status == -1);
    if (e->reference && strchr("dfgmlui", e->label[0]) && strcmp(e->label, "d08"))
        WARD_CHECK(status == e->reference);
    if (e->label[0] == 'k' || !strcmp(e->label, "d08"))
        WARD_CHECK(status == -1 && !out.group_error);
    if (rc != ACCT_OK) {
        WARD_CHECK(!out.unchanged && out.receipt.outcome != AC_TX_NEW);
        if (rejected_syntax(e))
            WARD_CHECK(!out.id.request);
        else if (strchr("lui", e->label[0]))
            WARD_CHECK(out.id.request == 1 && out.receipt.outcome == AC_TX_OLD);
    } else if ((n == 2 && !strcmp(e->args[1], "--help")) || !strcmp(e->label, "m26")) {
        WARD_CHECK(out.kind == AC_CMD_HELP && out.help.size && !out.id.request);
    } else {
        const char *target = e->args[n - 1];
        int existing =
            !strcmp(e->args[0], "groupadd") &&
            (!strcmp(target, "aux") || !strcmp(target, "sysgrp") || !strcmp(target, "sys998"));
        WARD_CHECK(out.kind == AC_CMD_EDIT && out.id.request == 1 && out.unchanged == existing);
        WARD_CHECK(out.receipt.outcome == (existing ? AC_TX_OLD : AC_TX_NEW));
        WARD_CHECK(out.receipt.epoch == (existing ? 1u : 2u));
    }
    WARD_CHECK(!inspect(p.domain, e, paired));
    acct_close(&p.domain);
    if (!use_cli && ((e->reference && strchr("dfgmnvluik", e->label[0])) || policy_case(e)))
        WARD_CHECK(!transcript(e, paired));
    return 0;
}

static int run_profile(const example *e, int paired, unsigned system_force)
{
    return exercise(e, paired, system_force, 0);
}

static int run(const example *e, int paired)
{
    return run_profile(e, paired, 0);
}

static int system_cases(void)
{
    WARD_CHECK(sizeof(systems) / sizeof(*systems) == 56);
    size_t accepted = 0, denied = 0, different = 0;
    for (size_t i = 0; i < sizeof(systems) / sizeof(*systems); ++i) {
        example e = systems[i];
        unsigned id = (unsigned)i + 1;
        e.expected = id >= 52               ? ACCT_DENIED
                     : id == 43 || id == 48 ? ACCT_CONFLICT
                     : e.reference          ? ACCT_LIMIT
                                            : ACCT_OK;
        if (id == 47 || id == 49)
            e.extra = 0; /* The target already exists, the group count cannot grow. */
        if (id == 50 || id == 51)
            e.added = "b"; /* AG-01 requires the companion to be updated as well. */
        for (int paired = 0; paired <= 1; ++paired) {
            WARD_CHECK(!run_profile(&e, paired, 1));
            if (!strcmp(e.args[2], "-f")) {
                example blocked = e;
                blocked.expected = ACCT_DENIED;
                WARD_CHECK(!run(&blocked, paired));
            } else
                WARD_CHECK(!run(&e, paired));
        }
        if (e.expected == ACCT_OK)
            ++accepted;
        else if (e.reference)
            ++denied;
        else
            ++different;
    }
    WARD_CHECK(accepted == 46 && denied == 5 && different == 5);
    return 0;
}

static int range_cases(void)
{
    /* w01..12: no force outside the effective range, even for an already
     * used number or name. w13..24: replay both system force policies. */
    static const acct_rc ordinary[] = {ACCT_OK,     ACCT_OK, ACCT_DENIED, ACCT_DENIED,
                                       ACCT_DENIED, ACCT_OK, ACCT_OK,     ACCT_DENIED,
                                       ACCT_DENIED, ACCT_OK, ACCT_DENIED, ACCT_LIMIT};
    static const acct_rc authorized[] = {
        ACCT_UNSUPPORTED, ACCT_UNSUPPORTED, ACCT_OK,     ACCT_DENIED, ACCT_OK,     ACCT_OK,
        ACCT_OK,          ACCT_DENIED,      ACCT_DENIED, ACCT_OK,     ACCT_DENIED, ACCT_LIMIT};
    size_t different = 0, enabled = 0;
    WARD_CHECK(sizeof(ranges) / sizeof(*ranges) == 24);
    for (size_t i = 0; i < sizeof(ranges) / sizeof(*ranges); ++i) {
        example e = ranges[i];
        e.expected = i < sizeof(ordinary) / sizeof(*ordinary) ? ordinary[i] : ACCT_DENIED;
        WARD_CHECK(!run(&e, 1));
        WARD_CHECK(!run(&e, 0));
        WARD_CHECK(!e.reference || e.expected != ACCT_OK);
        different += (e.reference == 0) != (e.expected == ACCT_OK);
        if (i >= 12)
            e.expected = authorized[i - 12];
        if (i == 21)
            e.extra = 0;
        WARD_CHECK(!run_profile(&e, 1, 1) && !run_profile(&e, 0, 1));
        enabled += (e.reference == 0) != (e.expected == ACCT_OK);
    }
    WARD_CHECK(different == 17 && enabled == 12);
    return 0;
}

/* Each 12-case block contains seven single, nonempty lists, a
 * separators-only value, two missing users and two repeated options. */
static int list_cases(void)
{
    WARD_CHECK(sizeof(lists) / sizeof(*lists) == 36);
    size_t accepted = 0, rejected = 0, different = 0, stale = 0;
    for (size_t i = 0; i < sizeof(lists) / sizeof(*lists); ++i) {
        example e = lists[i];
        size_t sample = i % 12;
        e.expected = sample < 7                               ? ACCT_OK
                     : i < 12 && (sample == 8 || sample == 9) ? ACCT_NOT_FOUND
                                                              : ACCT_FORMAT;
        stale += !e.reference && bits(e.members) != bits(e.companion);
        if (i >= 24) {
            e.added = e.members;
            e.members = "a";
        } else {
            WARD_CHECK(e.extra == 1002);
            e.extra = 0;
        }
        WARD_CHECK(!run(&e, 1) && !run(&e, 0));
        WARD_CHECK(!e.reference || e.expected != ACCT_OK);
        if (e.expected == ACCT_OK)
            ++accepted;
        else if (e.reference)
            ++rejected;
        else
            ++different;
    }
    WARD_CHECK(accepted == 21 && rejected == 6 && different == 9 && stale == 28);
    return 0;
}

/* Four forms for each action. Only explicit empty replacement requests
 * a clear. A malformed append must not partially rename or renumber. */
static int combined_cases(void)
{
    WARD_CHECK(sizeof(combined) / sizeof(*combined) == 12);
    for (size_t i = 0; i < sizeof(combined) / sizeof(*combined); ++i) {
        example e = combined[i];
        WARD_CHECK(e.reference == 0);
        e.expected = i % 4 == 3 ? ACCT_OK : ACCT_FORMAT;
        e.base = i / 4 == 1 ? 1000 : 1004;
        e.aux = 1002;
        e.members = i / 4 == 1 ? "" : "a";
        WARD_CHECK(!run(&e, 1) && !run(&e, 0));
    }
    return 0;
}

/* HOST status and rejection phase are independent of the Linux result.
 * Unknown members fail candidate validation on replace/create (FORMAT)
 * or member selection on append (NOT_FOUND). Both map to exit 10. */
static int edit_cases(void)
{
    static const char *const lists[] = {"b",  "ab", "cbd", "bca", "bc", "bc", "bc", NULL,
                                        NULL, NULL, NULL,  NULL,  "",   "bc", NULL, NULL};
    static const unsigned ids[] = {1003, 1007, 999};
    static const acct_rc modify[] = {
        ACCT_OK,       ACCT_OK,       ACCT_OK,        ACCT_OK,        ACCT_OK,       ACCT_OK,
        ACCT_OK,       ACCT_OK,       ACCT_FORMAT,    ACCT_NOT_FOUND, ACCT_CONFLICT, ACCT_CONFLICT,
        ACCT_CONFLICT, ACCT_CONFLICT, ACCT_NOT_FOUND, ACCT_NOT_FOUND, ACCT_OK,       ACCT_OK,
        ACCT_OK,       ACCT_CONFLICT, ACCT_FORMAT,    ACCT_FORMAT,    ACCT_FORMAT,   ACCT_OK};
    size_t accepted[3] = {0}, different[3] = {0};
    WARD_CHECK(sizeof(edits) / sizeof(*edits) == 96);
    for (size_t i = 0; i < sizeof(edits) / sizeof(*edits); ++i) {
        example e = edits[i];
        size_t block = i < 48 ? 0 : i < 72 ? 1 : 2;
        e.base = 1000;
        e.aux = 1002;
        e.members = "a";
        if (!block) {
            e.setup = SYS_FIRST;
            e.added = lists[i % 16];
            e.extra = ids[i / 16];
            e.expected = e.added ? ACCT_OK : ACCT_FORMAT;
        } else if (block == 1) {
            size_t n = i - 48 + 1;
            e.expected = modify[n - 1];
            if (n == 3 || n == 6 || n == 19) {
                e.aux = 0;
                e.extra = n == 19 ? 1004 : 1002;
                e.added = n == 3 ? "a" : "ab";
            } else if (n == 4 || n == 5 || n == 24)
                e.members = n == 4 ? "b" : n == 5 ? "ab" : "";
            else if (n == 17)
                e.aux = 1004;
            else if (n == 18)
                e.base = 1004;
        } else {
            e.setup = SYS_FIRST;
            e.expected = ACCT_FORMAT;
        }
        WARD_CHECK(!run(&e, 1) && !run(&e, 0));
        WARD_CHECK(!e.reference || e.expected != ACCT_OK);
        accepted[block] += e.expected == ACCT_OK;
        different[block] += (e.reference == 0) != (e.expected == ACCT_OK);
    }
    WARD_CHECK(accepted[0] == 27 && accepted[1] == 12 && !accepted[2]);
    WARD_CHECK(different[0] == 15 && different[1] == 3 && different[2] == 17);
    return 0;
}

int main(void)
{
    for (size_t i = 0; i < sizeof(transcripts) / sizeof(transcripts[0]); i++)
        WARD_CHECK(!transcript(&transcripts[i], 0) && !transcript(&transcripts[i], 1));
    WARD_CHECK(!edit_cases());
    WARD_CHECK(!combined_cases());
    WARD_CHECK(!list_cases());
    WARD_CHECK(!system_cases());
    WARD_CHECK(!range_cases());
    size_t differ = 0, stale = 0, locks = 0, shared = 0, both = 0;
    WARD_CHECK(sizeof(numeric) / sizeof(*numeric) == 20);
    WARD_CHECK(sizeof(renames) / sizeof(*renames) == 16);
    for (int paired = 0; paired <= 1; ++paired) {
        for (size_t i = 0; i < sizeof(numeric) / sizeof(*numeric); ++i)
            WARD_CHECK(!run(&numeric[i], paired));
        for (size_t i = 0; i < sizeof(renames) / sizeof(*renames); ++i)
            WARD_CHECK(!run(&renames[i], paired));
    }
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
        WARD_CHECK(!exercise(e, e->setup != SINGLE, 0, 1) && !exercise(e, 0, 0, 1));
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
    WARD_CHECK(differ == 15 && both == 58 && stale == 27 && shared == 26 && locks == 5);
    printf("Linux and HOST decision differences %zu, Linux member set differences %zu, "
           "Linux failures with lock %zu\n",
           differ, stale, locks);
    return 0;
}
