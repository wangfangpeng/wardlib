#include "cli.h"
#include "command.h"
#include "defaults.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Fixed synthetic ranges only. Neither an argument nor a settings file
 * grants a system group force permission. */
_Static_assert(CLI_BATCH == (int)ACCT_BATCH_MAX, "the projection must hold a full batch");

int cli_allowed_operand(ac_span value)
{
    return ac_cmd_group_target(value);
}

static ac_span text(const char *s)
{
    return (ac_span){s, strlen(s)};
}

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
}

/* shadow reads these command-line integers with base detection. Do not
 * broaden login.defs, ID allocation, chage, or the private model grammar. */
static int age_number(ac_span value, int64_t *result)
{
    if (same(value, text("-1"))) {
        *result = -1;
        return 1;
    }
    size_t i = value.size && value.data[0] == '+' ? 1u : 0u;
    unsigned base = 10;
    if (i < value.size && value.data[i] == '0') {
        base = 8;
        if (i + 1 < value.size && (value.data[i + 1] == 'x' || value.data[i + 1] == 'X')) {
            i += 2;
            base = 16;
        }
    }
    if (i == value.size)
        return 0;
    int64_t number = 0;
    for (; i < value.size; ++i) {
        unsigned char c = (unsigned char)value.data[i];
        unsigned digit;
        if (c >= '0' && c <= '9')
            digit = c - '0';
        else if (c >= 'A' && c <= 'F')
            digit = c - 'A' + 10;
        else if (c >= 'a' && c <= 'f')
            digit = c - 'a' + 10;
        else
            return 0;
        if (digit >= base || number > (INT64_MAX - digit) / base)
            return 0;
        number = number * base + digit;
    }
    *result = number;
    return 1;
}

/* Only consume known age keys. Pass UID bounds to the ordinary grammar
 * unchanged so a repeated or out-of-range allocation key is still denied. */
static int age_override(ac_span pair, cli_age_keys *ages, cli_request *out)
{
    static const char *const keys[] = {"PASS_MIN_DAYS", "PASS_MAX_DAYS", "PASS_WARN_AGE"};
    if (!pair.data || !pair.size)
        return 2;
    const char *eq = memchr(pair.data, '=', pair.size);
    ac_span key = {pair.data, eq ? (size_t)(eq - pair.data) : pair.size};
    for (unsigned j = 0; j < 3; ++j) {
        if (!same(key, text(keys[j])))
            continue;
        if (!eq) {
            out->issue.cause = CLI_BAD_KEY_PAIR;
            return 3;
        }
        if (!age_number((ac_span){eq + 1, pair.size - key.size - 1}, &ages->values[j]))
            return 2;
        ages->keys |= 1u << j;
        return 0;
    }
    return -1;
}

/* Compact whole options, never isolated tokens. In particular a comment,
 * a -k path or anything after -- cannot supply a request-local override.
 * argc, bytes and every discarded occurrence are checked before projection. */
int cli_user_options(ac_span *argv, size_t *count, const cli_config *cfg, cli_request *out,
                     cli_age_keys *days)
{
    if (!count || !cfg || !out || ac_cmd_validate_argv(argv, *count) ||
        !same(argv[0], text("useradd")))
        return 2;
    int defaults = days == NULL;
    if (defaults &&
        (*count < 2 || (!same(argv[1], text("-D")) && !same(argv[1], text("--defaults")))))
        return 2;
    size_t used = defaults ? 2u : 1u;
    ac_span base[2];
    size_t base_count = 0;
    cli_age_keys ages = {0};
    for (size_t i = used; i < *count; ++i) {
        ac_span token = argv[i];
        if (same(token, text("--"))) {
            while (i < *count)
                argv[used++] = argv[i++];
            break;
        }
        if (token.size < 2 || token.data[0] != '-') {
            argv[used++] = token;
            continue;
        }
        int full = token.data[1] == '-';
        size_t end = 2;
        if (full)
            while (end < token.size && token.data[end] != '=')
                ++end;
        ac_span flag = {token.data, end};
        int arity = ac_cmd_option_arity(argv[0], flag);
        if (same(flag, text("-m")) || same(flag, text("--create-home")))
            arity = 0;
        if (same(flag, text("-k")) || same(flag, text("--skel")))
            arity = 1;
        if (arity < 0 || (!arity && end != token.size))
            return 2;
        int detached = arity && end == token.size;
        ac_span value = {0};
        if (detached) {
            if (++i == *count)
                return 2;
            value = argv[i];
        } else if (arity) {
            end += full ? 1u : 0u;
            value = (ac_span){token.data + end, token.size - end};
        }
        if (same(flag, text("-K")) || same(flag, text("--key"))) {
            int rc = age_override(value, &ages, out);
            if (rc > 0)
                return rc;
            if (!rc)
                continue;
        }
        if (defaults && (same(flag, text("-b")) || same(flag, text("--base-dir")))) {
            /* Only -D -b may repeat. Validate a superseded path just as
             * strictly as the final typed default, including file delimiters. */
            if (base_count &&
                (!ac_account_path(base[1]) || memchr(base[1].data, ' ', base[1].size) ||
                 memchr(base[1].data, '#', base[1].size)))
                return 3;
            base[0] = token;
            base[1] = value;
            base_count = detached ? 2u : 1u;
            continue;
        }
        argv[used++] = token;
        if (detached)
            argv[used++] = value;
    }
    for (size_t i = 0; i < base_count; ++i)
        argv[used++] = base[i];
    if (ages.keys) {
        int64_t minimum =
            (ages.keys & 1u) ? ages.values[0] : (int64_t)cfg->login.values[AC_DEF_PASS_MIN].value;
        int64_t maximum =
            (ages.keys & 2u) ? ages.values[1] : (int64_t)cfg->login.values[AC_DEF_PASS_MAX].value;
        if ((maximum >= 0 && minimum > maximum) || (defaults && used != 2))
            return 2;
    }
    if (days)
        *days = ages;
    *count = used;
    return 0;
}

static const ac_ref *find(const ac_scratch *index, ac_kind table, ac_span name)
{
    for (size_t i = 0; i < index->used[table]; ++i)
        if (same(name, index->rows[table][i].name))
            return &index->rows[table][i];
    return NULL;
}

static const ac_ref *by_id(const ac_scratch *index, ac_kind table, uint64_t id)
{
    for (size_t i = 0; i < index->used[table]; ++i)
        if (index->rows[table][i].id == id)
            return &index->rows[table][i];
    return NULL;
}

static int append(cli_request *out, ac_change c)
{
    if (out->count == CLI_BATCH)
        return 2;
    c.name = out->target;
    out->changes[out->count++] = c;
    return 0;
}

static const ac_def_value *bounds(const cli_config *cfg, ac_kind table, int system)
{
    ac_def_key k = table == AC_PASSWD ? (system ? AC_DEF_SYS_UID_MIN : AC_DEF_UID_MIN)
                                      : (system ? AC_DEF_SYS_GID_MIN : AC_DEF_GID_MIN);
    return &cfg->login.values[k];
}

static int in_range(const cli_config *cfg, ac_kind table, uint64_t id, int system)
{
    const ac_def_value *pair = bounds(cfg, table, system);
    return id >= pair[0].value && id <= pair[1].value;
}

/* The caller supplies the exact argument or a single grammar-checked list
 * item, never the account row that proved the conflict. Reject unprintable
 * names and punctuation outside the ordinary group identifier grammar. */
static void group_name(cli_request *out, cli_error_cause cause, ac_span operand)
{
    if (operand.size < sizeof(out->issue.name) && ac_cmd_group_target(operand)) {
        memcpy(out->issue.name, operand.data, operand.size);
        out->issue.name[operand.size] = '\0';
        out->issue.cause = cause;
    }
}

static ac_def_rc allocate(const ac_scratch *index, ac_kind table, uint64_t lo, uint64_t hi,
                          int system, int groupadd, uint64_t *id)
{
    ac_def_key k = table == AC_PASSWD ? (system ? AC_DEF_SYS_UID_MIN : AC_DEF_UID_MIN)
                                      : (system ? AC_DEF_SYS_GID_MIN : AC_DEF_GID_MIN);
    ac_defaults defs = {.source = 1};
    defs.values[k] = (ac_def_value){lo, 0, AC_DEF_PRODUCT};
    defs.values[k + 1] = (ac_def_value){hi, 0, AC_DEF_PRODUCT};
    ac_alloc_request req = {.table = table,
                            .system = (unsigned)system,
                            .mode = AC_ALLOC_NEXT,
                            .id_ceiling = CLI_LAST,
                            .row_limit = AC_ROWS,
                            .probe_limit = AC_ROWS + 1};
    /* Only groupadd prefers the predecessor of the smallest in-range
     * system group. A private primary group starts from the upper bound. */
    if (system && groupadd) {
        uint64_t first = hi + 1;
        for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
            uint64_t gid = index->rows[AC_GROUP][i].id;
            if (gid >= lo && gid < first)
                first = gid;
        }
        if (first > lo && first <= hi) {
            req.mode = AC_ALLOC_HINT;
            req.candidate = (uint32_t)(first - 1);
        }
    }
    uint32_t candidate = 0;
    ac_def_rc rc = ac_defaults_allocate(&defs, index, &req, &candidate);
    if (!rc)
        *id = candidate;
    return rc;
}

static int primary(const cli_config *cfg, const ac_cmd_binding *b, const ac_scratch *index,
                   int system, uint64_t *gid, cli_request *out)
{
    const ac_ref *row = b->length ? find(index, AC_GROUP, (ac_span){b->group, b->length})
                                  : by_id(index, AC_GROUP, *gid);
    if (!row && b->length)
        group_name(out, CLI_GROUP_MISSING, (ac_span){b->group, b->length});
    if (!row || !in_range(cfg, AC_GROUP, row->id, system))
        return 6;
    *gid = row->id;
    return 0;
}

static int creation(const cli_config *cfg, const ac_cmd_binding *b, const ac_scratch *index,
                    ac_change *c, cli_request *out)
{
    ac_kind table = c->kind == AC_USER_CREATE ? AC_PASSWD : AC_GROUP;
    /* AG-05.2. Ordinary force never authorizes a system-group override. */
    if (b->system && (b->range_min || b->range_max))
        return 2;
    if (cfg->force || (b->system && b->group_force)) {
        if (!cfg->force || table != AC_GROUP || !b->system || !b->group_force)
            return 2;
        out->system_force = 1;
        out->requested_gid = b->next ? UINT64_MAX : c->id;
        int unchanged;
        ac_def_rc rc = ac_force_choose(cfg->force, &cfg->login, index, c->name, out->requested_gid,
                                       &c->id, &unchanged);
        if (rc)
            return rc == AC_DEF_CONFLICT || rc == AC_DEF_ARGUMENT ? 2 : 4;
        if (unchanged)
            out->mode = CLI_UNCHANGED;
        return 0;
    }
    const ac_def_value *pair = bounds(cfg, table, b->system);
    uint64_t lo = b->range_min ? b->range_min : pair[0].value;
    uint64_t hi = b->range_max ? b->range_max : pair[1].value;
    if (lo < pair[0].value || hi > pair[1].value || lo > hi ||
        (!b->next && (c->id < lo || c->id > hi)))
        return 4;
    const ac_ref *old = find(index, table, c->name);
    if (old) {
        if (!b->group_force) {
            group_name(out, table == AC_GROUP ? CLI_GROUP_DUPLICATE : CLI_DUPLICATE_USER, c->name);
            return 9;
        }
        if (old->id < lo || old->id > hi)
            return 4;
        out->mode = CLI_UNCHANGED;
        return 0;
    }
    if (b->next || by_id(index, table, c->id)) {
        if (!b->next && !b->group_force) {
            out->issue = (cli_error_info){
                .cause = table == AC_GROUP ? CLI_GROUP_OCCUPIED : CLI_UID_OCCUPIED, .gid = c->id};
            return 4;
        }
        ac_def_rc rc = allocate(index, table, lo, hi, b->system, table == AC_GROUP, &c->id);
        if (table == AC_GROUP && rc == AC_DEF_EXHAUSTED)
            out->issue.cause = CLI_GROUP_EXHAUSTED;
        if (rc)
            return 4;
    }
    if (table == AC_GROUP)
        return 0;
    const ac_def_value *private = &cfg->login.values[AC_DEF_USER_GROUPS];
    if (!b->default_group)
        return primary(cfg, b, index, b->system, &c->primary, out);
    if (b->no_group || (!b->own_group && private->origin && !private->value)) {
        c->primary = cfg->user.group;
        return primary(cfg, b, index, b->system, &c->primary, out);
    }
    if (find(index, AC_GROUP, c->name))
        return 9;
    /* The private group and user must be prepared and committed together. */
    pair = bounds(cfg, AC_GROUP, b->system);
    if (allocate(index, AC_GROUP, pair[0].value, pair[1].value, b->system, 0, &c->primary))
        return 4;
    return append(out, (ac_change){.kind = AC_GROUP_CREATE, .id = c->primary});
}

static int members(const ac_cmd_list *list, const ac_scratch *index, cli_request *out, ac_change *c)
{
    size_t used = 0;
    for (size_t i = 0; i < list->count; ++i) {
        ac_span part = list->items[i];
        if (!find(index, AC_PASSWD, part)) {
            group_name(out, CLI_GROUP_MEMBER, part);
            return 10;
        }
        if (part.size >= sizeof(out->members) - used)
            return 2;
        if (i)
            out->members[used++] = ',';
        memcpy(out->members + used, part.data, part.size);
        used += part.size;
    }
    c->value = (ac_span){out->members, used};
    return 0;
}

/* The grammar already rejected malformed fields. Resolve references before
 * reservation, including a private group created in this very batch. */
static int missing_name(const ac_scratch *index, ac_kind table, ac_span names, cli_request *op)
{
    for (size_t start = 0; start < names.size;) {
        size_t end = start;
        while (end < names.size && names.data[end] != ',')
            ++end;
        ac_span item = {names.data + start, end - start};
        if (!find(index, table, item) &&
            !(table == AC_GROUP && op->count && op->changes[0].kind == AC_GROUP_CREATE &&
              same(item, op->target))) {
            group_name(op, table == AC_GROUP ? CLI_GROUP_MISSING : CLI_MISSING_MEMBER, item);
            return 1;
        }
        start = end + 1;
    }
    return 0;
}

/* Materialize a metadata field only. This adapter never opens a home path. */
static int home_field(cli_request *out, ac_span base, ac_span *path)
{
    if (base.size >= sizeof(out->home) || out->target.size > sizeof(out->home) - base.size - 1)
        return 2;
    memcpy(out->home, base.data, base.size);
    out->home[base.size] = '/';
    memcpy(out->home + base.size + 1, out->target.data, out->target.size);
    *path = (ac_span){out->home, base.size + 1 + out->target.size};
    return 0;
}

static int specified(const ac_cmd_request *r, ac_change_kind kind, unsigned field)
{
    for (size_t i = 0; i < r->count; ++i)
        if (r->changes[i].kind == kind && r->changes[i].field == field)
            return 1;
    return 0;
}

static int add_days(cli_request *out, unsigned field, uint64_t value)
{
    char *buf = out->days[field - 3];
    int n = snprintf(buf, sizeof(out->days[0]), "%" PRIu64, value);
    if (n < 0 || (size_t)n >= sizeof(out->days[0]))
        return 2;
    return append(out, (ac_change){.kind = AC_USER_AGE, .field = field, .value = {buf, (size_t)n}});
}

/* Resolve supplementary group IDs against this snapshot only. Store names
 * in the executor projection so no borrowed view escapes into commit. */
static int user_defaults(const ac_cmd_request *request, const ac_cmd_binding *binding,
                         const ac_scratch *index, const cli_config *cfg, cli_request *out)
{
    const ac_user_defaults *d = &cfg->user;
    if (!specified(request, AC_USER_HOME, 0)) {
        ac_change def = {.kind = AC_USER_HOME};
        if (home_field(out, d->values[AC_UD_HOME], &def.value) || append(out, def))
            return 2;
    }
    ac_span shell = d->values[AC_UD_SHELL];
    if (shell.size && !specified(request, AC_USER_SHELL, 0)) {
        if (shell.size >= sizeof(out->shell))
            return 2;
        memcpy(out->shell, shell.data, shell.size);
        if (append(out, (ac_change){.kind = AC_USER_SHELL, .value = {out->shell, shell.size}}))
            return 2;
    }
    if (d->group_count && !specified(request, AC_USER_GROUPS, 0)) {
        size_t used = 0;
        for (size_t i = 0; i < d->group_count; ++i) {
            const ac_ref *row = by_id(index, AC_GROUP, d->groups[i]);
            if (!row || !row->id || row->name.size + (i != 0) > sizeof(out->members) - used)
                return 6;
            if (i)
                out->members[used++] = ',';
            memcpy(out->members + used, row->name.data, row->name.size);
            used += row->name.size;
        }
        if (append(out, (ac_change){.kind = AC_USER_GROUPS, .value = {out->members, used}}))
            return 2;
    }
    if (binding->system)
        return 0;
    if (d->inactive >= 0 && !specified(request, AC_USER_AGE, 7) &&
        add_days(out, 7, (uint64_t)d->inactive))
        return 2;
    int64_t days[3];
    for (unsigned j = 0; j < 3; ++j)
        days[j] = (binding->age_keys & (1u << j))
                      ? binding->age[j]
                      : (int64_t)cfg->login.values[AC_DEF_PASS_MIN + j].value;
    /* Check the complete pair, independent of argv ordering. */
    if (days[1] >= 0 && days[0] > days[1])
        return 2;
    for (unsigned j = 0; j < 3; ++j) {
        if (days[j] < 0) {
            if (append(out, (ac_change){.kind = AC_USER_AGE, .field = 4 + j}))
                return 2;
        } else if (add_days(out, 4 + j, (uint64_t)days[j]))
            return 2;
    }
    return 0;
}

/* Only a unique matching primary group with no other owner, member or
 * administrator is eligible. Both edits are made in the same operation. */
static int private_group(const ac_scratch *index, const ac_ref *target, cli_request *out)
{
    const ac_ref *group = find(index, AC_GROUP, out->target);
    if (!group || !group->id || group->id != target->primary)
        return 0;
    uint64_t own = 0;
    for (size_t i = 0; i < index->used[AC_PASSWD]; ++i) {
        const ac_ref *u = &index->rows[AC_PASSWD][i];
        if (u == target)
            own = UINT64_C(1) << i;
        else if (u->primary == group->id)
            return 0;
    }
    for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
        const ac_ref *g = &index->rows[AC_GROUP][i];
        if (g != group && g->id == group->id)
            return 0;
    }
    const ac_ref *protected = find(index, AC_GSHADOW, out->target);
    if (!own || (group->member_bits | own) != own ||
        (protected && (protected->admin_bits | own) != own))
        return 0;
    return append(out, (ac_change){.kind = AC_GROUP_DROP});
}

static int translate(const ac_cmd_request *request, const ac_cmd_binding *binding,
                     const ac_cmd_list *list, const ac_scratch *index, const cli_config *cfg,
                     cli_request *out)
{
    out->target = request->target;
    if (request->kind == AC_CMD_QUERY_FAILURE || request->kind == AC_CMD_RESET_FAILURE) {
        out->mode = request->kind == AC_CMD_QUERY_FAILURE ? CLI_FAIL_QUERY : CLI_FAIL_CLEAR;
        return 0;
    }
    if (!index || !cfg)
        return 2;
    if (request->kind == AC_CMD_CHECK_USERS || request->kind == AC_CMD_CHECK_GROUPS) {
        out->mode = CLI_CHECK;
        return 0;
    }
    if (request->kind == AC_CMD_LIST_AGE) {
        out->mode = CLI_AGE;
        out->iso = request->iso8601;
        return find(index, AC_PASSWD, out->target) ? 0 : 6;
    }
    if (request->kind != AC_CMD_EDIT || !request->count ||
        binding->no_log_init != out->no_log_init || same(out->target, text("root")))
        return 2;

    /* The index and edits always refer to one logical group. Storage
     * applies MAX_MEMBERS_PER_GROUP when publishing new group bytes. */
    int group = request->scope == ACCT_GROUPS;
    ac_kind table = group ? AC_GROUP : AC_PASSWD;
    const ac_ref *target = find(index, table, out->target);
    if (!target && request->tool != AC_TOOL_GROUPADD && request->tool != AC_TOOL_USERADD) {
        if (request->tool == AC_TOOL_GROUPMOD || request->tool == AC_TOOL_GROUPDEL)
            group_name(out, CLI_GROUP_MISSING, out->target);
        else if (request->tool == AC_TOOL_USERDEL || out->home_op == CLI_HOME_MOVE ||
                 out->home_op == CLI_HOME_REMOVE)
            group_name(out, CLI_MISSING_ACCOUNT, out->target);
        return 6;
    }
    for (size_t i = 0; i < request->count; ++i) {
        ac_change c = request->changes[i];
        switch (c.kind) {
        case AC_GROUP_CREATE:
        case AC_USER_CREATE: {
            int rc = creation(cfg, binding, index, &c, out);
            if (rc || out->mode == CLI_UNCHANGED)
                return rc;
            break;
        }
        case AC_GROUP_ID:
        case AC_USER_ID:
            if (!target || !in_range(cfg, table, target->id, target->id < CLI_FIRST) ||
                !in_range(cfg, table, c.id, target->id < CLI_FIRST))
                return 4;
            if (target->id != c.id && by_id(index, table, c.id)) {
                out->issue = (cli_error_info){.cause = table == AC_GROUP ? CLI_GROUP_OCCUPIED
                                                                         : CLI_UID_OCCUPIED,
                                              .gid = c.id};
                return 4;
            }
            break;
        case AC_USER_PRIMARY:
            if (!target || primary(cfg, binding, index, target->id < CLI_FIRST, &c.id, out))
                return 6;
            break;
        case AC_USER_GROUPS:
        case AC_USER_APPEND_GROUPS:
        case AC_USER_REMOVE_GROUPS:
            if (missing_name(index, AC_GROUP, c.value, out))
                return 6;
            break;
        case AC_GROUP_NAME:
        case AC_USER_NAME:
            /* The parser validates both names and appends a rename last.
             * A self-rename must not hide earlier UID, group or field edits. */
            if (c.kind == AC_USER_NAME && same(c.name, c.value)) {
                if (!cfg->allow_same_login || request->tool != AC_TOOL_USERMOD || !target ||
                    !target->id)
                    return 2;
                if (request->count == 1)
                    out->mode = CLI_UNCHANGED;
                continue;
            }
            if (!same(c.name, c.value) && find(index, table, c.value)) {
                group_name(out, table == AC_GROUP ? CLI_GROUP_DUPLICATE : CLI_DUPLICATE_USER,
                           c.value);
                return 9;
            }
            break;
        case AC_GROUP_DROP:
            if (!target)
                return 6;
            for (size_t j = 0; j < index->used[AC_PASSWD]; ++j)
                if (index->rows[AC_PASSWD][j].primary == target->id)
                    return 8;
            break;
        case AC_GROUP_MEMBERS:
        case AC_GROUP_APPEND_MEMBERS:
            if (list->count) {
                int rc = members(list, index, out, &c);
                if (rc)
                    return rc;
            }
            break;
        case AC_GROUP_ADMINS:
            if (!ACCT_GSHADOW)
                return 2;
            break;
        case AC_USER_HOME:
            if (binding->base && home_field(out, c.value, &c.value))
                return 2;
            break;
        case AC_USER_AGE:
            /* The parser can borrow UTC day strings from its local request. */
            if (c.field < 3 || c.field > 8 || c.value.size > sizeof(out->days[0]))
                return 2;
            if (c.value.size) {
                char *saved = out->days[c.field - 3];
                memcpy(saved, c.value.data, c.value.size);
                c.value.data = saved;
            }
            break;
        default:
            break;
        }
        if (append(out, c))
            return 2;
    }
    /* Ordinary gpasswd validates every member before reserving a receipt.
     * Keep option and build restrictions first. The executor still validates
     * the full plan on its bound snapshot. Delegation has a separate parser. */
    if (request->tool == AC_TOOL_GPASSWD) {
        for (size_t i = 0; i < request->count; ++i) {
            const ac_change *change = &request->changes[i];
            if ((change->kind == AC_GROUP_ADD_MEMBER || change->kind == AC_GROUP_REMOVE_MEMBER ||
                 change->kind == AC_GROUP_MEMBERS || change->kind == AC_GROUP_ADMINS) &&
                missing_name(index, AC_PASSWD, change->value, out)) {
                if (request->count == 1 && change->kind == AC_GROUP_REMOVE_MEMBER &&
                    out->issue.cause == CLI_MISSING_MEMBER && cli_allowed_operand(out->target) &&
                    out->target.size < sizeof(out->issue.group)) {
                    memcpy(out->issue.group, out->target.data, out->target.size);
                    out->issue.group[out->target.size] = '\0';
                    out->issue.cause = CLI_NOT_MEMBER;
                }
                return 3;
            }
        }
    }
    if (request->tool == AC_TOOL_USERADD)
        return user_defaults(request, binding, index, cfg, out);
    if (request->tool == AC_TOOL_USERDEL && target && cfg->login.values[AC_DEF_USER_GROUPS].value)
        return private_group(index, target, out);
    return 0;
}

/* Only retry an unsupported invocation. The regular grammar takes
 * precedence, including flags used as a comment or other option value.
 * Strip one delivery flag and reparse the remaining ordinary edit. */
static int physical(ac_span *argv, size_t argc, ac_cmd_request *request, ac_cmd_binding *binding,
                    ac_cmd_list *list, cli_request *out)
{
    int move = same(argv[0], text("usermod"));
    if (!move && !same(argv[0], text("userdel")))
        return 2;
    ac_span short_flag = text(move ? "-m" : "-r");
    ac_span long_flag = text(move ? "--move-home" : "--remove");
    size_t pos = 0;
    for (size_t i = 1; i < argc; ++i) {
        if (same(argv[i], text("--")))
            break;
        if (move && (same(argv[i], text("-d")) || same(argv[i], text("--home")))) {
            ++i;
            continue;
        }
        if (same(argv[i], short_flag) || same(argv[i], long_flag)) {
            if (pos)
                return 2;
            pos = i;
        }
    }
    if (!pos)
        return 2;
    memmove(argv + pos, argv + pos + 1, (argc - pos - 1) * sizeof(*argv));
    ac_group_error error;
    if (ac_cmd_parse_dispatch(argv, argc - 1, request, binding, list, &error) ||
        request->kind != AC_CMD_EDIT || request->count != 1 ||
        request->changes[0].kind != (move ? AC_USER_HOME : AC_USER_DROP))
        return 2;
    out->home_op = move ? CLI_HOME_MOVE : CLI_HOME_REMOVE;
    return 0;
}

/* Only bare ASCII words in a rejected date or number slot are printable.
 * Keep calendar or range failures and arbitrary text out of the diagnostic. */
int cli_bad_age_word(ac_span value)
{
    if (!ac_cmd_group_target(value))
        return 0;
    for (size_t i = 0; i < value.size; ++i) {
        unsigned char ch = (unsigned char)value.data[i];
        if (!(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && ch != '-')
            return 0;
    }
    return 1;
}

/* Classify only a rejected, unambiguous one-option edit. This cannot
 * authorize a command, change the parsed arguments, or echo a comment/path. */
static int rejected_edit(const ac_span *argv, size_t argc, cli_request *out)
{
    if (argc != 4 || !ac_cmd_group_target(argv[3]) || same(argv[3], text("root")))
        return 2;
    ac_span flag = argv[1], value = argv[2];
    if ((same(flag, text("-c")) || same(flag, text("--comment"))) &&
        memchr(value.data, ':', value.size)) {
        out->issue.cause = CLI_BAD_FIELD;
        return 3;
    }
    if ((same(flag, text("-s")) || same(flag, text("--shell"))) &&
        memchr(value.data, ':', value.size)) {
        out->issue.cause = CLI_BAD_SHELL;
        return 3;
    }
    int date = same(flag, text("-e")) || same(flag, text("--expiredate"));
    int inactive = same(flag, text("-f")) || same(flag, text("--inactive"));
    if ((!date && !inactive) || !cli_bad_age_word(value))
        return 2;
    group_name(out, date ? CLI_BAD_DATE : CLI_BAD_INACTIVE, value);
    return 3;
}

int cli_parse(const char *tool, char *const *args, size_t n, const ac_scratch *index,
              const cli_config *cfg, cli_request *out)
{
    *out = (cli_request){0};
    if (n >= AC_CMD_ARGS)
        return 2;
    ac_span argv[AC_CMD_ARGS] = {text(tool)};
    for (size_t i = 0; i < n; ++i)
        argv[i + 1] = text(args[i]);
    ac_cmd_request request;
    ac_cmd_binding binding;
    ac_cmd_list list;
    ac_group_error error;
    if (!strcmp(tool, "useradd")) {
        ac_home_intent home;
        cli_age_keys ages;
        size_t argc = n + 1;
        int rc = cli_user_options(argv, &argc, cfg, out, &ages);
        if (rc)
            return rc;
        if (ac_cmd_workspace_creation(argv, argc, &request, &binding, &list, &home))
            return argc == n + 1 ? rejected_edit(argv, argc, out) : 2;
        binding.age_keys = ages.keys;
        memcpy(binding.age, ages.values, sizeof(ages.values));
        /* Even a file that already disables log initialization cannot authorize
         * -l. Only a bound, explicit request adds the dedicated receipt bit. */
        if (binding.no_log_init) {
            if (!cfg->allow_no_log || !cfg->has_user || home.system)
                return 2;
            out->no_log_init = 1;
        }
        if (cfg->has_user && (cfg->user.create_mail || (cfg->user.log_init && !out->no_log_init))) {
            fputs("The workspace has no login-record or mail provider.\n", stderr);
            return 2;
        }
        if (!home.system && cfg->user.values[AC_UD_EXPIRE].size &&
            !specified(&request, AC_USER_AGE, 8) &&
            ac_cmd_add_expiry(&request, cfg->user.values[AC_UD_EXPIRE]))
            return 2;
        if (home.make_home ||
            (!home.no_home && !home.system && cfg->login.values[AC_DEF_CREATE_HOME].value)) {
            /* Reject a custom source before checking the primary. Even
             * the displayed default still needs the executor's check of
             * its source line and workspace before reservation. */
            if (cfg->user.lines[AC_UD_USRSKEL] &&
                !same(cfg->user.values[AC_UD_USRSKEL], text("/usr/etc/skel"))) {
                fputs("USRSKEL delivery is unavailable in this workspace.\n", stderr);
                return 2;
            }
            ac_span skel = home.skel.size ? home.skel : cfg->user.values[AC_UD_SKEL];
            unsigned mode = cfg->user.mode_line || cfg->user.mask_line ? cfg->user.home_mode : 0700;
            if (home.system || !cli_home_path(skel, 1) || mode > 0777 || (mode & 07722u) != 0700u)
                return 2;
            /* An omitted -k is resolved again by storage from the pinned
             * configuration. Only an explicit argv value can outlive it. */
            out->skel = home.skel;
            out->home_op = CLI_HOME_CREATE;
        }
    } else if (ac_cmd_parse_dispatch(argv, n + 1, &request, &binding, &list, &error)) {
        if (index && n == 1 && ac_cmd_group_target(argv[1])) {
            if (!strcmp(tool, "usermod") && !find(index, AC_PASSWD, argv[1])) {
                group_name(out, CLI_MISSING_ACCOUNT, argv[1]);
                return 6;
            }
            if (!strcmp(tool, "gpasswd") && !find(index, AC_GROUP, argv[1])) {
                group_name(out, CLI_MISSING_TARGET, argv[1]);
                return 3;
            }
        }
        if (!strcmp(tool, "usermod") && rejected_edit(argv, n + 1, out) == 3)
            return 3;
        if (ac_cmd_numeric_group_name(argv, n + 1))
            return 3;
        if (physical(argv, n + 1, &request, &binding, &list, out))
            return 2;
    }
    int rc = translate(&request, &binding, &list, index, cfg, out);
    if (rc || (out->home_op != CLI_HOME_CREATE && out->home_op != CLI_HOME_MOVE))
        return rc;
    for (size_t i = 0; i < out->count; ++i) {
        if (out->changes[i].kind != AC_USER_HOME)
            continue;
        if (cli_home_path(out->changes[i].value, 0))
            return 0;
        if (out->home_op == CLI_HOME_CREATE)
            out->rejected_home = out->changes[i].value;
        break;
    }
    return 2;
}

/* Transfer the grammar's single membership edit, never its broad admin
 * role. The monitor supplies independent authorization for this spelling. */
int cli_member_command(char *const *args, size_t n, ac_change *change)
{
    if (!change)
        return 2;
    *change = (ac_change){0};
    if (!args || !n || n >= AC_CMD_ARGS)
        return 2;
    ac_span argv[AC_CMD_ARGS] = {{"gpasswd", 7}};
    for (size_t i = 0; i < n; ++i) {
        if (!args[i])
            return 2;
        argv[i + 1] = text(args[i]);
    }
    ac_cmd_request r;
    if (ac_cmd_parse(argv, n + 1, &r) != ACCT_OK || r.tool != AC_TOOL_GPASSWD ||
        r.kind != AC_CMD_EDIT || r.count != 1 ||
        (r.changes[0].kind != AC_GROUP_ADD_MEMBER && r.changes[0].kind != AC_GROUP_REMOVE_MEMBER))
        return 2;
    *change = r.changes[0];
    return 0;
}
