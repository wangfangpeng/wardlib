#include "cli.h"
#include "command.h"
#include "defaults.h"

#include <string.h>

/* Fixed synthetic ranges only. No platform reservation, system group force
 * permission, implicit home I/O or alternate root is granted here. */
enum { SYS_FIRST = 995, SYS_LAST = 999, FIRST_ID = 1000, LAST_ID = 60000 };
_Static_assert(CLI_BATCH == (int)ACCT_BATCH_MAX, "the projection must hold a full batch");

static ac_span text(const char *s)
{
    return (ac_span){s, strlen(s)};
}

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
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

static int in_range(uint64_t id, int system)
{
    return system ? id >= SYS_FIRST && id <= SYS_LAST : id >= FIRST_ID && id <= LAST_ID;
}

static int allocate(const ac_scratch *index, ac_kind table, uint64_t lo, uint64_t hi, int groupadd,
                    uint64_t *id)
{
    int system = lo == SYS_FIRST;
    ac_def_key k = table == AC_PASSWD ? (system ? AC_DEF_SYS_UID_MIN : AC_DEF_UID_MIN)
                                      : (system ? AC_DEF_SYS_GID_MIN : AC_DEF_GID_MIN);
    ac_defaults defs = {.source = 1};
    defs.values[k] = (ac_def_value){lo, 0, AC_DEF_PRODUCT};
    defs.values[k + 1] = (ac_def_value){hi, 0, AC_DEF_PRODUCT};
    ac_alloc_request req = {.table = table,
                            .system = (unsigned)system,
                            .mode = AC_ALLOC_NEXT,
                            .id_ceiling = LAST_ID,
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
    if (ac_defaults_allocate(&defs, index, &req, &candidate))
        return 4;
    *id = candidate;
    return 0;
}

static int primary(const ac_cmd_binding *b, const ac_scratch *index, int system, uint64_t *gid)
{
    const ac_ref *row = b->length ? find(index, AC_GROUP, (ac_span){b->group, b->length})
                                  : by_id(index, AC_GROUP, *gid);
    if (!row || !in_range(row->id, system))
        return 6;
    *gid = row->id;
    return 0;
}

static int creation(const ac_cmd_binding *b, const ac_scratch *index, ac_change *c,
                    cli_request *out)
{
    ac_kind table = c->kind == AC_USER_CREATE ? AC_PASSWD : AC_GROUP;
    /* AG-05.2. Ordinary force never authorizes a system-group override. */
    if (b->system && (b->group_force || b->range_min || b->range_max))
        return 2;
    uint64_t lo = b->system ? SYS_FIRST : (b->range_min ? b->range_min : FIRST_ID);
    uint64_t hi = b->system ? SYS_LAST : (b->range_max ? b->range_max : LAST_ID);
    if (!in_range(lo, b->system) || !in_range(hi, b->system) || lo > hi ||
        (!b->next && (c->id < lo || c->id > hi)))
        return 4;
    const ac_ref *old = find(index, table, c->name);
    if (old) {
        if (!b->group_force)
            return 9;
        if (old->id < lo || old->id > hi)
            return 4;
        out->mode = CLI_UNCHANGED;
        return 0;
    }
    if (b->next || by_id(index, table, c->id)) {
        if (!b->next && !b->group_force)
            return 4;
        if (allocate(index, table, lo, hi, table == AC_GROUP, &c->id))
            return 4;
    }
    if (table == AC_GROUP)
        return 0;
    if (!b->default_group)
        return primary(b, index, b->system, &c->primary);
    if (b->no_group)
        return 2;
    if (find(index, AC_GROUP, c->name))
        return 9;
    /* The private group and user must be prepared and committed together. */
    if (allocate(index, AC_GROUP, b->system ? SYS_FIRST : FIRST_ID, b->system ? SYS_LAST : LAST_ID,
                 0, &c->primary))
        return 4;
    return append(out, (ac_change){.kind = AC_GROUP_CREATE, .id = c->primary});
}

static int members(const ac_cmd_list *list, const ac_scratch *index, cli_request *out, ac_change *c)
{
    size_t used = 0;
    for (size_t i = 0; i < list->count; ++i) {
        ac_span part = list->items[i];
        if (!find(index, AC_PASSWD, part))
            return 10;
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
static int group_names(const ac_scratch *index, ac_span names, const cli_request *op)
{
    for (size_t start = 0; start < names.size;) {
        size_t end = start;
        while (end < names.size && names.data[end] != ',')
            ++end;
        ac_span item = {names.data + start, end - start};
        if (!find(index, AC_GROUP, item) &&
            !(op->count && op->changes[0].kind == AC_GROUP_CREATE && same(item, op->target)))
            return 6;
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

static int translate(const ac_cmd_request *request, const ac_cmd_binding *binding,
                     const ac_cmd_list *list, const ac_scratch *index, cli_request *out)
{
    out->target = request->target;
    if (request->kind == AC_CMD_QUERY_FAILURE || request->kind == AC_CMD_RESET_FAILURE) {
        out->mode = request->kind == AC_CMD_QUERY_FAILURE ? CLI_FAIL_QUERY : CLI_FAIL_CLEAR;
        return 0;
    }
    if (!index)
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
    if (request->kind != AC_CMD_EDIT || !request->count || binding->no_log_init ||
        same(out->target, text("root")))
        return 2;

    int group = request->scope == ACCT_GROUPS;
    ac_kind table = group ? AC_GROUP : AC_PASSWD;
    const ac_ref *target = find(index, table, out->target);
    if (!target && request->tool != AC_TOOL_GROUPADD && request->tool != AC_TOOL_USERADD)
        return 6;
    int home = 0;
    for (size_t i = 0; i < request->count; ++i) {
        ac_change c = request->changes[i];
        switch (c.kind) {
        case AC_GROUP_CREATE:
        case AC_USER_CREATE: {
            int rc = creation(binding, index, &c, out);
            if (rc || out->mode == CLI_UNCHANGED)
                return rc;
            break;
        }
        case AC_GROUP_ID:
        case AC_USER_ID:
            if (!target || !in_range(target->id, target->id < FIRST_ID) ||
                !in_range(c.id, target->id < FIRST_ID) ||
                (target->id != c.id && by_id(index, table, c.id)))
                return 4;
            break;
        case AC_USER_PRIMARY:
            if (!target || primary(binding, index, target->id < FIRST_ID, &c.id))
                return 6;
            break;
        case AC_USER_GROUPS:
        case AC_USER_APPEND_GROUPS:
        case AC_USER_REMOVE_GROUPS:
            if (group_names(index, c.value, out))
                return 6;
            break;
        case AC_GROUP_NAME:
        case AC_USER_NAME:
            if (!same(c.name, c.value) && find(index, table, c.value))
                return 9;
            break;
        case AC_GROUP_DROP:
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
            home = 1;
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
    if (request->tool == AC_TOOL_USERADD) {
        if (!home) {
            ac_change def = {.kind = AC_USER_HOME};
            if (home_field(out, text("/home"), &def.value) || append(out, def))
                return 2;
        }
        if (binding->system)
            return 0;
        static const char *const ages[] = {"0", "90", "7"};
        for (unsigned j = 0; j < 3; ++j)
            if (append(out,
                       (ac_change){.kind = AC_USER_AGE, .field = 4 + j, .value = text(ages[j])}))
                return 2;
    }
    return 0;
}

int cli_parse(const char *tool, char *const *args, size_t n, const ac_scratch *index,
              cli_request *out)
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
        if (ac_cmd_parse_creation(argv, n + 1, &request, &binding, &list) ||
            ac_cmd_home_options(argv, n + 1, &home))
            return 2;
        if (home.make_home) {
            /* Only the effective default paths qualify. The library derives
             * workspace-relative components independently from the target. */
            if (home.system || (home.skel.size && !same(home.skel, text("/etc/skel"))) ||
                (home.base.size && !same(home.base, text("/home"))))
                return 2;
            if (home.directory.size &&
                (home.directory.size != 6 + home.name.size ||
                 memcmp(home.directory.data, "/home/", 6) ||
                 memcmp(home.directory.data + 6, home.name.data, home.name.size)))
                return 2;
            out->make_home = 1;
        }
    } else if (ac_cmd_parse_dispatch(argv, n + 1, &request, &binding, &list, &error)) {
        return ac_cmd_numeric_group_name(argv, n + 1) ? 3 : 2;
    }
    return translate(&request, &binding, &list, index, out);
}
