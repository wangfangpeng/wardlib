#include "command.h"

#include <string.h>

typedef enum {
    UID,
    GID,
    RENAME,
    COMMENT,
    HOME_PATH,
    SHELL,
    GROUPS,
    ADD_MEMBER,
    REMOVE_MEMBER,
    MEMBERS,
    ADMINS,
    LAST,
    MINIMUM,
    MAXIMUM,
    WARNING,
    INACTIVE,
    EXPIRE,
    BASE_DIR,
    LOCK_USER,
    RANGE_KEY,
    SKEL,
    LIST,
    MAKE_HOME,
    NO_LOG_INIT,
    GROUP_FORCE,
    GROUP_APPEND,
    ISO,
    READ_ONLY,
    RESET,
    APPEND,
    REMOVE,
    SYSTEM,
    NO_HOME,
    NO_GROUP,
    OWN_GROUP,
    SORT,
    QUIET,
    OPTIONS
} key;

typedef struct {
    int present;
    ac_span value;
} option;

typedef struct {
    ac_cmd_tool cmd;
    ac_span target;
    ac_cmd_binding *binding;
    ac_cmd_list *list;
    int planning, group_usage, workspace;
    option opts[OPTIONS];
} parsed;

/* Only actions representable in the isolated image or as a typed read/reset
 * intent are admitted. In particular there is no generic fallback for -p,
 * alternate roots, account provisioning side effects or interactive editing. */
static const struct {
    ac_cmd_tool cmd;
    char short_name;
    const char *long_name;
    key k;
} accepted[] = {{AC_TOOL_USERADD, 'u', "uid", UID},
                {AC_TOOL_USERADD, 'b', "base-dir", BASE_DIR},
                {AC_TOOL_USERADD, 'r', "system", SYSTEM},
                {AC_TOOL_GROUPADD, 'r', "system", SYSTEM},
                {AC_TOOL_USERADD, 'N', "no-user-group", NO_GROUP},
                {AC_TOOL_USERADD, 'U', "user-group", OWN_GROUP},
                {AC_TOOL_USERADD, 'M', "no-create-home", NO_HOME},
                {AC_TOOL_USERADD, 'l', "no-log-init", NO_LOG_INIT},
                {AC_TOOL_USERADD, 'K', "key", RANGE_KEY},
                {AC_TOOL_GROUPADD, 'K', "key", RANGE_KEY},
                {AC_TOOL_USERADD, 'g', "gid", GID},
                {AC_TOOL_USERADD, 'c', "comment", COMMENT},
                {AC_TOOL_USERADD, 'd', "home-dir", HOME_PATH},
                {AC_TOOL_USERADD, 's', "shell", SHELL},
                {AC_TOOL_USERADD, 'G', "groups", GROUPS},
                {AC_TOOL_USERMOD, 'G', "groups", GROUPS},
                {AC_TOOL_USERMOD, 'a', "append", APPEND},
                {AC_TOOL_USERMOD, 'r', "remove", REMOVE},
                {AC_TOOL_USERMOD, 'd', "home", HOME_PATH},
                {AC_TOOL_USERMOD, 's', "shell", SHELL},
                {AC_TOOL_USERMOD, 'c', "comment", COMMENT},
                {AC_TOOL_USERADD, 'e', "expiredate", EXPIRE},
                {AC_TOOL_USERADD, 'f', "inactive", INACTIVE},
                {AC_TOOL_USERMOD, 'u', "uid", UID},
                {AC_TOOL_USERMOD, 'g', "gid", GID},
                {AC_TOOL_USERMOD, 'l', "login", RENAME},
                {AC_TOOL_USERMOD, 'e', "expiredate", EXPIRE},
                {AC_TOOL_USERMOD, 'f', "inactive", INACTIVE},
                {AC_TOOL_GROUPADD, 'f', "force", GROUP_FORCE},
                {AC_TOOL_GROUPADD, 'g', "gid", GID},
                {AC_TOOL_GROUPADD, 'U', "users", MEMBERS},
                {AC_TOOL_GROUPMOD, 'a', "append", GROUP_APPEND},
                {AC_TOOL_GROUPMOD, 'g', "gid", GID},
                {AC_TOOL_GROUPMOD, 'U', "users", MEMBERS},
                {AC_TOOL_GROUPMOD, 'n', "new-name", RENAME},
                {AC_TOOL_CHAGE, 'd', "lastday", LAST},
                {AC_TOOL_CHAGE, 'm', "mindays", MINIMUM},
                {AC_TOOL_CHAGE, 'M', "maxdays", MAXIMUM},
                {AC_TOOL_CHAGE, 'W', "warndays", WARNING},
                {AC_TOOL_CHAGE, 'I', "inactive", INACTIVE},
                {AC_TOOL_CHAGE, 'E', "expiredate", EXPIRE},
                {AC_TOOL_CHAGE, 'l', "list", LIST},
                {AC_TOOL_CHAGE, 'i', "iso8601", ISO},
                {AC_TOOL_GPASSWD, 'a', "add", ADD_MEMBER},
                {AC_TOOL_GPASSWD, 'd', "delete", REMOVE_MEMBER},
                {AC_TOOL_GPASSWD, 'A', "administrators", ADMINS},
                {AC_TOOL_GPASSWD, 'M', "members", MEMBERS},
                {AC_TOOL_PWCK, 'r', "read-only", READ_ONLY},
                {AC_TOOL_PWCK, 'q', "quiet", QUIET},
                {AC_TOOL_PWCK, 's', "sort", SORT},
                {AC_TOOL_GRPCK, 's', "sort", SORT},
                {AC_TOOL_GRPCK, 'S', "silence-warnings", QUIET},
                {AC_TOOL_GRPCK, 'r', "read-only", READ_ONLY},
                {AC_TOOL_FAILLOCK, 0, "user", LOCK_USER},
                {AC_TOOL_FAILLOCK, 0, "reset", RESET}};

static int equals(ac_span s, const char *text)
{
    size_t n = strlen(text);
    return s.size == n && !memcmp(s.data, text, n);
}

static ac_cmd_tool command(ac_span s)
{
    static const char *const names[AC_TOOL_BOUND] = {"useradd",  "usermod",  "userdel", "groupadd",
                                                     "groupmod", "groupdel", "chage",   "gpasswd",
                                                     "pwck",     "grpck",    "faillock"};
    for (size_t i = 0; i < AC_TOOL_BOUND; ++i)
        if (equals(s, names[i]))
            return (ac_cmd_tool)i;
    return AC_TOOL_BOUND;
}

static int append_users(ac_cmd_tool cmd, ac_span flag)
{
    return cmd == AC_TOOL_GROUPMOD && equals(flag, "-aU");
}

int ac_cmd_option_arity(ac_span tool, ac_span flag)
{
    if (!tool.data || !flag.data || flag.size < 2 || flag.data[0] != '-')
        return -1;
    if (equals(tool, "chpasswd"))
        return equals(flag, "-c") || equals(flag, "--crypt-method") || equals(flag, "-s") ||
                       equals(flag, "--sha-rounds")
                   ? 1
                   : -1;
    ac_cmd_tool cmd = command(tool);
    if (append_users(cmd, flag))
        return 1;
    for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); ++i) {
        if (accepted[i].cmd != cmd)
            continue;
        if (flag.data[1] == '-'
                ? equals((ac_span){flag.data + 2, flag.size - 2}, accepted[i].long_name)
                : (flag.size == 2 && flag.data[1] == accepted[i].short_name))
            return accepted[i].k < LIST;
    }
    return -1;
}

int ac_cmd_takes_next(ac_span tool, ac_span flag)
{
    return ac_cmd_option_arity(tool, flag) == 1;
}

acct_rc ac_cmd_validate_argv(const ac_span *argv, size_t argc)
{
    if (!argv || !argc)
        return ACCT_INVALID;
    if (argc > AC_CMD_ARGS)
        return ACCT_LIMIT;
    size_t left = AC_LINE_BYTES;
    for (size_t i = 0; i < argc; ++i) {
        if (!argv[i].data)
            return ACCT_INVALID;
        if (argv[i].size > left)
            return ACCT_LIMIT;
        if (memchr(argv[i].data, 0, argv[i].size))
            return ACCT_FORMAT;
        left -= argv[i].size;
    }
    return ACCT_OK;
}

static acct_rc name_ok(ac_span s)
{
    if (s.size > AC_ID_NAME_MAX)
        return ACCT_LIMIT;
    if (!ac_name_valid(s) || memchr(s.data, '/', s.size) || equals(s, ".") || equals(s, ".."))
        return ACCT_FORMAT;
    return ACCT_OK;
}

static acct_rc members(ac_span value, ac_cmd_list *list)
{
    if (!value.size)
        return ACCT_OK; /* Explicit empty replacement clears the list. */
    ac_span strict[AC_MEMBERS];
    ac_span *seen = list ? list->items : strict;
    size_t start = 0, count = 0, fields = 0;
    for (size_t i = 0; i <= value.size; ++i) {
        if (i < value.size && value.data[i] != ',')
            continue;
        /* Bound the input, including duplicates and empty fields. */
        if (fields++ == AC_MEMBERS)
            return ACCT_LIMIT;
        ac_span part = {value.data + start, i - start};
        start = i + 1;
        if (list && !part.size)
            continue;
        acct_rc rc = name_ok(part);
        if (rc != ACCT_OK)
            return rc;
        size_t j = 0;
        while (j < count &&
               (seen[j].size != part.size || memcmp(seen[j].data, part.data, part.size)))
            ++j;
        if (j == count)
            seen[count++] = part;
        else if (!list)
            return ACCT_FORMAT;
    }
    if (list)
        list->count = count;
    /* Separators alone cannot silently clear membership. */
    return count ? ACCT_OK : ACCT_FORMAT;
}

static acct_rc decimal(ac_span s, uint64_t max, uint64_t *out)
{
    if (!s.size)
        return ACCT_FORMAT;
    uint64_t n = 0;
    for (size_t i = 0; i < s.size; ++i) {
        unsigned char c = (unsigned char)s.data[i];
        if (c < '0' || c > '9')
            return ACCT_FORMAT;
        unsigned digit = (unsigned)(c - '0');
        if (n > max / 10 || (n == max / 10 && digit > max % 10))
            return ACCT_LIMIT;
        n = n * 10 + digit;
    }
    *out = n;
    return ACCT_OK;
}

static uint64_t leap_days(uint64_t through)
{
    return through / 4 - through / 100 + through / 400;
}

/* Four-digit Gregorian dates, no locale, current date or local timezone. */
static acct_rc iso_date(ac_span text, char storage[20], ac_span *out)
{
    static const unsigned char lengths[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const char *p = text.data;
    uint64_t year, month, day;
    if (text.size != 10 || p[4] != '-' || p[7] != '-' || decimal((ac_span){p, 4}, 9999, &year) ||
        decimal((ac_span){p + 5, 2}, 12, &month) || decimal((ac_span){p + 8, 2}, 31, &day) ||
        !month || !day)
        return ACCT_FORMAT;
    if (year < 1970)
        return ACCT_UNSUPPORTED;
    uint64_t leap = leap_days(year) - leap_days(year - 1);
    if (day > lengths[month - 1] + (month == 2 ? leap : 0))
        return ACCT_FORMAT;
    uint64_t n = (year - 1970) * 365 + leap_days(year - 1) - leap_days(1969) + day - 1;
    for (size_t i = 1; i < month; ++i)
        n += lengths[i - 1] + (i == 2 ? leap : 0);
    size_t start = 20;
    do {
        storage[--start] = (char)('0' + n % 10);
        n /= 10;
    } while (n);
    *out = (ac_span){storage + start, 20 - start};
    return ACCT_OK;
}

static acct_rc age_value(key k, ac_span raw, ac_cmd_request *r, ac_span *out)
{
    int date = k == LAST || k == EXPIRE;
    if ((!raw.size && date) || (equals(raw, "-1") && (date || k == MAXIMUM || k == INACTIVE))) {
        *out = (ac_span){0};
        return ACCT_OK;
    }
    if (date && memchr(raw.data, '-', raw.size))
        return iso_date(raw, r->days[k == EXPIRE], out);
    uint64_t n;
    acct_rc rc = decimal(raw, INT64_MAX, &n);
    if (rc == ACCT_OK)
        *out = raw;
    return rc;
}

/* The allow-list is separate from login.defs. A zero is explicit. Only
 * maximum age supports the same disabled sentinel as chage -M. */
static acct_rc age_key(ac_cmd_binding *b, ac_span name, ac_span value)
{
    static const char *const keys[] = {"PASS_MIN_DAYS", "PASS_MAX_DAYS", "PASS_WARN_AGE"};
    for (unsigned j = 0; j < 3; ++j) {
        if (!equals(name, keys[j]))
            continue;
        if ((b->age_keys & (1u << j)) || !value.size || (value.size > 1 && value.data[0] == '0'))
            return ACCT_FORMAT;
        if (j == 1 && equals(value, "-1"))
            b->age[j] = -1;
        else {
            uint64_t n;
            acct_rc rc = decimal(value, INT64_MAX, &n);
            if (rc)
                return rc;
            b->age[j] = (int64_t)n;
        }
        b->age_keys |= 1u << j;
        return ACCT_OK;
    }
    return ACCT_UNSUPPORTED;
}

/* The legacy parser only narrows one ordinary allocation range. */
static acct_rc range_key(parsed *p, ac_span pair)
{
    if (!p->binding)
        return ACCT_UNSUPPORTED;
    const char *eq = memchr(pair.data, '=', pair.size);
    if (!eq || eq == pair.data)
        return ACCT_FORMAT;
    size_t n = (size_t)(eq - pair.data);
    ac_span name = {pair.data, n};
    int user = p->cmd == AC_TOOL_USERADD;
    ac_span value = {eq + 1, pair.size - n - 1};
    uint32_t *bound;
    if (equals(name, user ? "UID_MIN" : "GID_MIN"))
        bound = &p->binding->range_min;
    else if (equals(name, user ? "UID_MAX" : "GID_MAX"))
        bound = &p->binding->range_max;
    else if (user && p->workspace)
        return age_key(p->binding, name, value);
    else
        return ACCT_UNSUPPORTED;
    if (*bound || !value.size || value.data[0] == '0')
        return ACCT_FORMAT;
    uint64_t number;
    acct_rc rc = decimal(value, UINT32_MAX - 1, &number);
    if (rc)
        return rc;
    *bound = (uint32_t)number;
    return ACCT_OK;
}

static acct_rc consume(parsed *p, ac_span token, const ac_span *argv, size_t argc, size_t *i)
{
    /* Only the observed spellings combine options. Reuse the usual -U
     * parsing, including its duplicate-list and missing-value checks. */
    if (append_users(p->cmd, token)) {
        p->opts[GROUP_APPEND].present = 1;
        token = (ac_span){"-U", 2};
    }
    if (p->cmd == AC_TOOL_CHAGE && (equals(token, "-il") || equals(token, "-li"))) {
        if (p->opts[LIST].present || p->opts[ISO].present)
            return ACCT_FORMAT;
        p->opts[LIST].present = p->opts[ISO].present = 1;
        return ACCT_OK;
    }
    int long_form = token.data[1] == '-';
    size_t end = 2;
    if (long_form)
        while (end < token.size && token.data[end] != '=')
            ++end;
    key k = OPTIONS;
    for (size_t j = 0; j < sizeof(accepted) / sizeof(accepted[0]); ++j) {
        if (accepted[j].cmd != p->cmd)
            continue;
        if (long_form ? equals((ac_span){token.data + 2, end - 2}, accepted[j].long_name)
                      : token.data[1] == accepted[j].short_name) {
            k = accepted[j].k;
            break;
        }
    }
    /* Only the home planner and its dedicated archive path accept these keys.
     * A repeated -m is idempotent. Each -k must be valid before the
     * last value can replace it, regardless of option order. */
    if (p->planning && p->cmd == AC_TOOL_USERADD && k == OPTIONS) {
        ac_span spelling = {token.data + 2, end - 2};
        if (long_form ? equals(spelling, "create-home") : token.data[1] == 'm')
            k = MAKE_HOME;
        else if (long_form ? equals(spelling, "skel") : token.data[1] == 'k')
            k = SKEL;
    }
    if (k == OPTIONS) {
        /* -N is documented in some -U descriptions but rejected by
         * the observed tools. Unmapped valid options stay unclassified. */
        if ((p->cmd == AC_TOOL_GROUPMOD || p->cmd == AC_TOOL_GROUPADD) && equals(token, "-N"))
            p->group_usage = 1;
        return ACCT_UNSUPPORTED;
    }
    if (p->opts[k].present && k != MAKE_HOME && k != SKEL && k != GROUP_APPEND)
        return ACCT_FORMAT;
    ac_span value = {0};
    if (k < LIST) {
        if (end < token.size) {
            if (long_form)
                ++end;
            value = (ac_span){token.data + end, token.size - end};
        } else {
            if (*i + 1 >= argc)
                return ACCT_FORMAT;
            value = argv[++*i];
        }
    } else if (end < token.size) {
        if (p->cmd == AC_TOOL_GROUPMOD && k == GROUP_APPEND &&
            (long_form || (token.data[end] >= '0' && token.data[end] <= '9')))
            p->group_usage = 1;
        return ACCT_UNSUPPORTED; /* No general short option clusters. */
    }
    if (k == RANGE_KEY)
        return range_key(p, value);
    if (k == SKEL && !ac_account_path(value))
        return ACCT_FORMAT;
    p->opts[k] = (option){1, value};
    return ACCT_OK;
}

/* An option after surplus operands may determine the result instead.
 * Only classify those operands when no such option remains. */
static int trailing_option(const ac_span *argv, size_t argc, size_t start)
{
    for (size_t i = start; i < argc; ++i) {
        if (equals(argv[i], "--"))
            break;
        if (argv[i].size >= 2 && argv[i].data[0] == '-')
            return 1;
    }
    return 0;
}

static acct_rc parse_tokens(const ac_span *argv, size_t argc, parsed *p)
{
    p->cmd = command(argv[0]);
    if (p->cmd == AC_TOOL_BOUND)
        return ACCT_UNSUPPORTED;
    int flags = 1;
    for (size_t i = 1; i < argc; ++i) {
        ac_span token = argv[i];
        if (flags && equals(token, "--")) {
            flags = 0;
        } else if (flags && token.size >= 2 && token.data[0] == '-') {
            acct_rc rc = consume(p, token, argv, argc, &i);
            if (rc != ACCT_OK)
                return rc;
        } else {
            if (p->cmd == AC_TOOL_PWCK || p->cmd == AC_TOOL_GRPCK)
                return ACCT_UNSUPPORTED; /* Never inspect caller-selected paths. */
            if (p->cmd == AC_TOOL_FAILLOCK || p->target.data) {
                if ((p->cmd == AC_TOOL_GROUPMOD || p->cmd == AC_TOOL_GROUPADD ||
                     p->cmd == AC_TOOL_GROUPDEL) &&
                    (!flags || !trailing_option(argv, argc, i + 1)))
                    p->group_usage = 1;
                return ACCT_FORMAT;
            }
            p->target = token;
        }
    }
    if (p->cmd == AC_TOOL_FAILLOCK) {
        if (!p->opts[LOCK_USER].present)
            return ACCT_UNSUPPORTED;
        p->target = p->opts[LOCK_USER].value;
    }
    if (p->cmd == AC_TOOL_PWCK || p->cmd == AC_TOOL_GRPCK) {
        if (p->opts[SORT].present)
            return argc == 2 ? ACCT_OK : ACCT_FORMAT;
        return p->opts[READ_ONLY].present ? ACCT_OK : ACCT_UNSUPPORTED;
    }
    return name_ok(p->target);
}

static acct_rc append(ac_cmd_request *r, ac_change edit)
{
    if (r->count == ACCT_BATCH_MAX)
        return ACCT_LIMIT;
    edit.name = r->target;
    r->changes[r->count++] = edit;
    return ACCT_OK;
}

acct_rc ac_cmd_add_expiry(ac_cmd_request *r, ac_span text)
{
    if (!text.data || !r || r->kind != AC_CMD_EDIT || r->tool != AC_TOOL_USERADD ||
        r->count >= ACCT_BATCH_MAX)
        return ACCT_INVALID;
    for (size_t i = 0; i < r->count; ++i)
        if (r->changes[i].kind == AC_USER_AGE && r->changes[i].field == 8)
            return ACCT_CONFLICT;
    ac_change change = {.kind = AC_USER_AGE, .field = 8};
    acct_rc rc = iso_date(text, r->days[1], &change.value);
    return rc ? rc : append(r, change);
}

static acct_rc numeric_edits(const parsed *p, ac_cmd_request *r)
{
    const option *opt = p->opts;
    uint64_t uid = 0, gid = 0;
    if (opt[UID].present) {
        acct_rc rc = decimal(opt[UID].value, UINT32_MAX - 1, &uid);
        if (rc != ACCT_OK)
            return rc;
    }
    if (opt[GID].present) {
        acct_rc rc = decimal(opt[GID].value, UINT32_MAX - 1, &gid);
        if (rc == ACCT_OK && p->binding && opt[GID].value.size > 1 &&
            opt[GID].value.data[0] == '0' &&
            (p->cmd == AC_TOOL_USERADD || p->cmd == AC_TOOL_USERMOD))
            return ACCT_FORMAT;
        if (rc == ACCT_FORMAT && (p->cmd == AC_TOOL_USERADD || p->cmd == AC_TOOL_USERMOD) &&
            name_ok(opt[GID].value) == ACCT_OK) {
            if (!p->binding)
                return ACCT_UNSUPPORTED;
            p->binding->length = opt[GID].value.size;
            memcpy(p->binding->group, opt[GID].value.data, opt[GID].value.size);
            gid = UINT64_MAX;
            rc = ACCT_OK;
        }
        if (rc != ACCT_OK)
            return rc;
    }
    if (p->cmd == AC_TOOL_USERADD) {
        if (!opt[UID].present || !opt[GID].present) {
            if (!p->binding)
                return ACCT_UNSUPPORTED;
            p->binding->next = !opt[UID].present;
            p->binding->default_group = !opt[GID].present;
            if (p->binding->next)
                uid = UINT64_MAX;
            if (p->binding->default_group)
                gid = UINT64_MAX;
        }
        return append(r, (ac_change){.kind = AC_USER_CREATE, .id = uid, .primary = gid});
    }
    if (p->cmd == AC_TOOL_GROUPADD) {
        if (!opt[GID].present) {
            if (!p->binding)
                return ACCT_UNSUPPORTED;
            p->binding->next = 1;
            gid = UINT64_MAX;
        }
        return append(r, (ac_change){.kind = AC_GROUP_CREATE, .id = gid});
    }
    if (opt[UID].present) {
        acct_rc rc = append(r, (ac_change){.kind = AC_USER_ID, .id = uid});
        if (rc != ACCT_OK)
            return rc;
    }
    if (opt[GID].present)
        return append(r,
                      (ac_change){.kind = p->cmd == AC_TOOL_USERMOD ? AC_USER_PRIMARY : AC_GROUP_ID,
                                  .id = gid});
    return ACCT_OK;
}

/* A positional group name is never a GID. Existing names retain leading
 * zeroes, while groupadd cannot introduce an all-digit name. */
enum group_spelling { GROUP_OTHER, GROUP_DIGITS, GROUP_ORDINARY };

static enum group_spelling group_spelling(ac_span name)
{
    if (!name.size)
        return GROUP_OTHER;
    int numeric = 1;
    for (size_t i = 0; i < name.size; ++i) {
        unsigned char c = (unsigned char)name.data[i];
        if (c >= '0' && c <= '9')
            continue;
        numeric = 0;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i && c == '-') ||
            (i && c == '$' && i + 1 == name.size))
            continue;
        return GROUP_OTHER;
    }
    return numeric ? GROUP_DIGITS : GROUP_ORDINARY;
}

int ac_cmd_group_target(ac_span target)
{
    return target.data && !name_ok(target) && group_spelling(target) != GROUP_OTHER;
}

/* Only attribute a diagnostic to a pure numeric NEW name in the
 * observed forms. Keep duplicate options, malformed values, empty member
 * lists and same-name edits outside this classification. */
int ac_cmd_numeric_group_name(const ac_span *argv, size_t argc)
{
    ac_cmd_binding binding = {0};
    ac_cmd_list list = {0};
    parsed p = {.binding = &binding, .list = &list};
    if (ac_cmd_validate_argv(argv, argc) || parse_tokens(argv, argc, &p))
        return 0;
    if (p.cmd == AC_TOOL_GROUPADD) {
        for (size_t i = 0; i < OPTIONS; i++)
            if (p.opts[i].present && i != GROUP_FORCE && i != GID)
                return 0;
        uint64_t gid = 0;
        return group_spelling(p.target) == GROUP_DIGITS &&
               (!p.opts[GID].present || (!p.opts[GROUP_FORCE].present &&
                                         !decimal(p.opts[GID].value, UINT32_MAX - 1, &gid)));
    }
    if (p.cmd != AC_TOOL_GROUPMOD || !p.opts[RENAME].present)
        return 0;
    for (size_t i = 0; i < OPTIONS; i++)
        if (p.opts[i].present && i != RENAME && i != MEMBERS && i != GROUP_APPEND)
            return 0;
    if (p.opts[MEMBERS].present != p.opts[GROUP_APPEND].present ||
        (p.opts[GROUP_APPEND].present &&
         (!p.opts[MEMBERS].value.size || group_spelling(p.target) == GROUP_OTHER ||
          members(p.opts[MEMBERS].value, &list))))
        return 0;
    ac_span next = p.opts[RENAME].value;
    return !name_ok(next) && group_spelling(next) == GROUP_DIGITS &&
           (next.size != p.target.size || memcmp(next.data, p.target.data, next.size));
}

static acct_rc edits(const parsed *p, ac_cmd_request *r)
{
    const option *opt = p->opts;
    if (p->cmd == AC_TOOL_USERDEL || p->cmd == AC_TOOL_GROUPDEL)
        return append(
            r, (ac_change){.kind = p->cmd == AC_TOOL_USERDEL ? AC_USER_DROP : AC_GROUP_DROP});
    enum group_spelling spelling = GROUP_OTHER;
    if (p->cmd == AC_TOOL_GROUPADD || opt[GROUP_APPEND].present)
        spelling = group_spelling(p->target);
    if (p->cmd == AC_TOOL_GROUPADD && spelling == GROUP_DIGITS)
        return ACCT_FORMAT;
    if (opt[GROUP_APPEND].present &&
        (!opt[MEMBERS].present || !opt[MEMBERS].value.size || spelling == GROUP_OTHER))
        return ACCT_FORMAT;
    if (opt[GROUP_FORCE].present) {
        if (!p->binding)
            return ACCT_UNSUPPORTED;
        if (spelling != GROUP_ORDINARY)
            return ACCT_FORMAT;
        if (equals(p->target, "root"))
            return ACCT_DENIED;
        p->binding->group_force = 1;
    }
    if (p->binding && (p->binding->range_min || p->binding->range_max || p->binding->age_keys)) {
        if (opt[SYSTEM].present ||
            (p->binding->range_max && p->binding->range_min > p->binding->range_max))
            return ACCT_FORMAT;
    }
    if (opt[NO_LOG_INIT].present || opt[BASE_DIR].present || opt[SYSTEM].present ||
        opt[NO_HOME].present || opt[OWN_GROUP].present || opt[NO_GROUP].present) {
        if (!p->binding)
            return ACCT_UNSUPPORTED;
        if ((opt[BASE_DIR].present && !ac_account_path(opt[BASE_DIR].value)) ||
            (opt[OWN_GROUP].present && (opt[NO_GROUP].present || opt[GID].present)) ||
            (opt[SYSTEM].present && (opt[INACTIVE].present || opt[EXPIRE].present)))
            return ACCT_FORMAT;
        p->binding->no_log_init = opt[NO_LOG_INIT].present;
        /* Validate both paths, but never append the account name to an
         * explicit home or emit a second edit for the unused base. */
        p->binding->base = opt[BASE_DIR].present && !opt[HOME_PATH].present;
        p->binding->system = opt[SYSTEM].present;
        p->binding->no_home = opt[NO_HOME].present;
        p->binding->no_group = opt[NO_GROUP].present;
        p->binding->own_group = opt[OWN_GROUP].present;
    }
    acct_rc rc = numeric_edits(p, r);
    if (rc != ACCT_OK)
        return rc;
    if (opt[ADD_MEMBER].present || opt[REMOVE_MEMBER].present) {
        if (opt[ADD_MEMBER].present == opt[REMOVE_MEMBER].present || opt[MEMBERS].present ||
            opt[ADMINS].present)
            return ACCT_FORMAT;
        int adding = opt[ADD_MEMBER].present;
        ac_span name = opt[adding ? ADD_MEMBER : REMOVE_MEMBER].value;
        rc = name_ok(name);
        if (rc)
            return rc;
        return append(r, (ac_change){.kind = adding ? AC_GROUP_ADD_MEMBER : AC_GROUP_REMOVE_MEMBER,
                                     .value = name});
    }
    if ((opt[APPEND].present || opt[REMOVE].present) &&
        (!opt[GROUPS].present || !opt[GROUPS].value.size ||
         (opt[APPEND].present && opt[REMOVE].present)))
        return ACCT_FORMAT;
    if (opt[GROUPS].present) {
        rc = members(opt[GROUPS].value, NULL);
        if (rc)
            return rc;
        ac_change_kind kind = opt[APPEND].present   ? AC_USER_APPEND_GROUPS
                              : opt[REMOVE].present ? AC_USER_REMOVE_GROUPS
                                                    : AC_USER_GROUPS;
        rc = append(r, (ac_change){.kind = kind, .value = opt[GROUPS].value});
        if (rc)
            return rc;
    }
    if (p->binding && p->binding->base) {
        rc = append(r, (ac_change){.kind = AC_USER_HOME, .value = opt[BASE_DIR].value});
        if (rc)
            return rc;
    }
    for (size_t i = HOME_PATH; i <= SHELL; ++i) {
        if (!opt[i].present)
            continue;
        if (!ac_account_path(opt[i].value))
            return ACCT_FORMAT;
        rc = append(r, (ac_change){.kind = i == HOME_PATH ? AC_USER_HOME : AC_USER_SHELL,
                                   .value = opt[i].value});
        if (rc)
            return rc;
    }
    if (opt[COMMENT].present) {
        ac_span comment = opt[COMMENT].value;
        for (size_t i = 0; i < comment.size; ++i) {
            unsigned char c = (unsigned char)comment.data[i];
            if (c == ':' || c < 32 || c == 127)
                return ACCT_FORMAT;
        }
        rc = append(r, (ac_change){.kind = AC_USER_COMMENT, .value = comment});
        if (rc)
            return rc;
    }
    for (size_t k = MEMBERS; k <= EXPIRE; ++k) {
        if (!opt[k].present)
            continue;
        ac_change edit = {0};
        if (k == MEMBERS || k == ADMINS) {
            edit.kind = k == ADMINS                 ? AC_GROUP_ADMINS
                        : opt[GROUP_APPEND].present ? AC_GROUP_APPEND_MEMBERS
                                                    : AC_GROUP_MEMBERS;
            edit.value = opt[k].value;
            int compat = k == MEMBERS && (p->cmd == AC_TOOL_GROUPMOD || p->cmd == AC_TOOL_GROUPADD);
            rc = members(edit.value, compat ? p->list : NULL);
        } else {
            edit.kind = AC_USER_AGE;
            edit.field = (unsigned)(3 + k - LAST);
            rc = age_value((key)k, opt[k].value, r, &edit.value);
        }
        if (rc != ACCT_OK)
            return rc;
        rc = append(r, edit);
        if (rc != ACCT_OK)
            return rc;
    }
    /* All earlier edits address the original name. */
    if (opt[RENAME].present) {
        ac_span name = opt[RENAME].value;
        rc = name_ok(name);
        if (rc != ACCT_OK)
            return rc;
        /* A same-name edit preserves an existing spelling. It cannot
         * create a new all-digit key or change its leading zeroes. */
        if (p->cmd == AC_TOOL_GROUPMOD && group_spelling(name) == GROUP_DIGITS &&
            (name.size != p->target.size || memcmp(name.data, p->target.data, name.size)))
            return ACCT_FORMAT;
        return append(r,
                      (ac_change){.kind = p->cmd == AC_TOOL_USERMOD ? AC_USER_NAME : AC_GROUP_NAME,
                                  .value = opt[RENAME].value});
    }
    return r->count ? ACCT_OK : ACCT_UNSUPPORTED;
}

static acct_rc translate(const parsed *p, ac_cmd_request *r)
{
    r->target = p->target;
    r->scope = (p->cmd == AC_TOOL_GROUPADD || p->cmd == AC_TOOL_GROUPMOD ||
                p->cmd == AC_TOOL_GROUPDEL || p->cmd == AC_TOOL_GPASSWD || p->cmd == AC_TOOL_GRPCK)
                   ? ACCT_GROUPS
                   : ACCT_ACCOUNTS;
    r->tool = p->cmd;
    r->role = ACCT_ADMIN;
    if (p->cmd == AC_TOOL_PWCK || p->cmd == AC_TOOL_GRPCK) {
        if (p->opts[SORT].present) {
            r->kind = AC_CMD_EDIT;
            r->sort = 1;
            return ACCT_OK;
        }
        r->quiet = p->opts[QUIET].present;
        r->kind = p->cmd == AC_TOOL_PWCK ? AC_CMD_CHECK_USERS : AC_CMD_CHECK_GROUPS;
        return ACCT_OK;
    }
    if (p->cmd == AC_TOOL_FAILLOCK) {
        r->kind = AC_CMD_QUERY_FAILURE;
        if (p->opts[RESET].present)
            r->kind = AC_CMD_RESET_FAILURE;
        return ACCT_OK;
    }
    if (p->opts[LIST].present) {
        for (size_t k = LAST; k <= EXPIRE; ++k)
            if (p->opts[k].present)
                return ACCT_FORMAT;
        r->kind = AC_CMD_LIST_AGE;
        r->role = ACCT_INSPECT;
        r->iso8601 = p->opts[ISO].present;
        return ACCT_OK;
    }
    if (p->opts[ISO].present)
        return ACCT_UNSUPPORTED;
    r->kind = AC_CMD_EDIT;
    return edits(p, r);
}

acct_rc ac_cmd_parse(const ac_span *argv, size_t argc, ac_cmd_request *out)
{
    return ac_cmd_parse_bound(argv, argc, out, NULL);
}

static acct_rc parse_mode(int workspace, const ac_span *argv, size_t argc, ac_cmd_request *out,
                          ac_cmd_binding *binding, ac_home_intent *home, ac_cmd_list *list,
                          ac_group_error *error)
{
    if (error)
        *error = AC_GERR_NONE;
    if (list)
        *list = (ac_cmd_list){0};
    if (binding)
        *binding = (ac_cmd_binding){0};
    if (!out)
        return ACCT_INVALID;
    *out = (ac_cmd_request){0};
    acct_rc checked = ac_cmd_validate_argv(argv, argc);
    if (checked)
        return checked;
    if (home && !equals(argv[0], "useradd"))
        return ACCT_UNSUPPORTED;
    parsed p = {.binding = binding, .list = list, .planning = home != NULL, .workspace = workspace};
    acct_rc rc = parse_tokens(argv, argc, &p);
    if (rc && p.group_usage && error)
        *error = AC_GERR_USAGE;
    if (!rc && home &&
        ((p.opts[MAKE_HOME].present && p.opts[NO_HOME].present) ||
         (p.opts[SKEL].present && !p.opts[MAKE_HOME].present)))
        rc = ACCT_FORMAT;
    if (rc == ACCT_OK)
        rc = translate(&p, out);
    if (rc != ACCT_OK) {
        *out = (ac_cmd_request){0};
        if (binding)
            *binding = (ac_cmd_binding){0};
        if (list)
            *list = (ac_cmd_list){0};
    } else if (home) {
        *home = (ac_home_intent){.name = p.target,
                                 .directory = p.opts[HOME_PATH].value,
                                 .base = binding->base ? p.opts[BASE_DIR].value : (ac_span){0},
                                 .skel = p.opts[SKEL].value,
                                 .make_home = p.opts[MAKE_HOME].present,
                                 .no_home = binding->no_home,
                                 .system = binding->system};
    }
    return rc;
}

static acct_rc parse_request(const ac_span *argv, size_t argc, ac_cmd_request *out,
                             ac_cmd_binding *binding, ac_home_intent *home, ac_cmd_list *list,
                             ac_group_error *error)
{
    return parse_mode(0, argv, argc, out, binding, home, list, error);
}

acct_rc ac_cmd_workspace_creation(const ac_span *argv, size_t argc, ac_cmd_request *out,
                                  ac_cmd_binding *binding, ac_cmd_list *list, ac_home_intent *home)
{
    if (!binding || !home)
        return ACCT_INVALID;
    *home = (ac_home_intent){0};
    return parse_mode(1, argv, argc, out, binding, home, list, NULL);
}

acct_rc ac_cmd_parse_bound(const ac_span *argv, size_t argc, ac_cmd_request *out,
                           ac_cmd_binding *binding)
{
    return parse_request(argv, argc, out, binding, NULL, NULL, NULL);
}

acct_rc ac_cmd_parse_dispatch(const ac_span *argv, size_t argc, ac_cmd_request *out,
                              ac_cmd_binding *binding, ac_cmd_list *list, ac_group_error *error)
{
    return parse_request(argv, argc, out, binding, NULL, list, error);
}

acct_rc ac_cmd_parse_creation(const ac_span *argv, size_t argc, ac_cmd_request *out,
                              ac_cmd_binding *binding, ac_cmd_list *list)
{
    ac_home_intent intent;
    if (!binding)
        return ACCT_INVALID;
    return parse_request(argv, argc, out, binding, &intent, list, NULL);
}

acct_rc ac_cmd_home_options(const ac_span *argv, size_t argc, ac_home_intent *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_home_intent){0};
    ac_cmd_request request;
    ac_cmd_binding binding;
    return parse_request(argv, argc, &request, &binding, out, NULL, NULL);
}
