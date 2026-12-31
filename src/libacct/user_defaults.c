#include "user_defaults.h"

#include <limits.h>
#include <string.h>

#define LIT(s) ((ac_span){(s), sizeof(s) - 1})

static const char *const keys[AC_UD_KEYS] = {
    [AC_UD_GROUP] = "GROUP",       [AC_UD_GROUPS] = "GROUPS",
    [AC_UD_HOME] = "HOME",         [AC_UD_INACTIVE] = "INACTIVE",
    [AC_UD_EXPIRE] = "EXPIRE",     [AC_UD_SHELL] = "SHELL",
    [AC_UD_SKEL] = "SKEL",         [AC_UD_CREATE_MAIL] = "CREATE_MAIL_SPOOL",
    [AC_UD_LOG_INIT] = "LOG_INIT", [AC_UD_USRSKEL] = "USRSKEL"};

static int equals(ac_span s, const char *str)
{
    return s.size == strlen(str) && !memcmp(s.data, str, s.size);
}

static ac_def_rc decimal(ac_span text, uint64_t max, uint64_t *result)
{
    if (!text.size)
        return AC_DEF_FORMAT;
    uint64_t value = 0;
    for (size_t i = 0; i < text.size; ++i) {
        unsigned digit = (unsigned)(unsigned char)text.data[i] - '0';
        if (digit > 9)
            return AC_DEF_FORMAT;
        if (value > (max - digit) / 10)
            return AC_DEF_RANGE;
        value = value * 10 + digit;
    }
    *result = value;
    return AC_DEF_OK;
}

static int expiry(ac_span text)
{
    static const unsigned days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const char *p = text.data;
    uint64_t y, m, d;
    if (!text.size)
        return 1;
    if (text.size != 10 || p[4] != '-' || p[7] != '-' || decimal((ac_span){p, 4}, 9999, &y) ||
        decimal((ac_span){p + 5, 2}, 12, &m) || decimal((ac_span){p + 8, 2}, 31, &d) || y < 1970 ||
        !m || !d)
        return 0;
    unsigned leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 1u : 0u;
    return d <= days[m - 1] + (m == 2 ? leap : 0u);
}

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
}

static int numeric_name(ac_span name)
{
    for (size_t i = 0; i < name.size; ++i)
        if (name.data[i] < '0' || name.data[i] > '9')
            return 0;
    return 1;
}

static ac_span gid_text(uint32_t gid, char digits[10])
{
    size_t pos = 10;
    do {
        digits[--pos] = (char)('0' + gid % 10);
        gid /= 10;
    } while (gid);
    return (ac_span){digits + pos, 10 - pos};
}

/* Recheck both directions even for a manually supplied index. GROUPS is
 * stored as GIDs and later expanded back to names by the creation adapter. */
static ac_def_rc resolve(const ac_scratch *index, ac_span name, uint32_t *gid)
{
    if (!ac_name_valid(name))
        return AC_DEF_FORMAT;
    int numeric = numeric_name(name);
    uint64_t number = 0;
    if (numeric) {
        if (name.size > 1 && name.data[0] == '0')
            return AC_DEF_FORMAT;
        ac_def_rc rc = decimal(name, UINT32_MAX - 1, &number);
        if (rc)
            return rc;
    }
    if (!index)
        return AC_DEF_MISSING;
    const ac_ref *match = NULL;
    for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
        const ac_ref *row = &index->rows[AC_GROUP][i];
        if (row->id >= UINT32_MAX || row->name.size > AC_LINE_BYTES || !ac_name_valid(row->name))
            return AC_DEF_ARGUMENT;
        if (numeric && same(row->name, name) && row->id != number)
            return AC_DEF_CONFLICT;
        if (numeric ? row->id == number : same(row->name, name))
            match = row;
    }
    if (!match)
        return AC_DEF_MISSING;
    char digits[10];
    ac_span key = gid_text((uint32_t)match->id, digits);
    if (numeric_name(match->name) && !same(match->name, key))
        return AC_DEF_CONFLICT;
    for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
        const ac_ref *row = &index->rows[AC_GROUP][i];
        int same_id = row->id == match->id;
        if (same_id != same(row->name, match->name) || (!same_id && same(row->name, key)))
            return AC_DEF_CONFLICT;
    }
    *gid = (uint32_t)match->id;
    return AC_DEF_OK;
}

static ac_def_rc memberships(const ac_scratch *index, ac_span s, ac_user_defaults *d)
{
    if (!s.size)
        return AC_DEF_OK;
    size_t start = 0;
    for (size_t pos = 0; pos <= s.size; ++pos) {
        if (pos < s.size && s.data[pos] != ',')
            continue;
        if (d->group_count == AC_MEMBERS)
            return AC_DEF_LIMIT;
        uint32_t gid = 0;
        ac_def_rc rc = resolve(index, (ac_span){s.data + start, pos - start}, &gid);
        if (rc)
            return rc;
        for (size_t j = 0; j < d->group_count; ++j)
            if (d->groups[j] == gid)
                return AC_DEF_DUPLICATE;
        d->groups[d->group_count++] = gid;
        start = pos + 1;
    }
    return AC_DEF_OK;
}

static ac_def_rc convert(const ac_scratch *index, ac_user_key key, ac_span s, ac_user_defaults *d)
{
    for (size_t i = 0; i < s.size; ++i) {
        unsigned char c = (unsigned char)s.data[i];
        if (c <= 32 || c == 127 || c == '#')
            return AC_DEF_FORMAT;
    }
    if (key == AC_UD_GROUP)
        return resolve(index, s, &d->group);
    if (key == AC_UD_GROUPS)
        return memberships(index, s, d);
    if (key == AC_UD_INACTIVE) {
        if (equals(s, "-1")) {
            d->inactive = -1;
            return AC_DEF_OK;
        }
        if (s.size > 1 && s.data[0] == '0')
            return AC_DEF_FORMAT;
        uint64_t days;
        ac_def_rc rc = decimal(s, INT64_MAX, &days);
        if (!rc)
            d->inactive = (int64_t)days;
        return rc;
    }
    if (key == AC_UD_EXPIRE)
        return expiry(s) ? AC_DEF_OK : AC_DEF_FORMAT;
    if (key == AC_UD_CREATE_MAIL || key == AC_UD_LOG_INIT) {
        int yes = equals(s, "yes");
        if (!yes && !equals(s, "no"))
            return AC_DEF_FORMAT;
        if (key == AC_UD_CREATE_MAIL)
            d->create_mail = yes;
        else
            d->log_init = yes;
        return AC_DEF_OK;
    }
    return (key == AC_UD_SHELL && !s.size) || ac_account_path(s) ? AC_DEF_OK : AC_DEF_FORMAT;
}

static int space(char c)
{
    return c == ' ' || c == '\t';
}

static int key_byte(char c, int first)
{
    if (c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
        return 1;
    return !first && ((c >= '0' && c <= '9') || c == '.' || c == '-');
}

static ac_def_rc setting(const ac_scratch *index, ac_span line, ac_user_defaults *d,
                         ac_user_issue *issue)
{
    size_t pos = 0;
    while (pos < line.size && space(line.data[pos]))
        ++pos;
    if (pos == line.size || line.data[pos] == '#')
        return AC_DEF_OK;
    size_t start = pos;
    while (pos < line.size && key_byte(line.data[pos], pos == start))
        ++pos;
    if (pos == start)
        return AC_DEF_FORMAT;
    ac_span key = {line.data + start, pos - start};
    while (pos < line.size && space(line.data[pos]))
        ++pos;
    if (pos == line.size || line.data[pos++] != '=')
        return AC_DEF_FORMAT;
    ac_user_key k = 0;
    while (k < AC_UD_KEYS && !equals(key, keys[k]))
        ++k;
    if (k == AC_UD_KEYS) {
        if (!d->warnings++)
            d->first_unknown = issue->line;
        return AC_DEF_OK;
    }
    issue->key = k;
    if (d->lines[k]) {
        issue->previous = d->lines[k];
        return AC_DEF_DUPLICATE;
    }

    /* A whitespace-delimited comment and all surrounding formatting remain
     * outside the replaceable span, even for an originally empty value. */
    size_t first = pos;
    while (pos < line.size && space(line.data[pos]))
        ++pos;
    start = pos;
    if (pos == first || pos == line.size || line.data[pos] != '#')
        while (pos < line.size && !space(line.data[pos]))
            ++pos;
    ac_span value = {line.data + (start == pos ? first : start), pos - start};
    while (pos < line.size && space(line.data[pos]))
        ++pos;
    if (pos < line.size && line.data[pos] != '#')
        return AC_DEF_FORMAT;
    /* Empty USRSKEL displays the built-in path. Keep its explicit source
     * line for home-delivery policy and never make the value editable. */
    if (k == AC_UD_USRSKEL && !value.size) {
        d->lines[k] = issue->line;
        return AC_DEF_OK;
    }
    ac_def_rc rc = convert(index, k, value, d);
    if (!rc) {
        d->values[k] = value;
        d->lines[k] = issue->line;
    }
    return rc;
}

static ac_def_rc parse(const ac_user_source *src, ac_user_defaults *d, ac_user_issue *issue)
{
    if (!src || !src->source || (!src->file.data && src->file.size) || !src->login ||
        !src->login->source || (unsigned)src->mail_default > AC_UD_MAIL_YES ||
        (src->index && src->index->used[AC_GROUP] > AC_ROWS))
        return AC_DEF_ARGUMENT;
    if (src->file.size > AC_LINE_BYTES)
        return AC_DEF_LIMIT;
    const ac_def_value mask = src->login->values[AC_DEF_UMASK];
    const ac_def_value mode = src->login->values[AC_DEF_HOME_MODE];
    if (mask.value > 0777 || mode.value > 0777)
        return AC_DEF_RANGE;
    *d = (ac_user_defaults){.source = src->source,
                            .login_source = src->login->source,
                            .group = 1000,
                            .inactive = -1,
                            .create_mail = src->mail_default == AC_UD_MAIL_YES,
                            .log_init = 1,
                            .values = {[AC_UD_GROUP] = LIT("1000"),
                                       [AC_UD_GROUPS] = LIT(""),
                                       [AC_UD_HOME] = LIT("/home"),
                                       [AC_UD_INACTIVE] = LIT("-1"),
                                       [AC_UD_EXPIRE] = LIT(""),
                                       [AC_UD_SHELL] = LIT(""),
                                       [AC_UD_SKEL] = LIT("/etc/skel"),
                                       [AC_UD_USRSKEL] = LIT("/usr/etc/skel"),
                                       [AC_UD_LOG_INIT] = LIT("yes"),
                                       [AC_UD_CREATE_MAIL] = src->mail_default == AC_UD_MAIL_YES
                                                                 ? LIT("yes")
                                                                 : LIT("no")},
                            .mask = mask.origin ? (unsigned)mask.value : 022u,
                            .mask_line = mask.line,
                            .mode_line = mode.line};
    d->home_mode = mode.origin ? (unsigned)mode.value : (0777u & ~d->mask);
    ac_span file = src->file;
    for (size_t pos = 0, line = 1; pos < file.size; ++line) {
        *issue = (ac_user_issue){.key = AC_UD_KEYS, .line = line};
        size_t start = pos;
        while (pos < file.size && file.data[pos] != '\n' && file.data[pos] != '\r') {
            unsigned char c = (unsigned char)file.data[pos++];
            if ((c < 32 && c != '\t') || c == 127)
                return AC_DEF_FORMAT;
        }
        ac_span text = {file.data + start, pos - start};
        if (pos < file.size && file.data[pos++] == '\r' &&
            (pos == file.size || file.data[pos++] != '\n'))
            return AC_DEF_FORMAT;
        ac_def_rc rc = setting(src->index, text, d, issue);
        if (rc)
            return rc;
    }
    if (!d->lines[AC_UD_CREATE_MAIL] && src->mail_default == AC_UD_MAIL_UNSET) {
        *issue = (ac_user_issue){.key = AC_UD_CREATE_MAIL};
        return AC_DEF_MISSING;
    }
    return AC_DEF_OK;
}

ac_def_rc ac_user_defaults_read(const ac_user_source *src, ac_user_defaults *out,
                                ac_user_issue *issue)
{
    ac_user_issue where = {.key = AC_UD_KEYS};
    ac_user_defaults parsed;
    ac_def_rc rc = out ? parse(src, &parsed, &where) : AC_DEF_ARGUMENT;
    if (out)
        *out = rc ? (ac_user_defaults){0} : parsed;
    if (issue)
        *issue = rc ? where : (ac_user_issue){0};
    return rc;
}

static const struct {
    char short_name;
    char long_name[sizeof("expiredate")];
    ac_user_key key;
} options[] = {{'b', "base-dir", AC_UD_HOME},
               {'e', "expiredate", AC_UD_EXPIRE},
               {'f', "inactive", AC_UD_INACTIVE},
               {'g', "gid", AC_UD_GROUP},
               {'s', "shell", AC_UD_SHELL}};

_Static_assert(AC_UD_KEYS < sizeof(unsigned) * CHAR_BIT,
               "selection mask must hold all useradd keys");

static ac_user_key option(ac_span token, ac_span *value)
{
    *value = (ac_span){0};
    if (token.size < 2 || token.data[0] != '-')
        return AC_UD_KEYS;
    for (size_t j = 0; j < sizeof(options) / sizeof(options[0]); ++j) {
        size_t offset = 2;
        if (token.data[1] == '-') {
            size_t n = strlen(options[j].long_name);
            offset += n;
            if (token.size < offset || memcmp(token.data + 2, options[j].long_name, n))
                continue;
            if (token.size > offset) {
                if (token.data[offset] != '=')
                    continue;
                ++offset;
                *value = (ac_span){token.data + offset, token.size - offset};
            }
        } else {
            if (token.data[1] != options[j].short_name)
                continue;
            if (token.size > offset)
                *value = (ac_span){token.data + offset, token.size - offset};
        }
        return options[j].key;
    }
    return AC_UD_KEYS;
}

typedef struct {
    ac_span values[AC_UD_KEYS];
    unsigned selected;
    char group[10];
} changes;

static ac_def_rc arguments(const ac_scratch *index, const ac_span *argv, size_t argc,
                           changes *patch, ac_user_issue *issue)
{
    if (!argv || !argc)
        return AC_DEF_ARGUMENT;
    if (argc > 2 + 2 * (sizeof(options) / sizeof(options[0])))
        return AC_DEF_LIMIT;
    size_t bytes = 0;
    for (size_t i = 0; i < argc; ++i) {
        issue->argument = i + 1;
        if (!argv[i].data)
            return AC_DEF_ARGUMENT;
        if (argv[i].size > AC_LINE_BYTES - bytes)
            return AC_DEF_LIMIT;
        bytes += argv[i].size;
        if (memchr(argv[i].data, 0, argv[i].size))
            return AC_DEF_FORMAT;
    }
    issue->argument = 1;
    if (!equals(argv[0], "useradd"))
        return AC_DEF_UNSUPPORTED;
    int defaults = 0;
    ac_user_defaults typed = {0};
    for (size_t i = 1; i < argc; ++i) {
        ac_span token = argv[i];
        *issue = (ac_user_issue){.key = AC_UD_KEYS, .argument = i + 1};
        if (equals(token, "-D") || equals(token, "--defaults")) {
            if (defaults)
                return AC_DEF_DUPLICATE;
            defaults = 1;
            continue;
        }
        ac_span value;
        ac_user_key key = option(token, &value);
        if (key == AC_UD_KEYS)
            return AC_DEF_UNSUPPORTED;
        issue->key = key;
        if (patch->selected & (1u << key))
            return AC_DEF_DUPLICATE;
        if (!value.data) {
            if (++i == argc)
                return AC_DEF_MISSING;
            issue->argument = i + 1;
            value = argv[i];
        }
        ac_def_rc rc = convert(index, key, value, &typed);
        if (rc)
            return rc;
        if (key == AC_UD_GROUP)
            value = gid_text(typed.group, patch->group);
        patch->values[key] = value;
        patch->selected |= 1u << key;
    }
    *issue = (ac_user_issue){.key = AC_UD_KEYS};
    return defaults ? AC_DEF_OK : AC_DEF_MISSING;
}

typedef struct {
    char *dest;
    size_t used;
} writer;

/* The aggregate input and argv each fit in AC_LINE_BYTES. Even a dry run
 * including defaults and key names must fit in the size counter. */
_Static_assert(AC_LINE_BYTES <= SIZE_MAX / 4, "HOST output size counter too small");
static void emit(writer *w, ac_span bytes)
{
    if (w->dest && bytes.size)
        memcpy(w->dest + w->used, bytes.data, bytes.size);
    w->used += bytes.size;
}

static void emit_key(writer *w, ac_user_key k, ac_span value)
{
    emit(w, (ac_span){keys[k], strlen(keys[k])});
    emit(w, LIT("="));
    emit(w, value);
    emit(w, LIT("\n"));
}

static size_t render(char *destination, ac_span file, const ac_user_defaults *old,
                     const changes *patch)
{
    writer w = {.dest = destination};
    unsigned pending = patch->selected;
    if (!pending) {
        /* Output order follows shadow. Existing key numbers and edit
         * selection bits remain independent of the new display field. */
        static const ac_user_key order[] = {
            AC_UD_GROUP, AC_UD_GROUPS, AC_UD_HOME,    AC_UD_INACTIVE,    AC_UD_EXPIRE,
            AC_UD_SHELL, AC_UD_SKEL,   AC_UD_USRSKEL, AC_UD_CREATE_MAIL, AC_UD_LOG_INIT};
        _Static_assert(sizeof(order) / sizeof(*order) == AC_UD_KEYS, "useradd -D display keys");
        for (size_t i = 0; i < AC_UD_KEYS; ++i)
            emit_key(&w, order[i], old->values[order[i]]);
        return w.used;
    }

    /* Visit at most five distinct replacement spans in original file order.
     * Only explicitly present keys have spans referencing the source file. */
    size_t cursor = 0;
    for (;;) {
        ac_user_key next = AC_UD_KEYS;
        for (ac_user_key k = 0; k < AC_UD_KEYS; ++k)
            if ((pending & (1u << k)) && old->lines[k] &&
                (next == AC_UD_KEYS || old->lines[k] < old->lines[next]))
                next = k;
        if (next == AC_UD_KEYS)
            break;
        ac_span prev = old->values[next];
        size_t start = (size_t)(prev.data - file.data);
        emit(&w, (ac_span){file.data + cursor, start - cursor});
        emit(&w, patch->values[next]);
        cursor = start + prev.size;
        pending &= ~(1u << next);
    }
    if (cursor < file.size)
        emit(&w, (ac_span){file.data + cursor, file.size - cursor});
    if (file.size && file.data[file.size - 1] != '\n')
        emit(&w, LIT("\n"));
    for (ac_user_key k = 0; k < AC_UD_KEYS; ++k)
        if (pending & (1u << k))
            emit_key(&w, k, patch->values[k]);
    return w.used;
}

ac_def_rc ac_user_defaults_command(const ac_user_source *src, const ac_span *argv, size_t argc,
                                   char *destination, size_t capacity, ac_user_result *out,
                                   ac_user_issue *issue)
{
    ac_user_issue where = {.key = AC_UD_KEYS};
    if (out)
        *out = (ac_user_result){0};
    ac_user_defaults old;
    ac_def_rc rc = (out && destination) ? parse(src, &old, &where) : AC_DEF_ARGUMENT;
    changes patch = {0};
    if (!rc) {
        where = (ac_user_issue){.key = AC_UD_KEYS};
        rc = arguments(src->index, argv, argc, &patch, &where);
    }
    if (!rc) {
        size_t needed = render(NULL, src->file, &old, &patch);
        if (needed > capacity || needed > AC_LINE_BYTES) {
            rc = AC_DEF_LIMIT;
        } else {
            render(destination, src->file, &old, &patch);
            *out = (ac_user_result){patch.selected ? AC_UD_EDIT : AC_UD_SHOW, old.source,
                                    old.login_source, patch.selected, needed};
        }
    }
    if (issue)
        *issue = rc ? where : (ac_user_issue){0};
    return rc;
}
