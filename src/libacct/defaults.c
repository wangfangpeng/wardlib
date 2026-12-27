#include "defaults.h"

#include <string.h>

/* The other documented shadow 4.14.3 keys must not be reported as harmless
 * vendor extensions. Keep this inventory aligned with settings.tsv. */
static const char *const unsupported[] = {"CHFN_AUTH",
                                          "CHFN_RESTRICT",
                                          "CHSH_AUTH",
                                          "CONSOLE",
                                          "CONSOLE_GROUPS",
                                          "DEFAULT_HOME",
                                          "ENVIRON_FILE",
                                          "ENV_HZ",
                                          "ENV_PATH",
                                          "ENV_SUPATH",
                                          "ENV_TZ",
                                          "ERASECHAR",
                                          "FAILLOG_ENAB",
                                          "FAIL_DELAY",
                                          "FAKE_SHELL",
                                          "FTMP_FILE",
                                          "HMAC_CRYPTO_ALGO",
                                          "HUSHLOGIN_FILE",
                                          "ISSUE_FILE",
                                          "KILLCHAR",
                                          "LASTLOG_ENAB",
                                          "LASTLOG_UID_MAX",
                                          "LOGIN_RETRIES",
                                          "LOGIN_STRING",
                                          "LOGIN_TIMEOUT",
                                          "LOG_OK_LOGINS",
                                          "LOG_UNKFAIL_ENAB",
                                          "MAIL_CHECK_ENAB",
                                          "MAIL_DIR",
                                          "MAIL_FILE",
                                          "MD5_CRYPT_ENAB",
                                          "MOTD_FILE",
                                          "NOLOGINS_FILE",
                                          "NONEXISTENT",
                                          "OBSCURE_CHECKS_ENAB",
                                          "PASS_ALWAYS_WARN",
                                          "PASS_CHANGE_TRIES",
                                          "PASS_MAX_LEN",
                                          "PASS_MIN_LEN",
                                          "PORTTIME_CHECKS_ENAB",
                                          "QUOTAS_ENAB",
                                          "SUB_GID_COUNT",
                                          "SUB_GID_MAX",
                                          "SUB_GID_MIN",
                                          "SUB_UID_COUNT",
                                          "SUB_UID_MAX",
                                          "SUB_UID_MIN",
                                          "SULOG_FILE",
                                          "SU_NAME",
                                          "SU_WHEEL_ONLY",
                                          "SYSLOG_SG_ENAB",
                                          "SYSLOG_SU_ENAB",
                                          "TCB_AUTH_GROUP",
                                          "TCB_SYMLINK",
                                          "TCB_SYMLINKS",
                                          "TTYGROUP",
                                          "TTYPERM",
                                          "TTYTYPE_FILE",
                                          "ULIMIT",
                                          "USERDEL_CMD",
                                          "USE_TCB"};

static const char *const keys[AC_DEF_KEYS] = {[AC_DEF_UID_MIN] = "UID_MIN",
                                              [AC_DEF_UID_MAX] = "UID_MAX",
                                              [AC_DEF_GID_MIN] = "GID_MIN",
                                              [AC_DEF_GID_MAX] = "GID_MAX",
                                              [AC_DEF_SYS_UID_MIN] = "SYS_UID_MIN",
                                              [AC_DEF_SYS_UID_MAX] = "SYS_UID_MAX",
                                              [AC_DEF_SYS_GID_MIN] = "SYS_GID_MIN",
                                              [AC_DEF_SYS_GID_MAX] = "SYS_GID_MAX",
                                              [AC_DEF_PASS_MIN] = "PASS_MIN_DAYS",
                                              [AC_DEF_PASS_MAX] = "PASS_MAX_DAYS",
                                              [AC_DEF_PASS_WARN] = "PASS_WARN_AGE",
                                              [AC_DEF_METHOD] = "ENCRYPT_METHOD",
                                              [AC_DEF_SHA_MIN] = "SHA_CRYPT_MIN_ROUNDS",
                                              [AC_DEF_SHA_MAX] = "SHA_CRYPT_MAX_ROUNDS",
                                              [AC_DEF_SM3_ROUNDS] = "SM3_CRYPT_ROUNDS",
                                              [AC_DEF_UMASK] = "UMASK",
                                              [AC_DEF_HOME_MODE] = "HOME_MODE",
                                              [AC_DEF_CREATE_HOME] = "CREATE_HOME",
                                              [AC_DEF_USER_GROUPS] = "USERGROUPS_ENAB",
                                              [AC_DEF_GROUP_MEMBERS] = "MAX_MEMBERS_PER_GROUP"};

static int equals(ac_span s, const char *name)
{
    return s.size == strlen(name) && !memcmp(s.data, name, s.size);
}

static ac_def_rc number(ac_span s, unsigned base, uint64_t min, uint64_t max, uint64_t *out)
{
    if (!s.size)
        return AC_DEF_FORMAT;
    uint64_t n = 0;
    for (size_t i = 0; i < s.size; ++i) {
        unsigned char c = (unsigned char)s.data[i];
        unsigned digit = (unsigned)c - '0';
        if (digit >= base)
            return AC_DEF_FORMAT;
        if (n > max / base || (n == max / base && digit > max % base))
            return AC_DEF_RANGE;
        n = n * base + digit;
    }
    if (n < min)
        return AC_DEF_RANGE;
    *out = n;
    return AC_DEF_OK;
}

static ac_def_rc convert(ac_def_key key, ac_span value, uint64_t *out)
{
    if (key == AC_DEF_METHOD) {
        if (equals(value, "SM3"))
            *out = AC_DEF_SM3;
        else if (equals(value, "SHA512"))
            *out = AC_DEF_SHA512;
        else if (equals(value, "SHA256"))
            *out = AC_DEF_SHA256;
        else
            return AC_DEF_UNSUPPORTED;
        return AC_DEF_OK;
    }
    if (key == AC_DEF_CREATE_HOME || key == AC_DEF_USER_GROUPS) {
        if (!equals(value, "yes") && !equals(value, "no"))
            return AC_DEF_FORMAT;
        *out = equals(value, "yes") ? 1u : 0u;
        return AC_DEF_OK;
    }
    if (key == AC_DEF_HOME_MODE || key == AC_DEF_UMASK) {
        if (value.data[0] != '0' || value.size > 4)
            return AC_DEF_FORMAT;
        return number(value, 8, 0, 0777, out);
    }
    /* Never silently resolve decimal vs. octal ambiguity. */
    if (value.size > 1 && value.data[0] == '0')
        return AC_DEF_FORMAT;
    if (key <= AC_DEF_SYS_GID_MAX)
        return number(value, 10, 1, UINT32_MAX - 1, out);
    if (key <= AC_DEF_PASS_WARN)
        return number(value, 10, 0, INT64_MAX, out);
    if (key == AC_DEF_GROUP_MEMBERS)
        return number(value, 10, 0, AC_MEMBERS, out);
    return number(value, 10, 1000, 999999999, out);
}

static int space(char c)
{
    return c == ' ' || c == '\t';
}

static ac_def_rc parse_line(ac_span text, size_t line, ac_defaults *d, ac_def_issue *issue)
{
    *issue = (ac_def_issue){d->source, AC_DEF_KEYS, AC_DEF_KEYS, line, 0};
    size_t pos = 0;
    while (pos < text.size && space(text.data[pos]))
        ++pos;
    if (pos == text.size || text.data[pos] == '#')
        return AC_DEF_OK;
    size_t start = pos;
    while (pos < text.size && !space(text.data[pos])) {
        char c = text.data[pos];
        if (!((c >= 'A' && c <= 'Z') || c == '_' || (pos > start && c >= '0' && c <= '9')))
            return AC_DEF_FORMAT;
        ++pos;
    }
    ac_span name = {text.data + start, pos - start};
    ac_def_key key = AC_DEF_KEYS;
    for (size_t i = 0; i < AC_DEF_KEYS; ++i)
        if (equals(name, keys[i])) {
            key = (ac_def_key)i;
            break;
        }
    issue->key = key;
    if (key == AC_DEF_KEYS) {
        for (size_t i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); ++i)
            if (equals(name, unsupported[i]))
                return AC_DEF_UNSUPPORTED;
        if (!d->warnings++)
            d->first_unknown = line;
        return AC_DEF_OK;
    }
    ac_def_value *v = &d->values[key];
    if (v->origin == AC_DEF_LOGIN) {
        issue->other = key;
        issue->other_line = v->line;
        return AC_DEF_DUPLICATE;
    }
    while (pos < text.size && space(text.data[pos]))
        ++pos;
    start = pos;
    while (pos < text.size && !space(text.data[pos]))
        ++pos;
    ac_span token = {text.data + start, pos - start};
    while (pos < text.size && space(text.data[pos]))
        ++pos;
    if (!token.size || token.data[0] == '#' || (pos < text.size && text.data[pos] != '#'))
        return AC_DEF_FORMAT;
    ac_def_rc rc = convert(key, token, &v->value);
    if (rc == AC_DEF_OK) {
        v->line = line;
        v->origin = AC_DEF_LOGIN;
    }
    return rc;
}

static ac_def_rc conflict(const ac_defaults *d, ac_def_key a, ac_def_key b, ac_def_issue *issue)
{
    *issue = (ac_def_issue){d->source, a, b, d->values[a].line, d->values[b].line};
    return AC_DEF_CONFLICT;
}

static ac_def_rc check_pairs(const ac_defaults *d, ac_def_issue *issue)
{
    static const ac_def_key pairs[][2] = {
        {AC_DEF_UID_MIN, AC_DEF_UID_MAX},         {AC_DEF_GID_MIN, AC_DEF_GID_MAX},
        {AC_DEF_SYS_UID_MIN, AC_DEF_SYS_UID_MAX}, {AC_DEF_SYS_GID_MIN, AC_DEF_SYS_GID_MAX},
        {AC_DEF_PASS_MIN, AC_DEF_PASS_MAX},       {AC_DEF_SHA_MIN, AC_DEF_SHA_MAX}};
    const ac_def_value *v = d->values;
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); ++i) {
        ac_def_key a = pairs[i][0], b = pairs[i][1];
        if (v[a].origin && v[b].origin && v[a].value > v[b].value)
            return conflict(d, a, b, issue);
        if (i < 4 && !!v[a].origin != !!v[b].origin) {
            *issue = (ac_def_issue){d->source, a, b, v[a].line, v[b].line};
            return AC_DEF_MISSING;
        }
    }
    for (size_t i = 0; i < 2; ++i) {
        ac_def_key lo = pairs[i][0], hi = pairs[i][1];
        ac_def_key sys_lo = pairs[i + 2][0], sys_hi = pairs[i + 2][1];
        if (v[lo].origin && v[sys_lo].origin && v[lo].value <= v[sys_hi].value &&
            v[sys_lo].value <= v[hi].value)
            return v[sys_lo].value >= v[lo].value ? conflict(d, sys_lo, hi, issue)
                                                  : conflict(d, lo, sys_hi, issue);
    }
    return AC_DEF_OK;
}

int ac_defaults_consistent(const ac_defaults *defs)
{
    ac_def_issue issue;
    return defs && defs->source && check_pairs(defs, &issue) == AC_DEF_OK;
}

ac_def_rc ac_defaults_parse(ac_span file, uint64_t source, ac_defaults *out, ac_def_issue *issue)
{
    if (issue)
        *issue = (ac_def_issue){0};
    if (!out)
        return AC_DEF_ARGUMENT;
    *out = (ac_defaults){0};
    if (!source || (!file.data && file.size))
        return AC_DEF_ARGUMENT;
    if (file.size > AC_LINE_BYTES)
        return AC_DEF_LIMIT;
    ac_defaults d = {.source = source};
    d.values[AC_DEF_PASS_MIN] = (ac_def_value){0, 0, AC_DEF_PRODUCT};
    d.values[AC_DEF_PASS_MAX] = (ac_def_value){90, 0, AC_DEF_PRODUCT};
    d.values[AC_DEF_PASS_WARN] = (ac_def_value){7, 0, AC_DEF_PRODUCT};
    d.values[AC_DEF_METHOD] = (ac_def_value){AC_DEF_SM3, 0, AC_DEF_PRODUCT};
    d.values[AC_DEF_SHA_MIN] = (ac_def_value){5000, 0, AC_DEF_PRODUCT};
    d.values[AC_DEF_SM3_ROUNDS] = (ac_def_value){5000, 0, AC_DEF_PRODUCT};
    ac_def_issue where = {source, AC_DEF_KEYS, AC_DEF_KEYS, 0, 0};
    ac_def_rc rc = AC_DEF_OK;
    size_t start = 0;
    for (size_t line = 1; start < file.size; ++line) {
        size_t end = start;
        while (end < file.size && file.data[end] != '\n')
            ++end;
        ac_span text = {file.data + start, end - start};
        if (end < file.size && text.size && text.data[text.size - 1] == '\r')
            --text.size;
        if (memchr(text.data, 0, text.size) || memchr(text.data, '\r', text.size)) {
            where = (ac_def_issue){source, AC_DEF_KEYS, AC_DEF_KEYS, line, 0};
            rc = AC_DEF_FORMAT;
            break;
        }
        rc = parse_line(text, line, &d, &where);
        if (rc != AC_DEF_OK)
            break;
        start = end + 1;
    }
    if (rc == AC_DEF_OK)
        rc = check_pairs(&d, &where);
    if (rc == AC_DEF_OK)
        *out = d;
    else if (issue)
        *issue = where;
    return rc;
}

static ac_def_rc occupied(const ac_scratch *index, const ac_alloc_request *r, uint32_t candidate)
{
    for (size_t i = 0; i < r->reserved_count; ++i)
        if (candidate == r->reserved[i])
            return AC_DEF_RESERVED;
    for (size_t i = 0; i < index->used[r->table]; ++i)
        if (candidate == index->rows[r->table][i].id)
            return AC_DEF_IN_USE;
    return AC_DEF_OK;
}

ac_def_rc ac_defaults_allocate(const ac_defaults *defs, const ac_scratch *index,
                               const ac_alloc_request *r, uint32_t *out)
{
    if (!out)
        return AC_DEF_ARGUMENT;
    *out = 0;
    if (!defs || !defs->source || !index || !r || (r->table != AC_PASSWD && r->table != AC_GROUP) ||
        r->system > 1 || (unsigned)r->mode > AC_ALLOC_EXACT ||
        (!r->reserved && r->reserved_count) || (r->mode == AC_ALLOC_NEXT && r->candidate))
        return AC_DEF_ARGUMENT;
    if (!r->id_ceiling || !r->row_limit || !r->probe_limit)
        return AC_DEF_MISSING;
    size_t count = index->used[r->table];
    if (count >= AC_ROWS || count >= r->row_limit || r->reserved_count > AC_ROWS)
        return AC_DEF_LIMIT;
    if (!count)
        return AC_DEF_MISSING;
    ac_def_issue issue;
    ac_def_rc rc = check_pairs(defs, &issue);
    if (rc != AC_DEF_OK)
        return rc;
    ac_def_key first = r->table == AC_PASSWD ? (r->system ? AC_DEF_SYS_UID_MIN : AC_DEF_UID_MIN)
                                             : (r->system ? AC_DEF_SYS_GID_MIN : AC_DEF_GID_MIN);
    const ac_def_value *range = &defs->values[first];
    if (!range[0].origin)
        return AC_DEF_MISSING;
    uint64_t lo = range[0].value, hi = range[1].value;
    if (!lo || hi >= UINT32_MAX || hi > r->id_ceiling)
        return AC_DEF_RANGE;
    uint64_t top = 0;
    for (size_t i = 0; i < count; ++i) {
        uint64_t n = index->rows[r->table][i].id;
        if (n >= UINT32_MAX)
            return AC_DEF_RANGE;
        if (n >= lo && n <= hi && n > top)
            top = n;
    }
    /* Ordinary ranges prefer the next ID above the highest in-range member.
     * System ranges descend from the top. Never scan a numeric gap linearly:
     * each miss consumes at least one existing row or explicit exclusion. */
    uint64_t next = r->system ? hi : (top && top < hi ? top + 1 : lo);
    if (r->mode != AC_ALLOC_NEXT) {
        if (!r->candidate || r->candidate == UINT32_MAX)
            return AC_DEF_RESERVED;
        if (r->candidate < lo || r->candidate > hi)
            return AC_DEF_RANGE;
        next = r->candidate;
    }
    size_t probes = count + r->reserved_count + 1;
    for (size_t i = 0; i < probes && i < hi - lo + 1; ++i) {
        if (i >= r->probe_limit)
            return AC_DEF_LIMIT;
        rc = occupied(index, r, (uint32_t)next);
        if (rc == AC_DEF_OK) {
            *out = (uint32_t)next;
            return AC_DEF_OK;
        }
        if (r->mode == AC_ALLOC_EXACT)
            return rc;
        if (r->system)
            next = next == lo ? hi : next - 1;
        else
            next = next == hi ? lo : next + 1;
    }
    return AC_DEF_EXHAUSTED;
}
