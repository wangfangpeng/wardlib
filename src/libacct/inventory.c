#include "inventory.h"

#include <stdio.h>
#include <string.h>

static int alphabet(ac_span s)
{
    for (size_t i = 0; i < s.size; ++i) {
        char c = s.data[i];
        if (c != '.' && c != '/' && !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') &&
            !(c >= 'a' && c <= 'z'))
            return 0;
    }
    return 1;
}

static int number(ac_span s, uint32_t *out)
{
    uint32_t n = 0;
    if (!s.size || (s.size > 1 && s.data[0] == '0'))
        return 0;
    for (size_t i = 0; i < s.size; ++i) {
        unsigned digit = (unsigned)(s.data[i] - '0');
        if (digit > 9 || n > (UINT32_MAX - digit) / 10)
            return 0;
        n = n * 10 + digit;
    }
    *out = n;
    return 1;
}

static int split(ac_span *s, char separator, ac_span *prefix)
{
    for (size_t i = 0; i < s->size; ++i)
        if (s->data[i] == separator) {
            *prefix = (ac_span){s->data, i};
            s->data += i + 1;
            s->size -= i + 1;
            return 1;
        }
    return 0;
}

ac_format ac_classify(ac_span s)
{
    const ac_format bad = {.category = AC_DAMAGED};
    if (!s.size)
        return (ac_format){.category = AC_EMPTY_VALUE};
    if (!s.data || s.size > AC_LINE_BYTES)
        return bad;
    for (size_t i = 0; i < s.size; ++i)
        if ((unsigned char)s.data[i] < 33 || (unsigned char)s.data[i] > 126 || s.data[i] == ':' ||
            s.data[i] == ',')
            return bad;
    int marked = s.data[0] == '!';
    while (s.size && s.data[0] == '!') {
        ++s.data;
        --s.size;
    }
    if (s.size > 1 && s.data[0] == '*')
        return bad;
    if (!s.size || s.data[0] == '*')
        return (ac_format){.category = marked ? AC_MARKED : AC_PROHIBITED};
    ac_format f = {.category = marked ? AC_MARKED : AC_RECOGNIZED};
    if (*s.data != '$') {
        if (s.size != 13 || !alphabet(s))
            return bad;
        f.scheme = AC_SCHEME_DES;
        f.salt_length = 2;
        return f;
    }
    ++s.data;
    --s.size;
    ac_span tag, salt;
    if (!split(&s, '$', &tag) || !tag.size || !s.size)
        return bad;
    if (tag.size == 3 && !memcmp(tag.data, "sm3", 3))
        f.scheme = AC_SCHEME_SM3;
    else if (tag.size == 1 && tag.data[0] == '6')
        f.scheme = AC_SCHEME_SHA512;
    else if (tag.size == 1 && tag.data[0] == '5')
        f.scheme = AC_SCHEME_SHA256;
    else if (tag.size == 1 && tag.data[0] == '1')
        f.scheme = AC_SCHEME_MD5;
    else
        return (ac_format){.category = AC_UNSUPPORTED};
    if (f.scheme != AC_SCHEME_MD5) {
        f.rounds = 5000;
        if (s.size >= 7 && !memcmp(s.data, "rounds=", 7)) {
            ac_span digits;
            s.data += 7;
            s.size -= 7;
            if (!split(&s, '$', &digits) || digits.size > 9 || !number(digits, &f.rounds) ||
                f.rounds < 1000 || f.rounds > 999999999)
                return bad;
        }
    }
    size_t encoded = f.scheme == AC_SCHEME_MD5 ? 22u : (f.scheme == AC_SCHEME_SHA512 ? 86u : 43u);
    if (!split(&s, '$', &salt) || !salt.size ||
        salt.size > (f.scheme == AC_SCHEME_MD5 ? 8u : 16u) || !alphabet(salt) ||
        s.size != encoded || !alphabet(s))
        return bad;
    f.salt_length = salt.size;
    return f;
}

ac_id_result ac_inventory_read(ac_span shadow, unsigned supported, ac_inventory *out)
{
    if (!out)
        return AC_ID_ARGUMENT;
    *out = (ac_inventory){0};
    if (!shadow.data || !shadow.size || (supported & 1u) || supported >= (1u << AC_SCHEME_END))
        return AC_ID_ARGUMENT;
    ac_inventory r = {0};
    size_t line = 0;
    for (size_t i = 0; i < shadow.size;) {
        if (line == AC_ROWS)
            return AC_ID_LIMIT;
        size_t end = i;
        while (end < shadow.size && shadow.data[end] != '\n') {
            if (end - i >= AC_LINE_BYTES)
                return AC_ID_LIMIT;
            ++end;
        }
        ac_record rec;
        if (ac_parse(AC_SHADOW, (ac_span){shadow.data + i, end - i}, ++line, &rec).error)
            return AC_ID_INVALID;
        ac_format f = ac_classify(rec.fields[1]);
        if (f.scheme && !(supported & (1u << f.scheme)))
            f.category = AC_UNSUPPORTED;
        ++r.counts[f.category];
        if (f.category == AC_UNSUPPORTED || f.category == AC_DAMAGED ||
            f.category == AC_EMPTY_VALUE)
            r.blocked_lines[r.blocked_count++] = line;
        i = end + 1;
    }
    *out = r;
    return AC_ID_OK;
}

static int owner_matches(const ac_subject *s, ac_owner o)
{
    return s && o.account && o.serial && o.domain.root && o.domain.ns && o.domain.id &&
           o.account == s->owner.account && o.serial == s->owner.serial &&
           o.domain.id == s->owner.domain.id && o.domain.root == s->owner.domain.root &&
           o.domain.ns == s->owner.domain.ns && s->uid != UINT32_MAX &&
           ac_name_valid((ac_span){s->name, s->size});
}

static ac_id_result parse_history(ac_span row, const ac_subject *subject, ac_owner owner,
                                  ac_history *strict, unsigned supported, ac_history_stats *review)
{
    if (!row.data || !subject)
        return AC_ID_ARGUMENT;
    if (row.size > AC_LINE_BYTES)
        return AC_ID_LIMIT;
    if (!owner_matches(subject, owner))
        return AC_ID_CONFLICT;
    ac_span name, id, count;
    uint32_t uid, n;
    if (!split(&row, ':', &name) || !split(&row, ':', &id) || !split(&row, ':', &count) ||
        !number(id, &uid) || !number(count, &n))
        return AC_ID_INVALID;
    if (uid != subject->uid || name.size != subject->size ||
        memcmp(name.data, subject->name, name.size))
        return AC_ID_CONFLICT;
    if (n > AC_HISTORY_MAX)
        return AC_ID_LIMIT;
    if (!n && row.size)
        return AC_ID_INVALID;
    ac_history h = {.owner = owner, .count = n};
    ac_history_stats stats = {.entries = n};
    for (size_t i = 0; i < n; ++i) {
        if (i + 1 < n) {
            if (!split(&row, ',', &h.entries[i]))
                return AC_ID_INVALID;
        } else
            h.entries[i] = row;
        ac_span entry = h.entries[i];
        if (entry.size > AC_ENCODED_MAX)
            return review ? AC_ID_LIMIT : AC_ID_INVALID;
        ac_format f = ac_classify(entry);
        if (review && f.category == AC_UNSUPPORTED && entry.data[0] != '!') {
            ++stats.unknown;
            ++stats.unsupported;
        } else if (f.category != AC_RECOGNIZED) {
            return AC_ID_INVALID;
        } else if (review && !(supported & (1u << f.scheme))) {
            ++stats.unsupported;
        }
    }
    if (review)
        *review = stats;
    else
        *strict = h;
    return AC_ID_OK;
}

ac_id_result ac_history_read(ac_span row, const ac_subject *subject, ac_owner owner,
                             ac_history *out)
{
    if (!out)
        return AC_ID_ARGUMENT;
    *out = (ac_history){0};
    return parse_history(row, subject, owner, out, 0, NULL);
}

ac_id_result ac_history_review(ac_span row, const ac_subject *subject, ac_owner owner,
                               unsigned supported, ac_history_stats *out)
{
    if (!out)
        return AC_ID_ARGUMENT;
    *out = (ac_history_stats){0};
    if ((supported & 1u) || supported >= (1u << AC_SCHEME_END))
        return AC_ID_ARGUMENT;
    return parse_history(row, subject, owner, NULL, supported, out);
}

ac_id_result ac_history_write(const ac_subject *subject, const ac_history *history, char *out,
                              size_t capacity, size_t *length)
{
    if (!length)
        return AC_ID_ARGUMENT;
    *length = 0;
    if (!history || !subject || !out)
        return AC_ID_ARGUMENT;
    if (!owner_matches(subject, history->owner))
        return AC_ID_CONFLICT;
    if (history->count > AC_HISTORY_MAX)
        return AC_ID_LIMIT;
    char meta[40];
    int n = snprintf(meta, sizeof(meta), ":%u:%zu:", (unsigned)subject->uid, history->count);
    if (n < 1 || (size_t)n >= sizeof(meta))
        return AC_ID_LIMIT;
    size_t needed = subject->size + (size_t)n + 1;
    for (size_t i = 0; i < history->count; ++i) {
        ac_span e = history->entries[i];
        if (e.size > AC_ENCODED_MAX || ac_classify(e).category != AC_RECOGNIZED)
            return AC_ID_INVALID;
        needed += e.size + (i != 0);
    }
    if (needed > capacity || needed - 1 > AC_LINE_BYTES)
        return AC_ID_LIMIT;
    memcpy(out, subject->name, subject->size);
    size_t pos = subject->size;
    memcpy(out + pos, meta, (size_t)n);
    pos += (size_t)n;
    for (size_t i = 0; i < history->count; ++i) {
        ac_span e = history->entries[i];
        if (i)
            out[pos++] = ',';
        memcpy(out + pos, e.data, e.size);
        pos += e.size;
    }
    out[pos++] = '\n';
    *length = pos;
    return AC_ID_OK;
}
