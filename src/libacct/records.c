#include "records.h"

#include <string.h>

int ac_name_valid(ac_span s)
{
    if (!s.data || !s.size || s.data[0] == '+' || s.data[0] == '-')
        return 0;
    for (size_t i = 0; i < s.size; ++i) {
        unsigned char c = (unsigned char)s.data[i];
        if (c < 32 || c == 127 || c == ',' || c == ':')
            return 0;
    }
    return 1;
}

static ac_error members(ac_span field)
{
    if (!field.size)
        return AC_OK;
    size_t start = 0, n = 0;
    for (size_t i = 0; i <= field.size; ++i) {
        if (i != field.size && field.data[i] != ',')
            continue;
        if (++n > AC_MEMBERS)
            return AC_LIMIT;
        if (!ac_name_valid((ac_span){field.data + start, i - start}))
            return AC_LIST;
        start = i + 1;
    }
    return AC_OK;
}

static ac_error decimal(ac_span s, uint64_t limit, uint64_t *out)
{
    if (!s.size)
        return AC_NUMBER;
    uint64_t value = 0;
    for (size_t i = 0; i < s.size; ++i) {
        if (s.data[i] < '0' || s.data[i] > '9')
            return AC_NUMBER;
        uint64_t digit = (uint64_t)(s.data[i] - '0');
        if (value > (limit - digit) / 10)
            return AC_NUMBER;
        value = value * 10 + digit;
    }
    *out = value;
    return AC_OK;
}

static ac_error check_field(ac_kind table, size_t i, ac_record *row)
{
    ac_span s = row->fields[i];
    if (!i)
        return ac_name_valid(s) ? AC_OK : AC_NAME;
    if ((table == AC_PASSWD && (i == 2 || i == 3)) || (table == AC_GROUP && i == 2))
        return decimal(s, UINT32_MAX - 1, &row->number[i]);
    if (table == AC_SHADOW && i >= 2 && s.size)
        return decimal(s, i == 8 ? UINT64_MAX : INT64_MAX, &row->number[i]);
    if ((table == AC_GROUP && i == 3) || (table == AC_GSHADOW && i >= 2))
        return members(s);
    return AC_OK;
}

ac_issue ac_parse(ac_kind kind, ac_span input, size_t line, ac_record *out)
{
    static const size_t widths[AC_TABLES] = {7, 9, 4, 4};
    if (out)
        *out = (ac_record){0};
    if (!out || (unsigned)kind >= AC_TABLES || !line || (!input.data && input.size))
        return (ac_issue){AC_ARGUMENT, kind, line, 0};
    if (!input.size || input.size > AC_LINE_BYTES)
        return (ac_issue){input.size ? AC_LIMIT : AC_EMPTY, kind, line, 0};

    ac_record row = {0};
    size_t start = 0, count = 0;
    for (size_t i = 0; i <= input.size; ++i) {
        if (i != input.size) {
            char c = input.data[i];
            if (c == '\r' || c == '\n' || c == '\0')
                return (ac_issue){AC_SEPARATOR, kind, line, count + 1};
            if (c != ':')
                continue;
        }
        if (count == widths[kind])
            return (ac_issue){AC_COLUMNS, kind, line, count + 1};
        row.fields[count++] = (ac_span){input.data + start, i - start};
        start = i + 1;
    }
    if (count != widths[kind])
        return (ac_issue){AC_COLUMNS, kind, line, count + 1};
    for (size_t i = 0; i < count; ++i) {
        ac_error error = check_field(kind, i, &row);
        if (error)
            return (ac_issue){error, kind, line, i + 1};
    }
    *out = row;
    return (ac_issue){AC_OK, kind, line, 0};
}
int ac_account_path(ac_span path)
{
    if (!path.data || path.size < 2 || path.size > AC_LINE_BYTES || path.data[0] != '/' ||
        path.data[path.size - 1] == '/')
        return 0;
    for (size_t i = 1; i < path.size;) {
        size_t start = i;
        while (i < path.size && path.data[i] != '/') {
            unsigned char c = (unsigned char)path.data[i++];
            if (c < 32 || c == 127 || c == ':')
                return 0;
        }
        ac_span component = {path.data + start, i - start};
        if (!component.size || (component.size == 1 && component.data[0] == '.') ||
            (component.size == 2 && !memcmp(component.data, "..", 2)))
            return 0;
        ++i;
    }
    return 1;
}
