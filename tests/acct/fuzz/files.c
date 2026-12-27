/* HOST-only in-memory fixtures. No paths, NSS, authentication or system data. */
#include "records.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void check_record(ac_kind kind, ac_span line)
{
    static const size_t columns[AC_TABLES] = {7, 9, 4, 4};
    ac_record row;
    memset(&row, 0xa5, sizeof(row));
    ac_issue issue = ac_parse(kind, line, 1, &row);
    if (issue.table != kind || issue.line != 1)
        abort();
    if (issue.error) {
        for (size_t i = 0; i < AC_FIELDS; ++i)
            if (row.fields[i].data || row.fields[i].size || row.number[i])
                abort();
        return;
    }

    /* Successful views must exactly partition the input, including empty fields. */
    size_t pos = 0;
    for (size_t i = 0; i < columns[kind]; ++i) {
        if (i && (pos == line.size || line.data[pos++] != ':'))
            abort();
        ac_span field = row.fields[i];
        if (field.data != line.data + pos || field.size > line.size - pos ||
            memchr(field.data, ':', field.size))
            abort();
        pos += field.size;
    }
    if (pos != line.size || !ac_name_valid(row.fields[0]))
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!size)
        return 0;
    ac_kind kind = (ac_kind)(data[0] % AC_TABLES);
    int gshadow = (data[0] & 4u) != 0;
    int split = (data[0] & 8u) != 0;
    ac_span body = {(const char *)data + 1, size - 1};
    check_record(kind, body);

    /* Replace one complete table while the other three stay internally consistent. */
#define FIXTURE(s) {(s), sizeof(s) - 1}
    ac_span files[AC_TABLES] = {FIXTURE("root:x:0:0:::\nu:x:1:0:::"),
                                FIXTURE("root:!:::::::\nu:!:::::::"), FIXTURE("root:x:0:u,root"),
                                FIXTURE("root:!:root:u,root")};
#undef FIXTURE
    if (!gshadow)
        files[AC_GSHADOW] = (ac_span){0};
    files[kind] = body;
    ac_scratch index;
    static const uint8_t cleared[sizeof(index)] = {0};
    memset(&index, 0xa5, sizeof(index));
    ac_issue a = ac_index_files(files, gshadow, split, &index);
    if (a.error) {
        if (memcmp(&index, cleared, sizeof(index)))
            abort();
    } else {
        for (size_t i = 0; i < AC_TABLES; ++i)
            if (index.used[i] > AC_ROWS || !!index.used[i] != (i != AC_GSHADOW || gshadow))
                abort();
    }
    ac_issue b = ac_check_files(files, gshadow, split, &index);
    if (a.error != b.error || a.table != b.table || a.line != b.line || a.field != b.field ||
        memcmp(&index, cleared, sizeof(index)))
        abort();
    return 0;
}
