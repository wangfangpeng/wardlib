/* HOST-only. The input is the complete in-memory configuration snapshot. */
#include "defaults.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ac_span file = {(const char *)data, size};
    ac_defaults a, b;
    ac_def_issue issue;
    memset(&a, 0xa5, sizeof(a));
    memset(&b, 0x5a, sizeof(b));
    /* The source identifier and optional diagnostic must not change semantics. */
    ac_def_rc rc = ac_defaults_parse(file, 1, &a, &issue);
    if (rc != ac_defaults_parse(file, UINT64_MAX, &b, NULL))
        abort();
    if (rc != AC_DEF_OK) {
        if (a.source || b.source || a.warnings || b.warnings || a.first_unknown || b.first_unknown)
            abort();
        if (rc != AC_DEF_LIMIT &&
            (issue.source != 1 || issue.line > size || issue.other_line > size))
            abort();
    } else if (a.source != 1 || b.source != UINT64_MAX || a.warnings != b.warnings ||
               a.first_unknown != b.first_unknown || !!a.warnings != !!a.first_unknown ||
               a.first_unknown > size || a.warnings > size) {
        abort();
    }
    for (size_t i = 0; i < AC_DEF_KEYS; ++i) {
        const ac_def_value *x = &a.values[i], *y = &b.values[i];
        if (x->origin != y->origin || x->value != y->value || x->line != y->line ||
            (unsigned)x->origin > AC_DEF_LOGIN || !!x->line != (x->origin == AC_DEF_LOGIN) ||
            x->line > size || (rc != AC_DEF_OK && (x->origin || x->line || x->value)))
            abort();
    }
    return 0;
}
