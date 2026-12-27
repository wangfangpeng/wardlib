/* HOST-only. Replay a bounded edit against a synthetic configuration. */
#include "user_defaults.h"

#include <stdlib.h>
#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > AC_LINE_BYTES + 1u)
        return 0;
    ac_defaults login;
    if (ac_defaults_parse(S("UMASK 022\n"), 1, &login, NULL))
        abort();
    ac_scratch index = {0};
    index.used[AC_GROUP] = 2;
    index.rows[AC_GROUP][0] = (ac_ref){.name = S("root"), .id = 0};
    index.rows[AC_GROUP][1] = (ac_ref){.name = S("staff"), .id = 1000};
    ac_user_source src = {
        .source = 2, .index = &index, .mail_default = AC_UD_MAIL_NO, .login = &login};
    size_t split = size ? data[0] : 0;
    const char *bytes = size ? (const char *)data + 1 : "";
    size_t n = size ? size - 1 : 0;
    if (split > n)
        split = n;
    src.file = (ac_span){bytes + split, n - split};
    ac_span value = split ? (ac_span){bytes, split} : S("/home");
    ac_span args[] = {S("useradd"), S("-D"), S("-b"), value};
    ac_user_defaults before, after;
    ac_def_rc rc = ac_user_defaults_read(&src, &before, NULL);
    char output[AC_LINE_BYTES];
    ac_user_result result;
    ac_user_issue issue;
    memset(output, 0xa5, sizeof(output));
    ac_def_rc edit =
        ac_user_defaults_command(&src, args, 4, output, sizeof(output), &result, &issue);
    if (edit) {
        if (result.length || result.selected || result.source || result.action != AC_UD_NONE ||
            (unsigned char)output[0] != 0xa5)
            abort();
        return 0;
    }
    if (rc || result.action != AC_UD_EDIT || result.selected != (1u << AC_UD_HOME) ||
        result.source != 2 || result.login_source != 1 || result.length > sizeof(output))
        abort();
    src.file = (ac_span){output, result.length};
    if (ac_user_defaults_read(&src, &after, &issue))
        abort();
    for (size_t i = 0; i < AC_UD_KEYS; ++i) {
        ac_span expected = i == AC_UD_HOME ? value : before.values[i];
        if (after.values[i].size != expected.size ||
            (expected.size && memcmp(after.values[i].data, expected.data, expected.size)))
            abort();
    }
    if (before.warnings != after.warnings || before.mask != after.mask ||
        before.home_mode != after.home_mode)
        abort();
    return 0;
}
