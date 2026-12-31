/* Compare a synthetic parser/formatter vector with its frozen stdout digest.
 * The separate self_age test exercises identity binding and the real store. */
#include "cli/age_adapter.h"
#include "ward_test.h"

#include <string.h>

typedef struct {
    const char *id;
    const char *fields;
    int iso;
    int64_t days[6];
} age_case;

#define AGE_CASE(id, fields, iso, a, b, c, d, e, f, ...) {id, fields, iso, {a, b, c, d, e, f}},
static const age_case cases[] = {
#include "../acct/age_vectors.inc"
};
#undef AGE_CASE

_Static_assert(sizeof(cases) / sizeof(cases[0]) == 66, "frozen display observations");

int main(int argc, char **argv)
{
    WARD_CHECK(argc == 5 || argc == 6);
    const age_case *test = NULL;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        if (!strcmp(argv[1], cases[i].id)) {
            WARD_CHECK(!test);
            test = &cases[i];
        }
    }
    WARD_CHECK(test && !strcmp(test->fields, argv[2]));
    ac_span name;
    int iso;
    WARD_CHECK(!cli_self_target(argv + 3, (size_t)(argc - 3), &name, &iso));
    WARD_CHECK(iso == test->iso && name.size == 6 && !memcmp(name.data, "sample", 6));
    char text[CLI_AGE_TEXT_CAP];
    size_t length = 0;
    WARD_CHECK(!cli_age_display(test->days, iso, text, sizeof(text), &length));
    WARD_CHECK(length && length < sizeof(text));
    WARD_CHECK(fwrite(text, 1, length, stdout) == length && !fflush(stdout));
    return 0;
}
