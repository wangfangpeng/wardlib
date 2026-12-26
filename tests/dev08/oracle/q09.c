/* Link separately with each public header/library pair. Run in the isolated
 * fixture directory with dictpath set to the corresponding synthetic fixture.
 * Only status codes, flags, sizes and pointer equality are emitted. */
#include <stddef.h>
#include <pwquality.h>
#include <stdio.h>
#include <string.h>

struct sample {
    int code;
    const char *file, *option, *value, *message[2];
};

static const struct sample cases[] = {
    {PWQ_ERROR_INTEGER,
     "integer.conf",
     NULL,
     NULL,
     {"Bad integer value", "Bad integer value of setting - minclass"}},
    {PWQ_ERROR_UNKNOWN_SETTING,
     "unknown.conf",
     NULL,
     NULL,
     {"Unknown setting", "Unknown setting - unknown"}},
    {PWQ_ERROR_MIN_DIGITS,
     NULL,
     "dcredit=-2",
     "aqwBt9zx",
     {"The password contains too few digits", "The password contains less than 2 digits"}},
    {PWQ_ERROR_MIN_UPPERS,
     NULL,
     "ucredit=-1",
     "a1c2x3qp",
     {"The password contains too few uppercase letters",
      "The password contains less than 1 uppercase letters"}},
    {PWQ_ERROR_MIN_LOWERS,
     NULL,
     "lcredit=-4",
     "a2K3xJv4",
     {"The password contains too few lowercase letters",
      "The password contains less than 4 lowercase letters"}},
    {PWQ_ERROR_MIN_OTHERS,
     NULL,
     "ocredit=-3",
     "aBQ9Yc9#",
     {"The password contains too few non-alphanumeric characters",
      "The password contains less than 3 non-alphanumeric characters"}},
    {PWQ_ERROR_MIN_LENGTH,
     NULL,
     NULL,
     "aaaa",
     {"The password is too short", "The password is shorter than 8 characters"}},
    {PWQ_ERROR_MIN_CLASSES,
     NULL,
     "minclass=4",
     "aqwBt9zx",
     {"The password does not contain enough character classes",
      "The password contains less than 4 character classes"}},
    {PWQ_ERROR_MAX_CONSECUTIVE,
     NULL,
     "maxrepeat=2",
     "aaaB2zXp",
     {"The password contains too many same characters consecutively",
      "The password contains more than 2 same characters consecutively"}},
    {PWQ_ERROR_CRACKLIB_CHECK,
     NULL,
     "dictcheck=1",
     "mapletree",
     {"The password fails the dictionary check",
      "The password fails the dictionary check - it is based on a dictionary word"}},
    {PWQ_ERROR_MAX_CLASS_REPEAT,
     NULL,
     "maxclassrepeat=2",
     "aaaxBt9zx",
     {"The password contains too many characters of the same class consecutively",
      "The password contains more than 2 characters of the same class consecutively"}},
    {PWQ_ERROR_MAX_SEQUENCE,
     NULL,
     "maxsequence=3",
     "abcdZt93",
     {"The password contains too long of a monotonic character sequence",
      "The password contains monotonic sequence longer than 3 characters"}}};

static int probe(pwquality_settings_t *s, const struct sample *c, int detail, int supplied,
                 size_t cap)
{
    if (cap > PWQ_MAX_ERROR_MESSAGE_LEN)
        return 1;
    void *aux = NULL;
    void **slot = detail ? &aux : NULL;
    int status = c->file ? pwquality_read_config(s, c->file, slot)
                         : pwquality_check(s, c->value, NULL, "hosttest", slot);
    char area[PWQ_MAX_ERROR_MESSAGE_LEN + 2];
    char *buf = supplied ? area + 1 : NULL;
    memset(area, 'X', sizeof(area));
    int has_aux = aux != NULL;
    const char *text = pwquality_strerror(buf, cap, status, aux);
    aux = NULL;
    if (status != c->code || has_aux != detail || !text)
        return 1;

    /* A zero-capacity caller buffer must never be read as a string. */
    const char *expected = c->message[detail];
    if (text == buf && cap) {
        size_t n = strlen(expected);
        if (n >= cap)
            n = cap - 1;
        if (memcmp(text, expected, n) || text[n])
            return 1;
    } else if (text != buf && strcmp(text, expected)) {
        return 1;
    }
    if (area[0] != 'X')
        return 1;
    size_t allowed = text == buf ? cap : 0;
    for (size_t i = allowed + 1; i < sizeof(area); i++)
        if (area[i] != 'X')
            return 1;
    return printf("%d %d %d %zu %d\n", c->code, detail, supplied, cap, text == buf) < 0;
}

static int run(pwquality_settings_t *s, const struct sample *c, const char *dict)
{
    if (pwquality_set_option(s, "dictcheck=0") || pwquality_set_option(s, "usercheck=0") ||
        pwquality_set_option(s, "gecoscheck=0") || pwquality_set_option(s, dict) ||
        (c->option && pwquality_set_option(s, c->option)))
        return 1;
    for (int d = 0; d <= 1; d++) {
        size_t n = strlen(c->message[d]);
        const size_t caps[] = {0, 1, 2, 3, n - 1, n, n + 1, PWQ_MAX_ERROR_MESSAGE_LEN};
        for (size_t i = 0; i < sizeof(caps) / sizeof(*caps); i++) {
            for (int supplied = 0; supplied <= 1; supplied++)
                if (probe(s, c, d, supplied, caps[i]))
                    return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strncmp(argv[1], "dictpath=", 9) || !argv[1][9])
        return 1;
    for (size_t k = 0; k < sizeof(cases) / sizeof(*cases); k++) {
        pwquality_settings_t *s = pwquality_default_settings();
        if (!s)
            return 1;
        int failed = run(s, &cases[k], argv[1]);
        pwquality_free_settings(s);
        if (failed)
            return 1;
    }
    return fflush(stdout) != 0;
}
