#include "text.h"
#include <string.h>

/* Keep independent run lengths. A pair shared by two rows must not join
 * otherwise unrelated runs. Work on folded scalars without changing input. */
static const char *const rows[] = {"abcdefghijklmnopqrstuvwxyz",
                                   "`1234567890-=",
                                   "qwertyuiop[]\\",
                                   "asdfghjkl;'",
                                   "zxcvbnm,./",
                                   "~!@#$%^&*()_+",
                                   "qwertyuiop{}|",
                                   "asdfghjkl:\"",
                                   "zxcvbnm<>?",
                                   "0123456789"};
enum { ROWS = sizeof(rows) / sizeof(rows[0]) };
typedef struct {
    int direction;
    size_t length;
} run_t;

static size_t extend(run_t *run, const char *row, uint32_t last, uint32_t cp)
{
    const char *a = last > 0 && last < 128 ? strchr(row, (int)last) : NULL;
    const char *b = cp < 128 ? strchr(row, (int)cp) : NULL;
    int dir = 0;
    if (a && b)
        dir = b - a == 1 ? 1 : a - b == 1 ? -1 : 0;
    run->length = !dir ? 1 : dir == run->direction ? run->length + 1 : 2;
    run->direction = dir;
    return run->length;
}

static int palindrome(ward_text_t text, size_t points)
{
    if (points < 3)
        return 0;
    size_t end = text.length;
    const char *base = text.data;
    for (size_t i = 0; i < points / 2; i++) {
        size_t start = end - 1;
        while (start && ((unsigned char)base[start] & 0xc0u) == 0x80u)
            start--;
        ward_text_t tail = {base + start, end - start};
        uint32_t a, b;
        /* Both ends have already passed complete scalar validation. */
        if (ward_utf8_next(&text, &a) || ward_utf8_next(&tail, &b) || ward_fold(a) != ward_fold(b))
            return 0;
        end = start;
    }
    return 1;
}

static ward_err_t found(ward_finding_t *out, ward_reason_t reason, size_t parameter)
{
    *out = (ward_finding_t){reason, parameter};
    return WARD_OK;
}

ward_err_t ward_basic(const ward_policy_t *p, ward_text_t text, ward_channel_t channel,
                      ward_finding_t *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ward_finding_t){0};
    size_t points;
    ward_err_t e = ward_text_validate(text, WARD_INPUT_MAX, &points);
    if (e != WARD_OK)
        return e;
    e = ward_policy_validate(p);
    if (e != WARD_OK)
        return e;
    if (channel.printable_ascii != 0 && channel.printable_ascii != 1)
        return WARD_INVALID;
    size_t length = p->byte_length ? text.length : points;
    if (length > (size_t)p->maxlen)
        return found(out, WARD_TOO_LONG, (size_t)p->maxlen);
    if (channel.byte_limit && text.length > channel.byte_limit)
        return found(out, WARD_CHANNEL_LIMIT, channel.byte_limit);
    size_t counts[WARD_CLASSES] = {0}, repeat = 0, same = 0;
    int repeated = 0, class_run = 0, sequence = 0;
    run_t runs[ROWS] = {{0}};
    uint32_t last = 0;
    ward_text_t rest = text;
    while (rest.length) {
        uint32_t cp;
        e = ward_utf8_next(&rest, &cp);
        if (e)
            return e;
        if (channel.printable_ascii && (cp < 32 || cp > 126))
            return found(out, WARD_CHANNEL_LIMIT, 0);
        unsigned group = ward_class(cp);
        counts[group]++;
        repeat = cp == last ? repeat + 1 : 1;
        same = last && ward_class(last) == group ? same + 1 : 1;
        if (p->maxrepeat && repeat > (size_t)p->maxrepeat)
            repeated = 1;
        if (p->maxclassrepeat && same > (size_t)p->maxclassrepeat)
            class_run = 1;
        if (p->maxsequence && !sequence) {
            for (size_t i = 0; i < ROWS; i++) {
                if (extend(&runs[i], rows[i], ward_fold(last), ward_fold(cp)) >
                    (size_t)p->maxsequence)
                    sequence = 1;
            }
        }
        last = cp;
    }
    const int credit[] = {p->dcredit, p->ucredit, p->lcredit, p->ocredit};
    const ward_reason_t need[] = {WARD_NEED_DIGIT, WARD_NEED_UPPER, WARD_NEED_LOWER,
                                  WARD_NEED_OTHER};
    size_t classes = 0;
    for (size_t i = 0; i < WARD_CLASSES; i++) {
        classes += counts[i] != 0;
        if (credit[i] > 0) {
            size_t bonus = (size_t)credit[i];
            length += counts[i] < bonus ? counts[i] : bonus;
        }
    }
    if (length < (size_t)p->minlen)
        return found(out, WARD_TOO_SHORT, (size_t)p->minlen);
    for (size_t i = 0; i < WARD_CLASSES; i++)
        if (credit[i] < 0 && counts[i] < (size_t)-credit[i])
            return found(out, need[i], (size_t)-credit[i]);
    if (classes < (size_t)p->minclass)
        return found(out, WARD_MIN_CLASS, (size_t)p->minclass);
    if (repeated)
        return found(out, WARD_REPEAT, (size_t)p->maxrepeat);
    if (class_run)
        return found(out, WARD_CLASS_REPEAT, (size_t)p->maxclassrepeat);
    if (sequence)
        return found(out, WARD_SEQUENCE, (size_t)p->maxsequence);
    if (p->palindrome && palindrome(text, points))
        return found(out, WARD_PALINDROME, 0);
    return WARD_OK;
}
