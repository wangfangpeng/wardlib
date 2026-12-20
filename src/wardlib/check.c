#include "check.h"
#include "internal.h"
#include <string.h>

static ward_err_t validate(ward_text_t text)
{
    size_t points;
    ward_err_t e = ward_text_validate(text, WARD_INPUT_MAX, &points);
    return e == WARD_TOO_LARGE ? WARD_INPUT_LIMIT : e;
}

ward_err_t ward_validate_context(const ward_policy_t *p, const ward_input_t *in)
{
    if ((in->flags & ~(unsigned)WARD_IN_NO_OLD_PW_CONTEXT) ||
        (in->badword_count && !in->badwords) || (unsigned)in->channel.printable_ascii > 1)
        return WARD_INVALID;
    if (in->badword_count > WARD_BADWORDS_MAX)
        return WARD_RESOURCE_LIMIT;
    const ward_text_t fields[] = {in->old, in->user, in->gecos};
    for (size_t i = 0; i < 3; i++) {
        if (fields[i].data || fields[i].length) {
            ward_err_t e = validate(fields[i]);
            if (e)
                return e;
        }
    }
    if (in->flags && in->old.data)
        return WARD_INVALID;
    if ((!in->flags && (!in->old.data || !in->old.length)) ||
        (p->usercheck && (!in->user.data || !in->user.length)) ||
        (p->gecoscheck && !in->gecos.data))
        return WARD_CONTEXT_REQUIRED;
    size_t left = WARD_INPUT_MAX;
    for (size_t i = 0; i < in->badword_count; i++) {
        if (!in->badwords[i].data || !in->badwords[i].length)
            return WARD_INVALID;
        if (in->badwords[i].length > left)
            return WARD_RESOURCE_LIMIT;
        ward_err_t e = validate(in->badwords[i]);
        if (e)
            return e;
        left -= in->badwords[i].length;
    }
    return WARD_OK;
}

/* Inputs already passed UTF-8 validation. Reverse by scalar boundaries,
 * retaining the original byte sequence within each scalar. */
static int contains(ward_text_t value, ward_text_t term, int reverse)
{
    if (!term.length || term.length > value.length)
        return 0;
    for (size_t i = 0; i <= value.length - term.length; i++) {
        if (((unsigned char)value.data[i] & 0xc0u) == 0x80u)
            continue;
        ward_text_t part = {value.data + i, term.length};
        if (!ward_word_compare(part, term, 1))
            return 1;
        if (!reverse)
            continue;
        size_t end = term.length;
        while (end) {
            size_t start = end - 1;
            while (start && ((unsigned char)term.data[start] & 0xc0u) == 0x80u)
                start--;
            ward_text_t scalar = {term.data + start, end - start};
            ward_text_t head = {part.data, scalar.length};
            if (ward_word_compare(head, scalar, 1))
                break;
            part.data += scalar.length;
            end = start;
        }
        if (!end)
            return 1;
    }
    return 0;
}

static int profile(ward_text_t value, ward_text_t gecos)
{
    size_t start = 0;
    for (size_t i = 0; i <= gecos.length; i++) {
        if (i < gecos.length) {
            unsigned char c = (unsigned char)gecos.data[i];
            if (c >= 128 || ward_class(c) != WARD_OTHER)
                continue;
        }
        if (i > start) {
            ward_text_t token = {gecos.data + start, i - start};
            size_t points;
            if (!ward_text_validate(token, WARD_INPUT_MAX, &points) && points >= 3 &&
                contains(value, token, 1))
                return 1;
        }
        start = i + 1;
    }
    return 0;
}

static int rotated(ward_text_t value, ward_text_t old)
{
    if (value.length != old.length)
        return 0;
    for (size_t i = 1; i < old.length; i++) {
        if (((unsigned char)old.data[i] & 0xc0u) == 0x80u)
            continue;
        size_t tail = old.length - i;
        if (!memcmp(value.data, old.data + i, tail) && !memcmp(value.data + tail, old.data, i))
            return 1;
    }
    return 0;
}

/* Count surplus scalars, consuming each occurrence at most once. The
 * bitset records positions only, bounded by the native byte limit. */
static int similar(ward_text_t value, ward_text_t old, size_t threshold)
{
    if (!threshold)
        return 0;
    unsigned char used[WARD_INPUT_MAX / 8] = {0};
    size_t extra = 0;
    while (value.length) {
        uint32_t x;
        ward_utf8_next(&value, &x);
        ward_text_t tail = old;
        int found = 0;
        while (tail.length) {
            size_t pos = old.length - tail.length;
            unsigned char mask = (unsigned char)(1u << (pos % 8));
            uint32_t y;
            ward_utf8_next(&tail, &y);
            if (x == y && !(used[pos / 8] & mask)) {
                used[pos / 8] |= mask;
                found = 1;
                break;
            }
        }
        if (!found && ++extra >= threshold)
            return 0;
    }
    return 1;
}

static ward_reason_t context_rule(const ward_policy_t *p, const ward_input_t *in)
{
    for (size_t i = 0; i < in->badword_count; i++)
        if (contains(in->value, in->badwords[i], 0))
            return WARD_BAD_WORD;
    if (p->usercheck && contains(in->value, in->user, 1))
        return WARD_USER;
    if (p->gecoscheck && profile(in->value, in->gecos))
        return WARD_GECOS;
    if (in->flags)
        return WARD_NONE;
    if (!ward_word_compare(in->value, in->old, 0))
        return WARD_SAME;
    if (!ward_word_compare(in->value, in->old, 1))
        return WARD_CASE_ONLY;
    if (rotated(in->value, in->old))
        return WARD_ROTATED;
    if (similar(in->value, in->old, (size_t)p->difok))
        return WARD_TOO_SIMILAR;
    return WARD_NONE;
}

ward_err_t ward_check_view(const ward_snapshot_t *view, const ward_input_t *in, ward_result_t *out,
                           ward_counts_t *counts)
{
    if (!out)
        return WARD_INVALID;
    *out = (ward_result_t){0};
    if (!in || !view || !counts)
        return WARD_INVALID;
    *counts = (ward_counts_t){0};
    const ward_policy_t *p = ward_snapshot_policy(view);
    ward_err_t e = validate(in->value);
    if (e)
        return e;
    if (p->dictcheck && view->provider != ward_dictionary_load)
        return WARD_UNAVAILABLE;
    e = ward_validate_context(p, in);
    if (e)
        return e;
    ward_finding_t f;
    e = ward_basic(p, in->value, in->channel, &f);
    if (e)
        return e;
    if (!f.reason) {
        f.reason = context_rule(p, in);
        if (f.reason == WARD_TOO_SIMILAR)
            f.parameter = (size_t)p->difok;
    }
    if (!f.reason && p->dictcheck) {
        e = ward_rule_dictionary(view, in->value, counts, &f);
        if (e)
            return e;
    }
    *out = (ward_result_t){.passed = f.reason == WARD_NONE,
                           .old_skipped = in->flags != 0,
                           .finding = f,
                           .message = ward_reason_message(f.reason, p->language),
                           .generation = ward_snapshot_generation(view),
                           .rule_version = 1};
    return WARD_OK;
}

ward_err_t ward_check(ward_ctx_t *ctx, const ward_input_t *input, ward_result_t *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ward_result_t){0};
    if (!ctx || !input)
        return WARD_INVALID;
    ward_err_t e = validate(input->value);
    if (e)
        return e;
    const ward_snapshot_t *s;
    e = ward_snapshot_acquire(ctx, &s);
    if (e)
        return e;
    ward_counts_t counts;
    e = ward_check_view(s, input, out, &counts);
    ward_snapshot_release(s);
    return e;
}
