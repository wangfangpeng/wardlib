#include "check.h"
#include "internal.h"
#include <stdlib.h>
#include <string.h>

/* Work is private to one call. No derived bytes escape the workspace. */
enum { SHORT_MAX = WARD_WORD_BYTES + 3, POOL = 256, RAW = 1, FOLDED = 2, FOR_SUFFIX = 4 };
typedef struct {
    unsigned char length, flags;
    char data[SHORT_MAX];
} candidate_t;
typedef struct {
    char base[WARD_INPUT_MAX], back[WARD_INPUT_MAX], scratch[WARD_INPUT_MAX];
    candidate_t pool[POOL];
    const ward_snapshot_t *view;
    const ward_policy_t *policy;
    ward_counts_t *counts;
    int hit;
} work_t;
typedef char work_fits_budget[sizeof(work_t) <= 54272 ? 1 : -1];

static ward_err_t lookup(work_t *w, ward_text_t key, int fold)
{
    if (!key.length || key.length > WARD_WORD_BYTES)
        return WARD_OK;
    for (size_t i = 0; i < WARD_DICT_MAX; i++) {
        const ward_dictionary_t *d = ward_snapshot_dict(w->view, i);
        if (!d)
            continue;
        ward_err_t e = ward_dictionary_find(d, key, fold, 0, &w->hit);
        if (e || w->hit)
            return e;
    }
    return WARD_OK;
}

/* Count every eligible derivation before deduplication. Preserve separate
 * raw and folded queries even when both refer to identical bytes. */
static ward_err_t offer(work_t *w, ward_text_t t, int fold, int for_suffix)
{
    if (!t.length || t.length > (for_suffix ? SHORT_MAX : WARD_WORD_BYTES))
        return WARD_OK;
    ward_counts_t *n = w->counts;
    if (n->derived >= (size_t)w->policy->derived_limit)
        return WARD_RESOURCE_LIMIT;
    n->derived++;
    size_t i = 0;
    while (i < n->unique &&
           (w->pool[i].length != t.length || memcmp(w->pool[i].data, t.data, t.length)))
        i++;
    if (i == n->unique) {
        if (i >= (size_t)w->policy->unique_limit)
            return WARD_RESOURCE_LIMIT;
        w->pool[i].length = (unsigned char)t.length;
        memcpy(w->pool[i].data, t.data, t.length);
        n->unique++;
    }
    candidate_t *c = &w->pool[i];
    if (for_suffix)
        c->flags |= FOR_SUFFIX;
    unsigned char mode = fold ? FOLDED : RAW;
    if (c->flags & mode)
        return WARD_OK;
    c->flags |= mode;
    return lookup(w, t, fold);
}

static int edge(unsigned char c)
{
    return c < 128 && (ward_class(c) == WARD_DIGIT || ward_class(c) == WARD_OTHER);
}
static ward_text_t trim(ward_text_t s)
{
    size_t original = s.length;
    while (s.length && edge((unsigned char)s.data[0])) {
        s.data++;
        s.length--;
    }
    while (s.length && edge((unsigned char)s.data[s.length - 1]))
        s.length--;
    if (s.length == original)
        s.length = 0;
    return s;
}

static char substitute(char c, int second)
{
    switch (c) {
    case '0':
        return 'o';
    case '1':
        return second ? 'l' : 'i';
    case '3':
        return 'e';
    case '4':
        return 'a';
    case '5':
        return 's';
    case '7':
        return 't';
    case '@':
        return 'a';
    case '$':
        return 's';
    default:
        return c;
    }
}

static ward_err_t replace(work_t *w, ward_text_t s)
{
    if (!s.length || s.length > (w->policy->suffix ? SHORT_MAX : WARD_WORD_BYTES))
        return WARD_OK;
    int changed = 0;
    for (size_t i = 0; i < s.length; i++) {
        w->scratch[i] = substitute(s.data[i], 0);
        if (w->scratch[i] != s.data[i])
            changed = 1;
    }
    if (!changed)
        return WARD_OK;
    /* A bounded iterative traversal. Even when all positions are ambiguous
     * there is no shift by input length, recursion or unbounded allocation. */
    for (;;) {
        ward_err_t e =
            offer(w, (ward_text_t){w->scratch, s.length}, w->policy->fold, w->policy->suffix);
        if (e || w->hit)
            return e;
        size_t i = s.length;
        int advanced = 0;
        while (i) {
            i--;
            if (s.data[i] != '1')
                continue;
            if (w->scratch[i] == 'i') {
                w->scratch[i] = 'l';
                advanced = 1;
                break;
            }
            w->scratch[i] = 'i';
        }
        if (!advanced)
            return WARD_OK;
    }
}

static ward_err_t suffixes(work_t *w, ward_text_t s)
{
    static const char *const endings[] = {"ing", "ed", "es", "s"};
    if (s.length > SHORT_MAX)
        return WARD_OK;
    for (size_t i = 0; i < 4; i++) {
        size_t n = strlen(endings[i]);
        if (s.length <= n || memcmp(s.data + s.length - n, endings[i], n))
            continue;
        ward_text_t stem = {s.data, s.length - n};
        if (stem.length > WARD_WORD_BYTES)
            continue;
        size_t points;
        ward_err_t e = ward_text_validate(stem, WARD_WORD_BYTES, &points);
        if (e)
            return e;
        for (size_t j = 0; j < WARD_DICT_MAX; j++) {
            const ward_dictionary_t *d = ward_snapshot_dict(w->view, j);
            if (!d || points < d->minimum)
                continue;
            e = offer(w, stem, w->policy->fold, 0);
            if (e || w->hit)
                return e;
            break;
        }
    }
    return WARD_OK;
}

/* At each eligible scalar boundary, extend whole-code-point prefixes up
 * to one word. One start is charged across all dictionaries combined. */
static ward_err_t substrings(work_t *w, ward_text_t s)
{
    size_t remaining;
    ward_err_t e = ward_text_validate(s, WARD_INPUT_MAX, &remaining);
    if (e)
        return e;
    size_t minimum = (size_t)w->policy->substring_min;
    while (remaining >= minimum) {
        if (w->counts->starts >= (size_t)w->policy->start_limit)
            return WARD_RESOURCE_LIMIT;
        w->counts->starts++;
        ward_text_t tail = s;
        uint32_t scalar;
        for (size_t n = 1; tail.length; n++) {
            e = ward_utf8_next(&tail, &scalar);
            if (e)
                return e;
            ward_text_t part = {s.data, s.length - tail.length};
            if (part.length > WARD_WORD_BYTES)
                break;
            if (n < minimum)
                continue;
            int any = 0;
            for (size_t j = 0; j < WARD_DICT_MAX; j++) {
                const ward_dictionary_t *d = ward_snapshot_dict(w->view, j);
                if (!d)
                    continue;
                int prefix = 0;
                e = ward_dictionary_find(d, part, w->policy->fold, 1, &prefix);
                if (e)
                    return e;
                if (!prefix)
                    continue;
                any = 1;
                e = ward_dictionary_find(d, part, w->policy->fold, 0, &w->hit);
                if (e || w->hit)
                    return e;
            }
            if (!any)
                break;
        }
        e = ward_utf8_next(&s, &scalar);
        if (e)
            return e;
        remaining--;
    }
    return WARD_OK;
}

static ward_err_t evaluate(work_t *w, ward_text_t value)
{
    const ward_policy_t *p = w->policy;
    ward_err_t e;
    if (p->exact) {
        e = offer(w, value, 0, 0);
        if (e || w->hit)
            return e;
    }
    ward_text_t base = value, back = {0}, cut[2] = {{0}};
    if (p->fold) {
        for (size_t i = 0; i < value.length; i++) {
            unsigned char c = (unsigned char)value.data[i];
            w->base[i] = c < 128 ? (char)ward_fold(c) : value.data[i];
        }
        base.data = w->base;
        e = offer(w, base, 1, p->suffix);
        if (e || w->hit)
            return e;
    }
    if (p->reverse) {
        ward_text_t rest = base;
        while (rest.length) {
            ward_text_t prev = rest;
            uint32_t cp;
            e = ward_utf8_next(&rest, &cp);
            if (e)
                return e;
            memcpy(w->back + rest.length, prev.data, prev.length - rest.length);
        }
        back = (ward_text_t){w->back, base.length};
        e = offer(w, back, p->fold, 0);
        if (e || w->hit)
            return e;
    }
    if (p->trim) {
        cut[0] = trim(base);
        cut[1] = trim(back);
        for (size_t i = 0; i < 2; i++) {
            e = offer(w, cut[i], p->fold, p->suffix);
            if (e || w->hit)
                return e;
        }
    }
    if (p->leet) {
        ward_text_t inputs[] = {base, cut[0], cut[1]};
        for (size_t i = 0; i < 3; i++) {
            e = replace(w, inputs[i]);
            if (e || w->hit)
                return e;
        }
    }
    if (p->suffix) {
        e = suffixes(w, base);
        if (e || w->hit)
            return e;
        size_t count = w->counts->unique;
        for (size_t i = 0; i < count; i++) {
            candidate_t *c = &w->pool[i];
            if (!(c->flags & FOR_SUFFIX))
                continue;
            if (c->length == base.length && !memcmp(base.data, c->data, c->length))
                continue;
            e = suffixes(w, (ward_text_t){c->data, c->length});
            if (e || w->hit)
                return e;
        }
    }
    if (p->substring) {
        e = substrings(w, base);
        if (e || w->hit || !p->leet)
            return e;
        int multiple = 0;
        for (size_t i = 0; i < base.length; i++) {
            w->scratch[i] = substitute(base.data[i], 0);
            if (base.data[i] == '1')
                multiple = 1;
        }
        ward_text_t sub = {w->scratch, base.length};
        if (memcmp(sub.data, base.data, sub.length)) {
            e = substrings(w, sub);
            if (e || w->hit)
                return e;
        }
        if (multiple) {
            for (size_t i = 0; i < base.length; i++)
                w->scratch[i] = substitute(base.data[i], 1);
            return substrings(w, sub);
        }
    }
    return WARD_OK;
}

ward_err_t ward_rule_dictionary(const ward_snapshot_t *view, ward_text_t value,
                                ward_counts_t *counts, ward_finding_t *finding)
{
    if (!counts || !finding || !view || !value.data || value.length > WARD_INPUT_MAX)
        return WARD_INVALID;
    *counts = (ward_counts_t){0};
    *finding = (ward_finding_t){0};
    if (view->provider != ward_dictionary_load)
        return WARD_UNAVAILABLE;
    work_t *w = calloc(1, sizeof(*w));
    if (!w)
        return WARD_NOMEM;
    w->policy = ward_snapshot_policy(view);
    w->view = view;
    w->counts = counts;
    ward_err_t e = evaluate(w, value);
    int hit = w->hit;
    if (ward_memzero(w, sizeof(*w)) != WARD_OK) {
        volatile unsigned char *bytes = (volatile unsigned char *)w;
        for (size_t i = 0; i < sizeof(*w); i++)
            bytes[i] = 0;
        if (!e)
            e = WARD_INTERNAL;
    }
    free(w);
    if (!e && hit)
        finding->reason = WARD_DICTIONARY;
    return e;
}
