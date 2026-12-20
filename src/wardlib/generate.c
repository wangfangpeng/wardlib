#include "strength.h"
#include "internal.h"
#include <string.h>

enum { PRINTABLE = 95 };
typedef struct {
    char members[WARD_CLASSES][PRINTABLE];
    size_t count[WARD_CLASSES], minimum[WARD_CLASSES];
    unsigned feasible[16], choices;
    uint32_t random[64];
    size_t left;
    char first[WARD_INPUT_MAX];
} generator_t;

static ward_err_t clear(void *buf, size_t size)
{
    if (!ward_memzero(buf, size))
        return WARD_OK;
    volatile unsigned char *p = buf;
    for (size_t i = 0; i < size; i++)
        p[i] = 0;
    return WARD_INTERNAL;
}

static ward_err_t draw(generator_t *g, size_t n, size_t *index)
{
    if (!n || n > WARD_INPUT_MAX)
        return WARD_INTERNAL;
    if (n == 1) {
        *index = 0;
        return WARD_OK;
    }
    uint32_t bound = (uint32_t)n;
    uint32_t threshold = (0u - bound) % bound;
    for (unsigned i = 0; i < WARD_DRAW_TRIES; i++) {
        if (!g->left) {
            ward_err_t e = ward_rand_bytes(g->random, sizeof(g->random));
            if (e)
                return e;
            g->left = sizeof(g->random) / sizeof(g->random[0]);
        }
        uint32_t word = g->random[--g->left];
        if (word >= threshold) {
            *index = word % bound;
            return WARD_OK;
        }
    }
    return WARD_RESOURCE_LIMIT;
}

static ward_err_t prepare(generator_t *g, const ward_policy_t *p, const ward_generation_t *r)
{
    if (!r->alphabet.data || r->context.value.data || r->context.value.length)
        return WARD_INVALID;
    ward_err_t e = ward_validate_context(p, &r->context);
    if (e)
        return e;
    if (r->alphabet.length > PRINTABLE)
        return WARD_INVALID;
    int present[PRINTABLE] = {0};
    unsigned available = 0;
    for (size_t i = 0; i < r->alphabet.length; i++) {
        unsigned char c = (unsigned char)r->alphabet.data[i];
        if (c < 32 || c > 126 || present[c - 32])
            return WARD_INVALID;
        present[c - 32] = 1;
        unsigned k = ward_class(c);
        g->members[k][g->count[k]++] = (char)c;
        available |= 1u << k;
    }
    size_t n = r->length;
    if (!n || n > (size_t)p->maxlen || r->alphabet.length < 2 ||
        (r->context.channel.byte_limit && n > r->context.channel.byte_limit) ||
        (r->context.old.data && n < (size_t)p->difok))
        return WARD_POLICY_INFEASIBLE;
    if (p->maxclassrepeat && !(available & (available - 1)) && n > (size_t)p->maxclassrepeat)
        return WARD_POLICY_INFEASIBLE;
    const int credits[] = {p->dcredit, p->ucredit, p->lcredit, p->ocredit};
    /* If even one uncredited slot breaks minlen, every slot must
     * come from a credited class. A single such byte cannot vary. */
    size_t credited = 0;
    for (unsigned j = 0; j < WARD_CLASSES; j++)
        if (credits[j] > 0)
            credited += g->count[j];
    if (n * 2 == (size_t)p->minlen && credited < 2)
        return WARD_POLICY_INFEASIBLE;
    unsigned mandatory = 0, required_classes = 0;
    for (unsigned j = 0; j < WARD_CLASSES; j++) {
        if (credits[j] < 0) {
            g->minimum[j] = (size_t)-credits[j];
            if (g->minimum[j] > n)
                return WARD_POLICY_INFEASIBLE;
            size_t gaps = n - g->minimum[j] + 1;
            if ((p->maxclassrepeat && g->minimum[j] > gaps * (size_t)p->maxclassrepeat) ||
                (g->count[j] == 1 &&
                 (g->minimum[j] == n ||
                  (p->maxrepeat && g->minimum[j] > gaps * (size_t)p->maxrepeat))))
                return WARD_POLICY_INFEASIBLE;
            mandatory |= 1u << j;
            required_classes++;
        }
    }
    /* Enumerate only four-class subsets. Exclude choices that cannot meet
     * the minima or achieve enough positive credit in the remaining slots. */
    unsigned classes =
        required_classes > (unsigned)p->minclass ? required_classes : (unsigned)p->minclass;
    for (unsigned mask = 0; mask < 16; mask++) {
        if ((mask & mandatory) != mandatory || (mask & available) != mask)
            continue;
        size_t occupied = 0, earned = 0, extra = 0;
        unsigned bits = 0;
        for (unsigned k = 0; k < WARD_CLASSES; k++) {
            int include = (mask & (1u << k)) != 0;
            if (include) {
                bits++;
                occupied += g->minimum[k] ? g->minimum[k] : 1;
            }
            if (credits[k] > 0 && g->count[k]) {
                earned += (size_t)include;
                extra += (size_t)credits[k] - (size_t)include;
            }
        }
        if (bits != classes || occupied > n)
            continue;
        if (n + earned + (extra < n - occupied ? extra : n - occupied) < (size_t)p->minlen)
            continue;
        g->feasible[g->choices++] = mask;
    }
    return g->choices ? WARD_OK : WARD_POLICY_INFEASIBLE;
}

static ward_err_t candidate(generator_t *g, const ward_generation_t *r, char *buf)
{
    size_t index;
    ward_err_t e = draw(g, g->choices, &index);
    if (e)
        return e;
    unsigned mask = g->feasible[index];
    size_t used = 0;
    for (unsigned k = 0; k < WARD_CLASSES; k++) {
        if (!(mask & (1u << k)))
            continue;
        size_t need = g->minimum[k] ? g->minimum[k] : 1;
        for (size_t j = 0; j < need; j++) {
            e = draw(g, g->count[k], &index);
            if (e)
                return e;
            buf[used++] = g->members[k][index];
        }
    }
    while (used < r->length) {
        e = draw(g, r->alphabet.length, &index);
        if (e)
            return e;
        buf[used++] = r->alphabet.data[index];
    }
    while (used > 1) {
        e = draw(g, used, &index);
        if (e)
            return e;
        char tmp = buf[--used];
        buf[used] = buf[index];
        buf[index] = tmp;
    }
    return WARD_OK;
}

ward_err_t ward_generate(ward_ctx_t *ctx, const ward_generation_t *request, char *out,
                         size_t capacity, size_t *length)
{
    if (length)
        *length = 0;
    if (!out)
        return WARD_INVALID;
    ward_err_t e = clear(out, capacity);
    if (e)
        return e;
    if (!length || !ctx || !request)
        return WARD_INVALID;
    if (request->length >= capacity)
        return WARD_TOO_LARGE;
    const ward_snapshot_t *s;
    e = ward_snapshot_acquire(ctx, &s);
    if (e)
        return e;
    generator_t g = {0};
    const ward_policy_t *p = ward_snapshot_policy(s);
    if (p->dictcheck && s->provider != ward_dictionary_load)
        e = WARD_UNAVAILABLE;
    if (!e)
        e = prepare(&g, p, request);
    ward_input_t in = request->context;
    in.value = (ward_text_t){out, request->length};
    /* Context, dictionary or pattern restrictions can also collapse the
     * set. Require two distinct accepted values on the same snapshot.
     * Keep the first one so validation never dictates a fallback value. */
    int found = 0;
    for (unsigned attempt = 0; !e && attempt < WARD_GENERATE_TRIES; attempt++) {
        e = candidate(&g, request, out);
        if (e)
            break;
        ward_counts_t counts;
        ward_result_t check;
        e = ward_check_view(s, &in, &check, &counts);
        if (e)
            break;
        if (check.passed) {
            if (!found) {
                memcpy(g.first, out, request->length);
                found = 1;
            } else if (memcmp(g.first, out, request->length)) {
                memcpy(out, g.first, request->length);
                break;
            }
        }
        if (attempt + 1 == WARD_GENERATE_TRIES)
            e = found ? WARD_POLICY_INFEASIBLE : WARD_GEN_EXHAUSTED;
    }
    ward_snapshot_release(s);
    ward_err_t wiped = clear(&g, sizeof(g));
    if (!e)
        e = wiped;
    if (e)
        clear(out, capacity);
    else
        *length = request->length;
    return e;
}
