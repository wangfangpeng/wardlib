#include "legacy.h"
#include "paths.h"
#include <string.h>
#include <unistd.h>

static const char load_error[] = "error loading dictionary";

const char *compat_dictionary_path(const char *path)
{
    if (!path)
        return WARD_COMPAT_DICTIONARY;
    size_t n = strnlen(path, WARD_INPUT_MAX + 1);
    if (n > WARD_INPUT_MAX)
        return NULL;
    if (!strcmp(path, WARD_COMPAT_PREFIX))
        return WARD_COMPAT_DICTIONARY;
    return n > 6 && !strcmp(path + n - 6, ".wdict") ? path : NULL;
}

static unsigned char fold(char c)
{
    return (unsigned char)ward_fold((unsigned char)c);
}

static const char *shape(ward_text_t value)
{
    if (value.length < 4)
        return "it is WAY too short";
    if (value.length < 6)
        return "it is too short";
    unsigned char seen[256] = {0};
    size_t distinct = 0, adjacent = 0;
    int prev = -2;
    for (size_t i = 0; i < value.length; i++) {
        unsigned char c = fold(value.data[i]);
        if (!seen[c]) {
            seen[c] = 1;
            distinct++;
        }
        if (c == prev + 1 || c == prev - 1)
            adjacent++;
        prev = c;
    }
    if (ward_memzero(seen, sizeof(seen)))
        return "internal check failure";
    if (distinct < 5)
        return "it does not contain enough DIFFERENT characters";
    if (adjacent >= 4 + (value.length - 1) / 11)
        return "it is too simplistic/systematic";
    return NULL;
}

/* The compatibility profile uses bounded endpoint edits. Never use the
 * native keyboard or general substring rule here. */
static int related(ward_text_t text, ward_text_t name)
{
    if (name.length < 3)
        return 0;
    ward_text_t big = text, small = name;
    if (big.length < small.length) {
        big = name;
        small = text;
    }
    size_t delta = big.length - small.length;
    ward_text_t part = {big.data, small.length};
    if ((delta <= 3 || text.length < name.length) && !ward_word_compare(part, small, 1))
        return 1;
    if (delta > 3)
        return 0;
    part.data += delta;
    return !ward_word_compare(part, small, 1);
}

static const char *context(ward_text_t text, const char *user, const char *gecos)
{
    if (user && related(text, (ward_text_t){user, strlen(user)}))
        return "it is based on your username";
    if (gecos) {
        const char *start = gecos;
        for (const char *p = gecos;; p++) {
            if (*p && ((unsigned char)*p >= 128 || ward_class((unsigned char)*p) != WARD_OTHER))
                continue;
            if (related(text, (ward_text_t){start, (size_t)(p - start)}))
                return "it is based upon your password entry";
            if (!*p)
                break;
            start = p + 1;
        }
    }
    return NULL;
}

static int lookup(const ward_dictionary_t *dict, ward_text_t text)
{
    for (size_t cut = 0; cut <= 3 && cut < text.length; cut++) {
        size_t len = text.length - cut;
        if (len > WARD_WORD_BYTES)
            continue;
        for (size_t side = 0; side < (cut ? 2u : 1u); side++) {
            const char *p = text.data + (side ? cut : 0);
            if (((unsigned char)p[0] & 0xc0u) == 0x80u ||
                (!side && cut && ((unsigned char)p[len] & 0xc0u) == 0x80u))
                continue;
            int match;
            if (ward_dictionary_find(dict, (ward_text_t){p, len}, 1, 0, &match))
                return -1;
            if (match)
                return 1;
        }
    }
    return 0;
}

static size_t strip_punctuation(ward_text_t input, char *out)
{
    size_t n = 0;
    for (size_t i = 0; i < input.length; i++) {
        unsigned char c = (unsigned char)input.data[i];
        if (c >= 128 || ward_class(c) != WARD_OTHER)
            out[n++] = input.data[i];
    }
    return n;
}

static char normalized(char c)
{
    switch (c) {
    case '0':
        return 'o';
    case '1':
        return 'i';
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

static const char *assess(const ward_dictionary_t *dict, ward_text_t text, const char *user,
                          const char *gecos)
{
    const char *reason = NULL;
    char reversed[WARD_INPUT_MAX], mapped[WARD_WORD_BYTES + 3];
    size_t end = text.length;
    while (end) {
        size_t begin = end - 1;
        while (begin && ((unsigned char)text.data[begin] & 0xc0u) == 0x80u)
            begin--;
        memcpy(reversed + text.length - end, text.data + begin, end - begin);
        end = begin;
    }
    ward_text_t forms[] = {text, {reversed, text.length}};
    for (size_t i = 0; i < 2 && !reason; i++) {
        reason = context(forms[i], user, gecos);
        if (!reason && text.length <= sizeof(mapped)) {
            size_t n = strip_punctuation(forms[i], mapped);
            if (n >= 5 && n != text.length)
                reason = context((ward_text_t){mapped, n}, user, gecos);
        }
    }
    for (size_t i = 0; i < 2 && !reason && text.length <= sizeof(mapped); i++) {
        int hit = lookup(dict, forms[i]);
        if (!hit) {
            for (size_t j = 0; j < text.length; j++)
                mapped[j] = normalized(forms[i].data[j]);
            hit = lookup(dict, (ward_text_t){mapped, text.length});
        }
        if (!hit) {
            size_t n = strip_punctuation(forms[i], mapped);
            if (n >= 3 && n < text.length && n <= WARD_WORD_BYTES &&
                ward_dictionary_find(dict, (ward_text_t){mapped, n}, 1, 0, &hit))
                hit = -1;
        }
        if (hit < 0)
            reason = load_error;
        else if (hit)
            reason = i ? "it is based on a (reversed) dictionary word"
                       : "it is based on a dictionary word";
    }
    ward_err_t e = ward_memzero(reversed, sizeof(reversed));
    if (ward_memzero(mapped, sizeof(mapped)) || e)
        return "internal check failure";
    return reason;
}

static int context_too_long(const char *user, const char *gecos)
{
    return (user && strnlen(user, WARD_INPUT_MAX + 1) > WARD_INPUT_MAX) ||
           (gecos && strnlen(gecos, WARD_INPUT_MAX + 1) > WARD_INPUT_MAX);
}

static const char *current_user(const ward_dictionary_t *dict, ward_text_t text)
{
    compat_user_t info;
    ward_err_t e = compat_lookup(NULL, &info);
    if (e == WARD_NOENT || e == WARD_PERM || e == WARD_IO)
        return "you are not registered in the password file";
    if (e)
        return "error reading user information";
    const char *user = info.record.pw_name, *gecos = info.record.pw_gecos;
    const char *answer =
        context_too_long(user, gecos) ? "invalid input" : assess(dict, text, user, gecos);
    compat_release(&info);
    return answer;
}

static const char *check(const char *value, const char *path, const char *user, const char *gecos,
                         int use_uid)
{
    size_t len = value ? strnlen(value, WARD_INPUT_MAX + 1) : 0;
    size_t points;
    if (!value || context_too_long(user, gecos) ||
        ward_text_validate((ward_text_t){value, len}, WARD_INPUT_MAX, &points))
        return "invalid input";
    ward_dir_t parent;
    ward_leaf_t leaf;
    const char *resolved = compat_dictionary_path(path);
    if (!resolved || compat_parent(resolved, &parent, &leaf))
        return load_error;
    ward_resource_t owned;
    ward_err_t e =
        ward_dictionary_load(&parent, leaf, WARD_GROUP_BYTES + 4096u, WARD_GROUP_BYTES, &owned);
    int failed = close(parent.fd);
    if (e)
        return load_error;
    /* K01 checks the dictionary and shape before consulting the account database. */
    ward_text_t text = {value, len};
    const char *answer = failed ? load_error : shape(text);
    if (!answer)
        answer =
            use_uid ? current_user(owned.object, text) : assess(owned.object, text, user, gecos);
    owned.release(owned.object);
    return answer;
}

const char *compat_assess_current(const char *value, const char *path)
{
    return check(value, path, NULL, NULL, 1);
}

const char *compat_assess(const char *value, const char *path, const char *user, const char *gecos)
{
    return check(value, path, user, gecos, 0);
}
