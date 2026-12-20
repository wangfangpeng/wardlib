#include "engine.h"

ward_err_t ward_policy_init_default(ward_policy_t *out, unsigned version, size_t size)
{
    if (!out || version != WARD_ABI || size < sizeof(*out))
        return WARD_INVALID;
    *out = (ward_policy_t){
        .version = version,
        .size = sizeof(*out),
#define SETTING(key, lo, hi, init) .key = init,
#include "settings.def"
#undef SETTING
    };
    return WARD_OK;
}

ward_err_t ward_policy_validate(const ward_policy_t *p)
{
    if (!p || p->version != WARD_ABI || p->size < sizeof(*p))
        return WARD_INVALID;
#define SETTING(key, lo, hi, init)                                                                 \
    if (p->key < (lo) || p->key > (hi))                                                            \
        return WARD_CONFIG;
#include "settings.def"
#undef SETTING
    int credits[] = {p->dcredit, p->ucredit, p->lcredit, p->ocredit};
    int required = 0, classes = 0;
    for (size_t i = 0; i < 4; i++) {
        if (credits[i] < 0) {
            required -= credits[i];
            classes++;
        }
    }
    if (classes < p->minclass)
        required += p->minclass - classes;
    if (required > p->maxlen || p->minlen > p->maxlen || p->difok > p->maxlen ||
        (p->dictcheck &&
         !(p->exact || p->fold || p->reverse || p->trim || p->leet || p->suffix || p->substring)))
        return WARD_CONFIG;
    return WARD_OK;
}
