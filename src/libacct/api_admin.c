#include "api_state.h"
#include "sort.h"
#include <stdlib.h>
#include <string.h>

_Static_assert(AC_API_ADMIN_END < 64, "administrative masks fit a receipt");

static acct_rc sort_tables(const ac_image *src, ac_image *image, ac_kind table, unsigned *changed)
{
    ac_scratch *scratch = calloc(1, sizeof(*scratch));
    if (!scratch)
        return ACCT_LIMIT;
    ac_id_result result = ac_sort_image(src, table, image, scratch);
    free(scratch);
    if (result)
        return result == AC_ID_LIMIT ? ACCT_LIMIT : ACCT_FORMAT;
    for (unsigned i = 0; i < AC_TABLES; ++i) {
        const ac_table *a = &src->tables[i], *b = &image->tables[i];
        if (a->length != b->length || memcmp(a->bytes, b->bytes, a->length))
            *changed |= 1u << i;
    }
    return ACCT_OK;
}

/* Preserve every byte after column two. Never unlock a placeholder,
 * a disabled principal or a marker not issued by this domain. */
static acct_rc marker(ac_image *image, ac_api_action action, ac_span name, unsigned *changed)
{
    int group = action == AC_API_GROUP_RESTRICT || action == AC_API_GROUP_CLEAR;
    if (!name.data || name.size > AC_ID_NAME_MAX || !ac_name_valid(name))
        return ACCT_INVALID;
    if (name.size == 4 && !memcmp(name.data, "root", 4))
        return ACCT_DENIED;
    if (group && !image->gshadow)
        return ACCT_UNSUPPORTED;
    ac_kind kind = group ? AC_GSHADOW : AC_SHADOW;
    ac_record r;
    if (ac_image_find(image, kind, name, &r, NULL) != AC_ID_OK)
        return ACCT_NOT_FOUND;
    ac_span old = r.fields[1];
    int marked = old.size && old.data[0] == '!';
    int lock = action == AC_API_GROUP_RESTRICT || action == AC_API_USER_LOCK;
    if (group) {
        ac_record g;
        if (ac_image_find(image, AC_GROUP, name, &g, NULL) != AC_ID_OK || !g.number[2] ||
            old.size > (size_t)marked)
            return ACCT_DENIED;
        if (marked == lock)
            return ACCT_OK;
    } else {
        ac_id_snapshot s;
        if (ac_id_read(&image->ids, name, &s) != AC_ID_OK || !s.target.uid || s.target.disabled)
            return ACCT_DENIED;
        if (marked && lock)
            return ACCT_OK;
        ac_span value = old;
        if (marked) {
            ++value.data;
            --value.size;
        }
        if (ac_classify(value).category != AC_RECOGNIZED || value.size > AC_ENCODED_MAX ||
            marked != s.target.marked)
            return ACCT_DENIED;
        if (marked == lock)
            return ACCT_OK;
        if (ac_id_apply(&image->ids, &s, (ac_id_edit){.op = AC_CREDENTIAL}) ||
            ac_id_read(&image->ids, name, &s) ||
            ac_id_apply(&image->ids, &s, (ac_id_edit){.op = lock ? AC_MARK : AC_UNMARK}))
            return ACCT_CONFLICT;
    }
    ac_table *t = &image->tables[kind];
    size_t at = (size_t)(old.data - t->bytes);
    if (lock) {
        if (t->length == sizeof(t->bytes))
            return ACCT_LIMIT;
        memmove(t->bytes + at + 1, t->bytes + at, t->length - at);
        t->bytes[at] = '!';
        ++t->length;
    } else {
        memmove(t->bytes + at, t->bytes + at + 1, t->length - at - 1);
        t->bytes[--t->length] = 0;
    }
    *changed = 1u << kind;
    return ACCT_OK;
}

acct_rc ac_api_admin_plan(const acct_view *v, ac_api_action action, ac_span name, acct_plan **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!v || action < AC_API_SORT_USERS || action >= AC_API_ADMIN_END)
        return ACCT_INVALID;
    acct_rc rc = ac_api_view_current(v);
    if (rc)
        return rc;
    if (v->who.role != ACCT_ADMIN || !v->image || v->scope.mask != AC_API_BIT(action))
        return ACCT_DENIED;
    acct_result r;
    rc = acct_lookup(v->domain, &v->who, &v->id, &r);
    if (rc || r.phase != ACCT_RESERVED || r.epoch != v->summary.epoch)
        return rc ? rc : ACCT_CONFLICT;
    acct_plan *p = calloc(1, sizeof(*p));
    if (!p)
        return ACCT_LIMIT;
    p->image = malloc(sizeof(*p->image));
    if (!p->image) {
        free(p);
        return ACCT_LIMIT;
    }
    *p->image = *v->image;
    if (action == AC_API_SORT_USERS || action == AC_API_SORT_GROUPS)
        rc = name.size || name.data
                 ? ACCT_INVALID
                 : sort_tables(v->image, p->image,
                               action == AC_API_SORT_USERS ? AC_PASSWD : AC_GROUP, &p->changed);
    else
        rc = marker(p->image, action, name, &p->changed);
    uint64_t *epoch = &p->image->ids.version.epoch;
    if (!rc && p->changed && *epoch == v->summary.epoch) {
        if (*epoch == UINT64_MAX)
            rc = ACCT_LIMIT;
        else
            ++*epoch;
    }
    if (!rc)
        rc = ac_api_validate(p->image, *epoch, NULL, NULL);
    if (!rc)
        rc = ac_api_view_current(v);
    if (!rc)
        rc = ac_api_config_pin(v, p);
    if (rc) {
        ac_api_config_clear(&p->config);
        ac_image_clear(p->image);
        free(p->image);
        free(p);
        return rc;
    }
    p->domain = v->domain;
    p->who = v->who;
    p->id = v->id;
    p->scope = v->scope;
    p->epoch = v->summary.epoch;
    p->count = 1;
    ++v->domain->children;
    *out = p;
    return ACCT_OK;
}
