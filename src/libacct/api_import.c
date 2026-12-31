#include "api_import.h"
#include "api_state.h"
#include "ward_io.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static acct_rc populate(const acct_view *v, ac_image *image, ac_api_seed item, uint64_t day)
{
    ac_id_snapshot snapshot;
    if (!item.name.data || item.name.size > AC_ID_NAME_MAX || !ac_name_valid(item.name) ||
        !item.encoded.data || !item.encoded.size || item.encoded.size > AC_ENCODED_MAX)
        return ACCT_FORMAT;
    if (ac_id_read(&image->ids, item.name, &snapshot) != AC_ID_OK)
        return ACCT_NOT_FOUND;
    const ac_subject *s = &snapshot.target;
    if (!s->uid || s->marked || s->disabled || s->credential != 1)
        return ACCT_DENIED;
    ac_record row;
    if (ac_image_find(image, AC_SHADOW, item.name, &row, NULL) != AC_ID_OK)
        return ACCT_FORMAT;
    if (row.fields[1].size != 1 || *row.fields[1].data != '!')
        return ACCT_DENIED;
    size_t i = 0;
    while (i < image->ids.count && image->ids.rows[i].owner.account != s->owner.account)
        ++i;
    if (i == image->ids.count)
        return ACCT_CONFLICT;
    const ac_history_row *h = &image->history[i];
    ac_history hist;
    if (!h->length ||
        ac_history_read((ac_span){h->data, h->length - 1}, s, h->owner, &hist) != AC_ID_OK ||
        hist.count)
        return ACCT_DENIED;
    ac_format f = ac_classify(item.encoded);
    if (f.category != AC_RECOGNIZED)
        return ACCT_FORMAT;
    acct_domain *d = v->domain;
    if (f.scheme < AC_SCHEME_SHA256 || !(d->cfg.supported_schemes & (1u << f.scheme)))
        return ACCT_UNSUPPORTED;
    /* Authorize the captured source epoch, not a partially rewritten one. */
    ac_id_snapshot original;
    if (ac_id_read(&v->image->ids, item.name, &original) != AC_ID_OK ||
        original.target.owner.account != s->owner.account)
        return ACCT_CONFLICT;
    d->sampling = 1;
    acct_rc rc = d->cfg.approve_seed(d->cfg.context, &v->id, &original, f.scheme, f.rounds);
    d->sampling = 0;
    if (rc)
        return rc;
    char stamp[24];
    int n = snprintf(stamp, sizeof(stamp), "%" PRIu64, day);
    if (n <= 0 || (size_t)n >= sizeof(stamp))
        return ACCT_LIMIT;
    ac_table *t = &image->tables[AC_SHADOW];
    size_t first = (size_t)(row.fields[1].data - t->bytes);
    size_t end = (size_t)(row.fields[2].data - t->bytes) + row.fields[2].size;
    size_t size = item.encoded.size + 1 + (size_t)n;
    if (size > sizeof(t->bytes) - (t->length - (end - first)))
        return ACCT_LIMIT;
    memmove(t->bytes + first + size, t->bytes + end, t->length - end);
    memcpy(t->bytes + first, item.encoded.data, item.encoded.size);
    t->bytes[first + item.encoded.size] = ':';
    memcpy(t->bytes + first + item.encoded.size + 1, stamp, (size_t)n);
    t->length = t->length - (end - first) + size;
    return ac_id_apply(&image->ids, &snapshot, (ac_id_edit){.op = AC_CREDENTIAL}) == AC_ID_OK
               ? ACCT_OK
               : ACCT_CONFLICT;
}

acct_rc ac_api_seed_plan(const acct_view *v, const ac_api_seed *items, size_t count, size_t *failed,
                         acct_plan **out)
{
    if (out)
        *out = NULL;
    if (failed)
        *failed = 0;
    if (!v || !items || !count || !failed || !out)
        return ACCT_INVALID;
    if (count > AC_API_BATCH)
        return ACCT_LIMIT;
    acct_rc rc = ac_api_view_current(v);
    if (rc)
        return rc;
    acct_domain *d = v->domain;
    if (v->who.role != ACCT_ADMIN || v->who.allowed != AC_API_IMPORT ||
        v->scope.mask != AC_API_IMPORT || !v->image || !d->cfg.approve_seed || !d->cfg.compare ||
        !d->cfg.supported_schemes)
        return ACCT_DENIED;
    acct_result r;
    rc = acct_lookup(d, &v->who, &v->id, &r);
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
    uint64_t day = v->who.now / 86400;
    if (!day)
        rc = ACCT_DENIED;
    for (size_t i = 0; !rc && i < count; ++i) {
        *failed = i + 1;
        rc = populate(v, p->image, items[i], day);
    }
    if (!rc) {
        *failed = 0;
        rc = ac_api_validate(p->image, p->image->ids.version.epoch, NULL, NULL);
    }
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
    p->who = v->who;
    p->domain = d;
    p->scope = v->scope;
    p->id = v->id;
    p->epoch = v->summary.epoch;
    p->changed = 1u << AC_SHADOW;
    p->count = count;
    ++d->children;
    *out = p;
    return ACCT_OK;
}
