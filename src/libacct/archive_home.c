#include "archive_seal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    ac_creation_policy policy;
    ac_archive_home_setup setup;
    ac_archive_home_result *out;
    ac_home_stage_plan stage;
    ac_home_stage_result tree;
    const ac_span *argv;
    size_t argc;
    uint64_t epoch;
    ac_home_plan plan;
} creation;

static int matches(ac_span selector, const char *value, size_t n)
{
    return selector.data && selector.size == n && !memcmp(selector.data, value, n);
}

static acct_rc preflight(acct_domain *d, acct_execution *who, void *ctx)
{
    creation *c = ctx;
    const ac_archive_home_setup *s = &c->setup;
    if (acct_held(d))
        return ACCT_BUSY;
    if (c->policy.grant != who->grant)
        return ACCT_DENIED;
    ac_scratch index;
    if (ac_image_check(d->current, &d->checkpoint, &index))
        return ACCT_RECOVERY;
    ac_span files[AC_TABLES];
    for (int i = 0; i < AC_TABLES; i++)
        files[i] = ac_image_table(d->current, (ac_kind)i);
    if (ac_index_files(files, d->cfg.gshadow, d->cfg.split, &index).error)
        return ACCT_RECOVERY;
    ac_home_config cfg = {s->login,        c->policy.file,
                          s->login_source, c->policy.user_source,
                          &index,          (ac_user_mail)c->policy.mail_default};
    acct_rc rc = ac_home_preflight(&cfg, c->argv, c->argc, &c->plan, &c->out->issue);
    (void)ward_memzero(&index, sizeof(index));
    if (rc)
        return rc;
    if (ac_defaults_parse(cfg.login, cfg.login_source, &c->policy.login, NULL))
        return ACCT_CONFLICT;
    c->epoch = d->tx.epoch;
    if (!c->plan.create)
        return ACCT_OK;
    /* This fixture has exactly one physical slot. Retirement and reuse
     * require a new, independently authenticated binding. */
    if (ac_old_pending(d))
        return ACCT_BUSY;
    if (ac_seal_next(d) >= AC_HOME_HISTORY || d->old_count >= AC_OLD_LIMIT ||
        (d->released.epoch && !ac_transfer_removes(d->released.transfer)))
        return ACCT_LIMIT;
    if (acct_by_ticket(d, s->ticket) || ac_old_ticket(d, s->ticket))
        return ACCT_CONFLICT;
    if (!s->ticket || !matches(s->home, c->plan.home, c->plan.home_size) ||
        !matches(s->skel, c->plan.skel, c->plan.skel_size))
        return ACCT_DENIED;
    if (!ac_seal_route(s->parent, s->home) || !ac_account_path(s->skel) ||
        s->max_entries > AC_STAGE_ENTRIES || s->max_bytes > AC_STAGE_BYTES ||
        (c->plan.mode & 07722u) != 0700u)
        return ACCT_UNSUPPORTED;
    return ACCT_OK;
}

static acct_rc prepare(void *ctx, acct_domain *d, const acct_execution *who, acct_id id,
                       const ac_image *candidate, uint64_t *ticket)
{
    creation *c = ctx;
    const ac_archive_home_setup *s = &c->setup;
    ac_span name = {c->plan.name, c->plan.name_size};
    ac_record row;
    ac_id_snapshot subject;
    if (who->grant != c->policy.grant || c->epoch != d->tx.epoch ||
        ac_id_read(&candidate->ids, name, &subject) ||
        ac_image_find(candidate, AC_PASSWD, name, &row, NULL) ||
        !matches(row.fields[5], c->plan.home, c->plan.home_size))
        return ACCT_CONFLICT;
    if (!c->plan.create)
        return ACCT_OK;
    c->stage = (ac_home_stage_plan){
        id.number,    subject.target.owner, c->epoch,     subject.version.config,
        c->plan.mode, s->max_entries,       s->max_bytes, s->parent};
    const ac_storage_guard *g = ac_archive_guard(d);
    if (!ac_seal_available(g, ac_seal_next(d))) {
        c->out->cause = AC_STAGE_RESIDUE;
        return ACCT_CONFLICT;
    }
    ward_err_t rc = ac_home_stage_prepare(g, &c->stage, &c->tree);
    c->out->cause = c->tree.cause;
    c->out->parent_level = c->tree.parent_level;
    if (rc)
        return rc == WARD_TOO_LARGE ? ACCT_LIMIT : ACCT_CONFLICT;
    if (!ac_seal_write(d, candidate, &c->plan, &c->tree, s->ticket, id, who->grant, AC_INSTALL,
                       NULL))
        return ACCT_CONFLICT;
    *ticket = s->ticket;
    return ACCT_OK;
}

static int verify(void *ctx, acct_domain *d)
{
    const creation *c = ctx;
    return c->epoch == d->tx.epoch &&
           (!c->plan.create || !ac_home_stage_verify(ac_archive_guard(d), &c->stage, &c->tree));
}

acct_rc ac_archive_useradd(const ac_dispatch_profile *profile, const ac_archive_home_setup *setup,
                           const ac_span *argv, size_t argc, uint64_t request, uint64_t until,
                           ac_archive_home_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_archive_home_result){.exit_code = AC_HOME_NO_EXIT};
    if (!profile || !profile->domain || !profile->creation || !setup ||
        !profile->creation->user_source || profile->creation->mail_default > AC_UD_MAIL_YES)
        return ACCT_INVALID;
    creation *c = calloc(1, sizeof(*c));
    if (!c)
        return ACCT_LIMIT;
    c->setup = *setup;
    c->out = out;
    c->policy = *profile->creation;
    c->argv = argv;
    c->argc = argc;
    acct_rc rc = acct_locked(profile->domain, c, preflight);
    if (!rc) {
        ac_dispatch_profile pinned = *profile;
        pinned.creation = &c->policy;
        const ac_creation_hook participant = {c, prepare, verify, AC_INSTALL, NULL};
        rc = ac_dispatch_checked(&pinned, argv, argc, request, until, &out->edit, &participant);
        if (out->edit.receipt.outcome == AC_TX_OLD &&
            (out->cause == AC_STAGE_OCCUPIED || out->cause == AC_STAGE_MISSING ||
             out->cause >= AC_STAGE_PARENT_MISSING))
            out->exit_code = AC_HOME_EXIT_DIRECTORY;
    }
    ac_home_stage_drop(&c->tree);
    (void)ward_memzero(c, sizeof(*c));
    free(c);
    return rc;
}
