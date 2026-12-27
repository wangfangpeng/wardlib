#include "archive_lifecycle.h"
#include "archive_seal.h"
#include "archive_retire.h"
#include "archive_peer_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    ac_archive_lifecycle_setup setup;
    ac_home_plan plan;
    acct_id id;
    uint64_t actor, until, parent, inode;
    ac_transfer transfer;
    ac_transfer_source source;
    int unchanged, diagnostic;
} lifecycle;

static int equal(ac_span a, ac_span b)
{
    return a.size == b.size && a.data && b.data && !memcmp(a.data, b.data, a.size);
}

#define TEXT(value) ((ac_span){value, sizeof(value) - 1})

/* Remove exactly the physical option. All other options and operands
 * retain their normal parser and dispatcher checks. Do not accept a move
 * mixed with a UID, login or other independent modification. */
static acct_rc parse(const ac_span *argv, size_t argc, ac_span *plain, size_t *used,
                     ac_cmd_request *edit, int *physical)
{
    if (!argv || !argc || argc > AC_CMD_ARGS)
        return ACCT_INVALID;
    size_t left = AC_LINE_BYTES;
    for (size_t i = 0; i < argc; i++) {
        if (!argv[i].data || argv[i].size > left || memchr(argv[i].data, 0, argv[i].size))
            return ACCT_INVALID;
        left -= argv[i].size;
    }
    int move = equal(argv[0], TEXT("usermod"));
    if (!move && !equal(argv[0], TEXT("userdel")))
        return ACCT_UNSUPPORTED;
    plain[0] = argv[0];
    *used = 1;
    int flags = 1;
    for (size_t i = 1; i < argc; i++) {
        ac_span arg = argv[i];
        if (flags && equal(arg, TEXT("--")))
            flags = 0;
        if (flags && (move ? equal(arg, TEXT("-m")) || equal(arg, TEXT("--move-home"))
                           : equal(arg, TEXT("-r")) || equal(arg, TEXT("--remove")))) {
            if (*physical)
                return ACCT_FORMAT;
            *physical = 1;
            continue;
        }
        plain[(*used)++] = arg;
        if (flags && move && (equal(arg, TEXT("-d")) || equal(arg, TEXT("--home"))) && i + 1 < argc)
            plain[(*used)++] = argv[++i];
    }
    if (move && *physical && *used < 3)
        return ACCT_FORMAT;
    ac_cmd_binding binding;
    acct_rc rc = ac_cmd_parse_bound(plain, *used, edit, &binding);
    if (rc)
        return rc;
    return edit->kind == AC_CMD_EDIT && edit->count == 1 &&
                   edit->changes[0].kind == (move ? AC_USER_HOME : AC_USER_DROP)
               ? ACCT_OK
               : ACCT_FORMAT;
}

static int object_absent(const ac_storage_guard *g, ac_home_leaf leaf)
{
    struct stat st;
    return fstatat(g->dir.fd, ac_home_leaf_name(leaf), &st, AT_SYMLINK_NOFOLLOW) < 0 &&
           errno == ENOENT;
}

/* A previous release identifies a physical root. Its old content snapshot
 * is not imposed on a legitimate later tree. Capture today's complete
 * contents under the new authorization and seal those for this operation. */
static int predecessor(lifecycle *c, acct_domain *d)
{
    const ac_archive_lifecycle_setup *s = &c->setup;
    if (!d->released.epoch)
        return !s->previous && (s->never_bound ? !s->source_inode : s->source_inode == c->inode);
    if (s->previous != d->released.ticket || s->never_bound ||
        ac_transfer_quarantines(d->released.transfer) ||
        (d->released.transfer == AC_MOVE && c->transfer != AC_REMOVE_MOVED && !c->unchanged))
        return 0;
    ac_archive_seal prior;
    if (!ac_seal_previous(d, &prior))
        return 0;
    int ok = prior.stage.location == AC_PARENT_BASE && prior.job.parent == c->parent &&
             prior.job.inode == c->inode && prior.job.subject.serial == s->owner.serial &&
             prior.job.subject.account == s->owner.account && prior.stage.home_mode == c->plan.mode;
    ac_seal_drop(&prior);
    return ok;
}

static int physical(lifecycle *c, acct_domain *d)
{
    const ac_storage_guard *g = ac_archive_guard(d);
    const ac_archive_lifecycle_setup *s = &c->setup;
    struct stat parent;
    if (ac_storage_revalidate(g, AC_STORAGE_A) || fstat(g->dir.fd, &parent) ||
        (c->parent && parent.st_ino != c->parent))
        return 0;
    c->parent = parent.st_ino;
    if (s->never_bound)
        return !c->unchanged && predecessor(c, d) && object_absent(g, AC_LEAF_STAGE) &&
               object_absent(g, AC_LEAF_HOME) && object_absent(g, AC_LEAF_MOVED) &&
               object_absent(g, AC_LEAF_RETIRED) && ac_seal_available(g, ac_seal_next(d));
    ac_home_leaf src = c->unchanged && d->released.transfer == AC_MOVE
                           ? AC_LEAF_MOVED
                           : ac_transfer_leaf(c->transfer, 0);
    struct stat root;
    if (fstatat(g->dir.fd, ac_home_leaf_name(src), &root, AT_SYMLINK_NOFOLLOW) ||
        !S_ISDIR(root.st_mode) || root.st_uid != g->dir.owner || root.st_dev != g->device ||
        (root.st_mode & 07722u) != 0700u || (s->source_inode && root.st_ino != s->source_inode) ||
        (c->inode && (root.st_ino != c->inode || (root.st_mode & 0777u) != c->plan.mode)))
        return 0;
    c->inode = root.st_ino;
    c->plan.mode = root.st_mode & 0777u;
    if (!predecessor(c, d))
        return 0;
    if (c->unchanged)
        return 1;
    if (fstatat(g->dir.fd, ac_home_leaf_name(ac_transfer_leaf(c->transfer, 1)), &root,
                AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT && (c->transfer == AC_MOVE || ac_archive_quarantine_free(d));
    c->diagnostic = AC_HOME_EXIT_DIRECTORY;
    return 0;
}

/* A HOST parent and a live companion permit a copy, never a cross-device
 * rename. Keep both the command deadline and the peer authorization valid
 * through the final decision. */
static int peer_ready(lifecycle *c, acct_domain *d, const acct_execution *who, int prepared)
{
    if (c->transfer != AC_MOVE_COPY)
        return 1;
    acct_execution now = *who;
    if (now.now < d->store.now)
        now.now = d->store.now;
    if (ac_peer_validate(d, &now, c->setup.ticket))
        return 0;
    ac_peer_binding *p = ac_archive_companion(d);
    if (now.now >= c->until || c->until > p->authority.expires)
        return 0;
    struct stat occupied;
    if (!fstatat(p->guard.dir.fd, ac_home_leaf_name(AC_LEAF_MOVED), &occupied,
                 AT_SYMLINK_NOFOLLOW)) {
        c->diagnostic = AC_HOME_EXIT_DIRECTORY;
        return 0;
    }
    return errno == ENOENT && (prepared || object_absent(&p->guard, AC_LEAF_STAGE));
}

static acct_rc check(acct_domain *d, acct_execution *who, void *ctx)
{
    lifecycle *c = ctx;
    const ac_archive_lifecycle_setup *s = &c->setup;
    if (acct_held(d))
        return ACCT_BUSY;
    if (who->grant != c->actor || who->now >= c->until || who->expires < c->until)
        return ACCT_DENIED;
    if (ac_old_pending(d))
        return ACCT_BUSY;
    if (ac_seal_next(d) >= AC_HOME_HISTORY)
        return ACCT_LIMIT;
    ac_span name = {c->plan.name, c->plan.name_size};
    ac_record row;
    ac_id_snapshot subject;
    ac_id_result state = ac_id_read(&d->current->ids, name, &subject);
    if (state == AC_ID_MISSING) {
        c->diagnostic = 6;
        return ACCT_NOT_FOUND;
    }
    if (state)
        return ACCT_RECOVERY;
    if (ac_image_find(d->current, AC_PASSWD, name, &row, NULL) || !equal(row.fields[5], s->from) ||
        !ac_seal_route(AC_PARENT_BASE, s->from) || !s->ticket || acct_by_ticket(d, s->ticket) ||
        ac_old_ticket(d, s->ticket) || s->epoch != d->tx.epoch ||
        s->config != subject.version.config || s->owner.domain.root != d->cfg.key.root ||
        s->owner.domain.ns != d->cfg.key.ns || s->owner.domain.id != d->cfg.key.id ||
        s->owner.account != subject.target.owner.account ||
        s->owner.serial != subject.target.owner.serial)
        return ACCT_CONFLICT;
    if (s->uid != subject.target.uid) {
        c->diagnostic = AC_HOME_EXIT_DIRECTORY;
        return ACCT_CONFLICT;
    }
    int move = c->transfer == AC_MOVE || c->transfer == AC_MOVE_COPY;
    if (!move && d->released.epoch && d->released.transfer == AC_MOVE)
        c->transfer = AC_REMOVE_MOVED;
    ac_span path = move ? s->to : s->from;
    c->unchanged = move && equal(s->from, s->to);
    if (s->parent_absent) {
        /* The monitor has an explicit negative lookup on the mapped
         * parent. A direct child conflicts with that observation. */
        if (move && !c->unchanged && ac_account_path(path) && !ac_seal_route(AC_PARENT_BASE, path))
            c->diagnostic = AC_HOME_EXIT_DIRECTORY;
        return ACCT_CONFLICT;
    }
    if (s->cross_volume ? !ac_seal_cross_path(path)
                        : (move && !ac_seal_route(AC_PARENT_BASE, path)))
        return ACCT_UNSUPPORTED;
    if (!peer_ready(c, d, who, 0))
        return c->diagnostic == AC_HOME_EXIT_DIRECTORY ? ACCT_CONFLICT : ACCT_DENIED;
    c->plan.home_size = path.size;
    memcpy(c->plan.home, path.data, path.size);
    c->plan.skel_size = s->from.size;
    memcpy(c->plan.skel, s->from.data, s->from.size);
    c->plan.source = s->previous;
    c->plan.login_source = s->config;
    c->plan.create = 1;
    if (!physical(c, d) || !ac_seal_available(ac_archive_guard(d), ac_seal_next(d)))
        return ACCT_CONFLICT;
    c->source = (ac_transfer_source){s->previous, s->owner.serial, s->owner.account, c->parent,
                                     c->inode,    s->uid,          row.number[3]};
    return ACCT_OK;
}

static acct_rc prepare(void *ctx, acct_domain *d, const acct_execution *who, acct_id id,
                       const ac_image *candidate, uint64_t *ticket)
{
    lifecycle *c = ctx;
    const ac_archive_lifecycle_setup *s = &c->setup;
    if (s->epoch != d->tx.epoch || c->actor != who->grant || !peer_ready(c, d, who, 0) ||
        !physical(c, d))
        return ACCT_CONFLICT;
    c->id = id;
    if (s->never_bound)
        return ACCT_OK;
    ac_home_stage_plan stage = {id.number,    s->owner,         s->epoch,       s->config,
                                c->plan.mode, AC_STAGE_ENTRIES, AC_STAGE_BYTES, AC_PARENT_BASE};
    ac_home_stage_result tree;
    if (ac_home_tree_capture(ac_archive_guard(d), &stage, ac_transfer_leaf(c->transfer, 0),
                             c->parent, c->inode, &tree))
        return ACCT_CONFLICT;
    ac_home_stage_result target = {0};
    int ok =
        (!s->cross_volume || (peer_ready(c, d, who, 0) &&
                              !ac_home_peer_copy(&ac_archive_companion(d)->guard, &tree, &target) &&
                              peer_ready(c, d, who, 1))) &&
        ac_seal_write(d, candidate, &c->plan, &tree, s->ticket, id, who->grant, c->transfer,
                      s->cross_volume ? &target : NULL);
    ac_home_stage_drop(&target);
    ac_home_stage_drop(&tree);
    if (!ok)
        return ACCT_CONFLICT;
    *ticket = s->ticket;
    return ACCT_OK;
}

static int verify(void *ctx, acct_domain *d)
{
    lifecycle *c = ctx;
    if (d->tx.epoch != c->setup.epoch || !physical(c, d))
        return 0;
    if (c->setup.never_bound)
        return 1;
    size_t k = 0;
    while (k < AC_TX_SLOTS && d->tx.slots[k].result.id.number != c->id.number.number)
        ++k;
    ac_archive_seal seal;
    if (k == AC_TX_SLOTS || !ac_seal_read(d, k, d->staged, &seal))
        return 0;
    int parent = -1;
    int ok = peer_ready(c, d, &d->ops[k].issuer, 1) &&
             ac_seal_validate(ac_archive_guard(d), &seal, 0, &parent) && !close(parent) &&
             (!c->setup.cross_volume || ac_seal_target(d, &seal, 0));
    ac_seal_drop(&seal);
    return ok;
}

acct_rc ac_archive_lifecycle(const ac_dispatch_profile *profile,
                             const ac_archive_lifecycle_setup *setup, const ac_span *argv,
                             size_t argc, uint64_t request, uint64_t until,
                             ac_archive_lifecycle_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_archive_lifecycle_result){.exit_code = AC_HOME_NO_EXIT};
    if (!profile || !profile->domain || !request || !until)
        return ACCT_INVALID;
    ac_span args[AC_CMD_ARGS];
    ac_cmd_request edit;
    int active = 0;
    size_t count = 0;
    acct_rc rc = parse(argv, argc, args, &count, &edit, &active);
    if (rc) {
        if (rc == ACCT_FORMAT)
            out->exit_code = 2;
        return rc;
    }
    if (!active) {
        rc = ac_dispatch_run(profile, argv, argc, request, until, &out->edit);
        if (!rc)
            out->exit_code = 0;
        return rc;
    }
    if (!setup || !profile->creation || (unsigned)setup->never_bound > 1 ||
        (unsigned)setup->parent_absent > 1 || (unsigned)setup->cross_volume > 1 ||
        !setup->from.data || setup->from.size > AC_LINE_BYTES || setup->to.size > AC_LINE_BYTES ||
        edit.target.size > AC_ID_NAME_MAX)
        return ACCT_INVALID;
    int move = edit.tool == AC_TOOL_USERMOD;
    if ((setup->cross_volume && (!move || setup->never_bound || setup->parent_absent)) ||
        (move && !equal(edit.changes[0].value, setup->to)) || (!move && setup->to.size))
        return ACCT_DENIED;
    uint32_t mask = 1u << (unsigned)edit.changes[0].kind;
    if (!profile->deliver || !(profile->edit_tools & (1u << (unsigned)edit.tool)) ||
        !(profile->edit_mask & mask) || (profile->side_effect_mask & mask))
        return ACCT_DENIED;
    lifecycle *c = calloc(1, sizeof(*c));
    if (!c)
        return ACCT_LIMIT;
    c->diagnostic = AC_HOME_NO_EXIT;
    c->actor = profile->creation->grant;
    c->until = until;
    c->transfer = setup->cross_volume ? AC_MOVE_COPY : move ? AC_MOVE : AC_REMOVE_HOME;
    c->setup = *setup;
    c->plan.name_size = edit.target.size;
    memcpy(c->plan.name, edit.target.data, edit.target.size);
    rc = acct_locked(profile->domain, c, check);
    if (!rc && !c->unchanged) {
        const ac_creation_hook participant = {c, prepare, verify, c->transfer, &c->source};
        rc = ac_dispatch_checked(profile, args, count, request, until, &out->edit, &participant);
    }
    if (!rc) {
        out->warning = c->setup.never_bound;
        if (c->unchanged || c->setup.never_bound)
            out->exit_code = 0;
    } else if (!out->edit.id.number.number || out->edit.receipt.outcome == AC_TX_OLD) {
        out->exit_code = c->diagnostic;
    }
    (void)ward_memzero(c, sizeof(*c));
    free(c);
    return rc;
}
