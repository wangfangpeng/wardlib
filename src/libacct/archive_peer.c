#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "archive_peer_internal.h"
#include "archive_seal.h"

#include <fcntl.h>
#include <unistd.h>

typedef struct {
    uint64_t device, root, child, mount;
} identity;

static int private_dir(const struct stat *s)
{
    return S_ISDIR(s->st_mode) && s->st_uid == geteuid() && (s->st_mode & 07777) == 0700;
}

static int mounted(int fd, const char *name, uint64_t *id)
{
#if defined(__linux__) && defined(STATX_MNT_ID) && defined(AT_EMPTY_PATH)
    struct statx st;
    if (statx(fd, name, *name ? AT_SYMLINK_NOFOLLOW : AT_EMPTY_PATH, STATX_MNT_ID, &st) ||
        !(st.stx_mask & STATX_MNT_ID) || !st.stx_mnt_id)
        return 0;
    *id = st.stx_mnt_id;
    return 1;
#elif defined(__linux__)
    (void)fd;
    (void)name;
    (void)id;
    return 0;
#else
    /* Same-device HOST simulation only. */
    (void)fd;
    (void)name;
    *id = 0;
    return 1;
#endif
}

static acct_rc observe(int root, int child, identity *p)
{
    struct stat a, b, named;
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return ACCT_DENIED;
    if (fstat(root, &a) || fstat(child, &b) ||
        fstatat(root, "offline-fixture", &named, AT_SYMLINK_NOFOLLOW) || !private_dir(&a) ||
        !private_dir(&b) || !private_dir(&named) || a.st_dev != b.st_dev || a.st_ino == b.st_ino ||
        named.st_dev != b.st_dev || named.st_ino != b.st_ino)
        return ACCT_CONFLICT;
    uint64_t mount, sub, path;
    if (!mounted(root, "", &mount) || !mounted(child, "", &sub) ||
        !mounted(root, "offline-fixture", &path))
        return ACCT_UNSUPPORTED;
    if (mount != sub || sub != path)
        return ACCT_CONFLICT;
    *p = (identity){(uint64_t)a.st_dev, a.st_ino, b.st_ino, mount};
    return ACCT_OK;
}

static int open_child(int root)
{
    return openat(root, "offline-fixture", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static acct_rc identify(int root, ac_archive_peer *peer, int source)
{
    if (root < 0 || !peer)
        return ACCT_INVALID;
    int child = open_child(root);
    if (child < 0)
        return ACCT_CONFLICT;
    identity observed;
    acct_rc rc = observe(root, child, &observed);
    if (close(child))
        return ACCT_IO;
    if (rc)
        return rc;
    if (source) {
        peer->source_device = observed.device;
        peer->source_root = observed.root;
        peer->source_child = observed.child;
        peer->source_mount = observed.mount;
    } else {
        peer->device = observed.device;
        peer->root = observed.root;
        peer->child = observed.child;
        peer->mount = observed.mount;
    }
    return ACCT_OK;
}

acct_rc ac_archive_peer_source(int root, ac_archive_peer *peer)
{
    return identify(root, peer, 1);
}

acct_rc ac_archive_peer_identity(int root, ac_archive_peer *peer)
{
    return identify(root, peer, 0);
}

static int authorized(const acct_domain *d, const ac_archive_peer *a, const acct_execution *who,
                      uint64_t ticket)
{
    return a->key.root == d->cfg.key.root && a->key.ns == d->cfg.key.ns &&
           a->key.id == d->cfg.key.id && ticket && a->ticket == ticket && a->grant == who->grant &&
           a->session == who->session && a->service == who->service && a->boot == 1 && a->issued &&
           a->issued <= who->now && who->now < a->expires && a->expires <= who->expires;
}

static acct_rc roots(const ac_storage_guard *primary, int root, int child, const ac_archive_peer *a)
{
    identity left, right;
    acct_rc rc = observe(primary->parent, primary->dir.fd, &left);
    if (!rc)
        rc = observe(root, child, &right);
    if (rc)
        return rc;
    if (a->source_device != left.device || a->source_root != left.root ||
        a->source_child != left.child || a->source_mount != left.mount ||
        a->device != right.device || a->root != right.root || a->child != right.child ||
        a->mount != right.mount)
        return ACCT_CONFLICT;
    if (left.device != right.device && (!left.mount || !right.mount || left.mount == right.mount))
        return ACCT_UNSUPPORTED;
    if (left.device == right.device && (left.root == right.root || left.root == right.child ||
                                        left.child == right.root || left.child == right.child))
        return ACCT_CONFLICT;
    return ACCT_OK;
}

acct_rc ac_peer_outer(acct_domain *d, const acct_execution *who, const ac_archive_peer *a,
                      int outer, int *child)
{
    if (ac_archive_companion(d)->attached)
        return ACCT_BUSY;
    if (!authorized(d, a, who, a->ticket))
        return ACCT_DENIED;
    if (*child < 0)
        *child = open_child(outer);
    if (*child < 0)
        return ACCT_CONFLICT;
    return roots(ac_archive_guard(d), outer, *child, a);
}

acct_rc ac_peer_validate(acct_domain *d, acct_execution *who, uint64_t ticket)
{
    ac_peer_binding *p = ac_archive_companion(d);
    if (!p->attached)
        return ACCT_NOT_FOUND;
    if (p->blocked)
        return ACCT_RECOVERY;
    const ac_archive_peer *a = &p->authority;
    if (!authorized(d, a, who, ticket) ||
        acct_refresh(d, who, (acct_deadline){who->now, a->expires}))
        return ACCT_DENIED;
    const ac_storage_guard *g = ac_archive_guard(d);
    if (!d->check(d) || ac_storage_peer_revalidate(&p->guard) ||
        roots(g, p->guard.parent, p->guard.dir.fd, a)) {
        p->blocked = 1;
        return ACCT_RECOVERY;
    }
    return ACCT_OK;
}

typedef struct {
    ac_archive_peer authority;
    int root;
} request;

static acct_rc attach(acct_domain *d, acct_execution *who, void *ctx)
{
    const request *r = ctx;
    ac_peer_binding *p = ac_archive_companion(d);
    if (p->attached)
        return ACCT_BUSY;
    const ac_archive_peer *a = &r->authority;
    if (!authorized(d, a, who, a->ticket) ||
        acct_refresh(d, who, (acct_deadline){who->now, a->expires}))
        return ACCT_DENIED;
    const ac_storage_guard *g = ac_archive_guard(d);
    int child = open_child(r->root);
    if (child < 0)
        return ACCT_CONFLICT;
    /* Pin the authorized descriptor pair before opening any named locks.
     * The storage layer checks identity again and rules out lock aliases. */
    acct_rc rc = roots(g, r->root, child, a);
    if (!rc) {
        ward_err_t e = ac_storage_attach(g, r->root, child, &p->guard);
        if (e)
            rc = e == WARD_BUSY ? ACCT_BUSY : e == WARD_TRUST ? ACCT_CONFLICT : ACCT_IO;
        else {
            p->attached = 1;
            p->authority = *a;
        }
    }
    if (close(child))
        rc = ACCT_IO;
    if (!rc)
        rc = ac_peer_validate(d, who, a->ticket);
    if (rc && p->attached) {
        if (ac_storage_detach(g, &p->guard))
            rc = ACCT_IO;
        *p = (ac_peer_binding){0};
    }
    return rc;
}

acct_rc acct_archive_attach_peer(acct_domain *d, int fixture_fd, const ac_archive_peer *peer)
{
    if (!d || fixture_fd < 0 || !peer)
        return ACCT_INVALID;
    request r = {*peer, fixture_fd};
    return acct_locked(d, &r, attach);
}

static acct_rc check(acct_domain *d, acct_execution *who, void *ctx)
{
    return ac_peer_validate(d, who, *(uint64_t *)ctx);
}

acct_rc acct_archive_peer_check(acct_domain *d, uint64_t ticket)
{
    if (!d || !ticket)
        return ACCT_INVALID;
    return acct_locked(d, &ticket, check);
}
