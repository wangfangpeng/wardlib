#ifndef WARD_ACCT_ARCHIVE_PEER_FIXTURE_H
#define WARD_ACCT_ARCHIVE_PEER_FIXTURE_H
#include "archive_peer.h"
#include "archive_home_fixture.h"

/* With Linux rehearsal explicitly selected, /mnt is a second RAM
 * filesystem private to a disposable guest. Other HOSTs create two
 * independent directories and make no assertion of a mount boundary. */
typedef struct {
    char path[64];
    int root, dir;
    ac_archive_peer binding;
} peer_case;

static int peer_create(peer_case *p, int primary, uint64_t ticket)
{
#if defined(__linux__) && defined(WARD_ACCT_SECOND_VOLUME)
    const char pattern[] = "/mnt/acct-peer-XXXXXX";
#else
    const char pattern[] = "acct-peer-XXXXXX";
#endif
    *p = (peer_case){0};
    memcpy(p->path, pattern, sizeof(pattern));
    WARD_CHECK(mkdtemp(p->path));
    p->root = open(p->path, DIR_FLAGS);
    WARD_CHECK(p->root >= 0 && !mkdirat(p->root, "offline-fixture", 0700));
    p->dir = openat(p->root, "offline-fixture", DIR_FLAGS);
    WARD_CHECK(p->dir >= 0);
    struct stat a, b, c;
    WARD_CHECK(!fstat(primary, &a) && !fstat(p->root, &b) && !fstat(p->dir, &c) &&
               (a.st_dev != b.st_dev || a.st_ino != b.st_ino) && b.st_dev == c.st_dev);
    ac_archive_peer *peer = &p->binding;
    WARD_CHECK(!ac_archive_peer_source(primary, peer));
    WARD_CHECK(!ac_archive_peer_identity(p->root, peer));
    WARD_CHECK(peer->root == b.st_ino && peer->child == c.st_ino &&
               peer->device == (uint64_t)b.st_dev);
#if defined(__linux__) && defined(WARD_ACCT_SECOND_VOLUME)
    WARD_CHECK(a.st_dev != b.st_dev && peer->mount && peer->source_mount &&
               peer->mount != peer->source_mount);
#endif
    peer->key = (ac_domain){9, 8, 7};
    peer->grant = 1;
    peer->session = 2;
    peer->service = 3;
    peer->boot = 1;
    peer->ticket = ticket;
    peer->issued = 1;
    peer->expires = 900;
    return 0;
}

static int peer_drop(peer_case *p)
{
    const char *names[] = {".domain", ".mode", ".alpha", ".beta"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        WARD_CHECK(!unlinkat(p->dir, names[i], 0) || errno == ENOENT);
    WARD_CHECK(!close(p->dir) && !unlinkat(p->root, "offline-fixture", AT_REMOVEDIR));
    WARD_CHECK(!close(p->root) && !rmdir(p->path));
    return 0;
}
#endif
