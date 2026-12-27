#include "archive.h"
#include "archive_peer_internal.h"
#include "archive_codec.h"
#include "archive_failcmd.h"
#include "archive_seal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Exclusively held synthetic fixture. A journal checkpoint selects ONE
 * complete generation, not four independently "latest" files. A candidate
 * and its copy are durable before BEGIN. No payload enters the journal.
 * Replication and framing detect accidental damage, NOT malicious rollback
 * or forgery. The authenticated device backend remains a separate gate. */
typedef struct acct_archive {
    ac_storage_guard guard;
    ac_peer_binding peer;
    ac_checkpoint_file file;
    uint64_t sequence, operation_id;
    unsigned char pair[2 * AC_ARCHIVE_FRAME];
    struct stat pins[2][2];
    int active[2], blocked;
    ac_archive_book books[2];
} archive;
static const char *const names[][2] = {{".archive-0", ".archive-0.copy"},
                                       {".archive-1", ".archive-1.copy"}};

ac_peer_binding *ac_archive_companion(acct_domain *d)
{
    return &d->archive->peer;
}

const ac_storage_guard *ac_archive_guard(const acct_domain *d)
{
    return &d->archive->guard;
}

static int validate(const archive *a)
{
    return !ac_storage_revalidate(&a->guard, AC_STORAGE_A) &&
           !ac_storage_revalidate(&a->guard, AC_STORAGE_B);
}

static int private_file(const archive *a, const struct stat *s)
{
    return S_ISREG(s->st_mode) && s->st_dev == a->guard.device && s->st_uid == a->guard.dir.owner &&
           s->st_nlink == 1 && (s->st_mode & 07777) == 0600;
}

static int stable(const archive *a)
{
    unsigned char pair[2 * AC_ARCHIVE_FRAME];
    if (!validate(a) || ac_checkpoint_load(a->file, pair, sizeof(pair)) ||
        memcmp(pair, a->pair, sizeof(pair)))
        return 0;
    for (size_t slot = 0; slot < 2; slot++)
        if (a->active[slot])
            for (size_t i = 0; i < 2; i++) {
                struct stat current;
                if (fstatat(a->guard.dir.fd, names[slot][i], &current, AT_SYMLINK_NOFOLLOW) ||
                    !private_file(a, &current) ||
                    !ward_fs_same_version(&current, &a->pins[slot][i]))
                    return 0;
            }
    return 1;
}

static int check(acct_domain *d)
{
    archive *a = d->archive;
    if (!ac_storage_owned(&a->guard) || a->blocked)
        return 0;
    if (!stable(a))
        a->blocked = 1;
    return !a->blocked;
}

static int publish(archive *a, const char *name, int create, const unsigned char *bytes,
                   size_t length)
{
    if (!validate(a))
        return 0;
    ward_publish_t options = {.mode = 0600, .group = getegid()};
    struct stat prior;
    if (!fstatat(a->guard.dir.fd, name, &prior, AT_SYMLINK_NOFOLLOW)) {
        if (create || !private_file(a, &prior))
            return 0;
        options.expected = &prior;
    } else if (errno != ENOENT)
        return 0;
    ward_publish_result_t result;
    return !ward_fs_atomic_write(a->guard.dir, (ward_leaf_t){name, strlen(name)}, bytes, length,
                                 options, &result) &&
           !result.cleanup_errno && result.state == WARD_DURABLE && validate(a);
}

ac_archive_book *ac_archive_books(const acct_domain *d)
{
    return d->archive->books;
}

/* A restart can observe a partially replaced participant map. The OLD
 * and NEW side each need the version selected by the same manifest. */
static uint64_t book_version(const ac_tx_state *state, uint64_t epoch)
{
    const ac_tx_plan *p = &state->log.plan;
    if (state->log.area != AC_TX_IDLE)
        for (size_t i = 0; i < p->count; ++i)
            if (p->items[i].target == AC_TX_FAILURE)
                return epoch == p->epoch ? p->items[i].before : p->items[i].after;
    return state->images[AC_TX_FAILURE].version;
}

static int load_image(acct_domain *d, uint64_t epoch, uint64_t id, ac_image *image,
                      ac_id_map *checkpoint)
{
    archive *a = d->archive;
    size_t slot = epoch & 1u;
    ward_blob_t data[2] = {0};
    ac_archive_book *book = &a->books[slot];
    book->version = book_version(&d->tx, epoch);
    int ok = validate(a);
    for (size_t i = 0; i < 2 && ok; i++) {
        const char *name = names[slot][i];
        struct stat st;
        ok = !fstatat(a->guard.dir.fd, name, &st, AT_SYMLINK_NOFOLLOW) && private_file(a, &st) &&
             !ward_fs_read_file(a->guard.dir, (ward_leaf_t){name, strlen(name)},
                                AC_ARCHIVE_IMAGE_LIMIT, &data[i]) &&
             ward_fs_same_version(&data[i].info, &st);
        if (ok)
            a->pins[slot][i] = st;
    }
    if (ok)
        ok = data[0].length == data[1].length &&
             ac_archive_release_image(d, epoch, data[0].block.data, data[1].block.data,
                                      &data[0].length) &&
             ac_archive_decode(image, checkpoint, &d->cfg, epoch, id, book, data[0].block.data,
                               data[1].block.data, data[0].length) &&
             ac_book_bound(book, d, epoch, id) && ac_seal_selected(d, image, id, epoch);
    for (size_t i = 0; i < 2; i++)
        if (data[i].block.data && ward_free_zero(&data[i].block))
            ok = 0;
    a->active[slot] = ok;
    return ok;
}

/* The inactive slot is never a recovery choice by itself. A pre-decision
 * interruption may leave either, both, or neither of its two files. */
static int stage(acct_domain *d, const ac_tx_state *state, uint64_t epoch, uint64_t id,
                 ac_image *image)
{
    archive *a = d->archive;
    size_t slot = epoch & 1u;
    ac_archive_book *book = &a->books[slot];
    if (a->active[slot] || book->version != book_version(state, epoch))
        return 0;
    ward_block_t buffer = {malloc(AC_ARCHIVE_IMAGE_LIMIT), AC_ARCHIVE_IMAGE_LIMIT};
    if (!buffer.data)
        return 0;
    size_t length = 0;
    int ok = ac_archive_encode(image, &d->cfg, epoch, id, book, buffer.data, &length) &&
             ac_archive_release_image(d, epoch, buffer.data, NULL, &length);
    for (size_t i = 0; i < 2 && ok; i++) {
        const char *name = names[slot][i];
        ward_blob_t data = {0};
        int equal = 0;
        ok = publish(a, name, !id, buffer.data, length) &&
             !ward_fs_read_file(a->guard.dir, (ward_leaf_t){name, strlen(name)},
                                AC_ARCHIVE_IMAGE_LIMIT, &data) &&
             private_file(a, &data.info) && data.length == length &&
             !ward_ct_memcmp(buffer.data, data.block.data, length, &equal) && equal;
        if (ok)
            a->pins[slot][i] = data.info;
        if (data.block.data && ward_free_zero(&data.block))
            ok = 0;
    }
    if (ward_free_zero(&buffer))
        ok = 0;
    a->active[slot] = ok;
    return ok;
}

static int update(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    archive *a = d->archive;
    /* Each outstanding reservation can consume one preparation, a full
     * drive through every participant, and at most 64 recipient ACKs.
     * Reserve this headroom before handing out a new number. */
    const uint64_t reserve = AC_TX_SLOTS * (2 * AC_TX_LIMIT_ITEMS + 20 + 64);
    if (!check(d) || a->sequence == UINT64_MAX ||
        (step == AC_TX_RESERVE && a->sequence > UINT64_MAX - reserve - 1))
        return 0;
    if (step == AC_TX_BEGIN &&
        (!d->staged || !stage(d, next, next->epoch + 1, next->log.id.number, d->staged) ||
         !check(d)))
        return 0;
    if (step == AC_TX_PUBLISH &&
        !ac_seal_selected(d, d->staged, next->log.id.number, next->epoch + 1))
        return 0;
    if (!ac_old_transition(d, step, next))
        return 0;
    if (step == AC_TX_SYNC && (fsync(a->file.fd) || fsync(a->guard.dir.fd)))
        return 0;
    uint64_t current = step == AC_TX_EPOCH ? next->log.id.number : a->operation_id;
    uint64_t seq = a->sequence + 1;
    unsigned char frame[AC_ARCHIVE_FRAME];
    if (!ac_archive_pack(d, next, current, seq, frame) ||
        ac_checkpoint_save(a->file, frame, sizeof(frame), seq, step))
        return 0;
    memcpy(a->pair + ((seq & 1u) ? AC_ARCHIVE_FRAME : 0), frame, sizeof(frame));
    a->sequence = seq;
    a->operation_id = current;
    if (step == AC_TX_CLEAN_DIR)
        a->active[1u - (next->epoch & 1u)] = 0;
    return check(d);
}

static ac_tx_rc save(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    if (!update(d, step, next)) {
        d->archive->blocked = 1;
        return AC_TX_RESTRICT;
    }
    return AC_TX_OK;
}

static int initialize(acct_domain *d, archive *a)
{
    struct stat st;
    if (!fstatat(a->guard.dir.fd, AC_ARCHIVE_NAME, &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
        return 0;
    for (size_t slot = 0; slot < 2; ++slot)
        for (size_t i = 0; i < 2; ++i)
            if (!fstatat(a->guard.dir.fd, names[slot][i], &st, AT_SYMLINK_NOFOLLOW) ||
                errno != ENOENT)
                return 0;
    d->tx.checkpoint = d->store.now;
    a->books[1].version = 1;
    return stage(d, &d->tx, 1, 0, d->current) && ac_archive_pack(d, &d->tx, 0, 0, a->pair) &&
           ac_archive_pack(d, &d->tx, 0, 1, a->pair + AC_ARCHIVE_FRAME) &&
           publish(a, AC_ARCHIVE_NAME, 1, a->pair, sizeof(a->pair));
}

static int reopen(acct_domain *d)
{
    archive *a = d->archive;
    struct stat st;
    if (!validate(a) || fstatat(a->guard.dir.fd, AC_ARCHIVE_NAME, &st, AT_SYMLINK_NOFOLLOW) ||
        !private_file(a, &st) || st.st_size != 2 * AC_ARCHIVE_FRAME)
        return 0;
    a->file.fd =
        openat(a->guard.dir.fd, AC_ARCHIVE_NAME, O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (a->file.fd < 0 || !ac_checkpoint_pinned(a->file) || fsync(a->file.fd) ||
        fsync(a->guard.dir.fd) || ac_checkpoint_load(a->file, a->pair, sizeof(a->pair)) ||
        !ac_archive_unpack(d, &a->operation_id, &a->sequence, a->pair) ||
        d->store.now < d->tx.checkpoint)
        return 0;
    ac_image_clear(d->current);
    d->checkpoint = (ac_id_map){0};
    if (!load_image(d, d->tx.epoch, a->operation_id, d->current, &d->checkpoint))
        return 0;
    /* A published decision with the old epoch requires its complete
     * replacement. An OLD rollback never depends on spare slot contents. */
    const ac_tx_log *log = &d->tx.log;
    if (log->marker != AC_TX_NONE && d->tx.epoch == log->plan.epoch) {
        ac_id_map expected = {0};
        d->staged = calloc(1, sizeof(*d->staged));
        int ok = d->staged && load_image(d, d->tx.epoch + 1, log->id.number, d->staged, &expected);
        (void)ward_memzero(&expected, sizeof(expected));
        if (!ok)
            return 0;
    }
    d->check = check;
    d->save = save;
    d->project = ac_book_project;
    d->failure = ac_archive_failcmd_run;
    d->capture_failures = ac_book_capture;
    return check(d) && acct_recover(d) == ACCT_OK && check(d);
}

static acct_rc detach(acct_domain *d)
{
    archive *a = d->archive;
    if (!ac_storage_owned(&a->guard) || d->selection)
        return ACCT_DENIED;
    int failed = a->peer.attached && ac_storage_detach(&a->guard, &a->peer.guard);
    if (a->file.fd >= 0 && close(a->file.fd))
        failed = 1;
    if (ac_storage_release(&a->guard))
        failed = 1;
    ward_block_t block = {a, sizeof(*a)};
    if (ward_free_zero(&block))
        failed = 1;
    d->archive = NULL;
    d->detach = NULL;
    return failed ? ACCT_IO : ACCT_OK;
}

acct_rc acct_archive_open(const acct_config *cfg, int fixture_fd, const ac_span seed[AC_TABLES],
                          acct_domain **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (fixture_fd < 0)
        return ACCT_INVALID;
    acct_domain *d = NULL;
    acct_rc rc = seed ? acct_open(cfg, seed, &d) : acct_domain_new(cfg, &d);
    if (rc)
        return rc;
    rc = acct_domain_authorize(d);
    if (!rc) {
        archive *a = calloc(1, sizeof(*a));
        if (!a)
            rc = ACCT_LIMIT;
        else {
            ward_err_t e = ac_storage_acquire(fixture_fd, (1u << AC_STORAGE_COUNT) - 1, &a->guard);
            if (e) {
                free(a);
                rc = e == WARD_BUSY ? ACCT_BUSY : (e == WARD_PERM ? ACCT_DENIED : ACCT_IO);
            } else {
                a->file = (ac_checkpoint_file){&a->guard, -1, 1};
                d->archive = a;
                d->detach = detach;
                if ((seed && !initialize(d, a)) || !reopen(d))
                    rc = ACCT_RECOVERY;
            }
        }
    }
    if (rc)
        acct_close(&d);
    else
        *out = d;
    return rc;
}

acct_rc acct_archive_close(acct_domain **domain)
{
    if (!domain || !*domain || !(*domain)->archive)
        return ACCT_INVALID;
    acct_rc rc = detach(*domain);
    if (rc != ACCT_DENIED)
        acct_close(domain);
    return rc;
}
