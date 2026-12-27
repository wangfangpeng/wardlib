#include "archive_seal.h"
#include "home_tree.h"
#include "archive_peer_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Successful releases and confirmed OLD preparations share the bounded
 * physical slots in order of issue. TEMP owns the live slot until PUBLISH
 * discards it or an OLD receipt makes it permanent. */
size_t ac_seal_next(const acct_domain *d)
{
    size_t count = acct_releases(d);
    for (size_t i = 0; i < d->old_count; i++)
        if (d->old[i].phase != AC_OLD_TEMP)
            count++;
    return count;
}

const ac_old_record *ac_old_ticket(const acct_domain *d, uint64_t ticket)
{
    for (size_t i = 0; i < d->old_count; i++)
        if (d->old[i].ticket == ticket)
            return &d->old[i];
    return NULL;
}

int ac_old_pending(const acct_domain *d)
{
    return d->old_count && d->old[d->old_count - 1].phase != AC_OLD_DONE;
}

static size_t physical(const acct_domain *d, size_t generation)
{
    if (generation == acct_releases(d))
        return ac_seal_next(d);
    uint64_t op = acct_released(d, generation)->original.number.number;
    size_t slot = generation;
    for (size_t i = 0; i < d->old_count; i++)
        if (d->old[i].original.number.number < op)
            slot++;
    return slot;
}

const char *ac_sidecar(size_t index, unsigned file)
{
#define FILES(base)                                                                                \
    {base "-seal", base "-seal.copy", base "-result", base "-retire", base "-target"}
    static const char *const names[][AC_SIDECARS] = {
        FILES(".archive-home"),   FILES(".archive-home-1"), FILES(".archive-home-2"),
        FILES(".archive-home-3"), FILES(".archive-home-4"), FILES(".archive-home-5"),
        FILES(".archive-home-6"), FILES(".archive-home-7")};
#undef FILES
    _Static_assert(sizeof(names) / sizeof(names[0]) == AC_HOME_HISTORY, "bounded evidence paths");
    return index < AC_HOME_HISTORY && file < AC_SIDECARS ? names[index][file] : NULL;
}

ac_home_leaf ac_transfer_leaf(ac_transfer transfer, int installed)
{
    if (transfer == AC_INSTALL)
        return installed ? AC_LEAF_HOME : AC_LEAF_STAGE;
    if (installed)
        return transfer == AC_MOVE ? AC_LEAF_MOVED : AC_LEAF_RETIRED;
    return transfer == AC_REMOVE_MOVED ? AC_LEAF_MOVED : AC_LEAF_HOME;
}

/* Unpublished evidence is not automatically reusable. It may document
 * an abandoned attempt that still requires independent review. */
int ac_seal_available(const ac_storage_guard *g, size_t index)
{
    struct stat st;
    if (index >= AC_HOME_HISTORY)
        return 0;
    for (unsigned i = 0; i < AC_SIDECARS; i++)
        if (!fstatat(g->dir.fd, ac_sidecar(index, i), &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
            return 0;
    return 1;
}
static const uint64_t magic = UINT64_C(0x31454d4f48434341);

/* Fixed-width LE header followed by the three counted logical names, then
 * the parent chain and canonical tree. No persisted bytes become paths. */
enum {
    MAGIC,
    LENGTH,
    ROOT,
    NS,
    DOMAIN,
    OP,
    REQUEST,
    ACTOR,
    SCOPE,
    BEFORE,
    TICKET,
    ACCOUNT,
    SERIAL,
    USER_ID,
    GROUP_ID,
    CONFIG,
    VERSION,
    SOURCE,
    LOGIN_SOURCE,
    SYSTEM,
    MODE,
    LOCATION,
    MAX_ENTRIES,
    MAX_BYTES,
    COUNT,
    BYTES,
    DEVICE,
    PARENT,
    INODE,
    NAME_SIZE,
    HOME_SIZE,
    SKEL_SIZE,
    HEADER
};
enum {
    NODE_WORDS = 13,
    CHAIN_WORDS = 5,
    TREE_LIMIT = 8 * CHAIN_WORDS * AC_PARENT_COUNT +
        (8 * NODE_WORDS + STAGE_NAME) * (AC_STAGE_ENTRIES + 1) + AC_STAGE_BYTES,
    CROSS_WORDS = 10,
    ORDINARY_LIMIT = 8 * HEADER + AC_ID_NAME_MAX + 2 * AC_LINE_BYTES + TREE_LIMIT,
    SEAL_LIMIT = ORDINARY_LIMIT + 8 * CROSS_WORDS + TREE_LIMIT
};

typedef struct {
    unsigned char *bytes;
    size_t pos, limit;
    int verify;
} cursor;

static int consume(cursor *c, const void *src, size_t size)
{
    if (size > c->limit - c->pos)
        return 0;
    if (c->verify) {
        if (memcmp(c->bytes + c->pos, src, size))
            return 0;
    } else {
        memcpy(c->bytes + c->pos, src, size);
    }
    c->pos += size;
    return 1;
}

static int words(cursor *c, const uint64_t *values, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        unsigned char data[8];
        if (ward_store_le(data, sizeof(data), 0, 8, values[i]) || !consume(c, data, sizeof(data)))
            return 0;
    }
    return 1;
}

static int directory(cursor *c, const struct stat *st)
{
    const uint64_t values[CHAIN_WORDS] = {(uint64_t)st->st_dev, st->st_ino, st->st_mode, st->st_uid,
                                          st->st_gid};
    return words(c, values, CHAIN_WORDS);
}

static const struct stat *identity(const entry *e, int captured)
{
    return captured ? &e->original : &e->copy;
}

/* A successful install changes root ctime and applies the requested root mode.
 * The live mode is checked separately before comparing the original 0700 stamp. */
static int node(cursor *c, const entry *e, uint64_t parent, int installed)
{
    const struct stat *st = identity(e, c->verify);
#ifdef __APPLE__
    struct timespec mt = st->st_mtimespec, ct = st->st_ctimespec;
#else
    struct timespec mt = st->st_mtim, ct = st->st_ctim;
#endif
    size_t length = strlen(e->name);
    const uint64_t values[NODE_WORDS] = {parent,
                                         st->st_ino,
                                         !parent ? (S_IFDIR | 0700) : st->st_mode,
                                         st->st_uid,
                                         st->st_gid,
                                         st->st_nlink,
                                         (uint64_t)st->st_size,
                                         (uint64_t)mt.tv_sec,
                                         (uint64_t)mt.tv_nsec,
                                         length,
                                         (uint64_t)st->st_dev,
                                         (uint64_t)ct.tv_sec,
                                         (uint64_t)ct.tv_nsec};
    if (!words(c, values, installed ? NODE_WORDS - 2 : NODE_WORDS))
        return 0;
    if (installed) {
        if (c->limit - c->pos < 16)
            return 0;
        c->pos += 16;
    }
    return consume(c, e->name, length) &&
           (!S_ISREG(st->st_mode) || !st->st_size || consume(c, e->data.data, (size_t)st->st_size));
}

/* All inodes in this tree are unique on one device. Sorting by inode
 * avoids assuming a stable readdir order across processes. */
static int footprint(cursor *c, const ac_storage_guard *g, const ac_home_tree *tree, int installed)
{
    struct stat root;
    if (fstat(g->dir.fd, &root) || !directory(c, &root))
        return 0;
    for (size_t i = 0; i < tree->held; ++i)
        if (!directory(c, &tree->chain[i].pinned))
            return 0;
    if (!node(c, &tree->nodes[0], 0, installed))
        return 0;
    const entry *ordered[AC_STAGE_ENTRIES];
    for (size_t i = 0; i < tree->count; i++) {
        const entry *e = &tree->nodes[i + 1];
        size_t j = i;
        while (j && identity(ordered[j - 1], c->verify)->st_ino > identity(e, c->verify)->st_ino) {
            ordered[j] = ordered[j - 1];
            --j;
        }
        ordered[j] = e;
    }
    for (size_t i = 0; i < tree->count; ++i) {
        const entry *e = ordered[i];
        const entry *parent = &tree->nodes[e->parent];
        if (!node(c, e, identity(parent, c->verify)->st_ino, 0))
            return 0;
    }
    return 1;
}

int ac_seal_route(ac_home_parent location, ac_span home)
{
    static const char *const prefix[] = {"/home/", "/home/projects/", "/home/projects/group/"};
    if ((unsigned)location >= AC_PARENT_COUNT || !ac_account_path(home))
        return 0;
    size_t n = strlen(prefix[location]);
    return home.size > n && !memcmp(home.data, prefix[location], n) &&
           !memchr(home.data + n, '/', home.size - n);
}

int ac_seal_cross_path(ac_span home)
{
    static const char path[] = "/work/view/";
    size_t n = sizeof(path) - 1;
    return ac_account_path(home) && home.size > n && !memcmp(home.data, path, n) &&
           !memchr(home.data + n, '/', home.size - n);
}

static int append_copy(cursor *c, acct_domain *d, const ac_home_tree *tree,
                       const ac_home_stage_result *target, uint64_t ticket)
{
    ac_peer_binding *peer = ac_archive_companion(d);
    const ac_archive_peer *p = &peer->authority;
    const ac_home_tree *copy = target->evidence;
    if (!peer->attached || peer->blocked || !copy || !copy->peer || p->ticket != ticket ||
        ac_storage_peer_revalidate(&peer->guard) || copy->root != p->child ||
        copy->count != tree->count || copy->bytes != tree->bytes)
        return 0;
    uint64_t values[CROSS_WORDS] = {p->source_device, p->source_root, p->source_child,
                                    p->source_mount,  p->device,      p->root,
                                    p->child,         p->mount,       copy->nodes[0].copy.st_ino,
                                    p->boot};
    return words(c, values, CROSS_WORDS) && footprint(c, &peer->guard, copy, 0);
}

static int publish(const ac_storage_guard *g, const cursor *c, size_t index)
{
    if (!ac_seal_available(g, index))
        return 0;
    for (unsigned i = 0; i < 2; i++) {
        const char *name = ac_sidecar(index, i);
        ward_publish_result_t result;
        ward_publish_t options = {.mode = 0600, .group = getegid()};
        if (ward_fs_atomic_write(g->dir, (ward_leaf_t){name, strlen(name)}, c->bytes, c->pos,
                                 options, &result) ||
            result.state != WARD_DURABLE || result.cleanup_errno)
            return 0;
    }
    return 1;
}

int ac_seal_write(acct_domain *d, const ac_image *candidate, const ac_home_plan *plan,
                  const ac_home_stage_result *result, uint64_t ticket, acct_id id, uint64_t actor,
                  ac_transfer transfer, const ac_home_stage_result *target)
{
    const ac_storage_guard *g = ac_archive_guard(d);
    const ac_home_tree *tree = result->evidence;
    const ac_home_stage_plan *stage = &tree->plan;
    ac_record row;
    if ((transfer == AC_MOVE_COPY) != !!target ||
        ac_image_find(ac_transfer_removes(transfer) ? d->current : candidate, AC_PASSWD,
                      (ac_span){plan->name, plan->name_size}, &row, NULL))
        return 0;
    const uint64_t header[HEADER] = {magic + (uint64_t)transfer,
                                     0,
                                     id.key.root,
                                     id.key.ns,
                                     id.key.id,
                                     id.number.number,
                                     id.request,
                                     actor,
                                     id.scope,
                                     stage->epoch,
                                     ticket,
                                     stage->subject.account,
                                     stage->subject.serial,
                                     row.number[2],
                                     row.number[3],
                                     stage->config,
                                     candidate->ids.version.epoch,
                                     plan->source,
                                     plan->login_source,
                                     (uint64_t)plan->system,
                                     plan->mode,
                                     stage->location,
                                     stage->max_entries,
                                     stage->max_bytes,
                                     tree->count,
                                     tree->bytes,
                                     (uint64_t)tree->device,
                                     tree->held ? tree->chain[tree->held - 1].pinned.st_ino
                                                : tree->root,
                                     tree->nodes[0].copy.st_ino,
                                     plan->name_size,
                                     plan->home_size,
                                     plan->skel_size};
    size_t limit = target ? SEAL_LIMIT : ORDINARY_LIMIT;
    ward_block_t storage = {malloc(limit), limit};
    if (!storage.data)
        return 0;
    cursor c = {storage.data, 0, limit, 0};
    int ok = words(&c, header, HEADER) && consume(&c, plan->name, plan->name_size) &&
             consume(&c, plan->home, plan->home_size) && consume(&c, plan->skel, plan->skel_size) &&
             footprint(&c, g, tree, 0) && (!target || append_copy(&c, d, tree, target, ticket)) &&
             !ward_store_le(c.bytes, c.pos, 8, 8, c.pos) &&
             !ac_storage_revalidate(g, AC_STORAGE_A) && publish(g, &c, ac_seal_next(d));
    return !ward_free_zero(&storage) && ok;
}

/* Copies have equal encoded lengths, even when directory order, inode
 * assignments, directory sizes and timestamps differ across filesystems. */
static int split_copy(ac_archive_seal *s, const uint64_t h[HEADER])
{
    if (s->size < s->offset + 8 * CROSS_WORDS)
        return 0;
    size_t payload = s->size - s->offset - 8 * CROSS_WORDS;
    if (payload % 2)
        return 0;
    s->source_end = s->offset + payload / 2;
    uint64_t v[CROSS_WORDS];
    for (size_t i = 0; i < CROSS_WORDS; i++)
        if (ward_load_le(s->data.data, s->size, s->source_end + 8 * i, 8, &v[i]))
            return 0;
    if (v[0] != h[DEVICE] || v[2] != h[PARENT] || !v[1] || v[1] == v[2] || !v[5] || !v[6] ||
        !v[8] || v[5] == v[6] || v[6] == v[8] || v[9] != 1 ||
        (v[0] == v[4]
             ? (v[1] == v[5] || v[1] == v[6] || v[2] == v[5] || v[2] == v[6] || h[INODE] == v[8])
             : (!v[3] || !v[7] || v[3] == v[7])))
        return 0;
    s->source_root = v[1];
    s->source_mount = v[3];
    s->target_device = v[4];
    s->target_root = v[5];
    s->target_parent = v[6];
    s->target_mount = v[7];
    s->target_inode = v[8];
    return 1;
}

static int decode(const acct_domain *d, size_t slot, const ac_image *image,
                  const ac_old_record *old, ac_archive_seal *s, int require_current)
{
    int retired = slot == AC_TX_SLOTS && !old;
    const ac_release_record *previous = retired ? acct_released(d, s->generation) : &d->released;
    const acct_id id = old ? old->original : previous->original;
    const operation prior = {.ticket = old ? old->ticket : previous->ticket,
                             .event = {.epoch = old ? old->epoch + 1 : previous->epoch - 1}};
    const ac_tx_slot saved = {.result = {.id = id.number},
                              .owner = {d->cfg.key, id.request, old ? old->actor : 0, id.scope}};
    const operation *op = retired || old ? &prior : &d->ops[slot];
    const ac_tx_slot *account = retired || old ? &saved : &d->tx.slots[slot];
    s->transfer =
        retired ? previous->transfer : (ac_transfer)(op->event.changed_tables >> ACCT_HOME_SHIFT);
    const ac_storage_guard *g = ac_archive_guard(d);
    uint64_t h[HEADER];
    for (size_t i = 0; i < HEADER; i++)
        if (ward_load_le(s->data.data, s->size, i * 8, 8, &h[i]))
            return 0;
    if (h[MAGIC] != magic + (uint64_t)s->transfer || h[LENGTH] != s->size ||
        h[ROOT] != d->cfg.key.root || h[NS] != d->cfg.key.ns || h[DOMAIN] != d->cfg.key.id ||
        h[OP] != account->result.id.number || h[REQUEST] != account->owner.request ||
        (!retired && h[ACTOR] != account->owner.actor) || h[SCOPE] != account->owner.scope ||
        h[BEFORE] != op->event.epoch - 1 || h[TICKET] != op->ticket ||
        h[CONFIG] != (old ? old->config : image->ids.version.config) ||
        (old       ? h[VERSION] < old->owner.serial
         : retired ? h[VERSION] > image->ids.version.epoch
                   : h[VERSION] != image->ids.version.epoch) ||
        (!s->transfer && !h[SOURCE]) || !h[LOGIN_SOURCE] || h[SYSTEM] > 1 || h[MODE] > 0777 ||
        (h[MODE] & 07722u) != 0700u || h[LOCATION] >= AC_PARENT_COUNT ||
        h[MAX_ENTRIES] > AC_STAGE_ENTRIES || h[MAX_BYTES] > AC_STAGE_BYTES ||
        h[COUNT] > h[MAX_ENTRIES] || h[BYTES] > h[MAX_BYTES] || h[DEVICE] != (uint64_t)g->device ||
        !h[PARENT] || !h[INODE] || h[PARENT] == h[INODE] || h[NAME_SIZE] > AC_ID_NAME_MAX ||
        h[HOME_SIZE] > AC_LINE_BYTES || h[SKEL_SIZE] > AC_LINE_BYTES)
        return 0;
    if (s->transfer &&
        (h[SOURCE] != (s->generation ? acct_released(d, s->generation - 1)->ticket : 0) ||
         (!retired && h[SOURCE] != op->source.previous) || h[LOGIN_SOURCE] != h[CONFIG] ||
         h[LOCATION] != AC_PARENT_BASE ||
         (!retired && (h[SERIAL] != op->source.serial || h[ACCOUNT] != op->source.account ||
                       h[USER_ID] != op->source.uid || h[GROUP_ID] != op->source.gid ||
                       h[PARENT] != op->source.parent || h[INODE] != op->source.inode))))
        return 0;
    s->offset = (size_t)(8 * HEADER + h[NAME_SIZE] + h[HOME_SIZE] + h[SKEL_SIZE]);
    uint64_t minimum = s->offset + 8 * CHAIN_WORDS * (h[LOCATION] + 1) +
                       8 * NODE_WORDS * (h[COUNT] + 1) + h[BYTES];
    s->source_end = s->size;
    if ((s->transfer == AC_MOVE_COPY && !split_copy(s, h)) || minimum > s->source_end ||
        s->source_end > minimum + STAGE_NAME * h[COUNT])
        return 0;
    ac_span name = {(const char *)s->data.data + 8 * HEADER, (size_t)h[NAME_SIZE]};
    ac_span home = {name.data + name.size, (size_t)h[HOME_SIZE]};
    ac_span skel = {home.data + home.size, (size_t)h[SKEL_SIZE]};
    ac_id_snapshot subject;
    ac_record row;
    if (s->transfer == AC_MOVE_COPY
            ? (!ac_seal_cross_path(home) || !ac_seal_route(AC_PARENT_BASE, skel))
            : (!ac_seal_route((ac_home_parent)h[LOCATION], home) || !ac_account_path(skel)))
        return 0;
    ac_owner owner = {d->cfg.key, h[SERIAL], h[ACCOUNT]};
    if (old) {
        /* A provisional identity is not a reference to a later live user.
         * Never reconstruct a failed candidate from the current account map. */
        if (owner.serial != old->owner.serial || owner.account != old->owner.account ||
            h[DEVICE] != old->device || h[PARENT] != old->parent || h[INODE] != old->inode ||
            h[LOCATION] != old->location || h[COUNT] != old->entries ||
            (!old->entries && h[BYTES]) || !ac_name_valid(name))
            return 0;
    } else if (retired && s->transfer == AC_MOVE_COPY && !require_current) {
        /* Released history is independent of any later rename or deletion.
         * Mutating retirement additionally checks the current mapping. */
        if (!ac_name_valid(name) || owner.serial > h[VERSION] ||
            owner.account > image->ids.version.issued || h[USER_ID] >= UINT32_MAX ||
            h[GROUP_ID] >= UINT32_MAX)
            return 0;
    } else if (ac_transfer_removes(s->transfer)) {
        ac_id_result found = ac_id_read(&image->ids, name, &subject);
        if (!owner.account || !owner.serial || owner.serial > image->ids.version.epoch ||
            owner.account > image->ids.version.issued || home.size != skel.size ||
            memcmp(home.data, skel.data, home.size) ||
            (found != AC_ID_MISSING && (!retired || found != AC_ID_OK)))
            return 0;
        for (size_t i = 0; i < image->ids.count; i++)
            if (owner.account == image->ids.rows[i].owner.account &&
                owner.serial == image->ids.rows[i].owner.serial)
                return 0;
    } else if (ac_id_read(&image->ids, name, &subject) ||
               subject.target.owner.account != h[ACCOUNT] ||
               subject.target.owner.serial != h[SERIAL] || subject.target.uid != h[USER_ID] ||
               ac_image_find(image, AC_PASSWD, name, &row, NULL) || row.number[3] != h[GROUP_ID] ||
               row.fields[5].size != home.size || memcmp(home.data, row.fields[5].data, home.size))
        return 0;
    if (retired &&
        (owner.serial != previous->owner.serial || owner.account != previous->owner.account))
        return 0;
    s->stage = (ac_home_stage_plan){account->result.id,
                                    owner,
                                    h[BEFORE],
                                    h[CONFIG],
                                    (unsigned)h[MODE],
                                    (size_t)h[MAX_ENTRIES],
                                    (size_t)h[MAX_BYTES],
                                    (ac_home_parent)h[LOCATION]};
    /* The HOST monitor allocates a unique ticket for this single binding.
     * It is only a reference. The actual evidence is compared on every use. */
    s->job = (ac_home_job){
        account->owner, account->result.id, owner,      h[BEFORE], h[CONFIG], op->ticket,
        h[DEVICE],      h[PARENT],          op->ticket, 1,         2,         h[INODE],
        op->ticket,     op->ticket,         h[COUNT]};
    return 1;
}

void ac_seal_drop(ac_archive_seal *seal)
{
    (void)ward_free_zero(&seal->data);
    *seal = (ac_archive_seal){0};
}

static int read_seal(const acct_domain *d, size_t slot, const ac_image *image, size_t generation,
                     const ac_old_record *old, ac_archive_seal *s)
{
    const ac_storage_guard *g = ac_archive_guard(d);
    size_t count = old ? generation : physical(d, generation);
    if (count >= AC_HOME_HISTORY)
        return 0;
    *s = (ac_archive_seal){.index = count, .generation = generation};
    for (unsigned i = 0; i < 2; i++) {
        ward_blob_t data = {0};
        const char *name = ac_sidecar(count, i);
        ward_leaf_t leaf = {name, strlen(name)};
        int ok = !ward_fs_read_file(g->dir, leaf, SEAL_LIMIT, &data) &&
                 data.info.st_dev == g->device && (data.info.st_mode & 07777) == 0600 &&
                 data.info.st_nlink == 1;
        if (!i) {
            s->data = data.block;
            s->size = data.length;
        } else {
            ok = ok && data.length == s->size && !memcmp(data.block.data, s->data.data, s->size);
            if (ward_free_zero(&data.block))
                ok = 0;
        }
        if (!ok || (i && !decode(d, slot, image, old, s, 0))) {
            ac_seal_drop(s);
            return 0;
        }
    }
    return 1;
}

int ac_seal_read(const acct_domain *d, size_t slot, const ac_image *image, ac_archive_seal *s)
{
    size_t count = acct_releases(d);
    if (slot == AC_TX_SLOTS) {
        if (!count)
            return 0;
        --count;
    }
    return read_seal(d, slot, image, count, NULL, s);
}

int ac_seal_removed(const acct_domain *d, size_t index, ac_archive_seal *s)
{
    return index < acct_releases(d) && ac_transfer_quarantines(acct_released(d, index)->transfer) &&
           read_seal(d, AC_TX_SLOTS, d->current, index, NULL, s);
}

int ac_seal_current_copy(const acct_domain *d, const ac_archive_seal *seal)
{
    if (seal->transfer != AC_MOVE_COPY || seal->generation >= acct_releases(d))
        return 0;
    ac_archive_seal live = *seal;
    return decode(d, AC_TX_SLOTS, d->current, NULL, &live, 1);
}

int ac_seal_old(const acct_domain *d, size_t index, ac_archive_seal *seal)
{
    if (index >= d->old_count)
        return 0;
    const ac_old_record *r = &d->old[index];
    size_t count = index;
    for (size_t i = 0; i < acct_releases(d); i++)
        if (acct_released(d, i)->original.number.number < r->original.number.number)
            count++;
    return read_seal(d, AC_TX_SLOTS, NULL, count, r, seal);
}

/* Called only by the checkpoint writer. A failed save makes the handle
 * inaccessible. A successful BEGIN pins evidence even when recovery has
 * to discard an unreadable candidate, without consulting its spare files. */
int ac_old_transition(acct_domain *d, ac_tx_step step, const ac_tx_state *next)
{
    if (step == AC_TX_BEGIN) {
        size_t k = 0;
        while (k < AC_TX_SLOTS && next->slots[k].result.id.number != next->log.id.number)
            k++;
        if (k == AC_TX_SLOTS)
            return 0;
        const ac_tx_slot *slot = &next->slots[k];
        unsigned changed = d->ops[k].event.changed_tables;
        if (!(changed & ACCT_HOME_BIT) || (changed >> ACCT_HOME_SHIFT) ||
            slot->owner.scope == ACCT_HOME_RELEASE)
            return 1;
        ac_archive_seal seal;
        if (d->old_count >= AC_OLD_LIMIT || ac_old_pending(d) ||
            !ac_seal_read(d, k, d->staged, &seal))
            return 0;
        d->old[d->old_count++] =
            (ac_old_record){.original = {d->cfg.key, slot->result.id, slot->owner.request,
                                         (acct_scope)slot->owner.scope},
                            .owner = seal.job.subject,
                            .actor = slot->owner.actor,
                            .epoch = next->epoch,
                            .ticket = seal.job.ticket,
                            .config = seal.stage.config,
                            .device = seal.job.mount,
                            .parent = seal.job.parent,
                            .inode = seal.job.inode,
                            .location = seal.stage.location,
                            .entries = seal.job.entries,
                            .clock = next->checkpoint,
                            .phase = AC_OLD_TEMP};
        ac_seal_drop(&seal);
    } else if (d->old_count && (step == AC_TX_PUBLISH || step == AC_TX_RECEIPT)) {
        ac_old_record *r = &d->old[d->old_count - 1];
        if (r->phase != AC_OLD_TEMP)
            return 1;
        if (next->log.id.number != r->original.number.number)
            return 0;
        if (step == AC_TX_PUBLISH) {
            ac_archive_seal current;
            if (!ac_seal_old(d, d->old_count - 1, &current))
                return 0;
            ac_seal_drop(&current);
            *r = (ac_old_record){0};
            --d->old_count;
        } else {
            r->phase = AC_OLD_QUEUED;
            r->clock = next->checkpoint;
        }
    }
    return 1;
}

int ac_seal_previous(const acct_domain *d, ac_archive_seal *seal)
{
    return ac_seal_read(d, AC_TX_SLOTS, d->current, seal);
}

int ac_seal_selected(acct_domain *d, const ac_image *image, uint64_t id, uint64_t epoch)
{
    if (d->released.epoch && epoch <= d->released.epoch) {
        const ac_owner *owner = &d->released.owner;
        for (size_t i = 0; i < image->ids.count; i++) {
            const ac_owner *row = &image->ids.rows[i].owner;
            if (owner->serial == row->serial && owner->account == row->account)
                return !ac_transfer_removes(d->released.transfer);
        }
        return ac_transfer_removes(d->released.transfer);
    }
    for (size_t k = 0; k < AC_TX_SLOTS; k++) {
        const operation *op = &d->ops[k];
        if (d->tx.slots[k].owner.scope == ACCT_HOME_RELEASE ||
            d->tx.slots[k].result.id.number != id || !(op->event.changed_tables & ACCT_HOME_BIT))
            continue;
        ac_archive_seal seal;
        if (op->event.epoch != epoch || !ac_seal_read(d, k, image, &seal))
            return 0;
        ac_seal_drop(&seal);
    }
    return 1;
}

/* Borrow no directory names from the seal. Return a duplicate descriptor
 * for the independently resolved and rechecked parent to the coordinator. */
int ac_seal_validate(const ac_storage_guard *g, const ac_archive_seal *s, int installed,
                     int *parent)
{
    ac_home_stage_result view = {0};
    ac_home_leaf leaf = ac_transfer_leaf(s->transfer, installed);
    if (ac_home_tree_capture(g, &s->stage, leaf, s->job.parent, s->job.inode, &view))
        return 0;
    const ac_home_tree *tree = view.evidence;
    cursor c = {s->data.data, s->offset, s->source_end, 1};
    int fd = tree->held ? tree->chain[tree->held - 1].fd : g->dir.fd;
    struct stat st;
    int ok = (tree->nodes[0].original.st_mode & 07777u) ==
                 (leaf != AC_LEAF_STAGE ? s->stage.home_mode : 0700u) &&
             tree->nodes[0].original.st_ino == s->job.inode && !fstat(fd, &st) &&
             st.st_ino == s->job.parent && tree->count == s->job.entries &&
             footprint(&c, g, tree, installed) && c.pos == c.limit;
    if (ok) {
        *parent = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        ok = *parent >= 0;
    }
    ac_home_stage_drop(&view);
    return ok;
}

int ac_seal_target(acct_domain *d, const ac_archive_seal *s, int installed)
{
    ac_peer_binding *peer = ac_archive_companion(d);
    const ac_archive_peer *p = &peer->authority;
    if (s->transfer != AC_MOVE_COPY || !peer->attached || peer->blocked ||
        p->ticket != s->job.ticket || p->source_device != s->job.mount ||
        p->source_root != s->source_root || p->source_child != s->job.parent ||
        p->source_mount != s->source_mount || p->device != s->target_device ||
        p->root != s->target_root || p->child != s->target_parent || p->mount != s->target_mount)
        return 0;
    ac_home_stage_result view = {0};
    if (ac_home_tree_capture_peer(&peer->guard, &s->stage, installed, s->target_parent,
                                  s->target_inode, &view))
        return 0;
    cursor c = {s->data.data, s->source_end + 8 * CROSS_WORDS, s->size, 1};
    int ok = view.entries == s->job.entries &&
             footprint(&c, &peer->guard, view.evidence, installed) && c.pos == c.limit;
    ac_home_stage_drop(&view);
    return ok;
}

/* Retirement never turns persisted names into filesystem operands.
 * Reconstruct a deterministic postorder over the sealed parent links.
 * Compare each remaining node with a fresh independent walk, then return
 * only the selected live entry's index to the executor. */
typedef struct {
    uint64_t parent, inode;
    size_t start, end;
    int directory, changed, gone;
} retained;

static int manifest(cursor *c, retained *rows, size_t count, uint64_t root)
{
    for (size_t i = 0; i <= count; i++) {
        uint64_t values[NODE_WORDS];
        for (size_t j = 0; j < NODE_WORDS; j++)
            if (ward_load_le(c->bytes, c->limit, c->pos + j * 8, 8, &values[j]))
                return 0;
        retained *r = &rows[i];
        r->start = c->pos;
        r->parent = values[0];
        r->inode = values[1];
        uint64_t type = values[2] & S_IFMT;
        r->directory = type == S_IFDIR;
        if (!r->inode || (!i && (r->inode != root || r->parent || !r->directory || values[9])) ||
            (i && (!r->parent || r->inode == root || !values[9])) || values[9] > STAGE_NAME ||
            (i > 1 && r->inode <= rows[i - 1].inode) ||
            (!r->directory && (type != S_IFREG || values[6] > AC_STAGE_BYTES)))
            return 0;
        size_t size = NODE_WORDS * 8 + (size_t)values[9] + (r->directory ? 0 : (size_t)values[6]);
        if (size > c->limit - c->pos)
            return 0;
        c->pos += size;
        r->end = c->pos;
    }
    return c->pos == c->limit;
}

static int postorder(retained *rows, size_t count, size_t removed, size_t *next)
{
    size_t depth = 0, order = 0, path[AC_STAGE_DEPTH + 1] = {0};
    for (;;) {
        retained *r = &rows[path[depth]];
        size_t child = 1;
        while (child <= count && (rows[child].gone || rows[child].parent != r->inode))
            child++;
        if (child <= count) {
            if (!r->directory || depth == AC_STAGE_DEPTH)
                return 0;
            path[++depth] = child;
            continue;
        }
        if (order == removed)
            *next = path[depth];
        r->gone = order < removed ? 1 : 2;
        if (!depth)
            break;
        --depth;
        if (order++ < removed)
            rows[path[depth]].changed = 1;
    }
    if (order != count)
        return 0;
    /* Only confirmed entries may be absent from the fresh walk. */
    for (size_t i = 0; i <= count; i++)
        rows[i].gone = rows[i].gone == 1;
    return 1;
}

/* Removing a direct child changes directory size, link count and times.
 * Its identity, mode, ownership, exact name and remaining children are
 * still required. All other entries keep their original stamps. */
static int adjusted(cursor *c, const entry *e, uint64_t parent)
{
    const struct stat *s = &e->original;
    size_t length = strlen(e->name);
    const uint64_t first[] = {parent, s->st_ino, !parent ? (S_IFDIR | 0700) : s->st_mode, s->st_uid,
                              s->st_gid};
    const uint64_t last[] = {length, (uint64_t)s->st_dev};
    if (!S_ISDIR(s->st_mode) || !words(c, first, 5))
        return 0;
    c->pos += 4 * 8;
    if (!words(c, last, 2))
        return 0;
    c->pos += 2 * 8;
    return consume(c, e->name, length);
}

static int sealed_remainder(const ac_storage_guard *g, const ac_archive_seal *seal,
                            const ac_home_tree *live, size_t removed, size_t *next)
{
    retained rows[AC_STAGE_ENTRIES + 1] = {0};
    cursor c = {seal->data.data, seal->offset, seal->source_end, 1};
    size_t count = (size_t)seal->job.entries, target = 0;
    struct stat st;
    if (live->count != count - removed || fstat(g->dir.fd, &st) || !directory(&c, &st) ||
        !manifest(&c, rows, count, seal->job.inode) || !postorder(rows, count, removed, &target))
        return 0;
    *next = SIZE_MAX;
    for (size_t i = 0; i <= live->count; i++) {
        const entry *e = &live->nodes[i];
        uint64_t parent = i ? live->nodes[e->parent].original.st_ino : 0;
        size_t j = 0;
        while (j <= count && rows[j].inode != e->original.st_ino)
            j++;
        if (j > count || rows[j].gone || rows[j].parent != parent)
            return 0;
        c.pos = rows[j].start;
        c.limit = rows[j].end;
        if (!(rows[j].changed ? adjusted(&c, e, parent) : node(&c, e, parent, !i)) ||
            c.pos != c.limit)
            return 0;
        rows[j].gone = 1;
        if (j == target)
            *next = i;
    }
    return *next != SIZE_MAX;
}

int ac_seal_remaining(const ac_storage_guard *g, const ac_archive_seal *seal, size_t removed,
                      ac_home_stage_result *view, size_t *next)
{
    _Static_assert(AC_LEAF_LAST - AC_LEAF_RECYCLE + 1 == AC_HOME_HISTORY, "private recycle roots");
    if (seal->index >= AC_HOME_HISTORY || !ac_transfer_quarantines(seal->transfer) ||
        removed > seal->job.entries || seal->job.entries > AC_STAGE_ENTRIES ||
        seal->stage.location != AC_PARENT_BASE)
        return 0;
    ac_home_leaf leaf = (ac_home_leaf)(AC_LEAF_RECYCLE + seal->index);
    if (ac_home_tree_capture(g, &seal->stage, leaf, seal->job.parent, seal->job.inode, view))
        return 0;
    if (sealed_remainder(g, seal, view->evidence, removed, next))
        return 1;
    ac_home_stage_drop(view);
    return 0;
}
