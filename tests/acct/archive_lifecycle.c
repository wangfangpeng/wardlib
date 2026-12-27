#include "archive_lifecycle.h"
#include "archive_release_fixture.h"
#include "archive_codec.h"

static const ac_span move[] = {S("usermod"), S("-m"), S("-d"), S("/home/new-name"), S("c")};
static const ac_span drop[] = {S("userdel"), S("-r"), S("c")};

static int reopen(home_case *f, int root, uint64_t ticket)
{
    WARD_CHECK(!home_close(f) && !home_open(f, root, 0));
    f->setup.ticket = ticket;
    WARD_CHECK(!ac_defaults_parse(f->setup.login, f->setup.login_source, &f->creation.login, NULL));
    return 0;
}

static int project(home_case *f, uint64_t next, ac_archive_lifecycle_setup *s)
{
    ac_id_snapshot subject;
    WARD_CHECK(!ac_id_read(&f->d->current->ids, S("c"), &subject));
    *s = (ac_archive_lifecycle_setup){.owner = subject.target.owner,
                                      .epoch = f->d->tx.epoch,
                                      .config = subject.version.config,
                                      .ticket = next,
                                      .previous = f->d->released.ticket,
                                      .uid = subject.target.uid,
                                      .from = S("/home/c"),
                                      .to = S("/home/new-name")};
    return 0;
}

static int history(home_case *f, const ac_release_record *record)
{
    const uint64_t ticket = f->setup.ticket;
    int held = acct_held(f->d);
    uint64_t issued = f->d->tx.issued, epoch = f->d->tx.epoch;
    f->setup.ticket = record->ticket;
    ac_home_notice n;
    WARD_CHECK(!home_inspect(f, record->original, &n) && n.progress == AC_HOME_RELEASED &&
               !n.restricted && n.related.number == record->id.number.number &&
               n.related_request == record->id.request && n.related_scope == ACCT_HOME_RELEASE);
    WARD_CHECK(!home_inspect(f, record->id, &n) && n.progress == AC_HOME_RELEASED &&
               !n.restricted && n.related.number == record->original.number.number &&
               n.related_request == record->original.request &&
               n.related_scope == record->original.scope);
    ac_home_report report;
    WARD_CHECK(home_step(f, record->original, &report) == AC_HOME_DENIED && !report.action);
    ac_archive_release_result out;
    WARD_CHECK(!home_release(f, record->original, record->id.request, &out) && out.repeated &&
               out.id.number.number == record->id.number.number &&
               out.receipt.epoch == record->epoch);
    WARD_CHECK(home_release(f, record->original, record->id.request + 1, &out) == ACCT_CONFLICT &&
               !out.id.number.number && acct_held(f->d) == held && f->d->tx.issued == issued &&
               f->d->tx.epoch == epoch);
    f->setup.ticket = ticket;
    return 0;
}

static int complete(home_case *f, int root, acct_id id, uint64_t ticket, ac_transfer transfer)
{
    WARD_CHECK(!reopen(f, root, ticket) && acct_held(f->d));
    ac_home_notice n;
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_WAITING && n.restricted);
    for (size_t i = 0; i < acct_releases(f->d); i++) {
        const ac_release_record *r = acct_released(f->d, i);
        WARD_CHECK(!history(f, r));
        f->setup.ticket = r->ticket;
        WARD_CHECK(home_inspect(f, id, &n) == AC_HOME_UNKNOWN);
        ac_home_report denied;
        WARD_CHECK(home_step(f, id, &denied) == AC_HOME_DENIED && !denied.action);
        f->setup.ticket = ticket;
    }
    ac_home_report report;
    WARD_CHECK(!home_step(f, id, &report) && !report.pending && report.restricted);
    WARD_CHECK(!reopen(f, root, ticket) && acct_held(f->d));
    WARD_CHECK(!home_inspect(f, id, &n) && n.progress == AC_HOME_COMPLETE && n.restricted);
    ac_archive_release_result out;
    WARD_CHECK(!home_release(f, id, id.request + 1, &out) && !out.repeated &&
               out.id.scope == ACCT_HOME_RELEASE && out.receipt.outcome == AC_TX_NEW);
    WARD_CHECK(!reopen(f, root, ticket) && !acct_held(f->d));
    WARD_CHECK(f->d->released.transfer == transfer && f->d->released.ticket == ticket &&
               f->d->released.id.number.number == out.id.number.number);
    return history(f, &f->d->released);
}

static int create(home_case *f, int root)
{
    WARD_CHECK(!home_open(f, root, 1));
    ac_archive_home_result out;
    WARD_CHECK(!home_create(f, 11, &out));
    return complete(f, root, out.edit.id, 77, AC_INSTALL);
}

static int original(int dir, const char *leaf, ino_t inode, int cleanup)
{
    int tree = openat(dir, leaf, DIR_FLAGS);
    struct stat st;
    WARD_CHECK(tree >= 0 && !fstat(tree, &st) && st.st_ino == inode);
    int item = openat(tree, "extra", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    char bytes[8];
    WARD_CHECK(item >= 0 && read(item, bytes, sizeof(bytes)) == 5 && !memcmp(bytes, "later", 5) &&
               !close(item));
    if (cleanup)
        WARD_CHECK(!unlinkat(tree, "item", 0) && !unlinkat(tree, "extra", 0));
    WARD_CHECK(!close(tree));
    if (cleanup)
        WARD_CHECK(!unlinkat(dir, leaf, AT_REMOVEDIR));
    return 0;
}

/* Four real pairs occupy all normal result slots. Check their independent
 * extension and exercise the maximum canonical timeline on a detached copy. */
static int wire_proof(acct_domain *d)
{
    unsigned char frame[AC_ARCHIVE_FRAME], data[AC_RELEASE_LIMIT], copy[AC_RELEASE_LIMIT];
    WARD_CHECK(ac_archive_pack(d, &d->tx, 8, 32, frame));
    ac_release_record saved[3];
    memcpy(saved, d->prior, sizeof(saved));
    for (unsigned i = 0; i < 10; i++) {
        switch (i) {
        case 0:
            d->prior[1].ticket = d->prior[0].ticket;
            break;
        case 1:
            d->prior[1].owner.account++;
            break;
        case 2:
            d->prior[1].original.number.number = d->prior[0].id.number.number;
            break;
        case 3:
            d->prior[1].original.request = d->prior[0].id.request;
            break;
        case 4:
            d->prior[1].epoch--;
            break;
        case 5:
            d->prior[2].transfer = AC_REMOVE_HOME;
            break;
        case 6:
            d->prior[0].transfer = AC_REMOVE_MOVED;
            break;
        case 7:
            d->prior[2].owner = d->released.owner;
            break;
        case 8:
            d->prior[0].transfer = AC_MOVE;
            break;
        default:
            d->prior[1].transfer = AC_INSTALL;
            break;
        }
        WARD_CHECK(!ac_archive_pack(d, &d->tx, 8, 32, frame));
        memcpy(d->prior, saved, sizeof(saved));
    }
    WARD_CHECK(d->ops[2].source.previous == 77);
    d->ops[2].source.previous++;
    WARD_CHECK(!ac_archive_pack(d, &d->tx, 8, 32, frame));
    d->ops[2].source.previous--;
    WARD_CHECK(ac_archive_pack(d, &d->tx, 8, 32, frame));

    acct_domain *sample = calloc(1, sizeof(*sample));
    WARD_CHECK(sample);
    sample->cfg = d->cfg;
    for (size_t i = 0; i < AC_HOME_HISTORY; i++) {
        ac_release_record r = d->released;
        r.original.request = r.original.number.number = i * 2 + 1;
        r.id.request = r.id.number.number = i * 2 + 2;
        r.epoch = i * 2 + 3;
        r.transfer = i % 2 ? AC_REMOVE_HOME : AC_INSTALL;
        r.ticket = 100 + i;
        r.owner.serial = r.owner.account = 10 + i / 2;
        if (i + 1 == AC_HOME_HISTORY)
            sample->released = r;
        else
            sample->prior[sample->retired++] = r;
    }
    size_t n = 0;
    WARD_CHECK(ac_archive_release_image(sample, UINT64_MAX, data, NULL, &n) &&
               n == AC_RELEASE_LIMIT);
    memcpy(copy, data, n);
    for (size_t i = 0; i < sizeof(data); i += 8) {
        data[i] ^= 1;
        copy[i] ^= 1;
        n = sizeof(data);
        WARD_CHECK(!ac_archive_release_image(sample, UINT64_MAX, data, copy, &n));
        data[i] ^= 1;
        copy[i] ^= 1;
    }
    n = sizeof(data);
    WARD_CHECK(ac_archive_release_image(sample, UINT64_MAX, data, copy, &n) && !n);
    sample->releasing = &d->released;
    WARD_CHECK(!ac_archive_release_image(sample, UINT64_MAX, data, NULL, &n));
    free(sample);
    return 0;
}

static int tamper(int root)
{
    home_case f;
    WARD_CHECK(!create(&f, root));
    ac_archive_lifecycle_setup s;
    ac_archive_lifecycle_result out;
    WARD_CHECK(!project(&f, 88, &s) &&
               !ac_archive_lifecycle(&f.profile, &s, move, 5, 21, 500, &out));
    f.setup.ticket = s.ticket;
    for (unsigned i = 0; i < 2; i++) {
        int fd = openat(f.dir, ac_sidecar(1, i), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        unsigned char byte;
        const off_t source = 17 * 8;
        WARD_CHECK(fd >= 0 && pread(fd, &byte, 1, source) == 1 && byte == 77);
        byte++;
        WARD_CHECK(pwrite(fd, &byte, 1, source) == 1 && !fsync(fd) && !close(fd));
    }
    ac_home_report report;
    WARD_CHECK(home_step(&f, out.edit.id, &report) == AC_HOME_UNKNOWN && !report.action &&
               acct_held(f.d));
    WARD_CHECK(!acct_archive_close(&f.d));
    WARD_CHECK(acct_archive_open(&f.cfg, root, NULL, &f.d) == ACCT_RECOVERY && !f.d);
    WARD_CHECK(!close(f.dir));
    return 0;
}

static int chain(int root)
{
    home_case f;
    WARD_CHECK(!create(&f, root));
    ac_archive_lifecycle_setup s;
    WARD_CHECK(!project(&f, 88, &s));
    ac_owner first = s.owner;
    uint32_t uid = s.uid;
    int home = openat(f.dir, "home", DIR_FLAGS);
    struct stat st;
    WARD_CHECK(home >= 0 && !fstat(home, &st));
    ino_t inode = st.st_ino;
    int extra = openat(home, "extra", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    WARD_CHECK(extra >= 0 && write(extra, "later", 5) == 5 && !fsync(extra) && !close(extra) &&
               !fsync(home) && !close(home));
    ac_archive_lifecycle_result out;
    WARD_CHECK(!ac_archive_lifecycle(&f.profile, &s, move, 5, 21, 500, &out) &&
               out.exit_code == AC_HOME_NO_EXIT && !out.warning &&
               out.edit.receipt.outcome == AC_TX_NEW && acct_held(f.d));
    WARD_CHECK(!original(f.dir, "home", inode, 0));
    WARD_CHECK(!complete(&f, root, out.edit.id, 88, AC_MOVE));
    WARD_CHECK(!original(f.dir, "moved", inode, 0));
    WARD_CHECK(!project(&f, 99, &s));
    s.from = s.to;
    WARD_CHECK(!ac_archive_lifecycle(&f.profile, &s, move, 5, 31, 500, &out) && !out.exit_code &&
               !out.warning && !out.edit.id.number.number && f.d->tx.issued == 4);
    s.to = (ac_span){0};
    WARD_CHECK(!ac_archive_lifecycle(&f.profile, &s, drop, 3, 31, 500, &out) &&
               out.exit_code == AC_HOME_NO_EXIT && out.edit.receipt.outcome == AC_TX_NEW &&
               acct_held(f.d));
    ac_id_snapshot missing;
    WARD_CHECK(ac_id_read(&f.d->current->ids, S("c"), &missing) == AC_ID_MISSING);
    WARD_CHECK(!original(f.dir, "moved", inode, 0));
    WARD_CHECK(!complete(&f, root, out.edit.id, 99, AC_REMOVE_MOVED));
    WARD_CHECK(!original(f.dir, ".home-retired", inode, 0));
    ac_archive_home_result add;
    f.setup.ticket = 77;
    WARD_CHECK(home_create(&f, 41, &add) == ACCT_CONFLICT && !add.edit.id.number.number);
    f.setup.ticket = 111;
    WARD_CHECK(!home_create(&f, 41, &add) && !complete(&f, root, add.edit.id, 111, AC_INSTALL));
    WARD_CHECK(!project(&f, 122, &s) && s.uid == uid && first.serial != s.owner.serial &&
               first.account != s.owner.account && acct_releases(f.d) == 4);
    home = openat(f.dir, "home", DIR_FLAGS);
    WARD_CHECK(home >= 0 && !fstat(home, &st) && st.st_ino != inode &&
               !fstatat(home, "item", &st, AT_SYMLINK_NOFOLLOW) &&
               fstatat(home, "extra", &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT &&
               !close(home));
    s.to = (ac_span){0};
    WARD_CHECK(ac_archive_lifecycle(&f.profile, &s, drop, 3, 51, 500, &out) == ACCT_CONFLICT &&
               out.exit_code == AC_HOME_EXIT_DIRECTORY && !out.edit.id.number.number &&
               !acct_held(f.d));
    for (size_t i = 0; i < 4; i++)
        WARD_CHECK(!history(&f, acct_released(f.d, i)));
    WARD_CHECK(!wire_proof(f.d));
    WARD_CHECK(!original(f.dir, ".home-retired", inode, 1));
    return home_close(&f);
}

static acct_rc unavailable(void *ctx, acct_id id)
{
    (void)ctx;
    (void)id;
    return ACCT_NOT_FOUND;
}

static int rejection(int root)
{
    home_case f;
    WARD_CHECK(!create(&f, root));
    ac_archive_lifecycle_setup good;
    ac_archive_lifecycle_result out;
    WARD_CHECK(!project(&f, 88, &good));
    for (unsigned i = 0; i < 28; i++) {
        ac_archive_lifecycle_setup s = good;
        ac_dispatch_profile p = f.profile;
        ac_creation_policy creation = f.creation;
        p.creation = &creation;
        uint64_t until = 500, request = 21;
        switch (i) {
        case 0:
            s.owner.domain.root++;
            break;
        case 1:
            s.owner.domain.ns++;
            break;
        case 2:
            s.owner.domain.id++;
            break;
        case 3:
            s.owner.serial++;
            break;
        case 4:
            s.owner.account++;
            break;
        case 5:
            s.epoch++;
            break;
        case 6:
            s.config++;
            break;
        case 7:
            s.uid++;
            break;
        case 8:
            s.previous = 0;
            break;
        case 9:
            s.ticket = 77;
            break;
        case 10:
            s.source_inode = 1;
            break;
        case 11:
            s.never_bound = 1;
            break;
        case 12:
            s.from = S("/home/new-name");
            break;
        case 13:
            s.to = S("/home/c");
            break;
        case 14:
            s.parent_absent = 1;
            break;
        case 15:
            s.ticket = 0;
            break;
        case 16:
            creation.grant++;
            break;
        case 17:
            p.edit_mask = 0;
            break;
        case 18:
            p.edit_tools = 0;
            break;
        case 19:
            p.side_effect_mask = UINT32_MAX;
            break;
        case 20:
            p.deliver = NULL;
            break;
        case 21:
            p.creation = NULL;
            break;
        case 22:
            until = f.who.now;
            break;
        case 23:
            until = f.who.expires + 1;
            break;
        case 24:
            request = 11;
            break;
        case 25:
            s.from.data = NULL;
            break;
        case 26:
            s.never_bound = 2;
            break;
        default:
            s.parent_absent = 2;
            break;
        }
        WARD_CHECK(ac_archive_lifecycle(&p, &s, move, 5, request, until, &out) != ACCT_OK &&
                   !out.edit.id.number.number && !out.warning &&
                   out.exit_code == (i == 7 ? AC_HOME_EXIT_DIRECTORY : AC_HOME_NO_EXIT));
    }
    const ac_span bad[][7] = {
        {S("usermod"), S("-m"), S("c")},
        {S("usermod"), S("-m"), S("-m"), S("-d"), S("/home/new-name"), S("c")},
        {S("usermod"), S("-m"), S("-d"), S("/home/new-name"), S("-u"), S("103"), S("c")},
        {S("usermod"), S("-r"), S("c")},
        {S("usermod"), S("-d"), S("-m"), S("c")},
        {S("usermod"), S("-m"), S("-d"), S("/home/new-name")},
        {S("usermod"), S("-m"), S("-d"), S("/home/new-name"), S("c"), S("b")},
        {S("usermod"), S("-d"), S("/home/new-name"), S("--"), S("-m"), S("c")},
        {S("userdel"), S("--remove"), S("-r"), S("c")},
        {S("useradd"), S("-m"), S("c")},
        {S("userdel"), S("c\0x")},
        {S("usermod"), {NULL, 1}}};
    const size_t lengths[] = {3, 6, 7, 3, 4, 4, 6, 6, 4, 3, 2, 2};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(*lengths); i++) {
        WARD_CHECK(ac_archive_lifecycle(&f.profile, &good, bad[i], lengths[i], 21, 500, &out) !=
                       ACCT_OK &&
                   !out.edit.id.number.number && (i || out.exit_code == 2));
    }
    WARD_CHECK(ac_archive_lifecycle(NULL, &good, move, 5, 21, 500, &out) == ACCT_INVALID);
    WARD_CHECK(ac_archive_lifecycle(&f.profile, &good, move, 5, 21, 500, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_archive_lifecycle(&f.profile, NULL, move, 5, 21, 500, &out) == ACCT_INVALID);
    WARD_CHECK(ac_archive_lifecycle(&f.profile, &good, move, AC_CMD_ARGS + 1, 21, 500, &out) ==
               ACCT_INVALID);
    WARD_CHECK(ac_archive_lifecycle(&f.profile, &good, drop, 3, 21, 500, &out) == ACCT_DENIED);
    WARD_CHECK(!renameat(f.dir, "home", f.dir, "original") && !mkdirat(f.dir, "home", 0700));
    WARD_CHECK(ac_archive_lifecycle(&f.profile, &good, move, 5, 21, 500, &out) == ACCT_CONFLICT &&
               out.exit_code == AC_HOME_NO_EXIT && !out.edit.id.number.number);
    WARD_CHECK(!unlinkat(f.dir, "home", AT_REMOVEDIR) &&
               !renameat(f.dir, "original", f.dir, "home"));
    WARD_CHECK(f.d->tx.issued == 2 && f.d->tx.epoch == 3 && !acct_held(f.d));
    f.profile.deliver = unavailable;
    WARD_CHECK(ac_archive_lifecycle(&f.profile, &good, move, 5, 21, 500, &out) == ACCT_NOT_FOUND &&
               out.exit_code == AC_HOME_NO_EXIT && !acct_held(f.d));
    return home_close(&f);
}

static int imported(int root)
{
    home_case f;
    ac_span seed[AC_TABLES];
    memcpy(seed, home_seed, sizeof(seed));
    seed[AC_PASSWD] = S("root:x:0:0:::\na:x:1:10:::\nb:x:2:10:::\nc:x:100:10::/home/c:");
    seed[AC_SHADOW] = S("root:!:::::::\na:!:::::::\nb:!:::::::\nc:!:::::::");
    WARD_CHECK(!home_open_from(&f, root, seed) && !mkdirat(f.dir, "home", 0700));
    struct stat st;
    WARD_CHECK(!fstatat(f.dir, "home", &st, AT_SYMLINK_NOFOLLOW));
    ac_archive_lifecycle_setup s;
    ac_archive_lifecycle_result out;
    WARD_CHECK(!project(&f, 88, &s));
    for (unsigned i = 0; i < 4; i++) {
        s.previous = i == 3 ? 77 : 0;
        s.source_inode = i ? st.st_ino + (i == 1) : 0;
        s.never_bound = i == 2;
        WARD_CHECK(ac_archive_lifecycle(&f.profile, &s, move, 5, 21, 500, &out) == ACCT_CONFLICT &&
                   out.exit_code == AC_HOME_NO_EXIT && !out.edit.id.number.number);
    }
    return home_close(&f);
}

static int blocked(int root, int remove_tree, int lost)
{
    home_case f;
    WARD_CHECK(!create(&f, root));
    ac_archive_lifecycle_setup s;
    ac_archive_lifecycle_result out;
    WARD_CHECK(!project(&f, 88, &s));
    if (remove_tree)
        s.to = (ac_span){0};
    const char *destination = remove_tree ? ".home-retired" : "moved";
    WARD_CHECK(!ac_archive_lifecycle(&f.profile, &s, remove_tree ? drop : move, remove_tree ? 3 : 5,
                                     21, 500, &out));
    acct_id id = out.edit.id;
    f.setup.ticket = s.ticket;
    ac_home_report r;
    ac_home_notice n;
    if (lost) {
        WARD_CHECK(!home_step(&f, id, &r) && !r.pending);
        WARD_CHECK(!unlinkat(f.dir, ac_sidecar(1, AC_SIDECAR_RESULT), 0));
    } else {
        WARD_CHECK(!mkdirat(f.dir, destination, 0700));
        WARD_CHECK(home_step(&f, id, &r) == AC_HOME_REVIEW && r.attempt == 1 && !r.action);
    }
    WARD_CHECK(!reopen(&f, root, 88) && acct_held(f.d));
    WARD_CHECK(!home_inspect(&f, id, &n) && n.restricted && n.exit_code == AC_HOME_NO_EXIT &&
               n.progress == (lost ? AC_HOME_UNRESOLVED : AC_HOME_COMPENSATE) && !n.size);
    WARD_CHECK(home_step(&f, id, &r) == (lost ? AC_HOME_UNKNOWN : AC_HOME_REVIEW) && !r.action);
    ac_archive_release_result release;
    WARD_CHECK(home_release(&f, id, 22, &release) == ACCT_CONFLICT && !release.id.number.number &&
               acct_held(f.d));
    if (lost) {
        int tree = openat(f.dir, destination, DIR_FLAGS);
        WARD_CHECK(tree >= 0 && !unlinkat(tree, "item", 0) && !close(tree));
    }
    WARD_CHECK(!unlinkat(f.dir, destination, AT_REMOVEDIR));
    return home_close(&f);
}

static int move_late(int root)
{
    return blocked(root, 0, 0);
}
static int remove_late(int root)
{
    return blocked(root, 1, 0);
}
static int move_lost(int root)
{
    return blocked(root, 0, 1);
}
static int remove_lost(int root)
{
    return blocked(root, 1, 1);
}

int main(void)
{
    if (!geteuid() || geteuid() != getuid() || getegid() != getgid())
        return 77;
    WARD_CHECK(!home_suite(chain));
    WARD_CHECK(!home_suite(tamper));
    WARD_CHECK(!home_suite(rejection));
    WARD_CHECK(!home_suite(imported));
    WARD_CHECK(!home_suite(move_late));
    WARD_CHECK(!home_suite(remove_late));
    WARD_CHECK(!home_suite(move_lost));
    WARD_CHECK(!home_suite(remove_lost));
    return 0;
}
