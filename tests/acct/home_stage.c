#include "home_stage.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* All leaves below belong to one newly created, private CTest fixture. */
static const int directory = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
static const char stage[] = ".home-stage";
static const unsigned char binary[] = {0, 0x81, 'X', 0xff, 0};
static const ac_home_stage_plan plan = {.operation = {3, 4},
                                        .subject = {{1, 2, 3}, 5, 6},
                                        .epoch = 7,
                                        .config = 8,
                                        .home_mode = 0755,
                                        .max_entries = AC_STAGE_ENTRIES,
                                        .max_bytes = AC_STAGE_BYTES};

static int absent(int parent, const char *name)
{
    struct stat st;
    return fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

static int folder(int parent, const char *name, mode_t mode)
{
    WARD_CHECK(!mkdirat(parent, name, 0700));
    int fd = openat(parent, name, directory);
    WARD_CHECK(fd >= 0 && !fchmod(fd, mode) && !close(fd));
    return 0;
}

static int leaf(int parent, const char *name, mode_t mode, const void *data, size_t length)
{
    int fd = openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    WARD_CHECK(fd >= 0);
    size_t offset = 0;
    while (offset < length) {
        ssize_t n = write(fd, (const unsigned char *)data + offset, length - offset);
        if (n < 0 && errno == EINTR)
            continue;
        WARD_CHECK(n > 0);
        offset += (size_t)n;
    }
    WARD_CHECK(!fchmod(fd, mode) && !close(fd));
    return 0;
}

static int check_folder(int fd, mode_t mode)
{
    struct stat st;
    WARD_CHECK(fd >= 0 && !fstat(fd, &st) && S_ISDIR(st.st_mode));
    WARD_CHECK(st.st_uid == geteuid() && (st.st_mode & 07777) == mode);
    return 0;
}

static int check_leaf(int parent, const char *name, mode_t mode, const void *data, size_t length)
{
    int fd = openat(parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    WARD_CHECK(fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1);
    WARD_CHECK(st.st_uid == geteuid() && (st.st_mode & 07777) == mode);
    unsigned char buffer[4096];
    size_t offset = 0;
    while (offset < length) {
        ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR)
            continue;
        WARD_CHECK(n > 0 && (size_t)n <= length - offset);
        WARD_CHECK(!memcmp(buffer, (const unsigned char *)data + offset, (size_t)n));
        offset += (size_t)n;
    }
    WARD_CHECK(!read(fd, buffer, 1) && !close(fd));
    return 0;
}

static int verify_ids(const ac_storage_guard *g, const ac_home_stage_plan *p,
                      const ac_home_stage_result *result, int fd, ward_err_t expected)
{
    struct stat parent, root;
    WARD_CHECK(!fstat(fd, &parent) && !fstatat(fd, stage, &root, AT_SYMLINK_NOFOLLOW));
    uint64_t last = (uint64_t)parent.st_ino, inode = (uint64_t)root.st_ino;
    WARD_CHECK(ac_home_stage_verify_nodes(g, p, result, last, inode, AC_TREE_STAGED) == expected);
    WARD_CHECK(ac_home_stage_verify_nodes(g, p, result, last + 1, inode, AC_TREE_STAGED) ==
               WARD_CONCURRENT_MOD);
    WARD_CHECK(ac_home_stage_verify_nodes(g, p, result, last, inode + 1, AC_TREE_STAGED) ==
               WARD_CONCURRENT_MOD);
    WARD_CHECK(ac_home_stage_verify_nodes(g, p, NULL, last, inode, AC_TREE_STAGED) == WARD_INVALID);
    return 0;
}

static int ready(const ac_storage_guard *g, const ac_home_stage_plan *p, size_t entries,
                 size_t bytes, ac_home_stage_result *result)
{
    WARD_CHECK(ac_home_stage_prepare(g, p, result) == WARD_OK);
    WARD_CHECK(result->state == AC_STAGE_READY && result->evidence);
    WARD_CHECK(result->cause == AC_STAGE_UNCLASSIFIED && !result->parent_level);
    WARD_CHECK(result->entries == entries && result->bytes == bytes);
    int fd = openat(g->dir.fd, stage, directory);
    WARD_CHECK(!check_folder(fd, 0700) && !close(fd));
    WARD_CHECK(ac_home_stage_verify(g, p, result) == WARD_OK);
    WARD_CHECK(ac_home_stage_verify(g, p, result) == WARD_OK);
    WARD_CHECK(absent(g->dir.fd, "home"));
    return 0;
}

/* All these failures must precede creation. */
static int rejected_at(const ac_storage_guard *g, const ac_home_stage_plan *p, ward_err_t expected,
                       ac_home_stage_cause cause, unsigned level)
{
    ac_home_stage_result out = {.cause = AC_STAGE_RESIDUE, .parent_level = 3};
    ward_err_t status = ac_home_stage_prepare(g, p, &out);
    WARD_CHECK(status == expected && out.cause == cause && out.parent_level == level);
    WARD_CHECK(out.state == AC_STAGE_NONE && !out.evidence);
    WARD_CHECK(absent(g->dir.fd, stage));
    ac_home_stage_drop(&out);
    WARD_CHECK(out.cause == AC_STAGE_UNCLASSIFIED && !out.parent_level);
    return 0;
}

static int rejected_for(const ac_storage_guard *g, const ac_home_stage_plan *p, ward_err_t expected,
                        ac_home_stage_cause cause)
{
    return rejected_at(g, p, expected, cause, 0);
}

static int rejected(const ac_storage_guard *g, const ac_home_stage_plan *p, ward_err_t expected)
{
    return rejected_for(g, p, expected, AC_STAGE_UNCLASSIFIED);
}

static int inputs(const ac_storage_guard *g)
{
    ac_home_stage_result out = {.cause = AC_STAGE_OCCUPIED};
    WARD_CHECK(ac_home_stage_prepare(NULL, &plan, &out) != WARD_OK);
    WARD_CHECK(!out.evidence && out.state == AC_STAGE_NONE);
    WARD_CHECK(out.cause == AC_STAGE_UNCLASSIFIED);
    WARD_CHECK(!rejected(g, NULL, WARD_INVALID));
    WARD_CHECK(ac_home_stage_prepare(g, &plan, NULL) == WARD_INVALID);
    WARD_CHECK(ac_home_stage_verify(g, &plan, NULL) != WARD_OK);
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) != WARD_OK);
    out.state = AC_STAGE_READY;
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) != WARD_OK);
    ac_home_stage_drop(&out);
    ac_home_stage_drop(NULL);
    ac_home_stage_plan p = plan;
    uint64_t *ids[] = {&p.operation.domain,
                       &p.operation.number,
                       &p.subject.domain.root,
                       &p.subject.domain.ns,
                       &p.subject.domain.id,
                       &p.subject.serial,
                       &p.subject.account,
                       &p.epoch,
                       &p.config};
    for (size_t i = 0; i < sizeof(ids) / sizeof(*ids); ++i) {
        p = plan;
        *ids[i] = 0;
        WARD_CHECK(!rejected(g, &p, WARD_INVALID));
    }
    p = plan;
    ++p.operation.domain;
    WARD_CHECK(!rejected(g, &p, WARD_INVALID));
    p = plan;
    p.home_mode = 01000;
    WARD_CHECK(!rejected(g, &p, WARD_INVALID));
    p = plan;
    ++p.max_entries;
    WARD_CHECK(!rejected(g, &p, WARD_INVALID));
    p = plan;
    ++p.max_bytes;
    WARD_CHECK(!rejected(g, &p, WARD_INVALID));
    p = plan;
    p.epoch = UINT64_MAX;
    WARD_CHECK(!rejected(g, &p, WARD_INVALID));
    p = plan;
    p.location = AC_PARENT_COUNT;
    WARD_CHECK(!rejected(g, &p, WARD_INVALID));

    /* A handle is tied to the entire trusted plan, even for an empty tree. */
    WARD_CHECK(!ready(g, &plan, 0, 0, &out));
    WARD_CHECK(ac_home_stage_verify(NULL, &plan, &out) != WARD_OK);
    WARD_CHECK(ac_home_stage_verify(g, NULL, &out) != WARD_OK);
    for (size_t i = 0; i < sizeof(ids) / sizeof(*ids); ++i) {
        p = plan;
        ++*ids[i];
        if (i == 0)
            p.subject.domain.id = p.operation.domain;
        WARD_CHECK(ac_home_stage_verify(g, &p, &out) != WARD_OK);
    }
    p = plan;
    p.home_mode = 0700;
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) != WARD_OK);
    p = plan;
    --p.max_entries;
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) != WARD_OK);
    p = plan;
    --p.max_bytes;
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) != WARD_OK);
    out.entries = 1;
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) != WARD_OK);
    out.entries = 0;
    out.bytes = 1;
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) != WARD_OK);
    out.bytes = 0;
    out.state = AC_STAGE_REVIEW;
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) != WARD_OK);
    out.state = AC_STAGE_READY;
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) == WARD_OK);
    ac_home_stage_drop(&out);
    WARD_CHECK(!unlinkat(g->dir.fd, stage, AT_REMOVEDIR));
    return 0;
}

static int occupied(const ac_storage_guard *g)
{
    int parent = g->dir.fd;
    WARD_CHECK(!folder(parent, "home", 0700));
    WARD_CHECK(!rejected_for(g, &plan, WARD_BUSY, AC_STAGE_OCCUPIED));
    WARD_CHECK(!unlinkat(parent, "home", AT_REMOVEDIR));
    WARD_CHECK(!leaf(parent, "home", 0600, binary, sizeof(binary)));
    WARD_CHECK(!rejected_for(g, &plan, WARD_BUSY, AC_STAGE_OCCUPIED));
    WARD_CHECK(!check_leaf(parent, "home", 0600, binary, sizeof(binary)));
    WARD_CHECK(!unlinkat(parent, "home", 0));
    /* Treat the name itself as occupied, including when the link dangles.
     * A matching owner is not evidence that the new identity owns the tree. */
    WARD_CHECK(!symlinkat("prior", parent, "home"));
    for (int exists = 0; exists <= 1; ++exists) {
        if (exists)
            WARD_CHECK(!folder(parent, "prior", 0700));
        WARD_CHECK(!rejected_for(g, &plan, WARD_BUSY, AC_STAGE_OCCUPIED));
        char target[6] = {0};
        WARD_CHECK(readlinkat(parent, "home", target, sizeof(target)) == 5 &&
                   !memcmp(target, "prior", 5));
        if (exists)
            WARD_CHECK(!unlinkat(parent, "prior", AT_REMOVEDIR));
        else
            WARD_CHECK(absent(parent, "prior"));
    }
    WARD_CHECK(!unlinkat(parent, "home", 0));
    ac_home_stage_result out = {0};
    ac_home_stage_plan empty = plan;
    empty.max_bytes = empty.max_entries = 0;
    empty.home_mode = 0;
    WARD_CHECK(!ready(g, &empty, 0, 0, &out));
    WARD_CHECK(!verify_ids(g, &empty, &out, parent, WARD_OK));
    WARD_CHECK(!folder(parent, "home", 0700));
    WARD_CHECK(ac_home_stage_verify(g, &empty, &out) != WARD_OK);
    WARD_CHECK(out.cause == AC_STAGE_UNCLASSIFIED);
    ac_home_stage_drop(&out);
    /* Evidence release must neither claim delivery nor remove the stage. */
    int fd = openat(parent, stage, directory);
    WARD_CHECK(fd >= 0 && !leaf(fd, "leftover", 0600, binary, sizeof(binary)));
    for (int pass = 0; pass < 2; ++pass) {
        ac_home_stage_result retry = {0};
        WARD_CHECK(ac_home_stage_prepare(g, &plan, &retry) == WARD_BUSY);
        WARD_CHECK(retry.state == AC_STAGE_REVIEW && !retry.evidence);
        WARD_CHECK(retry.cause == AC_STAGE_RESIDUE && !retry.parent_level);
        WARD_CHECK(ac_home_stage_verify(g, &plan, &retry) != WARD_OK);
        WARD_CHECK(retry.cause == AC_STAGE_RESIDUE);
        WARD_CHECK(!check_leaf(fd, "leftover", 0600, binary, sizeof(binary)));
        ac_home_stage_drop(&retry);
        if (!pass)
            WARD_CHECK(!unlinkat(parent, "home", AT_REMOVEDIR));
    }
    WARD_CHECK(!unlinkat(fd, "leftover", 0) && !close(fd));
    WARD_CHECK(!unlinkat(parent, stage, AT_REMOVEDIR));
    return 0;
}

/* The monitor provides both path components. A failed lookup must neither
 * create the missing component nor repair an existing object in place. */
static int bad_parent(const ac_storage_guard *g, int fd, const char *name, unsigned level)
{
    ac_home_stage_plan p = plan;
    p.location = AC_PARENT_GROUP;
    WARD_CHECK(!rejected_at(g, &p, WARD_NOENT, AC_STAGE_PARENT_MISSING, level));
    WARD_CHECK(absent(fd, name));
    WARD_CHECK(!leaf(fd, name, 0600, binary, sizeof(binary)));
    WARD_CHECK(!rejected_at(g, &p, WARD_TRUST, AC_STAGE_PARENT_TYPE, level));
    WARD_CHECK(!check_leaf(fd, name, 0600, binary, sizeof(binary)));
    WARD_CHECK(!unlinkat(fd, name, 0));
    WARD_CHECK(!symlinkat("other", fd, name));
    for (int exists = 0; exists <= 1; ++exists) {
        if (exists)
            WARD_CHECK(!folder(fd, "other", 0700));
        WARD_CHECK(!rejected_at(g, &p, WARD_TRUST, AC_STAGE_PARENT_LINK, level));
        char target[6];
        WARD_CHECK(readlinkat(fd, name, target, sizeof(target)) == 5 &&
                   !memcmp(target, "other", 5));
        if (exists)
            WARD_CHECK(!unlinkat(fd, "other", AT_REMOVEDIR));
        else
            WARD_CHECK(absent(fd, "other"));
    }
    WARD_CHECK(!unlinkat(fd, name, 0));
    const mode_t modes[] = {0300, 0500, 0600, 0775, 0702, 01700};
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); ++i) {
        struct stat st;
        WARD_CHECK(!folder(fd, name, modes[i]));
        WARD_CHECK(!rejected_at(g, &p, WARD_TRUST, AC_STAGE_PARENT_TRUST, level));
        WARD_CHECK(!fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW));
        WARD_CHECK(S_ISDIR(st.st_mode) && (st.st_mode & 07777) == modes[i]);
        WARD_CHECK(!unlinkat(fd, name, AT_REMOVEDIR));
    }
    WARD_CHECK(absent(fd, stage) && absent(fd, "home"));
    return 0;
}

static int prebuilt(const ac_storage_guard *g, ac_home_parent location, int fd, mode_t mode)
{
    ac_home_stage_plan p = plan;
    p.location = location;
    ac_home_stage_result out = {0};
    WARD_CHECK(!leaf(fd, "home", 0600, binary, sizeof(binary)));
    WARD_CHECK(ac_home_stage_prepare(g, &p, &out) == WARD_BUSY);
    WARD_CHECK(out.state == AC_STAGE_NONE && !out.evidence && out.cause == AC_STAGE_OCCUPIED);
    WARD_CHECK(!out.parent_level && absent(fd, stage));
    WARD_CHECK(!check_leaf(fd, "home", 0600, binary, sizeof(binary)));
    ac_home_stage_drop(&out);
    WARD_CHECK(!unlinkat(fd, "home", 0));

    WARD_CHECK(ac_home_stage_prepare(g, &p, &out) == WARD_OK);
    WARD_CHECK(out.state == AC_STAGE_READY && out.evidence && !out.parent_level);
    WARD_CHECK(out.cause == AC_STAGE_UNCLASSIFIED && out.entries == 1 &&
               out.bytes == sizeof(binary));
    WARD_CHECK(!check_folder(fd, mode) && absent(fd, "home"));
    int copy = openat(fd, stage, directory);
    WARD_CHECK(!check_folder(copy, 0700));
    WARD_CHECK(!check_leaf(copy, "item", 0600, binary, sizeof(binary)));
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) == WARD_OK);
    WARD_CHECK(!verify_ids(g, &p, &out, fd, WARD_OK));
    ac_home_stage_plan wrong = p;
    wrong.location = location == AC_PARENT_GROUP ? AC_PARENT_PROJECTS : AC_PARENT_BASE;
    WARD_CHECK(ac_home_stage_verify(g, &wrong, &out) != WARD_OK);
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) == WARD_OK);
    WARD_CHECK(!fchmod(fd, 0775));
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) != WARD_OK);
    ac_home_stage_drop(&out);
    WARD_CHECK(!fchmod(fd, mode));
    WARD_CHECK(ac_home_stage_prepare(g, &p, &out) == WARD_BUSY);
    WARD_CHECK(out.state == AC_STAGE_REVIEW && !out.evidence && out.cause == AC_STAGE_RESIDUE);
    WARD_CHECK(!out.parent_level && absent(fd, "home"));
    ac_home_stage_drop(&out);
    WARD_CHECK(!check_leaf(copy, "item", 0600, binary, sizeof(binary)));
    WARD_CHECK(!unlinkat(copy, "item", 0) && !close(copy));
    WARD_CHECK(!unlinkat(fd, stage, AT_REMOVEDIR));
    return 0;
}

static int parent_chain(const ac_storage_guard *g, int source)
{
    int root = g->dir.fd;
    ac_home_stage_plan p = plan;
    p.location = AC_PARENT_PROJECTS;
    WARD_CHECK(!rejected_at(g, &p, WARD_NOENT, AC_STAGE_PARENT_MISSING, 1));
    WARD_CHECK(!bad_parent(g, root, "projects", 1));
    WARD_CHECK(!folder(root, "projects", 0755));
    int projects = openat(root, "projects", directory);
    WARD_CHECK(projects >= 0 && !bad_parent(g, projects, "group", 2));
    WARD_CHECK(!folder(projects, "group", 0700));
    int group = openat(projects, "group", directory);
    WARD_CHECK(group >= 0);
    /* Only the template is selected at the fixture root. Neither of these
     * unrelated names may block or be changed by nested staging. */
    WARD_CHECK(!leaf(root, stage, 0600, binary, sizeof(binary)));
    WARD_CHECK(!leaf(root, "home", 0600, binary, sizeof(binary)));
    WARD_CHECK(!leaf(source, "item", 0600, binary, sizeof(binary)));
    WARD_CHECK(!prebuilt(g, AC_PARENT_PROJECTS, projects, 0755));
    WARD_CHECK(!prebuilt(g, AC_PARENT_GROUP, group, 0700));
    WARD_CHECK(!check_leaf(source, "item", 0600, binary, sizeof(binary)));
    WARD_CHECK(!unlinkat(source, "item", 0));

    p.location = AC_PARENT_GROUP;
    ac_home_stage_result out = {0};
    WARD_CHECK(ac_home_stage_prepare(g, &p, &out) == WARD_OK);
    WARD_CHECK(!fchmod(projects, 0702));
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) != WARD_OK);
    ac_home_stage_drop(&out);
    WARD_CHECK(!fchmod(projects, 0755) && !unlinkat(group, stage, AT_REMOVEDIR));

    /* Move the same group and stage into a fresh projects directory. The
     * terminal parent and stage identities alone cannot detect this change. */
    WARD_CHECK(ac_home_stage_prepare(g, &p, &out) == WARD_OK);
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) == WARD_OK);
    WARD_CHECK(!renameat(root, "projects", root, "prior"));
    WARD_CHECK(!verify_ids(g, &p, &out, group, WARD_CONCURRENT_MOD));
    WARD_CHECK(!folder(root, "projects", 0755));
    int current = openat(root, "projects", directory);
    WARD_CHECK(current >= 0 && !renameat(projects, "group", current, "group"));
    WARD_CHECK(!verify_ids(g, &p, &out, group, WARD_CONCURRENT_MOD));
    WARD_CHECK(ac_home_stage_verify(g, &p, &out) != WARD_OK);
    ac_home_stage_drop(&out);
    WARD_CHECK(absent(group, "home") && !unlinkat(group, stage, AT_REMOVEDIR));
    WARD_CHECK(!close(group) && !unlinkat(current, "group", AT_REMOVEDIR));
    WARD_CHECK(!close(current) && !unlinkat(root, "projects", AT_REMOVEDIR));
    WARD_CHECK(!close(projects) && !unlinkat(root, "prior", AT_REMOVEDIR));
    WARD_CHECK(!check_leaf(root, stage, 0600, binary, sizeof(binary)));
    WARD_CHECK(!check_leaf(root, "home", 0600, binary, sizeof(binary)));
    WARD_CHECK(!unlinkat(root, stage, 0) && !unlinkat(root, "home", 0));
    return 0;
}

static int nested(const ac_storage_guard *g, int source)
{
    /* The source root and eventual home mode must not loosen staging. */
    WARD_CHECK(!fchmod(source, 0755));
    WARD_CHECK(!folder(source, ".config", 0750));
    int sub = openat(source, ".config", directory);
    WARD_CHECK(sub >= 0 && !folder(sub, "nested", 0711));
    int inner = openat(sub, "nested", directory);
    WARD_CHECK(inner >= 0 && !folder(inner, "empty", 0700));
    WARD_CHECK(!leaf(inner, "value.bin", 0640, binary, sizeof(binary)));
    WARD_CHECK(!leaf(sub, ".hidden", 0400, "hello", 5));
    WARD_CHECK(!leaf(source, ".profile", 0751, "data", 4));
    WARD_CHECK(!leaf(source, "blank", 0600, NULL, 0));
    WARD_CHECK(!close(inner) && !close(sub));

    ac_home_stage_plan p = plan;
    p.home_mode = 0777;
    p.max_entries = 7;
    p.max_bytes = sizeof(binary) + 9;
    ac_home_stage_result result = {0};
    WARD_CHECK(!ready(g, &p, p.max_entries, p.max_bytes, &result));
    WARD_CHECK(!check_folder(source, 0755));
    int copy = openat(g->dir.fd, stage, directory);
    WARD_CHECK(copy >= 0);
    ac_home_stage_drop(&result);
    /* Check the source independently too. No implicit move or hard link. */
    const int roots[] = {source, copy};
    for (size_t i = 0; i < 2; ++i) {
        int root = roots[i];
        sub = openat(root, ".config", directory);
        WARD_CHECK(!check_folder(sub, 0750));
        inner = openat(sub, "nested", directory);
        WARD_CHECK(!check_folder(inner, 0711));
        int empty = openat(inner, "empty", directory);
        WARD_CHECK(!check_folder(empty, 0700) && !close(empty));
        WARD_CHECK(!check_leaf(inner, "value.bin", 0640, binary, sizeof(binary)));
        WARD_CHECK(!check_leaf(sub, ".hidden", 0400, "hello", 5));
        WARD_CHECK(!check_leaf(root, ".profile", 0751, "data", 4));
        WARD_CHECK(!check_leaf(root, "blank", 0600, NULL, 0));
        WARD_CHECK(!unlinkat(inner, "empty", AT_REMOVEDIR));
        WARD_CHECK(!unlinkat(inner, "value.bin", 0) && !close(inner));
        WARD_CHECK(!unlinkat(sub, "nested", AT_REMOVEDIR));
        WARD_CHECK(!unlinkat(sub, ".hidden", 0) && !close(sub));
        WARD_CHECK(!unlinkat(root, ".config", AT_REMOVEDIR));
        WARD_CHECK(!unlinkat(root, ".profile", 0) && !unlinkat(root, "blank", 0));
    }
    WARD_CHECK(!close(copy) && !unlinkat(g->dir.fd, stage, AT_REMOVEDIR));
    WARD_CHECK(!fchmod(source, 0700));
    return 0;
}

enum change { CONTENT, ADD, REMOVE, RENAME, REPLACE, MODE, LINK, ROOT, CHANGES };

static int altered(const ac_storage_guard *g, int source, int staged, enum change kind)
{
    int parent = g->dir.fd;
    WARD_CHECK(!leaf(source, "item", 0640, binary, sizeof(binary)));
    ac_home_stage_result result = {0};
    WARD_CHECK(!ready(g, &plan, 1, sizeof(binary), &result));
    int copy = openat(parent, stage, directory);
    WARD_CHECK(copy >= 0);
    int target = staged ? copy : source;
    int original = staged ? source : copy;
    const char *root = staged ? stage : "skel";
    switch (kind) {
    case CONTENT: {
        int fd = openat(target, "item", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        WARD_CHECK(fd >= 0 && pwrite(fd, "Y", 1, 2) == 1 && !close(fd));
        break;
    }
    case ADD:
        WARD_CHECK(!leaf(target, ".new", 0600, NULL, 0));
        break;
    case REMOVE:
        WARD_CHECK(!unlinkat(target, "item", 0));
        break;
    case RENAME:
        WARD_CHECK(!renameat(target, "item", target, "renamed"));
        break;
    case REPLACE:
        WARD_CHECK(!leaf(target, "new", 0640, binary, sizeof(binary)));
        WARD_CHECK(!renameat(target, "new", target, "item"));
        break;
    case MODE:
        WARD_CHECK(!fchmodat(target, "item", 0600, 0));
        break;
    case LINK:
        WARD_CHECK(!linkat(target, "item", parent, "alias", 0));
        break;
    case ROOT:
        WARD_CHECK(!renameat(parent, root, parent, "held"));
        WARD_CHECK(!folder(parent, root, 0700));
        int replacement = openat(parent, root, directory);
        WARD_CHECK(replacement >= 0 && !leaf(replacement, "item", 0640, binary, sizeof(binary)));
        WARD_CHECK(!close(replacement));
        break;
    default:
        return 1;
    }
    WARD_CHECK(ac_home_stage_verify(g, &plan, &result) != WARD_OK);
    WARD_CHECK(absent(parent, "home"));
    WARD_CHECK(!check_leaf(original, "item", 0640, binary, sizeof(binary)));
    ac_home_stage_drop(&result);
    if (kind == ROOT) {
        int current = openat(parent, root, directory);
        WARD_CHECK(current >= 0 && !unlinkat(current, "item", 0) && !close(current));
        WARD_CHECK(!unlinkat(parent, root, AT_REMOVEDIR));
        WARD_CHECK(!renameat(parent, "held", parent, root));
    }
    if (kind == LINK)
        WARD_CHECK(!unlinkat(parent, "alias", 0));
    if (kind == ADD)
        WARD_CHECK(!unlinkat(target, ".new", 0));
    if (kind != REMOVE)
        WARD_CHECK(!unlinkat(target, kind == RENAME ? "renamed" : "item", 0));
    WARD_CHECK(!unlinkat(original, "item", 0) && !close(copy));
    WARD_CHECK(!unlinkat(parent, stage, AT_REMOVEDIR));
    return 0;
}

static int unsafe_source(const ac_storage_guard *g, int source)
{
    int parent = g->dir.fd;
    WARD_CHECK(!symlinkat("missing", source, "link"));
    WARD_CHECK(!rejected(g, &plan, WARD_TRUST) && !unlinkat(source, "link", 0));
    WARD_CHECK(!leaf(parent, "outside", 0600, binary, sizeof(binary)));
    WARD_CHECK(!symlinkat("../outside", source, "link"));
    WARD_CHECK(!rejected(g, &plan, WARD_TRUST) && !unlinkat(source, "link", 0));
    WARD_CHECK(!linkat(parent, "outside", source, "shared", 0));
    WARD_CHECK(!rejected(g, &plan, WARD_TRUST) && !unlinkat(source, "shared", 0));
    WARD_CHECK(!check_leaf(parent, "outside", 0600, binary, sizeof(binary)));
    WARD_CHECK(!unlinkat(parent, "outside", 0));
    WARD_CHECK(!mkfifoat(source, "pipe", 0600));
    WARD_CHECK(!rejected(g, &plan, WARD_TRUST) && !unlinkat(source, "pipe", 0));
    /* Some Darwin filesystems clear set-ID bits even after successful
     * fchmod. Test the sticky bit everywhere, and both set-ID bits in Linux. */
    const mode_t bad_files[] = {
        0200,  0620,  0602, 01700,
#ifndef __APPLE__
        04700, 02700,
#endif
    };
    for (size_t i = 0; i < sizeof(bad_files) / sizeof(*bad_files); ++i) {
        WARD_CHECK(!leaf(source, "unsafe", bad_files[i], NULL, 0));
        WARD_CHECK(!rejected(g, &plan, WARD_TRUST) && !unlinkat(source, "unsafe", 0));
    }
    const mode_t bad_dirs[] = {
        0300,  0500,  0600, 0720, 0702, 01700,
#ifndef __APPLE__
        02700, 04700,
#endif
    };
    for (size_t i = 0; i < sizeof(bad_dirs) / sizeof(*bad_dirs); ++i) {
        WARD_CHECK(!folder(source, "unsafe", bad_dirs[i]));
        WARD_CHECK(!rejected(g, &plan, WARD_TRUST));
        WARD_CHECK(!unlinkat(source, "unsafe", AT_REMOVEDIR));
        WARD_CHECK(!fchmod(source, bad_dirs[i]) && !rejected(g, &plan, WARD_TRUST));
        WARD_CHECK(!fchmod(source, 0700));
    }
    return 0;
}

static int byte_limits(const ac_storage_guard *g, int source)
{
    static const unsigned char data[AC_STAGE_BYTES + 1] = {
        [0] = 1, [AC_STAGE_BYTES / 2] = 2, [AC_STAGE_BYTES - 1] = 3, [AC_STAGE_BYTES] = 4};
    ac_home_stage_result out = {0};
    WARD_CHECK(!leaf(source, "large", 0600, data, sizeof(data)));
    WARD_CHECK(!rejected(g, &plan, WARD_TOO_LARGE));
    WARD_CHECK(!unlinkat(source, "large", 0));
    WARD_CHECK(!leaf(source, "large", 0600, data, AC_STAGE_BYTES));
    WARD_CHECK(!leaf(source, "extra", 0600, data, 1));
    WARD_CHECK(!rejected(g, &plan, WARD_TOO_LARGE));
    WARD_CHECK(!unlinkat(source, "extra", 0));
    WARD_CHECK(!ready(g, &plan, 1, AC_STAGE_BYTES, &out));
    ac_home_stage_drop(&out);
    int copy = openat(g->dir.fd, stage, directory);
    WARD_CHECK(copy >= 0 && !check_leaf(copy, "large", 0600, data, AC_STAGE_BYTES));
    WARD_CHECK(!unlinkat(copy, "large", 0) && !close(copy));
    WARD_CHECK(!unlinkat(g->dir.fd, stage, AT_REMOVEDIR));
    WARD_CHECK(!unlinkat(source, "large", 0));
    return 0;
}

static int entry_limits(const ac_storage_guard *g, int source)
{
    ac_home_stage_plan p = plan;
    p.max_bytes = p.max_entries = 0;
    char names[AC_STAGE_ENTRIES][16];
    for (unsigned i = 0; i < AC_STAGE_ENTRIES; ++i) {
        int n = snprintf(names[i], sizeof(names[i]), "item-%u", i);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(names[i]));
        WARD_CHECK(!leaf(source, names[i], 0600, NULL, 0));
        if (!i)
            WARD_CHECK(!rejected(g, &p, WARD_TOO_LARGE));
    }
    p.max_entries = AC_STAGE_ENTRIES;
    WARD_CHECK(!leaf(source, "extra", 0600, NULL, 0));
    WARD_CHECK(!rejected(g, &p, WARD_TOO_LARGE));
    WARD_CHECK(!unlinkat(source, "extra", 0));
    ac_home_stage_result out = {0};
    WARD_CHECK(!ready(g, &p, AC_STAGE_ENTRIES, 0, &out));
    ac_home_stage_drop(&out);
    int copy = openat(g->dir.fd, stage, directory);
    WARD_CHECK(copy >= 0);
    for (unsigned i = 0; i < AC_STAGE_ENTRIES; ++i) {
        WARD_CHECK(!check_leaf(copy, names[i], 0600, NULL, 0));
        WARD_CHECK(!unlinkat(copy, names[i], 0) && !unlinkat(source, names[i], 0));
    }
    WARD_CHECK(!close(copy) && !unlinkat(g->dir.fd, stage, AT_REMOVEDIR));
    p.max_entries = 1;
    char longest[256];
    memset(longest, 'a', sizeof(longest) - 1);
    longest[sizeof(longest) - 1] = '\0';
    WARD_CHECK(!leaf(source, longest, 0600, binary, sizeof(binary)));
    WARD_CHECK(!rejected(g, &p, WARD_TOO_LARGE));
    p.max_bytes = sizeof(binary);
    WARD_CHECK(!ready(g, &p, 1, sizeof(binary), &out));
    copy = openat(g->dir.fd, stage, directory);
    WARD_CHECK(copy >= 0 && !check_leaf(copy, longest, 0600, binary, sizeof(binary)));
    ac_home_stage_drop(&out);
    WARD_CHECK(!unlinkat(copy, longest, 0) && !unlinkat(source, longest, 0));
    WARD_CHECK(!close(copy) && !unlinkat(g->dir.fd, stage, AT_REMOVEDIR));
    return 0;
}

static int depth_limits(const ac_storage_guard *g, int source)
{
    int src[AC_STAGE_DEPTH + 1] = {source};
    int dst[AC_STAGE_DEPTH + 1];
    for (size_t i = 0; i < AC_STAGE_DEPTH; ++i) {
        WARD_CHECK(!folder(src[i], "child", 0700));
        src[i + 1] = openat(src[i], "child", directory);
        WARD_CHECK(src[i + 1] >= 0);
    }
    WARD_CHECK(!leaf(src[AC_STAGE_DEPTH], "extra", 0600, NULL, 0));
    WARD_CHECK(!rejected(g, &plan, WARD_TOO_LARGE));
    WARD_CHECK(!unlinkat(src[AC_STAGE_DEPTH], "extra", 0));
    ac_home_stage_result out = {0};
    WARD_CHECK(!ready(g, &plan, AC_STAGE_DEPTH, 0, &out));
    ac_home_stage_drop(&out);
    dst[0] = openat(g->dir.fd, stage, directory);
    WARD_CHECK(dst[0] >= 0);
    for (size_t i = 0; i < AC_STAGE_DEPTH; ++i) {
        dst[i + 1] = openat(dst[i], "child", directory);
        WARD_CHECK(!check_folder(dst[i + 1], 0700));
    }
    for (size_t i = AC_STAGE_DEPTH; i; --i) {
        WARD_CHECK(!close(src[i]) && !close(dst[i]));
        WARD_CHECK(!unlinkat(src[i - 1], "child", AT_REMOVEDIR));
        WARD_CHECK(!unlinkat(dst[i - 1], "child", AT_REMOVEDIR));
    }
    WARD_CHECK(!close(dst[0]) && !unlinkat(g->dir.fd, stage, AT_REMOVEDIR));
    return 0;
}

static int guard_checks(int root, ac_storage_guard *g)
{
    ac_home_stage_result out = {0};
    g->dir.owner = 0;
    WARD_CHECK(!rejected(g, &plan, WARD_PERM));
    g->dir.owner = geteuid();
    WARD_CHECK(!ready(g, &plan, 0, 0, &out));
    WARD_CHECK(ac_storage_release(g) == WARD_OK);
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) != WARD_OK);
    WARD_CHECK(ac_storage_acquire(root, 1u << AC_STORAGE_B, g) == WARD_OK);
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) != WARD_OK);
    WARD_CHECK(ac_storage_release(g) == WARD_OK);
    WARD_CHECK(ac_storage_acquire(root, 1u << AC_STORAGE_A, g) == WARD_OK);
    g->dir.owner = 0;
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) == WARD_PERM);
    g->dir.owner = geteuid();
    WARD_CHECK(ac_home_stage_verify(g, &plan, &out) == WARD_OK);
    ac_home_stage_drop(&out);
    WARD_CHECK(!out.evidence && out.state == AC_STAGE_NONE);
    WARD_CHECK(!unlinkat(g->dir.fd, stage, AT_REMOVEDIR));
    return 0;
}

int main(void)
{
    if (!geteuid() || getuid() != geteuid() || getgid() != getegid())
        return 77;
    char name[] = "acct-home-stage-XXXXXX";
    WARD_CHECK(mkdtemp(name));
    int root = open(name, directory);
    WARD_CHECK(root >= 0 && !folder(root, "offline-fixture", 0700));
    ac_storage_guard g;
    WARD_CHECK(ac_storage_acquire(root, 1u << AC_STORAGE_A, &g) == WARD_OK);
    WARD_CHECK(!rejected_for(&g, &plan, WARD_NOENT, AC_STAGE_MISSING));
    WARD_CHECK(!leaf(g.dir.fd, "skel", 0600, NULL, 0));
    WARD_CHECK(!rejected(&g, &plan, WARD_TRUST) && !unlinkat(g.dir.fd, "skel", 0));
    WARD_CHECK(!symlinkat(".", g.dir.fd, "skel"));
    WARD_CHECK(!rejected(&g, &plan, WARD_TRUST) && !unlinkat(g.dir.fd, "skel", 0));
    WARD_CHECK(!folder(g.dir.fd, "skel", 0700));
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    WARD_CHECK(ac_storage_acquire(root, 1u << AC_STORAGE_B, &g) == WARD_OK);
    WARD_CHECK(!rejected(&g, &plan, WARD_INVALID));
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    WARD_CHECK(ac_storage_acquire(root, 1u << AC_STORAGE_A, &g) == WARD_OK);
    WARD_CHECK(!guard_checks(root, &g));
    int source = openat(g.dir.fd, "skel", directory);
    WARD_CHECK(source >= 0);
    WARD_CHECK(!inputs(&g) && !occupied(&g));
    WARD_CHECK(!parent_chain(&g, source));
    WARD_CHECK(!nested(&g, source));
    for (enum change k = CONTENT; k < CHANGES; ++k) {
        WARD_CHECK(!altered(&g, source, 0, k));
        WARD_CHECK(!altered(&g, source, 1, k));
    }
    WARD_CHECK(!unsafe_source(&g, source));
    WARD_CHECK(!entry_limits(&g, source));
    WARD_CHECK(!depth_limits(&g, source));
    WARD_CHECK(!byte_limits(&g, source));
    WARD_CHECK(!close(source) && !unlinkat(g.dir.fd, "skel", AT_REMOVEDIR));
    WARD_CHECK(ac_storage_release(&g) == WARD_OK);
    int parent = openat(root, "offline-fixture", directory);
    WARD_CHECK(parent >= 0);
    const char *locks[] = {".domain", ".mode", ".alpha", ".beta"};
    for (size_t i = 0; i < sizeof(locks) / sizeof(*locks); ++i)
        WARD_CHECK(!unlinkat(parent, locks[i], 0));
    WARD_CHECK(!close(parent) && !unlinkat(root, "offline-fixture", AT_REMOVEDIR));
    WARD_CHECK(!close(root) && !rmdir(name));
    return 0;
}
