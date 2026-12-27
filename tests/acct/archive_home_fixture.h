#ifndef WARD_ACCT_ARCHIVE_HOME_FIXTURE_H
#define WARD_ACCT_ARCHIVE_HOME_FIXTURE_H
#include "archive_home.h"
#include "archive_seal.h"
#include "domain_state.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
static const ac_span home_seed[AC_TABLES] = {
    S("root:x:0:0:::\na:x:1:10:::\nb:x:2:10:::"), S("root:!:::::::\na:!:::::::\nb:!:::::::"),
    S("root:x:0:\nusers:x:10:a"), S("users:!:a:a\nroot:!::")};

typedef struct {
    acct_execution who;
    acct_config cfg;
    acct_domain *d;
    int dir;
    acct_id issued;
    ac_creation_policy creation;
    ac_archive_home_setup setup;
    ac_dispatch_profile profile;
} home_case;

static acct_rc home_monitor(void *ctx, acct_execution *out)
{
    *out = ((home_case *)ctx)->who;
    return ACCT_OK;
}

static acct_rc home_deliver(void *ctx, acct_id id)
{
    ((home_case *)ctx)->issued = id;
    return ACCT_OK;
}

static int home_open_from(home_case *f, int root, const ac_span seed[AC_TABLES])
{
    *f = (home_case){
        .who = {.grant = 1,
                .session = 2,
                .service = 3,
                .now = 10,
                .expires = 1000,
                .role = ACCT_ADMIN},
        .creation = {.grant = 1,
                     .ceiling = 1000,
                     .row_limit = 20,
                     .probe_limit = 20,
                     .user_source = 91,
                     .mail_default = AC_UD_MAIL_NO,
                     .file = S("GROUP=users\nHOME=/home\nSKEL=/template\nLOG_INIT=no\n")},
        .setup = {.ticket = 77,
                  .login_source = 7,
                  .parent = AC_PARENT_BASE,
                  .home = S("/home/c"),
                  .skel = S("/template"),
                  .max_entries = 64,
                  .max_bytes = AC_STAGE_BYTES,
                  .login = S("UID_MIN 100\nUID_MAX 105\nGID_MIN 200\nGID_MAX 205\n"
                             "CREATE_HOME no\nHOME_MODE 0700\n")}};
    f->cfg = (acct_config){.key = {9, 8, 7},
                           .context = f,
                           .current = home_monitor,
                           .retention = 20,
                           .recipients = 1,
                           .gshadow = 1};
    f->dir = openat(root, "offline-fixture", DIR_FLAGS);
    WARD_CHECK(f->dir >= 0);
    if (seed) {
        WARD_CHECK(!mkdirat(f->dir, "skel", 0700));
        int skel = openat(f->dir, "skel", DIR_FLAGS);
        WARD_CHECK(skel >= 0);
        int item = openat(skel, "item", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        WARD_CHECK(item >= 0 && write(item, "data", 4) == 4 && !close(item) && !close(skel));
    }
    WARD_CHECK(!acct_archive_open(&f->cfg, root, seed, &f->d));
    f->profile = (ac_dispatch_profile){.domain = f->d,
                                       .context = f,
                                       .creation = &f->creation,
                                       .edit_tools = (1u << AC_TOOL_PWCK) - 1u,
                                       .edit_mask = (1u << AC_EDIT_BOUND) - 2u,
                                       .deliver = home_deliver};
    return 0;
}

static int home_open(home_case *f, int root, int seed)
{
    return home_open_from(f, root, seed ? home_seed : NULL);
}

static int home_close(home_case *f)
{
    WARD_CHECK(!acct_archive_close(&f->d) && !close(f->dir));
    return 0;
}

static acct_rc home_create(home_case *f, uint64_t request, ac_archive_home_result *out)
{
    const ac_span args[] = {S("useradd"), S("-m"), S("-k"), S("/template"), S("c")};
    return ac_archive_useradd(&f->profile, &f->setup, args, 5, request, 500, out);
}

static ac_archive_home_access home_access(const home_case *f, acct_id id, ac_home_use use)
{
    return (ac_archive_home_access){
        id, f->setup.ticket, f->who.grant, f->who.service, f->who.session, 1,
        1,  f->who.expires,  use};
}

static ac_home_rc home_inspect(home_case *f, acct_id id, ac_home_notice *notice)
{
    ac_archive_home_access access = home_access(f, id, AC_HOME_INSPECT);
    return acct_archive_home_inspect(f->d, id, &access, notice);
}

static ac_home_rc home_step(home_case *f, acct_id id, ac_home_report *report)
{
    ac_archive_home_access access = home_access(f, id, AC_HOME_FINISH);
    return acct_archive_home_step(f->d, id, &access, report);
}

static int home_dispose_fixture(int root)
{
    int dir = openat(root, "offline-fixture", DIR_FLAGS);
    WARD_CHECK(dir >= 0);
    const char *const trees[] = {"skel", ".home-stage", "home"};
    for (size_t i = 0; i < 3; i++) {
        int fd = openat(dir, trees[i], DIR_FLAGS);
        if (fd < 0) {
            WARD_CHECK(errno == ENOENT);
            continue;
        }
        WARD_CHECK(!unlinkat(fd, "item", 0) || errno == ENOENT);
        WARD_CHECK(!close(fd) && !unlinkat(dir, trees[i], AT_REMOVEDIR));
    }
    const char *const names[] = {".domain",
                                 ".mode",
                                 ".alpha",
                                 ".beta",
                                 ".archive-journal",
                                 ".archive-0",
                                 ".archive-0.copy",
                                 ".archive-1",
                                 ".archive-1.copy",
                                 ".archive-home-seal",
                                 ".archive-home-seal.copy",
                                 ".archive-home-result",
                                 ".archive-home-target",
                                 ".archive-home-retire"};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i)
        WARD_CHECK(!unlinkat(dir, names[i], 0) || errno == ENOENT);
    for (size_t k = 1; k < AC_HOME_HISTORY; k++)
        for (unsigned file = 0; file < AC_SIDECARS; file++)
            WARD_CHECK(!unlinkat(dir, ac_sidecar(k, file), 0) || errno == ENOENT);
    WARD_CHECK(!close(dir) && !unlinkat(root, "offline-fixture", AT_REMOVEDIR));
    return 0;
}

static int home_suite(int (*run)(int root))
{
    char path[] = "acct-archive-home-XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int root = open(path, DIR_FLAGS);
    WARD_CHECK(root >= 0 && !mkdirat(root, "offline-fixture", 0700));
    WARD_CHECK(!run(root));
    WARD_CHECK(!home_dispose_fixture(root));
    WARD_CHECK(!close(root) && !rmdir(path));
    return 0;
}
#endif
