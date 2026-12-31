/* Private synthetic grant, never selectable from a command line or config. */
#include "api_disk.h"
#include "cli/executor.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define S(s) ((ac_span){s, sizeof(s) - 1})
#define N(a) (sizeof(a) / sizeof((a)[0]))
#define USER "default/useradd"
#define YES "LOG_INIT=yes\nCREATE_MAIL_SPOOL=no\n"
#define NO "LOG_INIT=no\nCREATE_MAIL_SPOOL=no\n"
#define MAIL "LOG_INIT=no\nCREATE_MAIL_SPOOL=yes\n"
#define RIGHTS (AC_API_COMMANDS | AC_API_NO_LOG)
#define CREATE (AC_API_NO_LOG | AC_API_BIT(AC_USER_CREATE) | AC_API_BIT(AC_GROUP_CREATE))

typedef struct {
    acct_config cfg;
    acct_actor actor;
    acct_domain *domain;
} fixture;

static acct_rc sample(void *context, acct_actor *out)
{
    *out = *(acct_actor *)context;
    return ACCT_OK;
}

static int put(int fd, const char *path, const char *text)
{
    int file = openat(fd, path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_CREAT | O_TRUNC, 0600);
    size_t len = strlen(text);
    WARD_CHECK(file >= 0 && write(file, text, len) == (ssize_t)len);
    return close(file);
}

static int setup(fixture *f, const char *settings)
{
    char path[] = "monitor.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, ACCT_GSHADOW) == ACCT_OK);
    WARD_CHECK(!mkdirat(fd, "default", 0700) && !mkdirat(fd, "home", 0700) &&
               !mkdirat(fd, "etc", 0700) && !mkdirat(fd, "etc/skel", 0700));
    if (settings)
        WARD_CHECK(!put(fd, USER, settings));
    f->actor = (acct_actor){.role = ACCT_ADMIN,
                            .service = 2,
                            .session = 3,
                            .grant = 4,
                            .now = 5,
                            .expires = 500,
                            .allowed = RIGHTS};
    f->cfg = (acct_config){.fd = fd,
                           .gshadow = ACCT_GSHADOW,
                           .context = &f->actor,
                           .current = sample,
                           .recipients = 1,
                           .retention = 86400};
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK);
    f->cfg.no_log = (ac_no_log_policy){.domain = s->key.id, .session = 3, .service = 2, .grant = 4};
    ac_api_store_close(&s);
    return 0;
}

/* Reopen after each case. Verify account, group, epoch, receipt and directory
 * without ever printing record fields. An early refusal issues no operation. */
static int verify(fixture *f, acct_phase phase, uint64_t expected)
{
    acct_close(&f->domain);
    int added = phase == ACCT_NEW;
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK);
    WARD_CHECK(ad_load(s, 0) == ACCT_OK && s->serial == (phase != ACCT_PHASE_NONE));
    uint64_t epoch = s->active.ids.version.epoch;
    WARD_CHECK(added ? epoch > 1 : epoch == 1);
    ac_record row;
    ac_span line;
    for (ac_kind t = AC_PASSWD; t < AC_TABLES; ++t) {
        if (t == AC_GSHADOW && !ACCT_GSHADOW)
            continue;
        WARD_CHECK(ac_image_find(&s->active, t, S("leaf"), &row, &line) ==
                   (added ? AC_ID_OK : AC_ID_MISSING));
    }
    if (phase != ACCT_PHASE_NONE) {
        const ad_receipt *r = &s->slots[0];
        WARD_CHECK(r->phase == phase && r->epoch == epoch && r->grant == 4 && r->allowed == RIGHTS);
        WARD_CHECK(added ? r->changes >= 2 : r->changes == 0);
        WARD_CHECK((r->scope.mask & (AC_API_HOME | AC_API_NO_LOG)) == expected);
    }
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    struct stat st;
    int dir = fstatat(f->cfg.fd, "home/leaf", &st, AT_SYMLINK_NOFOLLOW);
    if (added && (expected & AC_API_HOME))
        WARD_CHECK(!dir && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0700);
    else
        WARD_CHECK(dir < 0 && errno == ENOENT);
    return close(f->cfg.fd);
}

enum mode { TRUSTED, ORDINARY, PREFIX };
static int command(const char *settings, enum mode mode, int code, uint64_t expected,
                   char *const *args, size_t count)
{
    fixture f = {0};
    WARD_CHECK(!setup(&f, settings));
    if (mode == ORDINARY)
        f.actor.allowed = AC_API_COMMANDS;
    WARD_CHECK(acct_open(&f.cfg, &f.domain) == ACCT_OK);
    WARD_CHECK(cli_execute(f.domain, &f.actor, "useradd", mode == PREFIX, args, count) == code);
    if (settings) {
        int file = openat(f.cfg.fd, USER, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        char buf[128];
        WARD_CHECK(file >= 0 && read(file, buf, sizeof(buf)) == (ssize_t)strlen(settings));
        WARD_CHECK(!memcmp(settings, buf, strlen(settings)) && !close(file));
    }
    return verify(&f, code == 0 ? ACCT_NEW : code == 12 ? ACCT_OLD : ACCT_PHASE_NONE, expected);
}

#define ARGS(...) ((char *[]){__VA_ARGS__})
#define CHECK(config, mode, code, expected, ...)                                                   \
    WARD_CHECK(!command(config, mode, code, expected, ARGS(__VA_ARGS__), N(ARGS(__VA_ARGS__))))

static int commands(void)
{
    CHECK(YES, TRUSTED, 0, AC_API_NO_LOG, "-l", "leaf");
    CHECK(NO, TRUSTED, 0, AC_API_NO_LOG, "--no-log-init", "-M", "leaf");
    CHECK(YES, TRUSTED, 0, AC_API_NO_LOG | AC_API_HOME, "-m", "--no-log-init", "leaf");
    CHECK(YES, TRUSTED, 12, AC_API_NO_LOG | AC_API_HOME, "-l", "-m", "-k", "/etc/missing", "leaf");
    CHECK(NO, TRUSTED, 0, 0, "-c", "-l", "leaf"); /* An option value does not set the bit. */
    CHECK(YES, TRUSTED, 2, 0, "leaf");
    CHECK(NULL, TRUSTED, 2, 0, "-l", "leaf");
    CHECK(MAIL, TRUSTED, 2, 0, "-l", "-m", "leaf");
    CHECK(YES, ORDINARY, 2, 0, "-l", "leaf");
    CHECK(NO, ORDINARY, 2, 0, "--no-log-init", "-m", "leaf");
    CHECK(NO, PREFIX, 2, 0, "-l", "leaf");
    CHECK(NO, TRUSTED, 2, 0, "-r", "-l", "leaf");
    CHECK(NO, TRUSTED, 2, 0, "--no-log-init", "--system", "leaf");
    CHECK(NO, TRUSTED, 2, 0, "-D", "-l");
    CHECK(NO, TRUSTED, 2, 0, "-l", "-D");
    CHECK(NO, TRUSTED, 2, 0, "-l", "--no-log-init", "leaf");
    return 0;
}

static int grants(void)
{
    fixture f = {0};
    WARD_CHECK(!setup(&f, YES));
    ac_no_log_policy good = f.cfg.no_log;
    for (unsigned i = 0; i < 6; ++i) {
        f.cfg.no_log = good;
        f.actor.allowed = RIGHTS;
        switch (i) {
        case 0:
            f.cfg.no_log = (ac_no_log_policy){0};
            break;
        case 1:
            f.cfg.no_log.domain ^= 1;
            break;
        case 2:
            ++f.cfg.no_log.grant;
            break;
        case 3:
            ++f.cfg.no_log.session;
            break;
        case 4:
            ++f.cfg.no_log.service;
            break;
        case 5:
            f.actor.allowed = AC_API_NO_LOG;
            break;
        }
        WARD_CHECK(acct_open(&f.cfg, &f.domain) == ACCT_DENIED && !f.domain);
    }
    f.cfg.no_log = good;
    f.actor.allowed = RIGHTS;
    WARD_CHECK(acct_open(&f.cfg, &f.domain) == ACCT_OK);
    acct_scope scope = {.request = 1, .until = 400, .mask = CREATE};
    acct_id id;
    const uint64_t other[] = {AC_API_BIT(AC_USER_DROP), AC_API_BIT(AC_GROUP_ID), AC_API_DEFAULTS};
    for (size_t i = 0; i < N(other); ++i) {
        scope.mask = CREATE | other[i];
        WARD_CHECK(acct_issue_op(f.domain, &f.actor, &scope, &id) == ACCT_INVALID);
    }
    scope.mask = CREATE;
    ++f.actor.grant;
    WARD_CHECK(acct_issue_op(f.domain, &f.actor, &scope, &id) == ACCT_DENIED);
    --f.actor.grant;
    f.actor.allowed = AC_API_COMMANDS;
    WARD_CHECK(acct_issue_op(f.domain, &f.actor, &scope, &id) == ACCT_DENIED);
    return verify(&f, ACCT_PHASE_NONE, 0);
}

/* A caller of the private planning interface must meet the same contract
 * without relying on any prior command-line validation. */
enum plan_case {
    MISSING,
    LOG_REQUIRED,
    MAIL_ON,
    SYSTEM_ID,
    SYSTEM_GID,
    NARROW_UID,
    NARROW_GID,
    OTHER_NAME,
    WRONG_PRIMARY,
    SECOND_ADD,
    EXTRA_MASK,
    POLICY_CHANGED,
    ROLE_CHANGED,
    REVOKED,
    VALID
};

static int direct(enum plan_case mode)
{
    fixture f = {0};
    WARD_CHECK(!setup(&f, mode == MISSING ? NULL : mode == MAIL_ON ? MAIL : YES));
    if (mode == NARROW_UID || mode == NARROW_GID || mode == VALID)
        WARD_CHECK(!put(f.cfg.fd, "login.defs",
                        "UID_MIN 2100\nUID_MAX 2199\nGID_MIN 2500\nGID_MAX 2599\n"));
    WARD_CHECK(acct_open(&f.cfg, &f.domain) == ACCT_OK);
    acct_scope scope = {.request = 1, .until = 400, .mask = CREATE};
    acct_query q = {0};
    if (mode == EXTRA_MASK)
        scope.mask |= AC_API_BIT(AC_USER_AGE);
    if (mode == LOG_REQUIRED)
        scope.mask ^= AC_API_NO_LOG;
    acct_view *v = NULL;
    WARD_CHECK(acct_issue_op(f.domain, &f.actor, &scope, &q.id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(f.domain, &f.actor, &q, &v) == ACCT_OK);
    ac_change changes[] = {
        {.kind = AC_GROUP_CREATE, .name = S("leaf"), .id = 2500},
        {.kind = AC_USER_CREATE, .name = S("leaf"), .id = 2199, .primary = 2500},
        {.kind = AC_USER_CREATE, .name = S("other"), .id = 2198, .primary = 2500},
    };
    if (mode == SYSTEM_ID || mode == NARROW_UID)
        changes[1].id = mode == SYSTEM_ID ? 999 : 2200;
    if (mode == SYSTEM_GID || mode == NARROW_GID)
        changes[0].id = changes[1].primary = mode == SYSTEM_GID ? 997 : 2499;
    if (mode == OTHER_NAME)
        changes[0].name = S("other");
    if (mode == WRONG_PRIMARY)
        changes[1].primary = 2501;
    acct_intent in = {q.id, 1, changes, mode == SECOND_ADD ? 3u : 2u};
    acct_plan *p = NULL;
    acct_rc rc = acct_prepare(f.domain, &f.actor, v, &in, &p);
    acct_view_drop(&v);
    acct_result result;
    if (mode < POLICY_CHANGED) {
        WARD_CHECK(rc == ACCT_DENIED && !p);
    } else {
        WARD_CHECK(rc == ACCT_OK && p);
        acct_actor original = f.actor;
        if (mode == POLICY_CHANGED)
            WARD_CHECK(!put(f.cfg.fd, USER, MAIL));
        else if (mode == ROLE_CHANGED)
            ++f.actor.grant;
        else if (mode == REVOKED)
            f.actor.allowed = AC_API_COMMANDS;
        acct_rc expected = mode == VALID            ? ACCT_OK
                           : mode == POLICY_CHANGED ? ACCT_CONFLICT
                                                    : ACCT_DENIED;
        WARD_CHECK(acct_apply(f.domain, &f.actor, &p, &result) == expected && !p);
        WARD_CHECK(result.phase == (expected ? ACCT_PHASE_NONE : ACCT_NEW));
        f.actor = original;
    }
    if (mode != VALID)
        WARD_CHECK(acct_cancel_op(f.domain, &f.actor, &q.id, &result) == ACCT_OK &&
                   result.phase == ACCT_OLD);
    f.actor.allowed = AC_API_COMMANDS;
    WARD_CHECK(acct_lookup(f.domain, &f.actor, &q.id, &result) == ACCT_UNKNOWN);
    return verify(&f, mode == VALID ? ACCT_NEW : ACCT_OLD, scope.mask & AC_API_NO_LOG);
}

int main(void)
{
    WARD_CHECK(!commands());
    WARD_CHECK(!grants());
    for (enum plan_case mode = MISSING; mode <= VALID; ++mode)
        WARD_CHECK(!direct(mode));
    return 0;
}
