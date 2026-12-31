#include "api_path.h"
#include "api_policy.h"
#include "api_fail_settings.h"
#include "failure_config.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Match the explicit synthetic ranges of the workspace allocator. This
 * classification is local to the example executor, not a system default. */
static acct_rc profile(void *ctx, const ac_id_snapshot *id, ac_api_profile *out)
{
    (void)ctx;
    uint32_t uid = id->target.uid;
    ac_api_class category = AC_API_NO_CLASS;
    if (!uid)
        category = AC_API_ROOT;
    else if (uid >= 995 && uid <= 999)
        category = AC_API_SYSTEM;
    else if (uid >= 1000 && uid <= 60000)
        category = AC_API_REGULAR;
    if (category == AC_API_NO_CLASS)
        return ACCT_DENIED;
    *out = (ac_api_profile){
        .owner = id->target.owner, .config = id->version.config, .category = category};
    return ACCT_OK;
}

static int summary(int fd, ac_span name)
{
    time_t now = time(NULL);
    if (now <= 0 || (uint64_t)now > UINT64_MAX - 300)
        return 1;
    acct_actor actor = {.grant = 4,
                        .session = 1,
                        .service = 1,
                        .now = (uint64_t)now,
                        .expires = (uint64_t)now + 300,
                        .role = ACCT_ADMIN};
    acct_config cfg = {.fd = fd,
                       .gshadow = ACCT_GSHADOW,
                       .current = cli_current,
                       .context = &actor,
                       .retention = 86400,
                       .recipients = 1,
                       .profile = profile};
    cli_failure_config(&cfg);
    acct_domain *d = NULL;
    acct_view *v = NULL;
    ac_api_life item;
    ac_api_fail_settings *pin = NULL;
    size_t line;
    acct_rc rc = ac_api_fail_pin(fd, 0, &cfg.failure_policy, &pin, &line);
    cfg.failure_settings = pin;
    if (!rc)
        rc = acct_open(&cfg, &d);
    if (!rc)
        rc = acct_snapshot(d, &actor, &(acct_query){0}, &v);
    if (!rc)
        rc = ac_api_lifecycle(d, &actor, v, name, &item);
    acct_view_drop(&v);
    acct_close(&d);
    if (!rc)
        rc = ac_api_fail_current(pin);
    ac_api_fail_unpin(&pin);
    if (rc)
        return rc == ACCT_NOT_FOUND ? 6 : 1;
    static const char *const states[] = {"unknown", "normal",  "warning", "change",
                                         "expired", "invalid", "locked"};
    static const char *const classes[] = {"unknown", "root", "system", "regular"};
    if (item.category < AC_API_ROOT || item.category > AC_API_REGULAR ||
        item.life.state < AC_LIFE_NORMAL || item.life.state > AC_LIFE_LOCKED)
        return 1;
    return printf("epoch=%" PRIu64 " day=%" PRId64 " class=%s state=%s reasons=%u account=%u "
                  "failures=%" PRIu32 " failure_lock=%u\n",
                  item.epoch, item.today, classes[item.category], states[item.life.state],
                  item.life.reasons, item.life.account_reasons, item.failures.count,
                  (unsigned)item.failures.locked) < 0 ||
           fflush(stdout) != 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        puts("usage: acct-status --workspace DIR NAME");
        puts("Read-only synthetic lifecycle summary. Never a login verdict.");
        return 0;
    }
    if (argc != 4 || strcmp(argv[1], "--workspace"))
        return 2;
    ac_span name = {argv[3], strlen(argv[3])};
    if (!name.size || name.size > AC_ID_NAME_MAX || *name.data == '-' || !ac_name_valid(name))
        return 2;
    int fd = ac_api_workspace(argv[2]);
    int rc = fd < 0 ? 1 : summary(fd, name);
    if (fd >= 0 && close(fd))
        rc = 1;
    if (rc)
        fputs("workspace lifecycle unavailable\n", stderr);
    return rc;
}
