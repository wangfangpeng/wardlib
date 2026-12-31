#include "api_path.h"
#include "api_store.h"
#include "api_disk.h"
#include "api_state.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "failure_config.h"

static int parse_id(const char *text, acct_id *id)
{
    static const char hex[] = "0123456789abcdef";
    if (!text || strlen(text) != 2 * sizeof(id->bytes))
        return 0;
    for (size_t i = 0; i < sizeof(id->bytes); ++i) {
        const char *hi = strchr(hex, text[2 * i]), *lo = strchr(hex, text[2 * i + 1]);
        if (!hi || !lo)
            return 0;
        id->bytes[i] = (unsigned char)((hi - hex) * 16 + (lo - hex));
    }
    return 1;
}

static int deliver(acct_domain *d, const acct_actor *actor, const acct_id *ack)
{
    acct_event event;
    acct_rc rc = acct_notify_next(d, actor, &event);
    if (rc == ACCT_NOT_FOUND && !ack)
        return 0;
    if (rc != ACCT_OK)
        return 1;
    /* ACK is for an observed ID, never whichever event is next by now. */
    if (ack)
        return memcmp(ack, &event.id.id, sizeof(*ack)) != 0 ||
               acct_notify_ack(d, actor, &event.id) != ACCT_OK;
    for (size_t i = 0; i < sizeof(event.id.id.bytes); ++i)
        if (printf("%02x", (unsigned)event.id.id.bytes[i]) < 0)
            return 1;
    return printf(" epoch=%" PRIu64 " tables=%u changes=%zu\n", event.id.epoch,
                  event.changed_tables, event.changes) < 0 ||
           fflush(stdout);
}

/* This is a consistency report at one observed generation, never a
 * recovery operation or permission to erase an unrecognized directory. */
static int inventory(acct_domain *d, const acct_actor *actor)
{
    acct_actor pinned, final;
    if (ac_api_authorize(d, actor, ACCT_MAINTAIN, &pinned) != ACCT_OK)
        return 1;
    ac_api_store *s = d->store;
    acct_rc rc = ad_enter(s, 0);
    if (rc)
        return 1;
    rc = ad_load(s, 0);
    uint64_t epoch = 0;
    size_t active = 0, retired = 0, unmatched = 0;
    if (!rc) {
        epoch = s->active.ids.version.epoch;
        for (size_t i = 0; i < s->homes.count; ++i) {
            const ad_home_claim *r = &s->homes.rows[i];
            if (r->action == AD_HOME_REMOVE)
                ++retired;
            else
                ++active;
            if (!ad_home_matches(s->dir, r))
                ++unmatched;
        }
    }
    rc = ad_leave(s, rc);
    if (rc || ac_api_authorize(d, &pinned, ACCT_MAINTAIN, &final) != ACCT_OK)
        return 1;
    FILE *stream = unmatched ? stderr : stdout;
    if (fprintf(stream, "epoch=%" PRIu64 " active=%zu retired=%zu unmatched=%zu\n", epoch, active,
                retired, unmatched) < 0 ||
        fflush(stream))
        return 1;
    return unmatched ? 2 : 0;
}

static int maintain(int fd, acct_role role, const acct_id *id, uint64_t permissions, int homes)
{
    time_t now = time(NULL);
    if (now <= 0)
        return 1;
    acct_actor actor = {.grant = role == ACCT_FAIL_RESET                           ? 3u
                                 : (role == ACCT_ADMIN || role == ACCT_FAIL_ADMIN) ? 1u
                                                                                   : 2u,
                        .session = 1,
                        .service = 1,
                        .now = (uint64_t)now,
                        .expires = (uint64_t)now + 300,
                        .role = role,
                        .recipient = role == ACCT_DELIVER ? 1u : 0u,
                        .allowed = role == ACCT_FAIL_RESET ? AC_API_RESET_ALL
                                   : role == ACCT_ADMIN    ? permissions
                                                           : 0};
    acct_config config = {.fd = fd,
                          .gshadow = ACCT_GSHADOW,
                          .context = &actor,
                          .current = cli_current,
                          .retention = 86400,
                          .recipients = 1};
    if (role == ACCT_FAIL_ADMIN)
        cli_failure_config(&config);
    acct_domain *d = NULL;
    if (acct_open(&config, &d) != ACCT_OK)
        return 1;
    int result;
    acct_result receipt;
    if (homes)
        result = inventory(d, &actor);
    else if (role == ACCT_DELIVER)
        result = deliver(d, &actor, id);
    else if (role == ACCT_ADMIN || role == ACCT_FAIL_ADMIN || role == ACCT_FAIL_RESET) {
        result = acct_lookup(d, &actor, id, &receipt) != ACCT_OK;
        if (!result) {
            const char *phase = receipt.phase == ACCT_NEW        ? "NEW"
                                : receipt.phase == ACCT_OLD      ? "OLD"
                                : receipt.phase == ACCT_RESERVED ? "RESERVED"
                                                                 : "UNKNOWN";
            result = printf("%s epoch=%" PRIu64 "\n", phase, receipt.epoch) < 0 || fflush(stdout);
        }
    } else {
        acct_issues issues;
        result = acct_recover(d, &actor, &receipt) != ACCT_OK ||
                 acct_verify_storage(d, &actor, &issues) != ACCT_OK;
        if (!result)
            result = printf("stable epoch=%" PRIu64 "\n", receipt.epoch) < 0 || fflush(stdout);
    }
    acct_close(&d);
    return result;
}

int main(int argc, char **argv)
{
    if (!argc || !argv[0])
        return 2;
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    int init = !strcmp(base, "acct-init"), events = !strcmp(base, "acct-events"),
        op = !strcmp(base, "acct-op");
    if (!init && !events && !op && strcmp(base, "acct-fsck"))
        return 2;
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        printf("usage: %s --workspace DIR%s\n", base,
               events ? " [--ack ID]"
#if ACCT_CORE
               : op ? " [--import|--failure|--legacy|--v2] ID"
#else
               : op ? " [--import|--failure|--failure-all|--legacy|--v2] ID"
#endif
               : !init ? " [--homes]"
                       : "");
        return 0;
    }
    if (argc < 3 || strcmp(argv[1], "--workspace"))
        return 2;
    int homes = !init && !op && !events && argc == 4 && !strcmp(argv[3], "--homes");
    int ack = events && argc == 5 && !strcmp(argv[3], "--ack");
    int imported = op && argc == 5 && !strcmp(argv[3], "--import");
    int v2 = op && argc == 5 && !strcmp(argv[3], "--v2");
    int legacy = op && argc == 5 && !strcmp(argv[3], "--legacy");
    int all = !ACCT_CORE && op && argc == 5 && !strcmp(argv[3], "--failure-all");
    int failure = op && argc == 5 && !strcmp(argv[3], "--failure");
    acct_id id = {0};
    if (argc != (ack || imported || v2 || legacy || failure || all ? 5
                 : op || homes                                     ? 4
                                                                   : 3) ||
        ((op || ack) && !parse_id(argv[argc - 1], &id)))
        return 2;
    int fd = ac_api_workspace(argv[2]);
    if (fd < 0)
        return 1;
    int result = init ? ac_api_store_init(fd, ACCT_GSHADOW) != ACCT_OK
                      : maintain(fd,
                                 events    ? ACCT_DELIVER
                                 : all     ? ACCT_FAIL_RESET
                                 : failure ? ACCT_FAIL_ADMIN
                                 : op      ? ACCT_ADMIN
                                           : ACCT_MAINTAIN,
                                 (op || ack) ? &id : NULL,
                                 imported ? AC_API_IMPORT
                                 : v2     ? AC_API_V2
                                 : legacy ? AC_API_LEGACY
                                          : AC_API_COMMANDS,
                                 homes);
    close(fd);
    if (result == 1)
        fputs("workspace or operation unavailable\n", stderr);
    return result;
}
