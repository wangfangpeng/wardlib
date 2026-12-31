#include "api_path.h"
#include "failure_config.h"
#include "output.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The two target formats describe a proposed migration profile only. This
 * offline inventory does not install, invoke or attest a verifier. */
static acct_rc inventory(int fd, int candidate, acct_inventory *report)
{
    time_t t = time(NULL);
    if (t <= 0 || (uint64_t)t > UINT64_MAX - 300)
        return ACCT_DENIED;
    acct_actor actor = {.role = ACCT_MIGRATE,
                        .grant = 3,
                        .session = 1,
                        .service = 1,
                        .now = (uint64_t)t,
                        .expires = (uint64_t)t + 300};
    acct_config cfg = {.fd = fd,
                       .gshadow = ACCT_GSHADOW,
                       .context = &actor,
                       .current = cli_current,
                       .retention = 86400,
                       .recipients = 1,
                       .supported_schemes = (1u << AC_SCHEME_SM3) | (1u << AC_SCHEME_SHA512)};
    acct_domain *d = NULL;
    acct_view *v = NULL;
    acct_rc rc = acct_open(&cfg, &d);
    if (rc == ACCT_OK)
        rc = acct_snapshot(d, &actor, &(acct_query){0}, &v);
    if (rc == ACCT_OK)
        rc = candidate ? ac_api_preflight_candidate(d, &actor, v, report)
                       : acct_preflight(d, &actor, v, report);
    acct_view_drop(&v);
    acct_close(&d);
    return rc;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        puts("usage: acct-preflight --workspace DIR [--candidate]");
        puts("Check candidate/ against current identities and history. No external files.");
        puts("Read-only format inventory in a private workspace. No migration or authentication.");
        return 0;
    }
    int candidate = argc == 4 && !strcmp(argv[3], "--candidate");
    if ((argc != 3 && !candidate) || strcmp(argv[1], "--workspace")) {
        fputs("usage: acct-preflight --workspace DIR [--candidate]\n", stderr);
        return 2;
    }
    int fd = ac_api_workspace(argv[2]);
    acct_inventory r = {0};
    acct_rc rc = fd < 0 ? ACCT_DENIED : inventory(fd, candidate, &r);
    if ((fd >= 0 && close(fd)) || rc != ACCT_OK) {
        fputs(candidate ? "candidate inventory unavailable\n" : "workspace inventory unavailable\n",
              stderr);
        return 1;
    }
    if (cli_message(
            stdout,
            "%sformat-profile=sm3,sha512 epoch=%" PRIu64
            " empty=%zu prohibited=%zu marked=%zu recognized=%zu unsupported=%zu damaged=%zu "
            "blocked=%zu\n"
            "history_rows=%zu history_entries=%zu history_unsupported=%zu history_unknown=%zu\n",
            candidate ? "source=candidate " : "", r.epoch, r.empty, r.prohibited, r.marked,
            r.recognized, r.unsupported, r.damaged, r.blocked, r.history_rows, r.history_entries,
            r.history_unsupported, r.history_unknown) < 0 ||
        fflush(stdout))
        return 1;
    return r.blocked || r.history_unsupported;
}
