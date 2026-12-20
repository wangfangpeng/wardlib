#include "check.h"
#include "legacy.h"
#include "paths.h"
#ifdef WARD_WITH_CRACK
#include "crack.h"
#endif
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    ward_ctx_t *engine;
    compat_user_t user;
    const char *path;
    int legacy;
} options_t;

static int setup(options_t *opts)
{
    if (opts->legacy)
        return 0;
    if (compat_lookup(NULL, &opts->user))
        return 2;
    const char *file = opts->path ? opts->path : WARD_COMPAT_DICTIONARY;
    ward_dir_t dir;
    ward_leaf_t leaf;
    if (compat_parent(file, &dir, &leaf))
        return 2;
    ward_policy_t policy;
    ward_report_t report;
    size_t index;
    int failed = ward_policy_init_default(&policy, WARD_ABI, sizeof(policy)) ||
                 ward_ctx_create(&policy, WARD_GROUP_BYTES + 65536u, &opts->engine) ||
                 ward_ctx_add_dict(opts->engine, leaf, 0, &index) ||
                 ward_ctx_finalize_load(opts->engine, ward_dictionary_load, &dir, &report);
    return close(dir.fd) || failed ? 2 : 0;
}

static int check_line(const options_t *opts, char *buf, size_t len, size_t row, int malformed)
{
    if (malformed || len > WARD_INPUT_MAX) {
        if (printf("%zu: invalid input\n", row) < 0)
            return -1;
        return 2;
    }
    buf[len] = 0;
#ifdef WARD_WITH_CRACK
    if (opts->legacy) {
        const char *message = FascistCheck(buf, opts->path);
        if (printf("%s: %s\n", buf, message ? message : "OK") < 0)
            return -1;
        return 0;
    }
#endif
    const char *name = opts->user.record.pw_name;
    ward_input_t input = {
        .value = {buf, len}, .flags = WARD_IN_NO_OLD_PW_CONTEXT, .user = {name, strlen(name)}};
    ward_result_t result;
    ward_err_t e = ward_check(opts->engine, &input, &result);
    const char *text = e ? ward_err_name(e) : result.passed ? "OK" : result.message;
    if (printf("%zu: %s\n", row, text) < 0)
        return -1;
    return e ? 2 : !result.passed;
}

static int process(const options_t *opts)
{
    char buf[WARD_INPUT_MAX + 2] = {0};
    int status = 0;
    for (size_t row = 1;; row++) {
        if (!row)
            return 2;
        size_t len = 0;
        int c, malformed = 0;
        while ((c = fgetc(stdin)) != EOF && c != '\n') {
            if (!c || len == sizeof(buf) - 1)
                malformed = 1;
            else
                buf[len++] = (char)c;
        }
        if (c == '\n' && len && buf[len - 1] == '\r')
            len--;
        int result = 0;
        if (ferror(stdin))
            result = -1;
        else if (c != EOF || len || malformed)
            result = check_line(opts, buf, len, row, malformed);
        if (ward_memzero(buf, sizeof(buf))) {
            volatile char *p = buf;
            for (size_t i = 0; i < sizeof(buf); i++)
                p[i] = 0;
            return 2;
        }
        if (result < 0)
            return 2;
        if (result > status)
            status = result;
        if (c == EOF)
            return status;
    }
}

int main(int argc, char **argv)
{
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR || setvbuf(stdin, NULL, _IONBF, 0))
        return 2;
    options_t opts = {0};
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help") && argc == 2) {
            const char *usage =
                "ward-check [--dict PATH]"
#ifdef WARD_WITH_CRACK
                " [--compat-cracklib]\nWARNING: --compat-cracklib prints sensitive input to stdout."
#endif
                "\n";
            return fputs(usage, stdout) == EOF || fflush(stdout) ? 2 : 0;
        }
#ifdef WARD_WITH_CRACK
        if (!strcmp(argv[i], "--compat-cracklib") && !opts.legacy) {
            opts.legacy = 1;
            continue;
        }
#endif
        if (!strcmp(argv[i], "--dict") && !opts.path && i + 1 < argc) {
            opts.path = argv[++i];
            continue;
        }
        return 2;
    }
    int status = setup(&opts);
    if (!status)
        status = process(&opts);
    else
        fputs("ward-check: cannot initialize\n", stderr);
    if (opts.engine && ward_ctx_destroy(&opts.engine))
        status = 2;
    compat_release(&opts.user);
    return fflush(stdout) ? 2 : status;
}
