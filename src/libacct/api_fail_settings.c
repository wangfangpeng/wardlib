#include "api_fail_settings.h"
#include "api_config_io.h"
#include "ward_common.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

struct ac_api_fail_settings {
    int fd; /* borrowed workspace, retained by the caller until unpin */
    ad_fail_file original;
};

static int equal(ac_span s, const char *v)
{
    return s.data && s.size == strlen(v) && !memcmp(s.data, v, s.size);
}

int ac_api_fail_selector(ac_span argument, int directory)
{
    if (!directory)
        return equal(argument, "/etc/security/faillock.conf");
    return equal(argument, "/etc/ward/faillock") || equal(argument, "/etc/ward/faillock/");
}

static ac_span trim(ac_span s)
{
    while (s.size && (s.data[0] == ' ' || s.data[0] == '\t')) {
        ++s.data;
        --s.size;
    }
    while (s.size && (s.data[s.size - 1] == ' ' || s.data[s.size - 1] == '\t'))
        --s.size;
    return s;
}

static int decimal(ac_span value, uint64_t expected)
{
    uint64_t n = 0;
    for (size_t i = 0; i < value.size; ++i) {
        unsigned digit = (unsigned char)value.data[i] - (unsigned)'0';
        if (digit > 9 || n > (UINT64_MAX - digit) / 10)
            return 0;
        n = 10 * n + digit;
    }
    return value.size && n == expected;
}

/* Even_deny_root is a presence flag. Do not interpret a spelling such
 * as even_deny_root=no as disabling it. Either explicit root option is
 * incompatible with the fixed HOST exemption. No file ever grants rights. */
static int setting(ac_span line, const ac_fail_policy *p, unsigned *seen)
{
    const char *eq = memchr(line.data, '=', line.size);
    if (!eq)
        return 0;
    size_t n = (size_t)(eq - line.data);
    ac_span key = trim((ac_span){line.data, n});
    ac_span value = trim((ac_span){eq + 1, line.size - n - 1});
    static const char *const keys[] = {"dir", "deny", "fail_interval", "unlock_time",
                                       "lock_persist"};
    for (unsigned i = 0; i < sizeof(keys) / sizeof(*keys); ++i) {
        if (!equal(key, keys[i]))
            continue;
        if (*seen & (1u << i))
            return 0;
        *seen |= 1u << i;
        switch (i) {
        case 0:
            return ac_api_fail_selector(value, 1);
        case 1:
            return decimal(value, p->deny);
        case 2:
            return decimal(value, p->interval);
        case 3:
            return decimal(value, p->duration);
        case 4:
            return equal(value, "yes");
        }
    }
    return 0;
}

static int compatible(const ad_source *file, const ac_fail_policy *p, size_t *bad)
{
    unsigned seen = 0;
    for (size_t i = 0; i < file->size;) {
        ++*bad;
        size_t start = i;
        while (i < file->size && file->text[i] != '\n') {
            unsigned char c = (unsigned char)file->text[i];
            if ((c < 32 && c != '\t' &&
                 !(c == '\r' && i + 1 < file->size && file->text[i + 1] == '\n')) ||
                c == 127)
                return 0;
            ++i;
        }
        ac_span line = {file->text + start, i - start};
        if (line.size && line.data[line.size - 1] == '\r')
            --line.size;
        const char *comment = memchr(line.data, '#', line.size);
        if (comment)
            line.size = (size_t)(comment - line.data);
        line = trim(line);
        if (line.size && !setting(line, p, &seen))
            return 0;
        ++i;
    }
    *bad = 0;
    return 1;
}

acct_rc ac_api_fail_current(const ac_api_fail_settings *pin)
{
    return pin ? ac_api_fail_current_at(pin, pin->fd) : ACCT_INVALID;
}

acct_rc ac_api_fail_current_at(const ac_api_fail_settings *pin, int workspace_fd)
{
    if (!pin || workspace_fd < 0)
        return ACCT_INVALID;
    struct stat st;
    if (fstat(workspace_fd, &st) || (uint64_t)st.st_dev != pin->original.device ||
        (uint64_t)st.st_ino != pin->original.root)
        return ACCT_CONFLICT;
    ad_fail_file *live = calloc(1, sizeof(*live));
    if (!live)
        return ACCT_LIMIT;
    const ad_fail_file *before = &pin->original;
    int ok = ad_fail_source(workspace_fd, live) && before->device == live->device &&
             before->root == live->root && before->etc == live->etc &&
             before->security == live->security && before->conf.inode == live->conf.inode &&
             before->conf.size == live->conf.size &&
             !memcmp(before->conf.text, live->conf.text, before->conf.size);
    (void)ward_memzero(live, sizeof(*live));
    free(live);
    return ok ? ACCT_OK : ACCT_CONFLICT;
}

void ac_api_fail_unpin(ac_api_fail_settings **pin)
{
    if (pin && *pin) {
        (void)ward_memzero(*pin, sizeof(**pin));
        free(*pin);
        *pin = NULL;
    }
}

acct_rc ac_api_fail_pin(int fd, int explicit_file, const ac_fail_policy *policy,
                        ac_api_fail_settings **out, size_t *bad_line)
{
    if (!out || !bad_line)
        return ACCT_INVALID;
    *out = NULL;
    *bad_line = 0;
    if (fd < 0 || !policy || !policy->persistent || policy->even_deny_root ||
        policy->root_override || policy->root_duration)
        return ACCT_INVALID;
    ac_api_fail_settings *pin = calloc(1, sizeof(*pin));
    if (!pin)
        return ACCT_LIMIT;
    pin->fd = fd;
    acct_rc rc = ACCT_DENIED;
    if (ad_fail_source(fd, &pin->original) && (!explicit_file || pin->original.conf.inode)) {
        rc = compatible(&pin->original.conf, policy, bad_line) ? ac_api_fail_current(pin)
                                                               : ACCT_CONFLICT;
    }
    if (rc != ACCT_OK)
        ac_api_fail_unpin(&pin);
    *out = pin;
    return rc;
}
