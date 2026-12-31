/* AC-08 transport only. The two ordinary processes exchange a fixed A5
 * fixture. The metadata below is synthetic and never changes OS privileges. */
#include "api_channel.h"
#include "ward_test.h"
#include <fcntl.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    int fd;
    ac_exec_grant grant;
    unsigned seen;
    int withdraw;
} monitor;

static ac_exec_lookup lookup(void *ctx, uint64_t number, ac_exec_grant *out)
{
    monitor *m = ctx;
    if (number != m->grant.scope.intent.request)
        return AC_EX_ABSENT;
    *out = m->grant;
    return AC_EX_FOUND;
}

static ac_exec_lookup observe(void *ctx, uint64_t number, ac_exec_sample *out)
{
    monitor *m = ctx;
    if (number != m->grant.scope.intent.request || (++m->seen == 2 && m->withdraw))
        return AC_EX_ABSENT;
    *out = (ac_exec_sample){.current = m->grant.scope,
                            .mono = ac_api_millis(),
                            .actor_matches = 1,
                            .target_matches = 1};
    return AC_EX_FOUND;
}

static ac_exec_io pull(void *ctx, uint64_t deadline, unsigned char *out, size_t capacity,
                       size_t *used)
{
    return ac_api_pull(((monitor *)ctx)->fd, deadline, out, capacity > 7 ? 7 : capacity, used);
}

static int probe(size_t n, int withdraw, ac_exec_rc expected)
{
    int fds[2];
    WARD_CHECK(pipe(fds) == 0);
    int rd = fds[0], wr = fds[1];
    unsigned char p[AC_EXEC_HEADER + 5] = {'A', 'C', '8', 1, 3};
    p[8] = 11;
    p[16] = 12;
    p[24] = 13;
    p[32] = 14;
    memset(p + AC_EXEC_HEADER, AC_EXEC_MARK, 3);
    unsigned char byte;
    size_t used = 9;
    WARD_CHECK(ac_api_pull(rd, 1, &byte, 1, &used) == AC_EX_ERROR && !used);
    WARD_CHECK(!fcntl(rd, F_SETFL, O_NONBLOCK) && !fcntl(rd, F_SETFD, FD_CLOEXEC));
    WARD_CHECK(ac_api_pull(rd, ac_api_millis(), &byte, 1, &used) == AC_EX_TIMEOUT && !used);
    WARD_CHECK(ac_api_pull(rd, ac_api_millis() + 3, &byte, 1, &used) == AC_EX_TIMEOUT && !used);
    pid_t child = fork();
    WARD_CHECK(child >= 0);
    if (!child) {
        close(rd);
        ssize_t sent = write(wr, p, n);
        close(wr);
        _exit(sent == (ssize_t)n ? 0 : 1);
    }
    WARD_CHECK(!close(wr));
    ac_owner owner = {{1, 2, 3}, 4, 5};
    ac_exec_intent intent = {AC_EXEC_SELF_PIPE, owner, 11, 12};
    ac_exec_actor actor = {owner, 21, 22, 23, 13, 14, 1501, 0, 31, 32};
    ac_exec_binding binding = {intent, actor, 1, 2, 3, 4, 5, 1501};
    uint64_t now = ac_api_millis();
    monitor m = {.fd = rd, .grant = {binding, 1, now, now + 5000}, .withdraw = withdraw};
    ac_executor executor = {&m, lookup, observe, pull, 0, 0};
    int status = 0;
    WARD_CHECK(ac_exec_run(&executor, &intent) == expected);
    WARD_CHECK(ac_exec_run(&executor, &intent) == AC_EXEC_REPLAY);
    WARD_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    return close(rd);
}

int main(void)
{
    WARD_CHECK(!probe(44, 0, AC_EXEC_READ_CHECKED));
    WARD_CHECK(!probe(0, 0, AC_EXEC_TRUNCATED));
    WARD_CHECK(!probe(23, 0, AC_EXEC_TRUNCATED));
    WARD_CHECK(!probe(43, 0, AC_EXEC_TRUNCATED));
    WARD_CHECK(!probe(45, 0, AC_EXEC_FORMAT));
    WARD_CHECK(!probe(44, 1, AC_EXEC_DENIED));
    return 0;
}
