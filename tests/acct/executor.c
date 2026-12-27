#include "executor.h"
#include "ward_test.h"

#include <string.h>

/* Two independently observable moments. The stream never carries a real
 * account, user text or a credential. The executor has no settlement hook. */
typedef enum { NORMAL, STALL, TIMEOUT, BROKEN, ZERO, OVERSIZE, BAD_EOF } fault;
typedef struct {
    ac_exec_intent intent;
    ac_exec_grant grant[2];
    ac_exec_sample sample[2];
    ac_exec_lookup grants[2], samples[2];
    unsigned lookups, observes, pulls, interrupts;
    fault io_fault;
    unsigned char frame[AC_EXEC_HEADER + AC_EXEC_LENGTH + 4];
    size_t chunk, length, pos;
} fixture;

static ac_exec_lookup lookup(void *ctx, uint64_t request, ac_exec_grant *out)
{
    fixture *f = ctx;
    if (request != f->intent.request)
        return AC_EX_UNAVAILABLE;
    unsigned i = f->lookups++ ? 1 : 0;
    *out = f->grant[i];
    return f->grants[i];
}

static ac_exec_lookup observe(void *ctx, uint64_t request, ac_exec_sample *out)
{
    fixture *f = ctx;
    if (request != f->intent.request)
        return AC_EX_UNAVAILABLE;
    unsigned i = f->observes++ ? 1 : 0;
    *out = f->sample[i];
    return f->samples[i];
}

static ac_exec_io pull(void *ctx, uint64_t deadline, unsigned char *buf, size_t capacity,
                       size_t *used)
{
    fixture *f = ctx;
    ++f->pulls;
    if (deadline != f->grant[0].expires || !capacity || capacity > AC_EXEC_HEADER)
        return AC_EX_ERROR;
    if (f->interrupts) {
        --f->interrupts;
        return AC_EX_AGAIN;
    }
    if (f->pos >= AC_EXEC_HEADER) {
        switch (f->io_fault) {
        case STALL:
            return AC_EX_AGAIN;
        case TIMEOUT:
            return AC_EX_TIMEOUT;
        case BROKEN:
            return AC_EX_ERROR;
        case ZERO:
            return AC_EX_DATA;
        case OVERSIZE:
            *used = capacity + 1;
            return AC_EX_DATA;
        case BAD_EOF:
            *used = 1;
            return AC_EX_EOF;
        default:
            break;
        }
    }
    if (f->pos == f->length)
        return AC_EX_EOF;
    size_t n = f->length - f->pos;
    if (n > capacity)
        n = capacity;
    if (n > f->chunk)
        n = f->chunk;
    memcpy(buf, f->frame + f->pos, n);
    f->pos += n;
    *used = n;
    return AC_EX_DATA;
}

static void put64(unsigned char *dst, uint64_t n)
{
    for (unsigned i = 0; i < 8; ++i)
        dst[i] = (unsigned char)(n >> (8 * i));
}

static void frame(fixture *f, size_t n)
{
    unsigned char *p = f->frame;
    p[0] = 'A';
    p[1] = 'C';
    p[2] = '8';
    p[3] = 1;
    p[4] = (unsigned char)n;
    p[5] = (unsigned char)(n >> 8);
    put64(p + 8, f->intent.request);
    put64(p + 16, f->intent.operation);
    put64(p + 24, f->sample[0].current.actor.service);
    put64(p + 32, f->sample[0].current.actor.session);
    memset(p + AC_EXEC_HEADER, AC_EXEC_MARK, n);
    p[AC_EXEC_HEADER + n] = 0;
    f->length = AC_EXEC_HEADER + n + 1;
}

static ac_executor setup(fixture *f, ac_exec_use use)
{
    *f = (fixture){.chunk = AC_EXEC_HEADER};
    ac_owner owner = {{1, 2, 3}, 4, 5};
    f->intent = (ac_exec_intent){use, owner, UINT64_C(1) << 60, UINT64_C(1) << 50};
    ac_exec_actor actor = {owner, 23, 47, 12, 91, 62, 100, 0, 7, 9};
    if (use == AC_EXEC_GROUP_VIEW) {
        actor.ruid = 71;
        actor.euid = actor.ruid;
        ++actor.actor.serial;
    }
    if (use == AC_EXEC_ADMIN_QUERY || use == AC_EXEC_ADMIN_CLEAR || use == AC_EXEC_LOCAL_FINAL) {
        actor.ruid = 0;
        ++actor.actor.serial;
    }
    ac_exec_binding b = {f->intent, actor, 8, 7, 6, 5, 4, 100};
    for (unsigned i = 0; i < 2; ++i) {
        f->sample[i] = (ac_exec_sample){b, 100 + i, 1, 1, 0, 9, 0640, 9};
        f->grant[i] = (ac_exec_grant){b, 1, 90, 200};
        f->grants[i] = f->samples[i] = AC_EX_FOUND;
    }
    frame(f, 3);
    return (ac_executor){f, lookup, observe, use == AC_EXEC_SELF_PIPE ? pull : NULL, 0, 0};
}

static int stream(void)
{
    fixture f;
    const size_t lengths[] = {0, 1, 39, 40, 41, 511, 512, 513};
    for (unsigned i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        for (size_t chunk = 1; chunk <= AC_EXEC_HEADER; ++chunk) {
            ac_executor e = setup(&f, AC_EXEC_SELF_PIPE);
            f.chunk = chunk;
            f.interrupts = 2;
            frame(&f, lengths[i]);
            ac_exec_rc expect = lengths[i] <= AC_EXEC_LENGTH ? AC_EXEC_READ_CHECKED : AC_EXEC_LIMIT;
            WARD_CHECK(ac_exec_run(&e, &f.intent) == expect);
            WARD_CHECK(f.observes == (expect == AC_EXEC_READ_CHECKED ? 2u : 1u));
            WARD_CHECK(f.pos == (expect == AC_EXEC_READ_CHECKED ? f.length : AC_EXEC_HEADER));
            unsigned pulls = f.pulls;
            WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_REPLAY && f.pulls == pulls);
        }
    }
    for (unsigned retries = 9; retries <= AC_EXEC_RETRIES + 1; ++retries) {
        ac_executor e = setup(&f, AC_EXEC_SELF_PIPE);
        frame(&f, AC_EXEC_LENGTH);
        f.chunk = 1;
        f.interrupts = retries;
        if (retries <= AC_EXEC_RETRIES) {
            WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_READ_CHECKED);
            WARD_CHECK(f.pulls == AC_EXEC_HEADER + AC_EXEC_LENGTH + 2 + retries);
        } else {
            WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_LATE);
            WARD_CHECK(f.pulls == retries && !f.pos);
        }
    }
    /* Every possible early close, including the last byte. */
    for (size_t n = 0; n <= AC_EXEC_HEADER + AC_EXEC_LENGTH; ++n) {
        ac_executor e = setup(&f, AC_EXEC_SELF_PIPE);
        frame(&f, AC_EXEC_LENGTH);
        f.length = n;
        WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_TRUNCATED);
        WARD_CHECK(f.observes == 1 && e.last_request == f.intent.request);
    }
    for (unsigned i = 0; i < AC_EXEC_HEADER; ++i) {
        if (i == 4 || i == 5)
            continue;
        ac_executor e = setup(&f, AC_EXEC_SELF_PIPE);
        f.frame[i] ^= 1;
        WARD_CHECK(ac_exec_run(&e, &f.intent) == (i < 8 ? AC_EXEC_FORMAT : AC_EXEC_DENIED));
    }
    ac_executor e = setup(&f, AC_EXEC_SELF_PIPE);
    f.frame[4] = 0xff;
    f.frame[5] = 0xff;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_LIMIT);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.frame[AC_EXEC_HEADER + 1] = 0;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_FORMAT);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.frame[f.length - 1] = AC_EXEC_MARK;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_FORMAT);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    frame(&f, AC_EXEC_LENGTH);
    f.frame[f.length++] = 0;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_FORMAT);
    return 0;
}

static int io_errors(void)
{
    fixture f;
    const fault faults[] = {STALL, TIMEOUT, BROKEN, ZERO, OVERSIZE, BAD_EOF};
    for (unsigned i = 0; i < sizeof(faults) / sizeof(faults[0]); ++i) {
        ac_executor e = setup(&f, AC_EXEC_SELF_PIPE);
        f.io_fault = faults[i];
        WARD_CHECK(ac_exec_run(&e, &f.intent) == (i < 2 ? AC_EXEC_LATE : AC_EXEC_IO));
        WARD_CHECK(f.pulls == (faults[i] == STALL ? AC_EXEC_RETRIES + 2 : 2));
        WARD_CHECK(f.observes == 1 && e.last_operation == f.intent.operation);
        unsigned calls = f.pulls;
        f.io_fault = NORMAL;
        WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_REPLAY && f.pulls == calls);
    }
    return 0;
}

static int uses(void)
{
    fixture f;
    ac_executor e = setup(&f, AC_EXEC_SELF_CHANGE);
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_WRITE_CHECKED && !f.pulls);
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_REPLAY);
    e = setup(&f, AC_EXEC_ADMIN_QUERY);
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_READ_CHECKED && !f.pulls);
    e = setup(&f, AC_EXEC_ADMIN_CLEAR);
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_WRITE_CHECKED && !f.pulls);
    e = setup(&f, AC_EXEC_LOCAL_FINAL);
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_WRITE_CHECKED && !f.pulls);
    e = setup(&f, AC_EXEC_LOCAL_FINAL);
    f.grant[1].scope.intent.use = AC_EXEC_ADMIN_CLEAR;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED && !f.pulls);
    e = setup(&f, AC_EXEC_DELEGATE);
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED && !f.lookups);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    e.pull = NULL;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED);
    e = setup(&f, AC_EXEC_ADMIN_CLEAR);
    e.pull = pull;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED && !f.pulls);
    e = setup(&f, AC_EXEC_LOCAL_FINAL);
    e.pull = pull;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED && !f.pulls && !f.lookups);
    e = setup(&f, AC_EXEC_GROUP_VIEW);
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_READ_CHECKED && !f.pulls);
    /* Deny even when lookup and sample agree on unsafe metadata. */
#define REJECT(use, field, value)                                                                  \
    do {                                                                                           \
        e = setup(&f, use);                                                                        \
        f.sample[0].field = value;                                                                 \
        f.grant[0].scope = f.sample[0].current;                                                    \
        WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED);                                  \
        WARD_CHECK(!f.pulls && !e.last_request && !e.last_operation);                              \
    } while (0)
    REJECT(AC_EXEC_GROUP_VIEW, mode, 0600);
    REJECT(AC_EXEC_GROUP_VIEW, mode, 0660);
    REJECT(AC_EXEC_GROUP_VIEW, file_uid, 1);
    REJECT(AC_EXEC_GROUP_VIEW, file_gid, 0);
    REJECT(AC_EXEC_GROUP_VIEW, shadow_gid, 0);
    REJECT(AC_EXEC_GROUP_VIEW, current.actor.egid, 8);
    REJECT(AC_EXEC_GROUP_VIEW, current.actor.euid, 0);
    REJECT(AC_EXEC_ADMIN_CLEAR, current.actor.ruid, 7);
    REJECT(AC_EXEC_LOCAL_FINAL, current.actor.ruid, 7);
    REJECT(AC_EXEC_LOCAL_FINAL, current.actor.euid, 7);
    REJECT(AC_EXEC_ADMIN_QUERY, current.actor.euid, 7);
    REJECT(AC_EXEC_SELF_CHANGE, current.actor.euid, 100);
    REJECT(AC_EXEC_SELF_PIPE, actor_matches, 2);
    REJECT(AC_EXEC_SELF_PIPE, target_matches, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.actor.account, 11);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.actor.serial, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.actor.domain.root, 11);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.ruid, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.ruid, UINT32_MAX);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.euid, UINT32_MAX);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.rgid, UINT32_MAX);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.egid, UINT32_MAX);
    REJECT(AC_EXEC_SELF_PIPE, current.target_uid, UINT32_MAX);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.pid, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.birth, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.principal, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.service, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.actor.session, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.boot, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.epoch, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.config, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.credential, 0);
    REJECT(AC_EXEC_SELF_PIPE, current.runtime, 0);
#undef REJECT
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.sample[0].current.actor.actor.serial++;
    f.sample[0].current.actor.ruid++;
    f.grant[0].scope = f.sample[0].current;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED && !f.pulls);
    return 0;
}

static int revalidation(void)
{
    fixture f;
    ac_executor e;
    /* Compare fresh observations to the original binding even if a new grant
     * matches the substitute process, identity, session or account version. */
#define CHANGED(field)                                                                             \
    do {                                                                                           \
        e = setup(&f, AC_EXEC_ADMIN_CLEAR);                                                        \
        ++f.sample[1].current.field;                                                               \
        f.grant[1].scope = f.sample[1].current;                                                    \
        WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_CHANGED);                                 \
        WARD_CHECK(f.lookups == 2 && f.observes == 2 && !f.pulls);                                 \
    } while (0)
    CHANGED(actor.pid);
    CHANGED(actor.birth);
    CHANGED(actor.actor.serial);
    CHANGED(actor.actor.account);
    CHANGED(actor.principal);
    CHANGED(actor.service);
    CHANGED(actor.session);
    CHANGED(actor.rgid);
    CHANGED(actor.egid);
    CHANGED(boot);
    CHANGED(epoch);
    CHANGED(config);
    CHANGED(credential);
    CHANGED(runtime);
    CHANGED(target_uid);
#undef CHANGED
#define MISMATCH(field)                                                                            \
    do {                                                                                           \
        e = setup(&f, AC_EXEC_SELF_CHANGE);                                                        \
        ++f.grant[1].scope.field;                                                                  \
        WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED);                                  \
    } while (0)
    MISMATCH(intent.target.domain.root);
    MISMATCH(intent.target.domain.ns);
    MISMATCH(intent.target.domain.id);
    MISMATCH(intent.target.serial);
    MISMATCH(intent.target.account);
    MISMATCH(intent.request);
    MISMATCH(intent.operation);
    MISMATCH(actor.ruid);
    MISMATCH(actor.euid);
#undef MISMATCH
    e = setup(&f, AC_EXEC_ADMIN_CLEAR);
    f.grant[0].scope.intent.use = AC_EXEC_ADMIN_QUERY;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED && !f.observes);
    e = setup(&f, AC_EXEC_ADMIN_CLEAR);
    f.grant[1].serial++;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_CHANGED);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    ++f.grant[1].issued;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_CHANGED);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    ++f.grant[1].expires;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_CHANGED);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.sample[1].mono = 99;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_CHANGED);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.sample[1].mono = f.grant[1].expires;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_LATE && f.pulls);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.sample[0].mono = f.grant[0].issued - 1;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_LATE && !f.pulls);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.sample[0].mono = f.grant[0].issued;
    f.sample[1].mono = f.grant[1].expires - 1;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_READ_CHECKED);
    e = setup(&f, AC_EXEC_ADMIN_CLEAR);
    f.grants[1] = AC_EX_ABSENT;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED);
    f.grants[1] = AC_EX_FOUND;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_REPLAY);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.samples[1] = AC_EX_ABSENT;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.samples[1] = AC_EX_UNAVAILABLE;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_IO && f.pulls);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.grants[0] = AC_EX_UNAVAILABLE;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_IO && !f.pulls);
    return 0;
}

static int invalid(void)
{
    fixture f;
    ac_executor e = setup(&f, AC_EXEC_SELF_PIPE);
    WARD_CHECK(ac_exec_run(NULL, &f.intent) == AC_EXEC_INVALID);
    WARD_CHECK(ac_exec_run(&e, NULL) == AC_EXEC_INVALID);
    e.lookup = NULL;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_INVALID);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    e.observe = NULL;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_INVALID);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    e.last_request = 1;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_INVALID);
    e.last_operation = f.intent.operation;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_REPLAY && !f.pulls);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.grant[0].serial = 0;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED && !f.pulls);
    e = setup(&f, AC_EXEC_SELF_PIPE);
    f.grant[0].issued = 0;
    WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_DENIED && !f.pulls);
#define BAD(field, value)                                                                          \
    do {                                                                                           \
        e = setup(&f, AC_EXEC_SELF_PIPE);                                                          \
        f.intent.field = value;                                                                    \
        WARD_CHECK(ac_exec_run(&e, &f.intent) == AC_EXEC_INVALID && !f.lookups);                   \
    } while (0)
    BAD(use, AC_EXEC_NONE);
    BAD(use, AC_EXEC_END);
    BAD(target.domain.root, 0);
    BAD(target.domain.ns, 0);
    BAD(target.domain.id, 0);
    BAD(target.account, 0);
    BAD(request, 0);
    BAD(operation, 0);
#undef BAD
    return 0;
}

int main(void)
{
    WARD_CHECK(!stream());
    WARD_CHECK(!io_errors());
    WARD_CHECK(!uses());
    WARD_CHECK(!revalidation());
    WARD_CHECK(!invalid());
    return 0;
}
