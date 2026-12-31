/* Synthetic private domains only. Ordinary executable users cannot
 * construct the monitor or select a delegated role. */
#include "api_disk.h"
#include "cli/executor.h"
#include "ward_test.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define S(s) ((ac_span){s, sizeof(s) - 1})
#define N(a) (sizeof(a) / sizeof((a)[0]))

static unsigned stop;
enum { REVOKE = 1, SESSION, CUT_DEADLINE, STAMP, UNTRUSTED, REENTER };
void ac_disk_interrupt(unsigned point);
void ac_disk_interrupt(unsigned point)
{
    if (stop == point)
        _exit(64 + (int)point);
}

typedef struct {
    acct_domain *d, *admin;
    acct_actor a, writer;
    acct_config cfg;
    ac_member_grant proof;
    acct_id last;
    uint64_t serial, epoch, request;
    unsigned calls, at, fault;
    acct_rc nested;
} fixture;

static acct_rc current(void *ctx, acct_actor *out)
{
    *out = *(acct_actor *)ctx;
    return ACCT_OK;
}

static acct_rc authority(void *ctx, acct_actor *out)
{
    *out = ((fixture *)ctx)->a;
    return ACCT_OK;
}

static acct_rc member(void *ctx, const acct_actor *actor, ac_member_grant *out)
{
    fixture *f = ctx;
    if (actor->role != ACCT_GROUP_ADMIN)
        return ACCT_DENIED;
    *out = f->proof;
    if (++f->calls == f->at) {
        switch (f->fault) {
        case REVOKE:
            ++f->a.grant;
            break;
        case SESSION:
            ++f->a.session;
            break;
        case CUT_DEADLINE:
            f->a.expires = f->cfg.member.until - 1;
            break;
        case STAMP:
            ++out->stamp.member;
            break;
        case UNTRUSTED:
            return ACCT_NOT_FOUND;
        case REENTER: {
            acct_result r;
            acct_close(&f->d);
            f->nested = acct_lookup(f->d, &f->a, &f->last, &r);
            break;
        }
        default:
            return ACCT_DENIED;
        }
    }
    return ACCT_OK;
}

static int edit(fixture *f, const ac_change *edits, size_t count)
{
    acct_scope scope = {.request = ++f->request, .until = 450, .mask = AC_API_ALL};
    acct_query query = {0};
    acct_view *view = NULL;
    WARD_CHECK(acct_issue_op(f->admin, &f->writer, &scope, &query.id) == ACCT_OK &&
               acct_snapshot(f->admin, &f->writer, &query, &view) == ACCT_OK);
    acct_summary summary;
    WARD_CHECK(acct_status(view, &summary) == ACCT_OK);
    acct_intent intent = {query.id, summary.epoch, edits, count};
    acct_plan *plan = NULL;
    WARD_CHECK(acct_prepare(f->admin, &f->writer, view, &intent, &plan) == ACCT_OK);
    acct_view_drop(&view);
    acct_result r;
    WARD_CHECK(acct_apply(f->admin, &f->writer, &plan, &r) == ACCT_OK && r.phase == ACCT_NEW);
    f->epoch = r.epoch;
    return 0;
}

static int monitor(fixture *f, ac_span name, uint64_t mask)
{
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK &&
               ad_load(s, 0) == ACCT_OK);
    ac_id_snapshot admin, subject;
    WARD_CHECK(ac_id_read(&s->active.ids, S("keeper"), &admin) == AC_ID_OK &&
               ac_id_read(&s->active.ids, name, &subject) == AC_ID_OK);
    ad_sources *sources = malloc(sizeof(*sources));
    WARD_CHECK(sources && ad_sources_read(s->dir, sources) == ACCT_OK);
    f->a.allowed = mask;
    ++f->a.grant;
    f->cfg.member = (ac_member_grant){.stamp = {.admin = admin.target.owner.account,
                                                .admin_serial = admin.target.owner.serial,
                                                .real_uid = admin.target.uid,
                                                .member = subject.target.owner.account,
                                                .member_serial = subject.target.owner.serial,
                                                .member_uid = subject.target.uid,
                                                .gid = 1700,
                                                .generation = sources->generation},
                                      .domain = s->key,
                                      .epoch = s->active.ids.version.epoch,
                                      .mask = mask,
                                      .request = ++f->request,
                                      .until = 400,
                                      .grant = f->a.grant,
                                      .service = f->a.service,
                                      .session = f->a.session};
    free(sources);
    f->serial = s->serial;
    f->epoch = s->active.ids.version.epoch;
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return 0;
}

static acct_rc reopen(fixture *f)
{
    acct_close(&f->d);
    f->proof = f->cfg.member;
    f->calls = 0;
    return acct_open(&f->cfg, &f->d);
}

static int settings(int fd, unsigned width)
{
    char line[] = "MAX_MEMBERS_PER_GROUP 1\n";
    line[sizeof(line) - 3] = (char)('0' + width);
    int file =
        openat(fd, "login.defs", O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_TRUNC, 0600);
    WARD_CHECK(file >= 0 && write(file, line, sizeof(line) - 1) == (ssize_t)(sizeof(line) - 1));
    return close(file);
}

static int start(fixture *f)
{
    char path[] = "delegate.XXXXXX";
    WARD_CHECK(mkdtemp(path));
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, ACCT_GSHADOW) == ACCT_OK && !settings(fd, 1));
    f->writer = (acct_actor){.role = ACCT_ADMIN,
                             .service = 1,
                             .grant = 2,
                             .session = 3,
                             .now = 5,
                             .expires = 500,
                             .allowed = AC_API_COMMANDS};
    f->a = (acct_actor){.role = ACCT_GROUP_ADMIN,
                        .service = 2,
                        .session = 8,
                        .grant = 19,
                        .now = 5,
                        .expires = 500};
    f->cfg = (acct_config){.fd = fd,
                           .gshadow = ACCT_GSHADOW,
                           .retention = 86400,
                           .recipients = 1,
                           .current = current,
                           .context = &f->writer};
    WARD_CHECK(acct_open(&f->cfg, &f->admin) == ACCT_OK);
    ac_change *edits = calloc(7, sizeof(*edits));
    WARD_CHECK(edits);
    edits[0] = (ac_change){.kind = AC_GROUP_CREATE, .name = S("team"), .id = 1700};
    edits[1] = (ac_change){.kind = AC_GROUP_CREATE, .name = S("peergrp"), .id = 1701};
    edits[2] =
        (ac_change){.kind = AC_USER_CREATE, .name = S("keeper"), .id = 1800, .primary = 1701};
    edits[3] =
        (ac_change){.kind = AC_USER_CREATE, .name = S("target"), .id = 1801, .primary = 1701};
    edits[4] = (ac_change){.kind = AC_USER_CREATE, .name = S("other"), .id = 1802, .primary = 1701};
    edits[5] = (ac_change){.kind = AC_GROUP_MEMBERS, .name = S("team"), .value = S("other")};
    edits[6] = (ac_change){.kind = AC_GROUP_ADMINS, .name = S("team"), .value = S("keeper")};
    int rc = edit(f, edits, ACCT_GSHADOW ? 7 : 6);
    free(edits);
    WARD_CHECK(!rc);
    f->cfg.context = f;
    f->cfg.current = authority;
    f->cfg.member_current = member;
    WARD_CHECK(!monitor(f, S("target"), AC_API_MEMBER_ADD));
    return 0;
}

static int finish(fixture *f)
{
    acct_close(&f->d);
    acct_close(&f->admin);
    WARD_CHECK(!f->d && !f->admin);
    return close(f->cfg.fd);
}

static int coverage(fixture *f);
int main(void)
{
    fixture f = {0};
    WARD_CHECK(!start(&f));
    if (ACCT_CORE || !ACCT_GSHADOW) {
        WARD_CHECK(reopen(&f) == ACCT_DENIED && !f.d);
        return finish(&f);
    }
    WARD_CHECK(reopen(&f) == ACCT_OK);
    WARD_CHECK(!coverage(&f));
    WARD_CHECK(!finish(&f));
    return 0;
}

static int equal(ac_span left, ac_span right)
{
    return left.size == right.size && !memcmp(left.data, right.data, left.size);
}

static int check_store(fixture *f, uint64_t serial, uint64_t epoch, ac_span admins, ac_span members)
{
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK &&
               ad_load(s, 0) == ACCT_OK);
    WARD_CHECK(s->serial == serial && s->active.ids.version.epoch == epoch);
    ac_record group, protected;
    WARD_CHECK(ac_image_find(&s->active, AC_GROUP, S("team"), &group, NULL) == AC_ID_OK &&
               ac_image_find(&s->active, AC_GSHADOW, S("team"), &protected, NULL) == AC_ID_OK);
    WARD_CHECK(equal(group.fields[3], members) && equal(protected.fields[3], members) &&
               equal(protected.fields[2], admins));
    WARD_CHECK(s->group_limit == 1 &&
               s->physical_rows == (memchr(members.data, ',', members.size) ? 4u : 3u));
    if (f->last.bytes[0] || ad_unpack(f->last.bytes)) {
        size_t found = 0;
        for (size_t i = 0; i < AD_SLOTS; ++i) {
            const ad_receipt *slot = &s->slots[i];
            if (slot->number != ad_unpack(f->last.bytes + 8))
                continue;
            ++found;
            WARD_CHECK(slot->allowed == f->a.allowed && slot->scope.mask == slot->allowed &&
                       ad_member_same(&slot->member, &f->cfg.member.stamp));
            if (slot->phase == ACCT_NEW)
                WARD_CHECK(slot->changes == 1 &&
                           slot->tables == ((1u << AC_GROUP) | (1u << AC_GSHADOW)) &&
                           slot->outstanding == 1);
            else
                WARD_CHECK(!slot->changes && !slot->tables && !slot->outstanding);
        }
        WARD_CHECK(found == 1);
    }
    WARD_CHECK(ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return 0;
}

static acct_rc plan(fixture *f, acct_plan **p)
{
    ac_change c = {.kind = AC_GROUP_ADD_MEMBER, .name = S("team"), .value = S("target")};
    return ac_api_member_plan(f->d, &f->a, &c, &f->last, p);
}

static int denied(fixture *f)
{
    acct_plan *p = NULL;
    WARD_CHECK(plan(f, &p) != ACCT_OK && !p && !ad_unpack(f->last.bytes));
    return 0;
}

static int grammar(fixture *f)
{
    char *bad[][6] = {{"team"},
                      {"-a"},
                      {"-A", "target", "team"},
                      {"-M", "target", "team"},
                      {"-r", "team"},
                      {"-R", "team"},
                      {"-Q", "/image", "-a", "target", "team"},
                      {"-a", "target", "-d", "other", "team"},
                      {"--members", "target", "team"},
                      {"-A", "other", "-M", "target", "team"},
                      {"-a", "target", "team", "peergrp"},
                      {"-a", "target", "-a", "other", "team"}};
    for (size_t i = 0; i < N(bad); ++i) {
        size_t n = 0;
        while (n < N(bad[i]) && bad[i][n])
            ++n;
        WARD_CHECK(cli_execute(f->d, &f->a, "gpasswd", 0, bad[i], n) == 2);
    }
    char *valid[] = {"-a", "target", "team"};
    WARD_CHECK(cli_execute(f->d, &f->a, "gpasswd", 1, valid, 3) == 2);
    WARD_CHECK(cli_execute(f->d, &f->a, "groupmod", 0, valid, 3) == 2);
    WARD_CHECK(!f->calls);
    char *other[][3] = {{"-a", "target", "peergrp"}, {"-a", "keeper", "team"},
                        {"-a", "root", "team"},      {"-a", "target", "root"},
                        {"-d", "target", "team"},    {"-a", "other", "team"},
                        {"-a", "absent", "team"}};
    for (size_t i = 0; i < N(other); ++i)
        WARD_CHECK(cli_execute(f->d, &f->a, "gpasswd", 0, other[i], 3) == 1);
    acct_scope scope = {.request = 200, .until = 300, .mask = f->a.allowed};
    acct_query q = {0};
    acct_view *v = NULL;
    WARD_CHECK(acct_snapshot(f->d, &f->a, &q, &v) == ACCT_DENIED && !v);
    WARD_CHECK(acct_issue_op(f->d, &f->a, &scope, &q.id) == ACCT_DENIED);
    WARD_CHECK(acct_issue_op(f->admin, &f->writer, &scope, &q.id) == ACCT_DENIED);
    scope.mask = AC_API_BIT(AC_GROUP_ADD_MEMBER);
    WARD_CHECK(acct_issue_op(f->d, &f->a, &scope, &q.id) == ACCT_DENIED);
    ac_change c = {.kind = AC_GROUP_ADMINS, .name = S("team"), .value = S("target")};
    acct_plan *p = NULL;
    WARD_CHECK(ac_api_member_plan(f->d, &f->a, &c, &q.id, &p) == ACCT_DENIED && !p);
    c.kind = AC_GROUP_ADD_MEMBER;
    WARD_CHECK(ac_api_member_plan(f->admin, &f->writer, &c, &q.id, &p) == ACCT_DENIED && !p);
    c.id = 1;
    WARD_CHECK(ac_api_member_plan(f->d, &f->a, &c, &q.id, &p) == ACCT_INVALID && !p);
    WARD_CHECK(!check_store(f, f->serial, f->epoch, S("keeper"), S("other")));
    return 0;
}

static void alter(ac_member_grant *p, unsigned i)
{
    switch (i) {
    case 0:
        ++p->domain.root;
        break;
    case 1:
        ++p->domain.ns;
        break;
    case 2:
        ++p->domain.id;
        break;
    case 3:
        ++p->effective_uid;
        break;
    case 4:
        ++p->grant;
        break;
    case 5:
        ++p->session;
        break;
    case 6:
        ++p->service;
        break;
    case 7:
        ++p->stamp.gid;
        break;
    case 8:
        ++p->stamp.real_uid;
        break;
    case 9:
        ++p->stamp.member_uid;
        break;
    case 10:
        ++p->stamp.generation;
        break;
    case 11:
        ++p->stamp.admin;
        break;
    case 12:
        ++p->stamp.admin_serial;
        break;
    case 13:
        ++p->stamp.member;
        break;
    case 14:
        ++p->stamp.member_serial;
        break;
    case 15:
        ++p->epoch;
        break;
    case 16:
        p->mask = AC_API_MEMBER_REMOVE;
        break;
    case 17:
        ++p->until;
        break;
    case 18:
        ++p->request;
        break;
    }
}

static int authority_cases(fixture *f)
{
    ac_member_grant before = f->cfg.member;
    for (unsigned i = 0; i < 19; ++i) {
        f->proof = before;
        alter(&f->proof, i);
        WARD_CHECK(!denied(f));
    }
    for (unsigned i = 0; i < 17; ++i) {
        f->cfg.member = before;
        alter(&f->cfg.member, i);
        if (reopen(f) == ACCT_OK)
            WARD_CHECK(!denied(f));
    }
    f->cfg.member = before;
    f->cfg.member_current = NULL;
    WARD_CHECK(reopen(f) == ACCT_DENIED && !f->d);
    f->cfg.member_current = member;
    f->a.role = ACCT_ADMIN;
    WARD_CHECK(reopen(f) == ACCT_DENIED && !f->d);
    f->a.role = ACCT_GROUP_ADMIN;
    f->a.allowed = AC_API_ALL;
    WARD_CHECK(reopen(f) == ACCT_DENIED && !f->d);
    f->a.allowed = AC_API_MEMBER_ADD;
    WARD_CHECK(!reopen(f));
    acct_actor saved = f->a;
    for (unsigned at = 1; at <= 2; ++at)
        for (unsigned fault = REVOKE; fault <= UNTRUSTED; ++fault) {
            f->calls = 0;
            f->at = at;
            f->fault = fault;
            WARD_CHECK(!denied(f) && f->calls == at);
            f->a = saved;
        }
    f->at = 0;
    WARD_CHECK(!check_store(f, f->serial, f->epoch, S("keeper"), S("other")));
    return 0;
}

static int transaction(fixture *f)
{
    acct_plan *p = NULL;
    WARD_CHECK(plan(f, &p) == ACCT_OK && p);
    acct_id original = f->last;
    acct_result r;
    acct_query q = {.id = original};
    acct_view *v = NULL;
    WARD_CHECK(acct_snapshot(f->d, &f->a, &q, &v) == ACCT_DENIED && !v);
    WARD_CHECK(acct_lookup(f->d, &f->a, &original, &r) == ACCT_OK && r.phase == ACCT_RESERVED);
    WARD_CHECK(acct_lookup(f->admin, &f->writer, &original, &r) == ACCT_UNKNOWN);
    for (unsigned at = 1; at <= 2; ++at) {
        for (unsigned fault = REVOKE; fault <= UNTRUSTED; ++fault) {
            if (!p)
                WARD_CHECK(plan(f, &p) == ACCT_OK &&
                           !memcmp(&original, &f->last, sizeof(original)));
            acct_actor saved = f->a;
            f->at = at;
            f->calls = 0;
            f->fault = fault;
            WARD_CHECK(acct_apply(f->d, &f->a, &p, &r) == ACCT_DENIED && !p && f->calls == at);
            f->a = saved;
            f->at = 0;
            WARD_CHECK(acct_lookup(f->d, &f->a, &original, &r) == ACCT_OK &&
                       r.phase == ACCT_RESERVED);
        }
    }
    WARD_CHECK(!check_store(f, f->serial + 1, f->epoch, S("keeper"), S("other")));
    WARD_CHECK(plan(f, &p) == ACCT_OK && p);
    f->at = 2;
    f->calls = 0;
    f->fault = REENTER;
    f->nested = ACCT_UNKNOWN;
    WARD_CHECK(acct_apply(f->d, &f->a, &p, &r) == ACCT_OK && r.phase == ACCT_NEW &&
               f->nested == ACCT_BUSY && f->d);
    f->at = 0;
    WARD_CHECK(!reopen(f));
    WARD_CHECK(!check_store(f, f->serial + 1, f->epoch + 1, S("keeper"), S("other,target")));
    WARD_CHECK(acct_lookup(f->d, &f->a, &original, &r) == ACCT_OK && r.phase == ACCT_NEW);
    WARD_CHECK(acct_cancel_op(f->d, &f->a, &original, &r) == ACCT_OK && r.phase == ACCT_NEW);
    ac_member_grant saved = f->cfg.member;
    for (unsigned i = 0; i < 19; ++i) {
        f->cfg.member = saved;
        alter(&f->cfg.member, i);
        if (reopen(f) == ACCT_OK) {
            WARD_CHECK(acct_lookup(f->d, &f->a, &original, &r) == ACCT_UNKNOWN);
            WARD_CHECK(acct_cancel_op(f->d, &f->a, &original, &r) == ACCT_UNKNOWN);
        }
    }
    f->cfg.member = saved;
    WARD_CHECK(!reopen(f) && !denied(f));
    WARD_CHECK(!monitor(f, S("target"), AC_API_MEMBER_REMOVE) && !reopen(f));
    WARD_CHECK(!cli_execute(f->d, &f->a, "gpasswd", 0, (char *[]){"--delete=target", "team"}, 2));
    WARD_CHECK(!check_store(f, f->serial + 1, f->epoch + 1, S("keeper"), S("other")));
    WARD_CHECK(!monitor(f, S("keeper"), AC_API_MEMBER_ADD) && !reopen(f));
    WARD_CHECK(!cli_execute(f->d, &f->a, "gpasswd", 0, (char *[]){"-akeeper", "team"}, 2));
    WARD_CHECK(!check_store(f, f->serial + 1, f->epoch + 1, S("keeper"), S("other,keeper")));
    WARD_CHECK(!monitor(f, S("keeper"), AC_API_MEMBER_REMOVE) && !reopen(f));
    WARD_CHECK(!cli_execute(f->d, &f->a, "gpasswd", 0, (char *[]){"-d", "keeper", "team"}, 3));
    WARD_CHECK(!check_store(f, f->serial + 1, f->epoch + 1, S("keeper"), S("other")));
    f->cfg.member = saved;
    f->a.allowed = saved.mask;
    f->a.grant = saved.grant;
    WARD_CHECK(!reopen(f) && acct_lookup(f->d, &f->a, &original, &r) == ACCT_OK &&
               r.phase == ACCT_NEW && r.epoch == saved.epoch + 1);
    return 0;
}

static int changes(unsigned op)
{
    fixture f = {0};
    WARD_CHECK(!start(&f) && !reopen(&f));
    acct_plan *p = NULL;
    WARD_CHECK(plan(&f, &p) == ACCT_OK && p);
    acct_id original = f.last;
    switch (op) {
    case 0:
        WARD_CHECK(!edit(
            &f, &(ac_change){.kind = AC_GROUP_ADMINS, .name = S("team"), .value = S("other")}, 1));
        break;
    case 1:
        WARD_CHECK(!edit(&f, &(ac_change){.kind = AC_USER_DROP, .name = S("target")}, 1));
        WARD_CHECK(!edit(
            &f,
            &(ac_change){.kind = AC_USER_CREATE, .name = S("target"), .id = 1801, .primary = 1701},
            1));
        break;
    case 2:
        WARD_CHECK(!edit(&f, &(ac_change){.kind = AC_USER_DROP, .name = S("keeper")}, 1));
        WARD_CHECK(!edit(
            &f,
            &(ac_change){.kind = AC_USER_CREATE, .name = S("keeper"), .id = 1800, .primary = 1701},
            1));
        WARD_CHECK(!edit(
            &f, &(ac_change){.kind = AC_GROUP_ADMINS, .name = S("team"), .value = S("keeper")}, 1));
        break;
    case 3:
        WARD_CHECK(!edit(&f, &(ac_change){.kind = AC_GROUP_DROP, .name = S("team")}, 1));
        WARD_CHECK(
            !edit(&f, &(ac_change){.kind = AC_GROUP_CREATE, .name = S("team"), .id = 1700}, 1));
        WARD_CHECK(!edit(
            &f, &(ac_change){.kind = AC_GROUP_ADMINS, .name = S("team"), .value = S("keeper")}, 1));
        break;
    case 4:
        WARD_CHECK(!settings(f.cfg.fd, 2));
        break;
    case 5:
        WARD_CHECK(!edit(&f, &(ac_change){.kind = AC_GROUP_ID, .name = S("team"), .id = 1712}, 1));
        break;
    default:
        return 1;
    }
    acct_result r;
    WARD_CHECK(acct_apply(f.d, &f.a, &p, &r) == ACCT_CONFLICT && !p);
    WARD_CHECK(!reopen(&f) && !denied(&f));
    WARD_CHECK(acct_lookup(f.d, &f.a, &original, &r) == ACCT_OK && r.phase == ACCT_RESERVED);
    WARD_CHECK(acct_cancel_op(f.d, &f.a, &original, &r) == ACCT_OK && r.phase == ACCT_OLD);
    /* Even a policy with a corrected generation cannot restore an old
     * administrator/member principal, deleted group or cancelled request. */
    f.cfg.member.epoch = f.epoch;
    WARD_CHECK(!reopen(&f) && !denied(&f));
    if (op == 0) {
        WARD_CHECK(!monitor(&f, S("target"), AC_API_MEMBER_ADD) && !reopen(&f) && !denied(&f));
    }
    if (op == 1 || op == 2) {
        ++f.cfg.member.request;
        WARD_CHECK(!reopen(&f) && !denied(&f));
        WARD_CHECK(!monitor(&f, S("target"), AC_API_MEMBER_ADD) && !reopen(&f));
        WARD_CHECK(!cli_execute(f.d, &f.a, "gpasswd", 0, (char *[]){"-a", "target", "team"}, 3));
    }
    return finish(&f);
}

static int recover(fixture *f)
{
    acct_config cfg = f->cfg;
    acct_actor m = {
        .role = ACCT_MAINTAIN, .grant = 7, .service = 6, .session = 4, .now = 5, .expires = 500};
    cfg.current = current;
    cfg.context = &m;
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    acct_result r;
    WARD_CHECK(acct_recover(d, &m, &r) == ACCT_OK);
    acct_close(&d);
    return 0;
}

static int restart(unsigned point)
{
    fixture f = {0};
    WARD_CHECK(!start(&f) && !reopen(&f));
    acct_plan *p = NULL;
    WARD_CHECK(plan(&f, &p) == ACCT_OK && p);
    acct_id original = f.last;
    acct_plan_drop(&p);
    acct_close(&f.d);
    pid_t pid = fork();
    WARD_CHECK(pid >= 0);
    if (!pid) {
        if (reopen(&f) != ACCT_OK || plan(&f, &p) != ACCT_OK ||
            memcmp(&original, &f.last, sizeof(original)))
            _exit(2);
        stop = point;
        acct_result r;
        (void)acct_apply(f.d, &f.a, &p, &r);
        _exit(3);
    }
    int status = 0;
    WARD_CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
               WEXITSTATUS(status) == 64 + (int)point);
    WARD_CHECK(!recover(&f) && !recover(&f) && !reopen(&f));
    int before = point == 50 || point == 1;
    acct_result result;
    WARD_CHECK(acct_lookup(f.d, &f.a, &original, &result) == ACCT_OK);
    WARD_CHECK(result.phase == (before ? ACCT_RESERVED : ACCT_NEW) &&
               result.epoch == f.epoch + (before ? 0u : 1u));
    WARD_CHECK(!check_store(&f, f.serial + 1, result.epoch, S("keeper"),
                            before ? S("other") : S("other,target")));
    if (before) {
        WARD_CHECK(acct_cancel_op(f.d, &f.a, &original, &result) == ACCT_OK &&
                   result.phase == ACCT_OLD);
        WARD_CHECK(!denied(&f));
    } else {
        WARD_CHECK(!denied(&f));
        WARD_CHECK(acct_lookup(f.d, &f.a, &original, &result) == ACCT_OK &&
                   result.phase == ACCT_NEW);
    }
    return finish(&f);
}

static int corruption(fixture *f)
{
    ac_api_store *s = NULL;
    WARD_CHECK(ac_api_store_open(&f->cfg, &s) == ACCT_OK && ad_enter(s, 0) == ACCT_OK &&
               ad_load(s, 0) == ACCT_OK);
    ad_receipt *r = NULL;
    for (size_t i = 0; i < AD_SLOTS; ++i)
        if (s->slots[i].scope.request == f->cfg.member.request)
            r = &s->slots[i];
    WARD_CHECK(r && r->phase == ACCT_NEW);
    ad_receipt good = *r;
    for (unsigned i = 0; i < 12; ++i) {
        *r = good;
        switch (i) {
        case 0:
            r->member.admin = 0;
            break;
        case 1:
            r->member.admin_serial = r->epoch;
            break;
        case 2:
            r->member.member = s->active.ids.version.issued + 1;
            break;
        case 3:
            r->member.member_serial = 0;
            break;
        case 4:
            r->member.real_uid = 0;
            break;
        case 5:
            r->member.member_uid = 0;
            break;
        case 6:
            r->member.generation = 0;
            break;
        case 7:
            r->member.gid = 0;
            break;
        case 8:
            r->member.admin = r->member.member;
            break;
        case 9:
            r->changes = 2;
            break;
        case 10:
            r->tables = (1u << AC_GROUP);
            break;
        case 11:
            r->allowed = AC_API_ALL;
            break;
        }
        WARD_CHECK(!ad_encode(s, &s->active));
    }
    *r = good;
    WARD_CHECK(ad_encode(s, &s->active) > 0 && ad_leave(s, ACCT_OK) == ACCT_OK);
    ac_api_store_close(&s);
    return 0;
}

static int coverage(fixture *f)
{
    WARD_CHECK(!grammar(f));
    WARD_CHECK(!authority_cases(f));
    WARD_CHECK(!transaction(f));
    WARD_CHECK(!corruption(f));
    for (unsigned i = 0; i < 6; ++i)
        WARD_CHECK(!changes(i));
    static const unsigned cuts[] = {50, 1, 3, 2, 12, 13, 16, 17, 18, 19, 20};
    for (size_t i = 0; i < N(cuts); ++i)
        WARD_CHECK(!restart(cuts[i]));
    return 0;
}
