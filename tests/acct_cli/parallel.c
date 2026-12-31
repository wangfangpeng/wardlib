#include "api_store.h"
#include "ward_test.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* All plans are prepared against epoch 1 before any competing write.
 * Keep separate library handles, borrowed input and outputs per thread. */
enum { WORKERS = 16, READS = 64 };
typedef struct {
    const acct_config *cfg;
    acct_id id;
    unsigned index;
    acct_rc rc;
    acct_result outcome;
    int ready, reads;
} task;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static int arrived, generation;

static void meet(void)
{
    pthread_mutex_lock(&mutex);
    int start = generation;
    if (++arrived == WORKERS) {
        ++generation;
        arrived = 0;
        pthread_cond_broadcast(&condition);
    }
    while (generation == start)
        pthread_cond_wait(&condition, &mutex);
    pthread_mutex_unlock(&mutex);
}

static acct_rc sample(void *ctx, acct_actor *out)
{
    *out = *(const acct_actor *)ctx;
    return ACCT_OK;
}

static void *worker(void *ctx)
{
    task *t = ctx;
    acct_domain *d = NULL;
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_actor a = *(const acct_actor *)t->cfg->context;
    acct_query q = {.id = t->id};
    char name[24];
    int n = snprintf(name, sizeof(name), "team%u", t->index);
    ac_change edit = {.kind = AC_GROUP_CREATE, .name = {name, (size_t)n}, .id = 2500 + t->index};
    acct_intent in = {t->id, 1, &edit, 1};
    if (n > 0 && (size_t)n < sizeof(name) && acct_open(t->cfg, &d) == ACCT_OK &&
        acct_snapshot(d, &a, &q, &v) == ACCT_OK && acct_prepare(d, &a, v, &in, &p) == ACCT_OK)
        t->ready = 1;
    acct_view_drop(&v);
    meet();
    if (t->ready)
        t->rc = acct_apply(d, &a, &p, &t->outcome);
    acct_plan_drop(&p);
    acct_close(&d);
    meet();
    for (int i = 0; i < READS; ++i) {
        acct_summary s;
        if (acct_workspace_status(t->cfg->fd, &s) == ACCT_OK && s.epoch == 2 && s.group_rows == 2 &&
            s.accounts == 1)
            ++t->reads;
    }
    return NULL;
}

int main(void)
{
    int fd = open(".", O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(fd >= 0 && ac_api_store_init(fd, 1) == ACCT_OK);
    acct_actor a = {.grant = 42,
                    .session = 5,
                    .service = 6,
                    .now = 5,
                    .expires = 100,
                    .allowed = AC_API_ALL,
                    .role = ACCT_ADMIN};
    acct_config cfg = {
        .fd = fd, .gshadow = 1, .current = sample, .context = &a, .retention = 2, .recipients = 1};
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&cfg, &d) == ACCT_OK);
    task t[WORKERS] = {0};
    pthread_t th[WORKERS];
    for (unsigned i = 0; i < WORKERS; ++i) {
        acct_scope scope = {.request = i + 1, .until = 50, .mask = AC_API_BIT(AC_GROUP_CREATE)};
        t[i].cfg = &cfg;
        t[i].index = i;
        WARD_CHECK(acct_issue_op(d, &a, &scope, &t[i].id) == ACCT_OK);
    }
    for (unsigned i = 0; i < WORKERS; ++i)
        WARD_CHECK(!pthread_create(&th[i], NULL, worker, &t[i]));
    for (unsigned i = 0; i < WORKERS; ++i)
        WARD_CHECK(!pthread_join(th[i], NULL));
    int committed = 0;
    acct_id winner = {0};
    for (unsigned i = 0; i < WORKERS; ++i) {
        WARD_CHECK(t[i].ready && t[i].reads == READS);
        acct_result status;
        WARD_CHECK(acct_lookup(d, &a, &t[i].id, &status) == ACCT_OK);
        if (t[i].rc == ACCT_OK) {
            WARD_CHECK(t[i].outcome.phase == ACCT_NEW && status.phase == ACCT_NEW &&
                       status.epoch == 2);
            ++committed;
            winner = t[i].id;
        } else {
            WARD_CHECK(t[i].rc == ACCT_BUSY || t[i].rc == ACCT_CONFLICT);
            WARD_CHECK(status.phase == ACCT_RESERVED);
            WARD_CHECK(acct_cancel_op(d, &a, &t[i].id, &status) == ACCT_OK &&
                       status.phase == ACCT_OLD);
        }
    }
    WARD_CHECK(committed == 1);
    a.role = ACCT_DELIVER;
    a.recipient = 1;
    a.allowed = 0;
    acct_event e;
    WARD_CHECK(acct_notify_next(d, &a, &e) == ACCT_OK &&
               !memcmp(&e.id.id, &winner, sizeof(winner)));
    WARD_CHECK(acct_notify_ack(d, &a, &e.id) == ACCT_OK);
    WARD_CHECK(acct_notify_next(d, &a, &e) == ACCT_NOT_FOUND);
    acct_close(&d);
    printf("%d competing plans, %d commit, %d consistent reads\n", WORKERS, committed,
           WORKERS * READS);
    return close(fd);
}
