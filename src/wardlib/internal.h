#ifndef WARD_ENGINE_INTERNAL_H
#define WARD_ENGINE_INTERNAL_H
#include "engine.h"
#include <pthread.h>

struct ward_snapshot {
    ward_ctx_t *owner;
    uint64_t generation;
    ward_loader_t provider;
    size_t readers, bytes;
    ward_resource_t entries[WARD_DICT_MAX];
};

typedef struct {
    char name[WARD_NAME_CAP];
    size_t length;
    int optional;
} ward_registration_t;

struct ward_ctx {
    ward_policy_t policy;
    ward_registration_t registered[WARD_DICT_MAX];
    size_t count, budget;
    /* All mutable fields below use the same short critical section. Busy
     * spans staging, publication and reclamation, including provider calls. */
    pthread_mutex_t mutex;
    int sealed, busy;
    size_t resident, retired;
    ward_snapshot_t *current;
};

void ward_snapshot_dispose(ward_snapshot_t *snapshot);
#endif
