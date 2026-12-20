#ifndef WARD_COMMON_H
#define WARD_COMMON_H

#include <stddef.h>
#include <stdint.h>

/* Private technical status. No public ABI or policy decisions. */
typedef enum {
    WARD_OK = 0,
    WARD_INVALID,
    WARD_EMBEDDED_NUL,
    WARD_OVERFLOW,
    WARD_TOO_LARGE,
    WARD_NOMEM,
    WARD_NOENT,
    WARD_PERM,
    WARD_TRUST,
    WARD_CONCURRENT_MOD,
    WARD_IO,
    WARD_NOSPC,
    WARD_UNCERTAIN,
    WARD_ENTROPY,
    WARD_SINK,
    WARD_INTERNAL,
    WARD_BUSY,
    WARD_UNAVAILABLE,
    WARD_CONFIG,
    WARD_RESOURCE_LIMIT,
    WARD_INVALID_UTF8,
    WARD_CORRUPT,
    WARD_INPUT_LIMIT,
    WARD_CONTEXT_REQUIRED,
    WARD_POLICY_INFEASIBLE,
    WARD_GEN_EXHAUSTED
} ward_err_t;

typedef struct {
    ward_err_t code;
    int saved_errno;
} ward_error_t;

/* Pure mapping: zero maps to OK. Call ward_record_errno only on failure:
 * it treats a missing errno as INTERNAL. Start each operation with {0};
 * a populated code (including a logical error) always wins over cleanup. */
ward_err_t ward_err_from_errno(int saved_errno);
ward_err_t ward_record_errno(ward_error_t *first, int saved_errno);
const char *ward_err_name(ward_err_t code);

/* Exclusive ownership of a positive-capacity malloc-family allocation.
 * The only empty descriptor is {NULL, 0}.
 * Control block and scalar outputs must be disjoint from all data buffers.
 * All lengths, offsets and capacities in this header count bytes. */
typedef struct {
    void *data;
    size_t capacity;
} ward_block_t;

/* A borrowed zero-length range may be NULL. On wipe failure keep ownership. */
ward_err_t ward_memzero(void *data, size_t length);
ward_err_t ward_free_zero(ward_block_t *block);

/* Public length. Empty ranges compare equal. Only use equal on WARD_OK. */
ward_err_t ward_ct_memcmp(const void *a, const void *b, size_t length, int *equal);

/* Valid scalar outputs are zeroed on failure. */
ward_err_t ward_size_add(size_t a, size_t b, size_t *result);
ward_err_t ward_size_mul(size_t a, size_t b, size_t *result);

/* Copy an explicit-length, NUL-free view into a disjoint buffer.
 * Capacity includes the terminator, written excludes it. On failure, a
 * writable destination becomes the empty string, except that overlap or
 * length + 1 overflow leaves both regions unchanged.
 * No UTF-8 or policy checks. */
ward_err_t ward_str_copy(char *dst, size_t capacity, const char *src, size_t length,
                         size_t *written);

/* Width is 2, 4 or 8. Unaligned fields are supported. Failed writes change
 * no bytes. Failed reads reset the scalar output to zero. */
ward_err_t ward_load_le(const void *src, size_t size, size_t offset, size_t width, uint64_t *value);
ward_err_t ward_store_le(void *dst, size_t size, size_t offset, size_t width, uint64_t value);

#endif
