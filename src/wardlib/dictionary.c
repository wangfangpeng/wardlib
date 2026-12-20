#include "dictionary.h"
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

typedef struct {
    ward_dictionary_t dict; /* first member, published read only */
    void *mapping;
    size_t size;
    ward_block_t copy;
} owned_dict_t;

static void dispose(void *object)
{
    owned_dict_t *owner = object;
    if (owner->mapping != MAP_FAILED)
        munmap(owner->mapping, owner->size);
    if (owner->copy.data && ward_free_zero(&owner->copy) != WARD_OK) {
        volatile unsigned char *p = owner->copy.data;
        for (size_t i = 0; i < owner->copy.capacity; i++)
            p[i] = 0;
        free(owner->copy.data);
    }
    free(owner);
}

ward_err_t ward_dictionary_load(void *arg, ward_leaf_t leaf, size_t available, size_t payload_limit,
                                ward_resource_t *out)
{
    if (!out)
        return WARD_INVALID;
    *out = (ward_resource_t){0};
    if (!arg || payload_limit > WARD_GROUP_BYTES)
        return WARD_INVALID;
    ward_file_t file;
    ward_err_t e = ward_fs_open_file(*(const ward_dir_t *)arg, leaf, payload_limit, &file);
    if (e != WARD_OK)
        return e == WARD_TOO_LARGE ? WARD_RESOURCE_LIMIT : e;
    size_t size = (size_t)file.info.st_size;
    size_t charge = sizeof(owned_dict_t) + size;
    owned_dict_t *owner = NULL;
    if (!size)
        e = WARD_CORRUPT;
    else if (charge > available)
        e = WARD_BUSY;
    else {
        owner = calloc(1, sizeof(*owner));
        if (!owner)
            e = WARD_NOMEM;
    }
    if (owner) {
        owner->size = size;
        owner->mapping = mmap(NULL, size, PROT_READ, MAP_PRIVATE, file.fd, 0);
        const unsigned char *bytes = owner->mapping;
        if (owner->mapping == MAP_FAILED) {
            ward_blob_t blob;
            charge++; /* read fallback retains one extra byte */
            if (charge > available)
                e = WARD_BUSY;
            else if ((e = ward_fs_read_opened(&file, &blob)) == WARD_OK) {
                owner->copy = blob.block;
                bytes = blob.block.data;
            }
        }
        if (e == WARD_OK)
            e = ward_dictionary_open(bytes, size, &owner->dict);
    }
    if (close(file.fd) < 0 && e == WARD_OK)
        e = WARD_IO;
    if (e != WARD_OK) {
        if (owner)
            dispose(owner);
        return e;
    }
    *out = (ward_resource_t){owner, charge, size, dispose};
    return WARD_OK;
}
