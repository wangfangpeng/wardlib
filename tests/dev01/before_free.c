/* Observe the live allocation before ASan actually deallocates it. */
#include "ward_common.h"
#include "ward_test.h"

#include <sanitizer/allocator_interface.h>
#include <stdlib.h>
#include <string.h>

enum { CAPACITY = 257 };
static _Thread_local const volatile void *watched;
static _Thread_local unsigned calls;
static _Thread_local unsigned residue;

static void on_allocate(const volatile void *unused, size_t length)
{
    (void)unused;
    (void)length;
}

static void on_release(const volatile void *address)
{
    if (address != NULL && address == watched) {
        const volatile unsigned char *bytes = address;
        for (size_t i = 0; i < CAPACITY; ++i) {
            residue |= bytes[i];
        }
        watched = NULL;
        ++calls;
    }
}

int main(void)
{
    WARD_CHECK(__sanitizer_install_malloc_and_free_hooks(on_allocate, on_release) > 0);
    ward_block_t block = {malloc(CAPACITY), CAPACITY};
    WARD_CHECK(block.data != NULL);
    memset(block.data, 0xa5, block.capacity);
    watched = block.data;
    WARD_CHECK(ward_free_zero(&block) == WARD_OK);
    WARD_CHECK(watched == NULL && calls == 1 && residue == 0);
    WARD_CHECK(ward_free_zero(&block) == WARD_OK && calls == 1);
    return 0;
}
