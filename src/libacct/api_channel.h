#ifndef WARD_ACCT_API_CHANNEL_H
#define WARD_ACCT_API_CHANNEL_H
#include "executor.h"

/* Synthetic executor transport. The monitor owns the dedicated read end and
 * all metadata. Deadlines are absolute monotonic milliseconds. No identity,
 * grant, target or capability is ever obtained from the input channel. */
uint64_t ac_api_millis(void);
ac_exec_io ac_api_pull(int fd, uint64_t deadline, unsigned char *out, size_t capacity,
                       size_t *used);
#endif
