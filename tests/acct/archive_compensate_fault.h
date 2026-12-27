#ifndef WARD_ACCT_ARCHIVE_COMPENSATE_FAULT_H
#define WARD_ACCT_ARCHIVE_COMPENSATE_FAULT_H
#include <unistd.h>

int archive_compensate_unlink(int dir, const char *name, int flags);
#ifdef ACCT_COMPENSATE_REDIRECT
#define unlinkat archive_compensate_unlink
#endif
#endif
