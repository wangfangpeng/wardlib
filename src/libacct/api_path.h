#ifndef WARD_ACCT_API_PATH_H
#define WARD_ACCT_API_PATH_H
/* Only for explicit CLI workspaces. The returned descriptor is caller-owned. */
int ac_api_workspace(const char *path);
/* Only the fixed image/etc under the open synthetic outer workspace. */
int ac_api_prefix(int outer, int *missing);
#endif
