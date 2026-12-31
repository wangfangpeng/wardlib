#ifndef WARD_ACCT_API_DELEGATE_H
#define WARD_ACCT_API_DELEGATE_H

#include "identity.h"

/* Private one-operation policy for a simulated group administrator.
 * The receipt carries these seven numeric words only for this role.
 * The workspace, action, issuing epoch, session and request are already
 * bound by the enclosing frame and the normal receipt. */
typedef struct {
    uint64_t admin, admin_serial, member, member_serial, gid, generation;
    uint32_t real_uid, member_uid;
} ac_member_stamp;

typedef struct {
    ac_member_stamp stamp;
    ac_domain domain;
    uint64_t epoch, mask, request, until, grant, service, session;
    uint32_t effective_uid;
} ac_member_grant;

int ad_member_valid(const ac_member_stamp *s, uint64_t epoch, uint64_t issued);
int ad_member_same(const ac_member_stamp *a, const ac_member_stamp *b);

#endif
