#ifndef WARD_ACCT_ARCHIVE_RELEASE_FIXTURE_H
#define WARD_ACCT_ARCHIVE_RELEASE_FIXTURE_H

#include "archive_home_fixture.h"

static acct_rc home_release(home_case *f, acct_id original, uint64_t request,
                            ac_archive_release_result *out)
{
    ac_archive_home_access access = home_access(f, original, AC_HOME_RELEASE);
    return acct_archive_home_release(f->d, original, &access, request, 500, out);
}
#endif
