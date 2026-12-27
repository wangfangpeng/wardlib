#ifndef WARD_ACCT_USAGE_H
#define WARD_ACCT_USAGE_H

#include "command.h"

/* Private HOST help. ACCT_OK returns immutable static text without the final
 * NUL. ACCT_NOT_FOUND means no help token; continue ordinary parsing only in
 * that case. Other statuses reject the request. No profile or authority. */
acct_rc ac_usage(const ac_span *argv, size_t argc, ac_span *out);

typedef enum {
    AC_USAGE_NONE,
    AC_USAGE_WARNING,
    AC_USAGE_TRUNCATED,
    AC_USAGE_NOTE_END
} ac_usage_note;
typedef enum { AC_MESSAGE_EMPTY, AC_MESSAGE_WARNING, AC_MESSAGE_ERROR } ac_message_kind;
enum { AC_MESSAGE_BYTES = 192 };
typedef struct {
    ac_message_kind kind;
    size_t size; /* excluding the terminating NUL */
    char text[AC_MESSAGE_BYTES];
} ac_usage_message;

/* pwck / grpck only. A nonzero result is always preserved for valid inputs.
 * Every non-OK ac_issue is an error, regardless of the note. A warning is an
 * independent advisory with AC_OK and ACCT_OK. Only such advisories can be
 * silenced. The trusted caller must authorize detailed locations separately. */
acct_rc ac_usage_format(ac_cmd_tool tool, int quiet, acct_rc result, ac_issue issue,
                        ac_usage_note note, ac_usage_message *out);

#endif
