#include "quality.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Literal results observed with the C locale, indexed by -status. */
static const char *const messages[] = {
    "Unknown error",
    "Fatal failure",
    "Bad integer value",
    "Opening the configuration file failed",
    "The configuration file is malformed",
    "Unknown setting",
    "Setting is not of integer type",
    "Setting is not of string type",
    "Memory allocation error",
    "The password is too similar to the old one",
    "The password contains too few digits",
    "The password contains too few uppercase letters",
    "The password contains too few lowercase letters",
    "The password contains too few non-alphanumeric characters",
    "The password is too short",
    "The password is a palindrome",
    "The password differs with case changes only",
    "The password is just rotated old one",
    "The password does not contain enough character classes",
    "The password contains too many same characters consecutively",
    "No password supplied",
    "The password is the same as the old one",
    "The password fails the dictionary check",
    "Cannot obtain random numbers from the RNG device",
    "Password generation failed - required entropy too low for settings",
    "The password contains the user name in some form",
    "The password contains words from the real name of the user in some form",
    "The password contains too many characters of the same class consecutively",
    "The password contains forbidden words in some form",
    "The password contains too long of a monotonic character sequence"};

/* Only names, public bounds and literal dictionary diagnostics are eligible.
 * Do not put request data in this object. Ownership passes to strerror. */
int q_detail(void **result, int code, const char *text, unsigned bound)
{
    if (!result)
        return code;
    *result = NULL;
    const char *format;
    switch (code) {
    case PWQ_ERROR_INTEGER:
        format = "Bad integer value of setting - %s";
        break;
    case PWQ_ERROR_UNKNOWN_SETTING:
        format = "Unknown setting - %s";
        break;
    case PWQ_ERROR_CRACKLIB_CHECK:
        format = "The password fails the dictionary check - %s";
        break;
    case PWQ_ERROR_MIN_DIGITS:
        format = "The password contains less than %u digits";
        break;
    case PWQ_ERROR_MIN_UPPERS:
        format = "The password contains less than %u uppercase letters";
        break;
    case PWQ_ERROR_MIN_LOWERS:
        format = "The password contains less than %u lowercase letters";
        break;
    case PWQ_ERROR_MIN_OTHERS:
        format = "The password contains less than %u non-alphanumeric characters";
        break;
    case PWQ_ERROR_MIN_CLASSES:
        format = "The password contains less than %u character classes";
        break;
    case PWQ_ERROR_MIN_LENGTH:
        format = "The password is shorter than %u characters";
        break;
    case PWQ_ERROR_MAX_CONSECUTIVE:
        format = "The password contains more than %u same characters consecutively";
        break;
    case PWQ_ERROR_MAX_CLASS_REPEAT:
        format = "The password contains more than %u characters of the same class consecutively";
        break;
    case PWQ_ERROR_MAX_SEQUENCE:
        format = "The password contains monotonic sequence longer than %u characters";
        break;
    default:
        return code;
    }
    char *msg = malloc(PWQ_MAX_ERROR_MESSAGE_LEN);
    if (!msg)
        return PWQ_ERROR_MEM_ALLOC;
    int count;
    if (code == PWQ_ERROR_INTEGER || code == PWQ_ERROR_UNKNOWN_SETTING ||
        code == PWQ_ERROR_CRACKLIB_CHECK)
        count = snprintf(msg, PWQ_MAX_ERROR_MESSAGE_LEN, format, text ? text : "");
    else
        count = snprintf(msg, PWQ_MAX_ERROR_MESSAGE_LEN, format, bound);
    if (count < 0) {
        free(msg);
        return PWQ_ERROR_FATAL_FAILURE;
    }
    *result = msg;
    return code;
}

const char *pwquality_strerror(char *buffer, size_t capacity, int status, void *detail)
{
    if (!detail)
        return messages[status < 0 && status >= PWQ_ERROR_MAX_SEQUENCE ? -status : 0];
    if (!buffer || !capacity) {
        static _Thread_local char fallback[PWQ_MAX_ERROR_MESSAGE_LEN];
        buffer = fallback;
        capacity = sizeof(fallback);
    }
    if (capacity) {
        size_t len = strlen(detail);
        if (len >= capacity)
            len = capacity - 1;
        memcpy(buffer, detail, len);
        buffer[len] = 0;
    }
    free(detail);
    return buffer;
}
