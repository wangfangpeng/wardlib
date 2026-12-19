/* Negative compile cases. Each build defines exactly one DENY_* selector. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#if defined(DENY_NARROW)
int narrow(size_t length);
int narrow(size_t length)
{
    return length;
}
#elif defined(DENY_VLA)
int main(int argc, char **argv)
{
    (void)argv;
    char bytes[argc + 1];
    return sizeof(bytes) == 0;
}
#elif defined(DENY_PROTOTYPE)
int missing_prototype(void)
{
    return 0;
}
#elif defined(DENY_STRLCPY)
int main(void)
{
    char byte[1];
    return strlcpy(byte, "", sizeof(byte)) != 0;
}
#elif defined(DENY_RANDOM)
int main(void)
{
    return arc4random() == 0;
}
#else
#error Missing negative test selector
#endif
