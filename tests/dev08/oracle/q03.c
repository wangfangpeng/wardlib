/* Compile once per public header/library pair. q03.py supplies synthetic
 * fixtures and a relative path. Do not fall back to system configuration. */
#include <stddef.h>
#include <pwquality.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    if (argc != 2 || !argv[1][0] || argv[1][0] == '/')
        return 1;
    pwquality_settings_t *s = pwquality_default_settings();
    if (!s)
        return 1;
    if (pwquality_set_int_value(s, PWQ_SETTING_MIN_LENGTH, 9)) {
        pwquality_free_settings(s);
        return 1;
    }
    void *aux = NULL;
    int code = pwquality_read_config(s, argv[1], &aux);
    int value = 0;
    int failed = pwquality_get_int_value(s, PWQ_SETTING_MIN_LENGTH, &value);
    char buffer[PWQ_MAX_ERROR_MESSAGE_LEN];
    const char *detail = aux ? pwquality_strerror(buffer, sizeof(buffer), code, aux) : "";
    if (!detail || printf("%d %d <%s>\n", code, value, detail) < 0)
        failed = 1;
    pwquality_free_settings(s);
    return failed != 0;
}
