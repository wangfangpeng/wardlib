/* Build twice, once against each public header / library pair.
 * For the synthetic score corpus only. No system configuration or dictionary. */
#include <pwquality.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    pwquality_settings_t *s = pwquality_default_settings();
    if (!s || pwquality_set_option(s, "dictcheck=0")) {
        pwquality_free_settings(s);
        return 1;
    }
    char input[128];
    int failed = 0;
    while (!failed && fgets(input, sizeof(input), stdin)) {
        char *lf = strchr(input, '\n');
        if (!lf) {
            failed = 1;
            break;
        }
        *lf = 0;
        for (int m = 6; m <= 12; m++) {
            if (pwquality_set_int_value(s, PWQ_SETTING_MIN_LENGTH, m) ||
                printf("%d%c", pwquality_check(s, input, NULL, NULL, NULL), m == 12 ? '\n' : ' ') <
                    0) {
                failed = 1;
                break;
            }
        }
        volatile char *wipe = input;
        for (size_t i = 0; i < sizeof(input); i++)
            wipe[i] = 0;
    }
    pwquality_free_settings(s);
    return failed || ferror(stdin) || fflush(stdout);
}
