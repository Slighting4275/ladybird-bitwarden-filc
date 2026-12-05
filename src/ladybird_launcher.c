/* Pure C23 (Fil-C / filcc) Ladybird Browser Launcher Wrapper.
   Execs /opt/ladybird/usr/bin/ladybird with --devtools=6000 (when interactive)
   so the ladybird-bw watch daemon automatically gets exact live tab URLs
   without spawning a competing extension instance. */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define REAL_LADYBIRD "/opt/ladybird/usr/bin/ladybird"

int main(int argc, char **argv) {
    bool is_non_gui = false;
    bool has_devtools = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0 ||
            strcmp(argv[i], "--version") == 0 || strncmp(argv[i], "--headless", 10) == 0) {
            is_non_gui = true;
        }
        if (strncmp(argv[i], "--devtools", 10) == 0) {
            has_devtools = true;
        }
    }

    char **lb_argv = calloc((size_t)argc + 3, sizeof(char *));
    if (!lb_argv) return 1;
    int ai = 0;
    lb_argv[ai++] = REAL_LADYBIRD;
    if (!is_non_gui && !has_devtools && getenv("DISPLAY")) {
        lb_argv[ai++] = "--devtools=6000";
    }
    for (int i = 1; i < argc; i++) {
        lb_argv[ai++] = argv[i];
    }
    lb_argv[ai] = NULL;

    execv(REAL_LADYBIRD, lb_argv);
    perror("execv ladybird");
    free(lb_argv);
    return 127;
}
