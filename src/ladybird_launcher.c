/* Pure C23 (Fil-C / filcc) Ladybird Browser Launcher Wrapper.
   Execs /opt/ladybird/usr/bin/ladybird with Qt accessibility switched on
   (QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1), so the ladybird-bw extension can read the shown
   tab's address bar over the desktop accessibility bus (AT-SPI). No DevTools server is
   started: Ladybird shows no "DevTools is enabled" banner and no debug port is open.
   Arguments are passed through unchanged. */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define REAL_LADYBIRD "/opt/ladybird/usr/bin/ladybird"

int main(int argc, char **argv) {
    (void)argc;
    setenv("QT_LINUX_ACCESSIBILITY_ALWAYS_ON", "1", 1);
    argv[0] = REAL_LADYBIRD;
    execv(REAL_LADYBIRD, argv);
    perror("execv ladybird");
    return 127;
}
