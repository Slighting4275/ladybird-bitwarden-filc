/* Pure C23 (Fil-C / filcc) Ladybird Browser Launcher Wrapper.
   - Discovers the real Ladybird binary on any Linux distro (LADYBIRD_BIN -> $PATH,
     skipping self to avoid exec loops -> standard install paths).
   - Enables Qt accessibility (QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1) so ladybird-bw can
     read the active tab's address bar over AT-SPI with no DevTools banner or open port.
   - On Wayland desktops where XWayland (DISPLAY) is available, selects QT_QPA_PLATFORM=xcb
     (unless QT_QPA_PLATFORM or LADYBIRD_BW_NATIVE_WAYLAND=1 is set) so the embedded
     Bitwarden toolbar shield, popup, and autofill work seamlessly on Wayland too.
   Arguments are passed through unchanged. */

#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool is_exec_file(const char *path) {
    struct stat st;
    return path && path[0] && stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static bool same_resolved_file(const char *a, const char *b) {
    if (!a || !a[0] || !b || !b[0]) return false;
    char ra[PATH_MAX], rb[PATH_MAX];
    if (!realpath(a, ra) || !realpath(b, rb)) return false;
    return strcmp(ra, rb) == 0;
}

static bool find_real_ladybird(char *out, size_t cap) {
    char self_path[PATH_MAX] = {0};
    ssize_t sl = readlink("/proc/self/exe", self_path, sizeof(self_path) - 1);
    if (sl > 0) self_path[sl] = '\0';

    const char *override = getenv("LADYBIRD_BIN");
    if (is_exec_file(override) && !same_resolved_file(override, self_path)) {
        snprintf(out, cap, "%s", override);
        return true;
    }

    const char *path_env = getenv("PATH");
    if (path_env && path_env[0]) {
        const char *p = path_env;
        while (*p) {
            const char *colon = strchr(p, ':');
            size_t len = colon ? (size_t)(colon - p) : strlen(p);
            if (len > 0 && len + 16 < PATH_MAX) {
                char cand[PATH_MAX];
                snprintf(cand, sizeof(cand), "%.*s/ladybird", (int)len, p);
                if (is_exec_file(cand) && !same_resolved_file(cand, self_path)) {
                    snprintf(out, cap, "%s", cand);
                    return true;
                }
            }
            if (!colon) break;
            p = colon + 1;
        }
    }

    static const char *const FALLBACKS[] = {
        "/opt/ladybird/usr/bin/ladybird",
        "/usr/local/bin/ladybird",
        "/usr/bin/ladybird",
        "/app/bin/ladybird",
        NULL
    };
    for (size_t i = 0; FALLBACKS[i]; i++) {
        if (is_exec_file(FALLBACKS[i]) && !same_resolved_file(FALLBACKS[i], self_path)) {
            snprintf(out, cap, "%s", FALLBACKS[i]);
            return true;
        }
    }
    return false;
}

int main(int argc, char **argv) {
    (void)argc;
    char real_bin[PATH_MAX];
    if (!find_real_ladybird(real_bin, sizeof(real_bin))) {
        fprintf(stderr, "ladybird-launcher: could not find ladybird binary (set LADYBIRD_BIN)\n");
        return 127;
    }

    setenv("QT_LINUX_ACCESSIBILITY_ALWAYS_ON", "1", 1);

    /* On Wayland with XWayland available, run Ladybird on XWayland so the embedded
       Bitwarden toolbar shield and popup attach seamlessly. Respect explicit overrides. */
    const char *wl = getenv("WAYLAND_DISPLAY");
    const char *disp = getenv("DISPLAY");
    const char *qpa = getenv("QT_QPA_PLATFORM");
    const char *native_wl = getenv("LADYBIRD_BW_NATIVE_WAYLAND");
    if (wl && wl[0] && disp && disp[0] && (!qpa || !qpa[0]) &&
        (!native_wl || strcmp(native_wl, "1") != 0)) {
        setenv("QT_QPA_PLATFORM", "xcb", 0);
    }

    argv[0] = real_bin;
    execv(real_bin, argv);
    perror("execv ladybird");
    return 127;
}
