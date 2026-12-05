#include "bw_clipboard.h"
#include "bw_crypto.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static bool pipe_to_exec(const char *const argv[], const char *text) {
    int pfd[2];
    if (pipe(pfd) != 0) return false;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }
    if (pid == 0) {
        dup2(pfd[0], STDIN_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    close(pfd[0]);
    size_t len = strlen(text);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(pfd[1], text + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(pfd[1]);
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return false;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static bool has_env(const char *name) {
    const char *v = getenv(name);
    return v && v[0];
}

bool bw_clipboard_copy(const char *text) {
    if (!text) return false;
    if (has_env("WAYLAND_DISPLAY")) {
        const char *wl[] = { "wl-copy", NULL };
        if (pipe_to_exec(wl, text)) return true;
    }
    if (has_env("DISPLAY")) {
        const char *xc[] = { "xclip", "-selection", "clipboard", NULL };
        if (pipe_to_exec(xc, text)) return true;
        const char *xs[] = { "xsel", "--clipboard", "--input", NULL };
        if (pipe_to_exec(xs, text)) return true;
    }
    /* OSC 52 terminal clipboard fallback */
    if (isatty(STDOUT_FILENO)) {
        char *b64 = bw_b64_encode((const uint8_t *)text, strlen(text));
        if (b64) {
            fprintf(stdout, "\033]52;c;%s\007", b64);
            fflush(stdout);
            bw_free_secret(b64);
            return true;
        }
    }
    return false;
}
