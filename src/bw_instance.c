#include "bw_instance.h"
#include "bw_json.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

bool bw_instance_mkdir_p(const char *dir, mode_t mode) {
    char *copy = bw_strdup(dir);
    if (!copy) return false;
    for (char *p = copy + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(copy, 0755); *p = '/'; }
    }
    bool ok = (mkdir(copy, mode) == 0 || errno == EEXIST);
    free(copy);
    return ok;
}

char *bw_instance_default_dir(void) {
    const char *xdg = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");
    bw_strbuf_t sb;
    bw_sb_init(&sb);
    if (xdg && xdg[0]) bw_sb_appendf(&sb, "%s/ladybird-bitwarden", xdg);
    else if (home && home[0]) bw_sb_appendf(&sb, "%s/.local/share/ladybird-bitwarden", home);
    else bw_sb_append(&sb, ".");
    return sb.buf;
}

char *bw_instance_state_path(const char *state_dir, const char *filename) {
    if (!filename) return NULL;
    char *def = NULL;
    const char *dir = state_dir;
    if (!dir || !dir[0]) {
        def = bw_instance_default_dir();
        dir = def;
    }
    bw_strbuf_t sb;
    bw_sb_init(&sb);
    if (dir && strcmp(dir, ".") == 0) bw_sb_appendf(&sb, "./ladybird-bw.%s", filename);
    else if (dir && dir[0]) bw_sb_appendf(&sb, "%s/%s", dir, filename);
    else bw_sb_appendf(&sb, "./ladybird-bw.%s", filename);
    free(def);
    return sb.buf;
}

static bool write_number_file(const char *path, long value) {
    if (!path) return false;
    char *copy = bw_strdup(path);
    if (!copy) return false;
    char *slash = strrchr(copy, '/');
    if (slash) {
        *slash = '\0';
        if (mkdir(copy, 0700) != 0 && errno == ENOENT) {
            bw_instance_mkdir_p(copy, 0700);
            chmod(copy, 0700);
        }
    }
    free(copy);
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s.%ld.tmp", path, (long)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) return false;
    fprintf(f, "%ld\n", value);
    bool ok = (fclose(f) == 0);
    if (ok) ok = (rename(tmp, path) == 0);
    if (!ok) remove(tmp);
    return ok;
}

static long read_number_file(const char *path) {
    if (!path) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    long v = 0;
    if (fscanf(f, "%ld", &v) != 1) v = 0;
    fclose(f);
    return v;
}

static bool pid_alive(pid_t pid) {
    return pid > 1 && (kill(pid, 0) == 0 || errno == EPERM);
}

static void wait_for_exit(pid_t pid, int max_ms) {
    for (int waited = 0; waited < max_ms && pid_alive(pid); waited += 20) usleep(20000);
}

pid_t bw_instance_live_owner(const char *state_dir, pid_t except) {
    char *pf = bw_instance_state_path(state_dir, "extension.pid");
    if (!pf) return 0;
    pid_t pid = (pid_t)read_number_file(pf);
    free(pf);
    if (pid == except || pid == getpid() || !pid_alive(pid)) return 0;
    return pid;
}

void bw_instance_stop_existing(const char *state_dir, int sig) {
    pid_t pid = bw_instance_live_owner(state_dir, 0);
    if (pid > 0) {
        kill(pid, sig);
        wait_for_exit(pid, 1500);
    }
}

void bw_instance_take_over(const char *state_dir) {
    char *pf = bw_instance_state_path(state_dir, "extension.pid");
    if (!pf) return;
    pid_t old = (pid_t)read_number_file(pf);
    write_number_file(pf, (long)getpid());
    free(pf);
    if (old != getpid() && pid_alive(old)) {
        kill(old, SIGTERM);
        wait_for_exit(old, 1500);
    }
}

void bw_instance_release(const char *state_dir) {
    char *pf = bw_instance_state_path(state_dir, "extension.pid");
    if (!pf) return;
    if ((pid_t)read_number_file(pf) == getpid()) remove(pf);
    free(pf);
}

void bw_instance_mark_detached(const char *state_dir, uint32_t lb_xid) {
    char *mp = bw_instance_state_path(state_dir, "extension.detached");
    if (!mp) return;
    if (lb_xid) write_number_file(mp, (long)lb_xid);
    free(mp);
}

uint32_t bw_instance_read_detached(const char *state_dir) {
    char *mp = bw_instance_state_path(state_dir, "extension.detached");
    if (!mp) return 0;
    uint32_t xid = (uint32_t)read_number_file(mp);
    free(mp);
    return xid;
}

void bw_instance_clear_detached(const char *state_dir) {
    char *mp = bw_instance_state_path(state_dir, "extension.detached");
    if (!mp) return;
    remove(mp);
    free(mp);
}

void bw_instance_stop_child(pid_t pid) {
    if (pid <= 0) return;
    kill(pid, SIGTERM);
    for (int i = 0; i < 15; i++) {
        if (waitpid(pid, NULL, WNOHANG) != 0) return;
        usleep(50000);
    }
    if (waitpid(pid, NULL, WNOHANG) == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
}

static bool is_exec_file(const char *path) {
    struct stat st;
    return path && path[0] && stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

bool bw_find_executable(const char *env_override, const char *name,
                        const char *const *fallbacks, char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (env_override && env_override[0]) {
        const char *ov = getenv(env_override);
        if (is_exec_file(ov)) {
            snprintf(out, cap, "%s", ov);
            return true;
        }
    }
    const char *path_env = getenv("PATH");
    if (name && name[0] && path_env && path_env[0]) {
        const char *p = path_env;
        while (*p) {
            const char *colon = strchr(p, ':');
            size_t len = colon ? (size_t)(colon - p) : strlen(p);
            if (len > 0 && len + strlen(name) + 2 < cap) {
                char cand[1024];
                snprintf(cand, sizeof(cand), "%.*s/%s", (int)len, p, name);
                if (is_exec_file(cand)) {
                    snprintf(out, cap, "%s", cand);
                    return true;
                }
            }
            if (!colon) break;
            p = colon + 1;
        }
    }
    if (fallbacks) {
        for (size_t i = 0; fallbacks[i]; i++) {
            if (is_exec_file(fallbacks[i])) {
                snprintf(out, cap, "%s", fallbacks[i]);
                return true;
            }
        }
    }
    return false;
}
