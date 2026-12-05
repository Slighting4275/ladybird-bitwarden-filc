#include "bw_api.h"
#include "bw_crypto.h"
#include "bw_gui.h"
#include "bw_json.h"
#include "bw_ladybird.h"
#include "bw_store.h"
#include "bw_tui.h"
#include "bw_vault.h"
#include "bw_x11.h"

#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static volatile sig_atomic_t g_watch_stop = 0;
static void on_watch_sig(int sig) { (void)sig; g_watch_stop = 1; }

static bool run_exec_wait(const char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); if (dn > 2) close(dn); }
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    return waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static bool mkdir_p(const char *dir) {
    char *copy = bw_strdup(dir);
    if (!copy) return false;
    for (char *p = copy + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(copy, 0755); *p = '/'; }
    }
    bool ok = (mkdir(copy, 0755) == 0 || errno == EEXIST);
    free(copy);
    return ok;
}

static void stop_child_bounded(pid_t pid) {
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

static int cmd_watch(const char *self_exe, const char *db_path) {
    signal(SIGTERM, on_watch_sig);
    signal(SIGINT, on_watch_sig);
    signal(SIGHUP, SIG_IGN);

    char resolved_exe[512];
    ssize_t rlen = readlink("/proc/self/exe", resolved_exe, sizeof(resolved_exe) - 1);
    const char *exec_path = self_exe;
    if (rlen > 0) {
        resolved_exe[rlen] = '\0';
        exec_path = resolved_exe;
    }

    pid_t child = -1;
    uint32_t attached_xid = 0;
    uint32_t detached_xid = 0;
    bw_x11_conn_t *x11 = NULL;

    while (!g_watch_stop) {
        if (child > 0) {
            int st = 0;
            pid_t r = waitpid(child, &st, WNOHANG);
            if (r == child || r < 0) {
                if (r == child && WIFEXITED(st) && WEXITSTATUS(st) == BW_EXIT_USER_DETACH) {
                    detached_xid = attached_xid;
                }
                child = -1;
                attached_xid = 0;
            }
        }

        if (getenv("DISPLAY")) {
            if (!x11) x11 = bw_x11_connect(NULL, 0);
            if (x11) {
                uint32_t lb_xid = 0;
                int w = 0, h = 0;
                bool found = bw_x11_find_ladybird(x11, &lb_xid, &w, &h);
                if (bw_x11_is_closed(x11)) {
                    bw_x11_disconnect(x11);
                    x11 = NULL;
                    found = false;
                }

                if (!found) detached_xid = 0;

                if (found && child <= 0 && lb_xid != detached_xid) {
                    pid_t p = fork();
                    if (p == 0) {
                        if (x11) bw_x11_disconnect(x11);
                        const char *child_argv[] = {
                            exec_path, "gui", "--foreground", "--collapsed",
                            "--devtools-port", "6000", "--db", db_path, NULL
                        };
                        execvp(exec_path, (char *const *)child_argv);
                        _exit(127);
                    }
                    if (p > 0) {
                        child = p;
                        attached_xid = lb_xid;
                    }
                } else if (!found && child > 0) {
                    stop_child_bounded(child);
                    child = -1;
                    attached_xid = 0;
                } else if (found && child > 0 && attached_xid != 0 && lb_xid != attached_xid) {
                    stop_child_bounded(child);
                    child = -1;
                    attached_xid = 0;
                }
            }
        }
        usleep(500000);
    }

    stop_child_bounded(child);
    bw_x11_disconnect(x11);
    return 0;
}

static int cmd_install(const char *self_exe) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) {
        fprintf(stderr, "HOME is not set.\n");
        return 1;
    }

    char abs_self[512];
    if (!realpath(self_exe, abs_self)) snprintf(abs_self, sizeof(abs_self), "%s", self_exe);

    /* 1. Install systemd --user watcher service so extension ALWAYS starts/stops with Ladybird */
    char svc_dir[512], svc_path[560];
    snprintf(svc_dir, sizeof(svc_dir), "%s/.config/systemd/user", home);
    mkdir_p(svc_dir);
    snprintf(svc_path, sizeof(svc_path), "%s/ladybird-bw.service", svc_dir);

    const char *disp = getenv("DISPLAY");
    const char *xauth = getenv("XAUTHORITY");
    char xauth_fallback[512];
    if (!xauth || !xauth[0]) {
        snprintf(xauth_fallback, sizeof(xauth_fallback), "%s/.Xauthority", home);
        xauth = xauth_fallback;
    }

    FILE *sf = fopen(svc_path, "w");
    if (!sf) {
        fprintf(stderr, "Failed to write %s: %s\n", svc_path, strerror(errno));
        return 1;
    }
    fprintf(sf,
        "[Unit]\n"
        "Description=Bitwarden Extension Watcher for Ladybird Browser (Fil-C)\n"
        "After=graphical-session.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        "Environment=DISPLAY=%s\n"
        "Environment=XAUTHORITY=%s\n"
        "ExecStart=%s watch\n"
        "Restart=on-failure\n"
        "RestartSec=2\n\n"
        "[Install]\n"
        "WantedBy=default.target\n",
        (disp && disp[0]) ? disp : ":0", xauth, abs_self);
    fclose(sf);

    /* 2. Install pure-C23 Ladybird launcher wrapper if compiled next to ladybird-bw */
    char launcher_src[560];
    snprintf(launcher_src, sizeof(launcher_src), "%s", abs_self);
    char *sl = strrchr(launcher_src, '/');
    if (sl) {
        snprintf(sl + 1, sizeof(launcher_src) - (size_t)(sl + 1 - launcher_src), "ladybird-launcher");
        struct stat st;
        if (stat(launcher_src, &st) == 0) {
            char bin_dir[512], bin_dst[560];
            snprintf(bin_dir, sizeof(bin_dir), "%s/.local/bin", home);
            mkdir_p(bin_dir);
            snprintf(bin_dst, sizeof(bin_dst), "%s/ladybird", bin_dir);
            unlink(bin_dst);
            if (symlink(launcher_src, bin_dst) == 0) {
                printf("Installed pure-C23 Ladybird launcher: %s -> %s\n", bin_dst, launcher_src);
            }
            char app_dir[512], desk_path[560];
            snprintf(app_dir, sizeof(app_dir), "%s/.local/share/applications", home);
            mkdir_p(app_dir);
            snprintf(desk_path, sizeof(desk_path), "%s/org.ladybird.Ladybird.desktop", app_dir);
            FILE *df = fopen(desk_path, "w");
            if (df) {
                fprintf(df,
                    "[Desktop Entry]\n"
                    "Name=Ladybird\n"
                    "Comment=Ladybird Web Browser with Bitwarden (Fil-C)\n"
                    "Exec=%s %%u\n"
                    "Icon=ladybird\n"
                    "Type=Application\n"
                    "Categories=Network;WebBrowser;\n"
                    "MimeType=text/html;x-scheme-handler/http;x-scheme-handler/https;\n",
                    bin_dst);
                fclose(df);
            }
        }
    }

    const char *reload_cmd[] = { "systemctl", "--user", "daemon-reload", NULL };
    const char *enable_cmd[] = { "systemctl", "--user", "enable", "--now", "ladybird-bw.service", NULL };
    run_exec_wait(reload_cmd);
    if (run_exec_wait(enable_cmd)) {
        printf("Enabled & started systemd user service: ladybird-bw.service\n");
        printf("The Bitwarden extension will now automatically start whenever Ladybird runs and stop when Ladybird exits.\n");
    } else {
        printf("Wrote %s (enable manually with: systemctl --user enable --now ladybird-bw.service)\n", svc_path);
    }
    return 0;
}

static int cmd_uninstall(void) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 1;
    const char *disable_cmd[] = { "systemctl", "--user", "disable", "--now", "ladybird-bw.service", NULL };
    run_exec_wait(disable_cmd);

    char path[560];
    snprintf(path, sizeof(path), "%s/.config/systemd/user/ladybird-bw.service", home);
    remove(path);
    snprintf(path, sizeof(path), "%s/.local/share/applications/org.ladybird.Ladybird.desktop", home);
    remove(path);
    snprintf(path, sizeof(path), "%s/.local/bin/ladybird", home);
    unlink(path);
    symlink("/opt/ladybird/usr/bin/ladybird", path);
    printf("Uninstalled ladybird-bw auto-start service and restored ~/.local/bin/ladybird.\n");
    return 0;
}

static char *pidfile_path(void) {
    const char *xdg = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");
    bw_strbuf_t sb;
    bw_sb_init(&sb);
    if (xdg && xdg[0]) bw_sb_appendf(&sb, "%s/ladybird-bitwarden/extension.pid", xdg);
    else if (home && home[0]) bw_sb_appendf(&sb, "%s/.local/share/ladybird-bitwarden/extension.pid", home);
    else bw_sb_append(&sb, "./ladybird-bw.pid");
    return sb.buf;
}

static void stop_existing_daemon(int sig) {
    char *pf = pidfile_path();
    if (!pf) return;
    FILE *f = fopen(pf, "r");
    if (f) {
        long pid = 0;
        if (fscanf(f, "%ld", &pid) == 1 && pid > 1 && (pid_t)pid != getpid()) {
            kill((pid_t)pid, sig);
            usleep(180000);
        }
        fclose(f);
        remove(pf);
    }
    free(pf);
}

static void write_pidfile(void) {
    char *pf = pidfile_path();
    if (!pf) return;
    char *slash = strrchr(pf, '/');
    if (slash) {
        *slash = '\0';
        mkdir(pf, 0700);
        *slash = '/';
    }
    FILE *f = fopen(pf, "w");
    if (f) {
        fprintf(f, "%ld\n", (long)getpid());
        fclose(f);
    }
    free(pf);
}

static void remove_pidfile(void) {
    char *pf = pidfile_path();
    if (pf) {
        remove(pf);
        free(pf);
    }
}

/* Detach cleanly from controlling terminal so user can close terminal immediately.
   Parent prints status and exits 0; child continues as session leader. */
static bool daemonize_if_requested(bool foreground) {
    stop_existing_daemon(SIGTERM);
    if (foreground) {
        write_pidfile();
        return true;
    }
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid > 0) {
        fprintf(stdout,
                "Bitwarden extension attached to Ladybird in background (pid %ld).\n"
                "You can close this terminal window.\n",
                (long)pid);
        fflush(stdout);
        _exit(0);
    }
    setsid();
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) {
        dup2(dn, STDIN_FILENO);
        dup2(dn, STDOUT_FILENO);
        dup2(dn, STDERR_FILENO);
        if (dn > 2) close(dn);
    }
    signal(SIGHUP, SIG_IGN);
    write_pidfile();
    return true;
}

static bool read_line_prompt(const char *prompt, bool secret, char *out, size_t cap) {
    if (!out || cap == 0) return false;
    fprintf(stderr, "%s", prompt);
    fflush(stderr);

    struct termios oldt, newt;
    bool changed_tty = false;
    if (secret && isatty(STDIN_FILENO)) {
        if (tcgetattr(STDIN_FILENO, &oldt) == 0) {
            newt = oldt;
            newt.c_lflag &= ~(tcflag_t)ECHO;
            if (tcsetattr(STDIN_FILENO, TCSANOW, &newt) == 0) {
                changed_tty = true;
            }
        }
    }

    bool ok = fgets(out, (int)cap, stdin) != NULL;
    if (changed_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        fprintf(stderr, "\n");
    }
    if (!ok) return false;
    size_t len = strlen(out);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r')) {
        out[--len] = '\0';
    }
    return true;
}

static bool persist_vault_store(const bw_vault_t *v,
                                const char *sync_json,
                                const char *db_path,
                                char *err_buf, size_t err_cap) {
    bw_stored_account_t acct;
    memset(&acct, 0, sizeof(acct));
    acct.server_url = bw_strdup(v->server_url ? v->server_url : BW_DEFAULT_SERVER);
    acct.email = bw_strdup(v->email);
    acct.device_id = bw_strdup(v->device_id);
    acct.protected_sym_key = bw_strdup(v->protected_sym_key);
    acct.protected_private_key = v->protected_private_key ? bw_strdup(v->protected_private_key) : NULL;
    acct.kdf = v->kdf;
    acct.settings = v->settings;
    if (v->access_token) {
        acct.access_token_enc = bw_encrypt_encstring_str(v->access_token, &v->user_key);
    }
    if (v->refresh_token) {
        acct.refresh_token_enc = bw_encrypt_encstring_str(v->refresh_token, &v->user_key);
    }
    if (sync_json) {
        acct.sync_json_enc = bw_encrypt_encstring_str(sync_json, &v->user_key);
    }
    bool ok = bw_store_save(db_path, &acct, err_buf, err_cap);
    bw_stored_account_free(&acct);
    return ok;
}

static bool unlock_from_store(bw_vault_t *vault,
                              const char *db_path,
                              const char *password_opt,
                              char *err_buf, size_t err_cap) {
    bw_stored_account_t acct;
    if (!bw_store_load(db_path, &acct, err_buf, err_cap)) {
        return false;
    }

    char pw_buf[256] = {0};
    const char *pw = password_opt;
    if (!pw || !pw[0]) {
        pw = getenv("BW_PASSWORD");
    }
    if (!pw || !pw[0]) {
        char prompt[256];
        snprintf(prompt, sizeof(prompt), "Master password for %s: ", acct.email);
        if (!read_line_prompt(prompt, true, pw_buf, sizeof(pw_buf))) {
            bw_stored_account_free(&acct);
            snprintf(err_buf, err_cap, "failed to read master password");
            return false;
        }
        pw = pw_buf;
    }

    bool ok = bw_vault_unlock_with_password(vault, pw, acct.email, &acct.kdf,
                                            acct.protected_sym_key,
                                            acct.protected_private_key,
                                            NULL, err_buf, err_cap);
    bw_memzero(pw_buf, sizeof(pw_buf));
    if (!ok) {
        bw_stored_account_free(&acct);
        return false;
    }

    free(vault->server_url); vault->server_url = bw_strdup(acct.server_url ? acct.server_url : BW_DEFAULT_SERVER);
    free(vault->email); vault->email = bw_strdup(acct.email);
    free(vault->device_id); vault->device_id = bw_strdup(acct.device_id);
    free(vault->protected_sym_key); vault->protected_sym_key = bw_strdup(acct.protected_sym_key);
    free(vault->protected_private_key);
    vault->protected_private_key = acct.protected_private_key ? bw_strdup(acct.protected_private_key) : NULL;
    vault->kdf = acct.kdf;
    vault->settings = acct.settings;

    if (acct.access_token_enc) {
        vault->access_token = bw_decrypt_encstring_str(acct.access_token_enc, &vault->user_key, NULL, 0);
    }
    if (acct.refresh_token_enc) {
        vault->refresh_token = bw_decrypt_encstring_str(acct.refresh_token_enc, &vault->user_key, NULL, 0);
    }
    if (acct.sync_json_enc) {
        char *sync_json = bw_decrypt_encstring_str(acct.sync_json_enc, &vault->user_key, NULL, 0);
        if (sync_json) {
            bw_vault_load_sync_json(vault, sync_json, err_buf, err_cap);
            bw_free_secret(sync_json);
        }
    }

    bw_stored_account_free(&acct);
    return true;
}

static bool do_sync_vault(bw_vault_t *vault,
                          const char *db_path,
                          char *status_buf, size_t cap) {
    if (!vault || !vault->unlocked || !vault->access_token) {
        snprintf(status_buf, cap, "Sync requires unlocked logged-in vault.");
        return false;
    }
    char *sync_json = NULL;
    char err[256] = {0};
    if (!bw_api_sync(vault->server_url, vault->access_token, &sync_json, err, sizeof(err))) {
        if (vault->refresh_token) {
            char *new_at = NULL, *new_rt = NULL;
            if (bw_api_refresh_token(vault->server_url, vault->refresh_token,
                                     &new_at, &new_rt, err, sizeof(err))) {
                bw_free_secret(vault->access_token);
                vault->access_token = new_at;
                if (new_rt) {
                    bw_free_secret(vault->refresh_token);
                    vault->refresh_token = new_rt;
                }
                bw_api_sync(vault->server_url, vault->access_token, &sync_json, err, sizeof(err));
            }
        }
    }
    if (!sync_json) {
        snprintf(status_buf, cap, "Sync failed: %s", err);
        return false;
    }

    bool ok = bw_vault_load_sync_json(vault, sync_json, err, sizeof(err));
    if (ok) {
        persist_vault_store(vault, sync_json, db_path, err, sizeof(err));
        snprintf(status_buf, cap, "Synced %zu vault item(s) from %s.",
                 vault->cipher_count, vault->server_url);
    } else {
        snprintf(status_buf, cap, "Sync decrypt failed: %s", err);
    }
    bw_free_secret(sync_json);
    return ok;
}

static int cmd_login(int argc, char **argv, const char *db_path) {
    const char *server = BW_DEFAULT_SERVER;
    const char *email_arg = NULL;
    int tfa_provider = -1;
    const char *tfa_token = NULL;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) server = argv[++i];
        else if (strcmp(argv[i], "--email") == 0 && i + 1 < argc) email_arg = argv[++i];
        else if (strcmp(argv[i], "--twofactor-provider") == 0 && i + 1 < argc) tfa_provider = atoi(argv[++i]);
        else if (strcmp(argv[i], "--twofactor-code") == 0 && i + 1 < argc) tfa_token = argv[++i];
    }

    char email_buf[256] = {0};
    if (!email_arg || !email_arg[0]) {
        if (!read_line_prompt("Bitwarden Email: ", false, email_buf, sizeof(email_buf))) return 1;
        email_arg = email_buf;
    }

    char pw_buf[256] = {0};
    const char *env_pw = getenv("BW_PASSWORD");
    if (env_pw && env_pw[0]) {
        snprintf(pw_buf, sizeof(pw_buf), "%s", env_pw);
    } else {
        if (!read_line_prompt("Master Password: ", true, pw_buf, sizeof(pw_buf))) return 1;
    }

    bw_kdf_params_t kdf;
    char err[256] = {0};
    fprintf(stderr, "Fetching KDF settings from %s...\n", server);
    if (!bw_api_prelogin(server, email_arg, &kdf, err, sizeof(err))) {
        bw_memzero(pw_buf, sizeof(pw_buf));
        fprintf(stderr, "Error: %s\n", err);
        return 1;
    }

    uint8_t master_key[BW_KEY_LEN];
    if (!bw_derive_master_key(pw_buf, email_arg, &kdf, master_key)) {
        bw_memzero(pw_buf, sizeof(pw_buf));
        fprintf(stderr, "Error: key derivation failed.\n");
        return 1;
    }
    char *pw_hash = bw_derive_master_password_hash(master_key, pw_buf);
    bw_memzero(master_key, sizeof(master_key));
    if (!pw_hash) {
        bw_memzero(pw_buf, sizeof(pw_buf));
        fprintf(stderr, "Error: master password hash failed.\n");
        return 1;
    }

    char *device_id = bw_generate_uuid_v4();
    bw_login_resp_t lresp;
    bool logged_in = bw_api_login_password(server, email_arg, pw_hash, device_id,
                                           tfa_provider, tfa_token, NULL, &lresp);

    char tfa_buf[64] = {0};
    if (!logged_in && lresp.two_factor_required) {
        fprintf(stderr, "Two-factor authentication required (providers: %s).\n",
                lresp.two_factor_providers);
        int prov = atoi(lresp.two_factor_providers);
        bw_login_resp_free(&lresp);
        if (read_line_prompt("2FA Code: ", false, tfa_buf, sizeof(tfa_buf))) {
            logged_in = bw_api_login_password(server, email_arg, pw_hash, device_id,
                                              prov, tfa_buf, NULL, &lresp);
        }
    } else if (!logged_in && lresp.new_device_otp_required) {
        fprintf(stderr, "New device verification required. Check your email.\n");
        bw_login_resp_free(&lresp);
        if (read_line_prompt("Email OTP Code: ", false, tfa_buf, sizeof(tfa_buf))) {
            logged_in = bw_api_login_password(server, email_arg, pw_hash, device_id,
                                              -1, NULL, tfa_buf, &lresp);
        }
    }
    bw_free_secret(pw_hash);
    bw_memzero(tfa_buf, sizeof(tfa_buf));

    if (!logged_in) {
        bw_memzero(pw_buf, sizeof(pw_buf));
        fprintf(stderr, "Login failed: %s\n", lresp.error);
        bw_login_resp_free(&lresp);
        free(device_id);
        return 1;
    }

    bw_vault_t vault;
    bw_vault_init(&vault);
    if (!bw_vault_unlock_with_password(&vault, pw_buf, email_arg, &kdf,
                                       lresp.protected_sym_key,
                                       lresp.protected_private_key,
                                       NULL, err, sizeof(err))) {
        bw_memzero(pw_buf, sizeof(pw_buf));
        fprintf(stderr, "Vault key unlock failed: %s\n", err);
        bw_login_resp_free(&lresp);
        free(device_id);
        return 1;
    }
    bw_memzero(pw_buf, sizeof(pw_buf));

    vault.server_url = bw_strdup(server);
    vault.email = bw_strdup(email_arg);
    vault.device_id = device_id;
    vault.access_token = lresp.access_token; lresp.access_token = NULL;
    vault.refresh_token = lresp.refresh_token; lresp.refresh_token = NULL;
    vault.protected_sym_key = lresp.protected_sym_key; lresp.protected_sym_key = NULL;
    vault.protected_private_key = lresp.protected_private_key; lresp.protected_private_key = NULL;
    vault.kdf = kdf;
    bw_login_resp_free(&lresp);

    char status[256] = {0};
    if (!do_sync_vault(&vault, db_path, status, sizeof(status))) {
        fprintf(stderr, "Warning: %s\n", status);
        persist_vault_store(&vault, NULL, db_path, err, sizeof(err));
    } else {
        fprintf(stderr, "%s\n", status);
    }

    fprintf(stdout, "Logged in as %s (%zu items cached encrypted at %s)\n",
            vault.email, vault.cipher_count, db_path);
    bw_vault_free(&vault);
    return 0;
}

static void print_usage(void) {
    fprintf(stdout,
        "ladybird-bw %s — Bitwarden extension for Ladybird browser (100%% Fil-C / filcc C23)\n\n"
        "Usage:\n"
        "  ladybird-bw                                  Attach Bitwarden extension to Ladybird in background\n"
        "  ladybird-bw install                          Auto-start with Ladybird & auto-stop on exit (systemd + launcher)\n"
        "  ladybird-bw uninstall                        Remove auto-start service and restore default launcher\n"
        "  ladybird-bw watch                            Run auto-attach/auto-stop supervisor loop\n"
        "  ladybird-bw stop                             Detach and stop the running background extension\n"
        "  ladybird-bw gui [--foreground] [--collapsed] [--standalone] [--server URL] [--email EMAIL] [--devtools-port 6000]\n"
        "  ladybird-bw launch [--foreground] [--profile NAME] [--port 9515] [--url URL] [--tui]\n"
        "  ladybird-bw attach [--foreground] [--devtools-port 6000 | --webdriver-port 9515] [--tui]\n"
        "  ladybird-bw login [--server URL] [--email EMAIL]\n"
        "  ladybird-bw sync | list [query] | match <url> | totp <query> | generate [len] | autofill | logout\n",
        BW_APP_VERSION);
}

int main(int argc, char **argv) {
    if (argc >= 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        print_usage();
        return 0;
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    const char *cmd = (argc >= 2) ? argv[1] : "gui";
    char *default_db = bw_store_default_path();
    const char *db_path = default_db;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
            db_path = argv[i + 1];
        }
    }

    int rc = 0;
    char err[256] = {0};

    if (strcmp(cmd, "stop") == 0) {
        stop_existing_daemon(SIGUSR1);
        printf("Stopped Bitwarden Ladybird extension.\n");
    } else if (strcmp(cmd, "watch") == 0) {
        rc = cmd_watch(argv[0], db_path);
    } else if (strcmp(cmd, "install") == 0) {
        rc = cmd_install(argv[0]);
    } else if (strcmp(cmd, "uninstall") == 0) {
        rc = cmd_uninstall();
    } else if (strcmp(cmd, "gui") == 0) {
        bw_gui_opts_t gopts;
        memset(&gopts, 0, sizeof(gopts));
        gopts.db_path = db_path;
        gopts.webdriver_port = BW_DEFAULT_WEBDRIVER_PORT;
        gopts.devtools_port = BW_DEFAULT_DEVTOOLS_PORT;
        gopts.auto_attach_devtools = true;
        bool foreground = false;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) gopts.initial_server = argv[++i];
            else if (strcmp(argv[i], "--email") == 0 && i + 1 < argc) gopts.initial_email = argv[++i];
            else if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) gopts.initial_url = argv[++i];
            else if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) gopts.profile_name = argv[++i];
            else if (strcmp(argv[i], "--profile-path") == 0 && i + 1 < argc) gopts.profile_path = argv[++i];
            else if (strcmp(argv[i], "--devtools-port") == 0 && i + 1 < argc) gopts.devtools_port = atoi(argv[++i]);
            else if (strcmp(argv[i], "--webdriver-port") == 0 && i + 1 < argc) gopts.webdriver_port = atoi(argv[++i]);
            else if (strcmp(argv[i], "--standalone") == 0) gopts.standalone = true;
            else if (strcmp(argv[i], "--collapsed") == 0) gopts.start_collapsed = true;
            else if (strcmp(argv[i], "--foreground") == 0) foreground = true;
        }
        daemonize_if_requested(foreground);
        bw_vault_t vault;
        bw_vault_init(&vault);
        bw_lb_conn_t lb;
        bw_lb_init(&lb);
        rc = bw_gui_run(&vault, &lb, &gopts);
        bw_lb_close(&lb);
        bw_vault_free(&vault);
        remove_pidfile();
    } else if (strcmp(cmd, "login") == 0) {
        rc = cmd_login(argc - 2, argv + 2, db_path);
    } else if (strcmp(cmd, "logout") == 0) {
        if (bw_store_clear(db_path, err, sizeof(err))) {
            printf("Cleared local encrypted vault cache (%s).\n", db_path);
        } else {
            fprintf(stderr, "Error: %s\n", err);
            rc = 1;
        }
    } else if (strcmp(cmd, "generate") == 0) {
        size_t len = (argc >= 3 && argv[2][0] != '-') ? (size_t)atoi(argv[2]) : 24;
        char *pw = bw_generate_password(len, true, true, true, true);
        if (pw) {
            printf("%s\n", pw);
            bw_free_secret(pw);
        } else {
            rc = 1;
        }
    } else if (strcmp(cmd, "sync") == 0) {
        bw_vault_t vault;
        bw_vault_init(&vault);
        if (!unlock_from_store(&vault, db_path, NULL, err, sizeof(err))) {
            fprintf(stderr, "Error: %s\n", err);
            rc = 1;
        } else {
            char status[256] = {0};
            if (do_sync_vault(&vault, db_path, status, sizeof(status))) {
                printf("%s\n", status);
            } else {
                fprintf(stderr, "Error: %s\n", status);
                rc = 1;
            }
        }
        bw_vault_free(&vault);
    } else if (strcmp(cmd, "list") == 0) {
        const char *query = (argc >= 3 && argv[2][0] != '-') ? argv[2] : "";
        bw_vault_t vault;
        bw_vault_init(&vault);
        if (!unlock_from_store(&vault, db_path, NULL, err, sizeof(err))) {
            fprintf(stderr, "Error: %s\n", err);
            rc = 1;
        } else {
            size_t *idx = NULL;
            size_t n = bw_vault_search(&vault, query, &idx);
            for (size_t i = 0; i < n; i++) {
                const bw_cipher_t *c = &vault.ciphers[idx[i]];
                printf("%-30s | %-28s | %s\n",
                       c->name ? c->name : "",
                       c->username ? c->username : "",
                       (c->uri_count > 0 && c->uris[0].uri) ? c->uris[0].uri : "");
            }
            free(idx);
        }
        bw_vault_free(&vault);
    } else if (strcmp(cmd, "match") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: ladybird-bw match <url>\n");
            rc = 1;
        } else {
            bw_vault_t vault;
            bw_vault_init(&vault);
            if (!unlock_from_store(&vault, db_path, NULL, err, sizeof(err))) {
                fprintf(stderr, "Error: %s\n", err);
                rc = 1;
            } else {
                bw_match_t *m = NULL;
                size_t n = bw_vault_match_url(&vault, argv[2], &m);
                for (size_t i = 0; i < n; i++) {
                    const bw_cipher_t *c = &vault.ciphers[m[i].cipher_index];
                    printf("[score %3d] %-28s | %s\n", m[i].score,
                           c->name ? c->name : "",
                           c->username ? c->username : "");
                }
                free(m);
            }
            bw_vault_free(&vault);
        }
    } else if (strcmp(cmd, "totp") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: ladybird-bw totp <query>\n");
            rc = 1;
        } else {
            bw_vault_t vault;
            bw_vault_init(&vault);
            if (!unlock_from_store(&vault, db_path, NULL, err, sizeof(err))) {
                fprintf(stderr, "Error: %s\n", err);
                rc = 1;
            } else {
                size_t *idx = NULL;
                size_t n = bw_vault_search(&vault, argv[2], &idx);
                bool found = false;
                for (size_t i = 0; i < n; i++) {
                    const bw_cipher_t *c = &vault.ciphers[idx[i]];
                    if (c->totp && c->totp[0]) {
                        char code[16] = {0};
                        int rem = 0, per = 30;
                        if (bw_totp_generate(c->totp, time(NULL), code, sizeof(code), &rem, &per)) {
                            printf("%s: %s (%ds remaining)\n", c->name, code, rem);
                            bw_memzero(code, sizeof(code));
                            found = true;
                            break;
                        }
                        bw_memzero(code, sizeof(code));
                    }
                }
                free(idx);
                if (!found) {
                    fprintf(stderr, "No matching item with TOTP found.\n");
                    rc = 1;
                }
            }
            bw_vault_free(&vault);
        }
    } else if (strcmp(cmd, "launch") == 0) {
        const char *profile = NULL;
        const char *profile_path = NULL;
        const char *url = NULL;
        int port = BW_DEFAULT_WEBDRIVER_PORT;
        bool headless = false;
        bool use_tui = false;
        bool foreground = false;

        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) profile = argv[++i];
            else if (strcmp(argv[i], "--profile-path") == 0 && i + 1 < argc) profile_path = argv[++i];
            else if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) url = argv[++i];
            else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = atoi(argv[++i]);
            else if (strcmp(argv[i], "--headless") == 0) headless = true;
            else if (strcmp(argv[i], "--tui") == 0) use_tui = true;
            else if (strcmp(argv[i], "--foreground") == 0) foreground = true;
        }

        bw_vault_t vault;
        bw_vault_init(&vault);
        bw_lb_conn_t lb;
        bw_lb_init(&lb);

        if (use_tui || !getenv("DISPLAY")) {
            if (!unlock_from_store(&vault, db_path, NULL, err, sizeof(err))) {
                fprintf(stderr, "Error: %s\n", err);
                rc = 1;
            } else if (!bw_lb_launch_webdriver(&lb, NULL, port, headless, profile, profile_path, url)) {
                fprintf(stderr, "Error: %s\n", lb.last_error);
                rc = 1;
            } else {
                rc = bw_tui_run(&vault, &lb, db_path, do_sync_vault);
            }
        } else {
            daemonize_if_requested(foreground);
            if (!bw_lb_launch_webdriver(&lb, NULL, port, headless, profile, profile_path, url)) {
                rc = 1;
            } else {
                usleep(500000); /* Allow Ladybird X11 window to map before attaching */
                bw_gui_opts_t gopts;
                memset(&gopts, 0, sizeof(gopts));
                gopts.db_path = db_path;
                gopts.initial_url = url;
                gopts.profile_name = profile;
                gopts.profile_path = profile_path;
                gopts.webdriver_port = port;
                rc = bw_gui_run(&vault, &lb, &gopts);
            }
            remove_pidfile();
        }
        bw_lb_close(&lb);
        bw_vault_free(&vault);
    } else if (strcmp(cmd, "attach") == 0) {
        const char *host = "127.0.0.1";
        int dt_port = 0;
        int wd_port = 0;
        const char *session_id = NULL;
        bool use_tui = false;
        bool foreground = false;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) host = argv[++i];
            else if (strcmp(argv[i], "--devtools-port") == 0 && i + 1 < argc) dt_port = atoi(argv[++i]);
            else if (strcmp(argv[i], "--webdriver-port") == 0 && i + 1 < argc) wd_port = atoi(argv[++i]);
            else if (strcmp(argv[i], "--session") == 0 && i + 1 < argc) session_id = argv[++i];
            else if (strcmp(argv[i], "--tui") == 0) use_tui = true;
            else if (strcmp(argv[i], "--foreground") == 0) foreground = true;
        }
        if (dt_port == 0 && wd_port == 0) dt_port = BW_DEFAULT_DEVTOOLS_PORT;

        bw_vault_t vault;
        bw_vault_init(&vault);
        bw_lb_conn_t lb;
        bw_lb_init(&lb);
        if (use_tui || !getenv("DISPLAY")) {
            bool conn_ok = wd_port > 0
                               ? bw_lb_connect_webdriver(&lb, host, wd_port, session_id)
                               : bw_lb_connect_devtools(&lb, host, dt_port);
            if (!conn_ok) fprintf(stderr, "Note: %s\n", lb.last_error);
            if (!unlock_from_store(&vault, db_path, NULL, err, sizeof(err))) {
                fprintf(stderr, "Error: %s\n", err);
                rc = 1;
            } else {
                rc = bw_tui_run(&vault, &lb, db_path, do_sync_vault);
            }
        } else {
            daemonize_if_requested(foreground);
            if (wd_port > 0) bw_lb_connect_webdriver(&lb, host, wd_port, session_id);
            else bw_lb_connect_devtools(&lb, host, dt_port);
            bw_gui_opts_t gopts;
            memset(&gopts, 0, sizeof(gopts));
            gopts.db_path = db_path;
            gopts.devtools_port = dt_port ? dt_port : BW_DEFAULT_DEVTOOLS_PORT;
            gopts.webdriver_port = wd_port ? wd_port : BW_DEFAULT_WEBDRIVER_PORT;
            rc = bw_gui_run(&vault, &lb, &gopts);
            remove_pidfile();
        }
        bw_lb_close(&lb);
        bw_vault_free(&vault);
    } else if (strcmp(cmd, "autofill") == 0) {
        int wd_port = BW_DEFAULT_WEBDRIVER_PORT;
        const char *session_id = NULL;
        const char *item_query = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--webdriver-port") == 0 && i + 1 < argc) wd_port = atoi(argv[++i]);
            else if (strcmp(argv[i], "--session") == 0 && i + 1 < argc) session_id = argv[++i];
            else if (strcmp(argv[i], "--item") == 0 && i + 1 < argc) item_query = argv[++i];
        }

        bw_vault_t vault;
        bw_vault_init(&vault);
        if (!unlock_from_store(&vault, db_path, NULL, err, sizeof(err))) {
            fprintf(stderr, "Error: %s\n", err);
            rc = 1;
        } else {
            bw_lb_conn_t lb;
            bw_lb_init(&lb);
            if (!bw_lb_connect_webdriver(&lb, "127.0.0.1", wd_port, session_id)) {
                fprintf(stderr, "Error: %s\n", lb.last_error);
                rc = 1;
            } else {
                const bw_cipher_t *chosen = NULL;
                if (item_query && item_query[0]) {
                    size_t *idx = NULL;
                    size_t n = bw_vault_search(&vault, item_query, &idx);
                    if (n > 0) chosen = &vault.ciphers[idx[0]];
                    free(idx);
                } else {
                    bw_browser_tab_t tab;
                    if (bw_lb_get_active_tab(&lb, &tab)) {
                        bw_match_t *m = NULL;
                        size_t n = bw_vault_match_url(&vault, tab.url, &m);
                        if (n > 0) chosen = &vault.ciphers[m[0].cipher_index];
                        free(m);
                        free(tab.id); free(tab.title); free(tab.url);
                    }
                }
                if (!chosen) {
                    fprintf(stderr, "No matching Bitwarden login found for active Ladybird tab.\n");
                    rc = 1;
                } else {
                    char code[16] = {0};
                    if (chosen->totp && chosen->totp[0]) {
                        bw_totp_generate(chosen->totp, time(NULL), code, sizeof(code), NULL, NULL);
                    }
                    int filled = 0;
                    if (bw_lb_autofill(&lb, chosen->username, chosen->password,
                                       code[0] ? code : NULL, &filled)) {
                        printf("Autofilled %d field(s) for '%s'.\n", filled, chosen->name);
                    } else {
                        fprintf(stderr, "Autofill failed: %s\n", lb.last_error);
                        rc = 1;
                    }
                    bw_memzero(code, sizeof(code));
                }
            }
            bw_lb_close(&lb);
        }
        bw_vault_free(&vault);
    } else {
        fprintf(stderr, "Unknown command: %s\n", cmd);
        print_usage();
        rc = 1;
    }

    free(default_db);
    curl_global_cleanup();
    return rc;
}
