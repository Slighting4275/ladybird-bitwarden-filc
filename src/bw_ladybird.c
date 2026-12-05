#include "bw_ladybird.h"
#include "bw_crypto.h"
#include "bw_instance.h"
#include "bw_json.h"
#include "bw_vault.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define W3C_ELEM_KEY "element-6066-11e4-a52e-4f735466cecf"

void bw_lb_init(bw_lb_conn_t *c) {
    memset(c, 0, sizeof(*c));
    c->devtools_fd = -1;
    c->driver_pid = -1;
}

static size_t wd_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t total = size * nmemb;
    bw_strbuf_t *sb = (bw_strbuf_t *)userdata;
    if (!bw_sb_append_n(sb, (const char *)ptr, total)) return 0;
    return total;
}

static bool wd_request(bw_lb_conn_t *c,
                       const char *method,
                       const char *path,
                       const char *json_body,
                       long *out_status,
                       bw_json_val_t **out_json) {
    if (out_status) *out_status = 0;
    if (out_json) *out_json = NULL;

    if (c && c->wd_transport) {
        long status = 0;
        char *body = NULL;
        bool ok = c->wd_transport(c->wd_transport_ctx, method, path, json_body, &status, &body);
        if (!ok) {
            snprintf(c->last_error, sizeof(c->last_error), "WebDriver %s %s failed", method, path);
            if (body) { bw_memzero(body, strlen(body)); free(body); }
            return false;
        }
        if (out_status) *out_status = status;
        if (body && body[0]) {
            bw_json_val_t *parsed = bw_json_parse(body, strlen(body));
            if (out_json) *out_json = parsed;
            else bw_json_free(parsed);
        }
        if (body) { bw_memzero(body, strlen(body)); free(body); }
        if (status < 200 || status >= 300) {
            snprintf(c->last_error, sizeof(c->last_error), "WebDriver HTTP %ld on %s", status, path);
            return false;
        }
        return true;
    }

    char url[640];
    snprintf(url, sizeof(url), "http://%s:%d%s", c->host, c->port, path);

    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(c->last_error, sizeof(c->last_error), "curl_easy_init failed");
        return false;
    }

    bw_strbuf_t sb;
    bw_sb_init(&sb);
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Accept: application/json");
    if (json_body) {
        headers = curl_slist_append(headers, "Content-Type: application/json; charset=utf-8");
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, wd_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sb);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);

    if (strcmp(method, "POST") == 0) {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body ? json_body : "{}");
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)(json_body ? strlen(json_body) : 2));
    } else if (strcmp(method, "DELETE") == 0) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "DELETE");
    }

    CURLcode res = curl_easy_perform(curl);
    long status = 0;
    if (res == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        snprintf(c->last_error, sizeof(c->last_error), "WebDriver %s %s failed: %s",
                 method, path, curl_easy_strerror(res));
        if (sb.buf) bw_memzero(sb.buf, sb.len);
        bw_sb_free(&sb);
        return false;
    }
    if (out_status) *out_status = status;

    if (sb.buf && sb.len > 0) {
        bw_json_val_t *parsed = bw_json_parse(sb.buf, sb.len);
        if (out_json) *out_json = parsed;
        else bw_json_free(parsed);
    }
    if (sb.buf) bw_memzero(sb.buf, sb.len);
    bw_sb_free(&sb);

    if (status < 200 || status >= 300) {
        if (out_json && *out_json) {
            const bw_json_val_t *val = bw_json_obj_get(*out_json, "value");
            const char *msg = bw_json_as_str(bw_json_obj_get(val, "message"));
            if (msg) {
                snprintf(c->last_error, sizeof(c->last_error), "WebDriver HTTP %ld: %s", status, msg);
            } else {
                snprintf(c->last_error, sizeof(c->last_error), "WebDriver HTTP %ld on %s", status, path);
            }
        } else {
            snprintf(c->last_error, sizeof(c->last_error), "WebDriver HTTP %ld on %s", status, path);
        }
        return false;
    }
    return true;
}

void bw_lb_close(bw_lb_conn_t *c) {
    if (!c) return;
    if (c->mode == BW_LB_WEBDRIVER && c->session_id && c->owns_driver) {
        char path[256];
        snprintf(path, sizeof(path), "/session/%s", c->session_id);
        long st = 0;
        wd_request(c, "DELETE", path, NULL, &st, NULL);
    }
    free(c->session_id);
    c->session_id = NULL;

    if (c->devtools_fd >= 0) {
        close(c->devtools_fd);
        c->devtools_fd = -1;
    }
    if (c->owns_driver && c->driver_pid > 0) {
        kill(c->driver_pid, SIGTERM);
        int wstatus = 0;
        for (int i = 0; i < 20; i++) {
            pid_t r = waitpid(c->driver_pid, &wstatus, WNOHANG);
            if (r == c->driver_pid || r < 0) break;
            usleep(50000);
        }
        if (waitpid(c->driver_pid, &wstatus, WNOHANG) == 0) {
            kill(c->driver_pid, SIGKILL);
            waitpid(c->driver_pid, &wstatus, 0);
        }
        c->driver_pid = -1;
    }
    c->mode = BW_LB_NONE;
    c->owns_driver = false;
}

static bool wd_create_session(bw_lb_conn_t *c) {
    long status = 0;
    bw_json_val_t *resp = NULL;
    bool ok = wd_request(c, "POST", "/session",
                         "{\"capabilities\":{\"alwaysMatch\":{}}}",
                         &status, &resp);
    if (!ok || !resp) {
        bw_json_free(resp);
        return false;
    }
    const bw_json_val_t *val = bw_json_obj_get(resp, "value");
    const char *sid = bw_json_as_str(bw_json_obj_get(val, "sessionId"));
    if (!sid) sid = bw_json_as_str(bw_json_obj_get(resp, "sessionId"));
    if (!sid) {
        snprintf(c->last_error, sizeof(c->last_error), "WebDriver did not return sessionId");
        bw_json_free(resp);
        return false;
    }
    free(c->session_id);
    c->session_id = bw_strdup(sid);
    bw_json_free(resp);
    return c->session_id != NULL;
}

bool bw_lb_launch_webdriver(bw_lb_conn_t *c,
                            const char *driver_bin,
                            int port,
                            bool headless,
                            const char *profile_name,
                            const char *profile_path,
                            const char *initial_url) {
    bw_lb_close(c);
    char discovered[512] = {0};
    const char *bin = NULL;
    if (driver_bin && driver_bin[0]) {
        bin = driver_bin;
    } else {
        static const char *const DRIVER_FALLBACKS[] = {
            "/opt/ladybird/usr/bin/ladybird-driver",
            "/usr/local/bin/ladybird-driver",
            "/usr/bin/ladybird-driver",
            "/app/bin/ladybird-driver",
            NULL
        };
        if (bw_find_executable("LADYBIRD_DRIVER_BIN", "ladybird-driver",
                               DRIVER_FALLBACKS, discovered, sizeof(discovered))) {
            bin = discovered;
        } else {
            bin = "ladybird-driver";
        }
    }
    if (port <= 0) port = BW_DEFAULT_WEBDRIVER_PORT;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    const char *argv[16];
    size_t argc = 0;
    argv[argc++] = bin;
    argv[argc++] = "--listen-address";
    argv[argc++] = "127.0.0.1";
    argv[argc++] = "--port";
    argv[argc++] = port_str;
    if (headless) {
        argv[argc++] = "--headless";
    }
    if (profile_path && profile_path[0]) {
        argv[argc++] = "--profile-path";
        argv[argc++] = profile_path;
    } else if (profile_name && profile_name[0]) {
        argv[argc++] = "--profile";
        argv[argc++] = profile_name;
    }
    argv[argc] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        snprintf(c->last_error, sizeof(c->last_error), "fork failed: %s", strerror(errno));
        return false;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execvp(bin, (char *const *)argv);
        _exit(127);
    }

    c->mode = BW_LB_WEBDRIVER;
    snprintf(c->host, sizeof(c->host), "127.0.0.1");
    c->port = port;
    c->driver_pid = pid;
    c->owns_driver = true;

    /* Wait up to 8 seconds for ladybird-driver /status */
    bool ready = false;
    for (int i = 0; i < 80; i++) {
        int wstatus = 0;
        if (waitpid(pid, &wstatus, WNOHANG) == pid) {
            c->driver_pid = -1;
            snprintf(c->last_error, sizeof(c->last_error), "ladybird-driver exited prematurely");
            bw_lb_close(c);
            return false;
        }
        long status = 0;
        bw_json_val_t *st = NULL;
        if (wd_request(c, "GET", "/status", NULL, &status, &st)) {
            bw_json_free(st);
            ready = true;
            break;
        }
        bw_json_free(st);
        usleep(100000);
    }
    if (!ready) {
        snprintf(c->last_error, sizeof(c->last_error), "timed out waiting for ladybird-driver on port %d", port);
        bw_lb_close(c);
        return false;
    }

    if (!wd_create_session(c)) {
        bw_lb_close(c);
        return false;
    }

    if (initial_url && initial_url[0]) {
        bw_lb_navigate(c, initial_url);
    }
    return true;
}

bool bw_lb_connect_webdriver(bw_lb_conn_t *c,
                             const char *host,
                             int port,
                             const char *existing_session_id) {
    bw_lb_close(c);
    c->mode = BW_LB_WEBDRIVER;
    snprintf(c->host, sizeof(c->host), "%s", (host && host[0]) ? host : "127.0.0.1");
    c->port = port > 0 ? port : BW_DEFAULT_WEBDRIVER_PORT;
    c->owns_driver = false;

    if (existing_session_id && existing_session_id[0]) {
        c->session_id = bw_strdup(existing_session_id);
        return true;
    }

    long status = 0;
    bw_json_val_t *st = NULL;
    if (!wd_request(c, "GET", "/status", NULL, &status, &st)) {
        bw_json_free(st);
        c->mode = BW_LB_NONE;
        return false;
    }
    bw_json_free(st);

    if (!wd_create_session(c)) {
        c->mode = BW_LB_NONE;
        return false;
    }
    return true;
}

/* Firefox DevTools RDP framing: "<decimal-byte-len>:<json>" */
static bool rdp_read_exact(int fd, char *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        got += (size_t)r;
    }
    return true;
}

static bool rdp_send_packet(int fd, const char *json) {
    size_t len = strlen(json);
    char hdr[32];
    int hlen = snprintf(hdr, sizeof(hdr), "%zu:", len);
    if (hlen <= 0) return false;
    bw_strbuf_t pkt;
    bw_sb_init(&pkt);
    bw_sb_append_n(&pkt, hdr, (size_t)hlen);
    bw_sb_append_n(&pkt, json, len);
    if (pkt.oom) {
        bw_sb_free(&pkt);
        return false;
    }
    size_t sent = 0;
    while (sent < pkt.len) {
        ssize_t w = send(fd, pkt.buf + sent, pkt.len - sent, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            bw_sb_free(&pkt);
            return false;
        }
        sent += (size_t)w;
    }
    bw_sb_free(&pkt);
    return true;
}

static bw_json_val_t *rdp_recv_packet(int fd) {
    char len_buf[32];
    size_t li = 0;
    for (;;) {
        char ch = 0;
        if (!rdp_read_exact(fd, &ch, 1)) return NULL;
        if (ch == ':') break;
        if (!isdigit((unsigned char)ch) || li + 1 >= sizeof(len_buf)) return NULL;
        len_buf[li++] = ch;
    }
    len_buf[li] = '\0';
    size_t payload_len = (size_t)strtoull(len_buf, NULL, 10);
    if (payload_len == 0 || payload_len > 16 * 1024 * 1024) return NULL;

    char *payload = malloc(payload_len + 1);
    if (!payload) return NULL;
    if (!rdp_read_exact(fd, payload, payload_len)) {
        free(payload);
        return NULL;
    }
    payload[payload_len] = '\0';
    bw_json_val_t *v = bw_json_parse(payload, payload_len);
    free(payload);
    return v;
}

bool bw_lb_connect_devtools_fd(bw_lb_conn_t *c, int fd) {
    if (!c || fd < 0) return false;
    bw_lb_close(c);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    /* Consume root greeting packet */
    bw_json_val_t *hello = rdp_recv_packet(fd);
    if (!hello) {
        close(fd);
        snprintf(c->last_error, sizeof(c->last_error), "failed to read DevTools handshake");
        return false;
    }
    bw_json_free(hello);

    c->mode = BW_LB_DEVTOOLS;
    c->devtools_fd = fd;
    return true;
}

bool bw_lb_connect_devtools(bw_lb_conn_t *c, const char *host, int port) {
    bw_lb_close(c);
    const char *h = (host && host[0]) ? host : "127.0.0.1";
    int p = port > 0 ? port : BW_DEFAULT_DEVTOOLS_PORT;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", p);
    if (getaddrinfo(h, pstr, &hints, &res) != 0 || !res) {
        snprintf(c->last_error, sizeof(c->last_error), "failed to resolve %s:%d", h, p);
        return false;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        snprintf(c->last_error, sizeof(c->last_error),
                 "cannot connect to Ladybird DevTools on %s:%d (start Ladybird with --devtools=%d)",
                 h, p, p);
        return false;
    }
    if (!bw_lb_connect_devtools_fd(c, fd)) return false;
    snprintf(c->host, sizeof(c->host), "%s", h);
    c->port = p;
    return true;
}

bool bw_lb_navigate(bw_lb_conn_t *c, const char *url) {
    if (!c || c->mode != BW_LB_WEBDRIVER || !c->session_id || !url) return false;
    char path[256];
    snprintf(path, sizeof(path), "/session/%s/url", c->session_id);
    bw_strbuf_t body;
    bw_sb_init(&body);
    bw_sb_append(&body, "{\"url\":");
    bw_sb_append_json_str(&body, url);
    bw_sb_append_ch(&body, '}');
    long st = 0;
    bw_json_val_t *resp = NULL;
    bool ok = wd_request(c, "POST", path, body.buf, &st, &resp);
    bw_sb_free(&body);
    bw_json_free(resp);
    return ok;
}

void bw_lb_free_tabs(bw_browser_tab_t *tabs, size_t count) {
    if (!tabs) return;
    for (size_t i = 0; i < count; i++) {
        free(tabs[i].id);
        free(tabs[i].title);
        free(tabs[i].url);
    }
    free(tabs);
}

bool bw_lb_get_active_tab(bw_lb_conn_t *c, bw_browser_tab_t *out_tab) {
    memset(out_tab, 0, sizeof(*out_tab));
    if (!c) return false;

    if (c->mode == BW_LB_WEBDRIVER && c->session_id) {
        char path[256];
        long st = 0;
        bw_json_val_t *r = NULL;

        snprintf(path, sizeof(path), "/session/%s/window", c->session_id);
        if (wd_request(c, "GET", path, NULL, &st, &r)) {
            const char *w = bw_json_as_str(bw_json_obj_get(r, "value"));
            if (w) out_tab->id = bw_strdup(w);
        }
        bw_json_free(r); r = NULL;

        snprintf(path, sizeof(path), "/session/%s/url", c->session_id);
        if (!wd_request(c, "GET", path, NULL, &st, &r)) {
            bw_json_free(r);
            free(out_tab->id);
            memset(out_tab, 0, sizeof(*out_tab));
            return false;
        }
        const char *url = bw_json_as_str(bw_json_obj_get(r, "value"));
        out_tab->url = bw_strdup(url ? url : "");
        bw_json_free(r); r = NULL;

        snprintf(path, sizeof(path), "/session/%s/title", c->session_id);
        if (wd_request(c, "GET", path, NULL, &st, &r)) {
            const char *title = bw_json_as_str(bw_json_obj_get(r, "value"));
            out_tab->title = bw_strdup(title ? title : "");
        } else {
            out_tab->title = bw_strdup("");
        }
        bw_json_free(r);
        if (!out_tab->id) out_tab->id = bw_strdup("active");
        return true;
    }

    if (c->mode == BW_LB_DEVTOOLS && c->devtools_fd >= 0) {
        bw_browser_tab_t *tabs = NULL;
        size_t count = 0;
        if (!bw_lb_list_tabs(c, &tabs, &count) || count == 0) {
            bw_lb_free_tabs(tabs, count);
            return false;
        }
        out_tab->id = bw_strdup(tabs[0].id);
        out_tab->title = bw_strdup(tabs[0].title);
        out_tab->url = bw_strdup(tabs[0].url);
        bw_lb_free_tabs(tabs, count);
        return true;
    }

    return false;
}

bool bw_lb_list_tabs(bw_lb_conn_t *c,
                     bw_browser_tab_t **out_tabs,
                     size_t *out_count) {
    *out_tabs = NULL;
    *out_count = 0;
    if (!c) return false;

    if (c->mode == BW_LB_DEVTOOLS && c->devtools_fd >= 0) {
        if (!rdp_send_packet(c->devtools_fd, "{\"to\":\"root\",\"type\":\"listTabs\"}")) {
            close(c->devtools_fd);
            c->devtools_fd = -1;
            c->mode = BW_LB_NONE;
            snprintf(c->last_error, sizeof(c->last_error), "DevTools disconnected");
            return false;
        }
        bw_json_val_t *resp = NULL;
        for (int tries = 0; tries < 8; tries++) {
            resp = rdp_recv_packet(c->devtools_fd);
            if (!resp) break;
            if (bw_json_obj_get(resp, "tabs")) break;
            bw_json_free(resp);
            resp = NULL;
        }
        if (!resp) {
            close(c->devtools_fd);
            c->devtools_fd = -1;
            c->mode = BW_LB_NONE;
            snprintf(c->last_error, sizeof(c->last_error), "DevTools connection closed");
            return false;
        }
        const bw_json_val_t *arr = bw_json_obj_get(resp, "tabs");
        size_t n = bw_json_arr_len(arr);
        if (n > 0) {
            bw_browser_tab_t *tabs = calloc(n, sizeof(*tabs));
            if (tabs) {
                for (size_t i = 0; i < n; i++) {
                    const bw_json_val_t *t = bw_json_arr_get(arr, i);
                    const char *actor = bw_json_as_str(bw_json_obj_get(t, "actor"));
                    const char *title = bw_json_as_str(bw_json_obj_get(t, "title"));
                    const char *url = bw_json_as_str(bw_json_obj_get(t, "url"));
                    tabs[i].id = bw_strdup(actor ? actor : "");
                    tabs[i].title = bw_strdup(title ? title : "");
                    tabs[i].url = bw_strdup(url ? url : "");
                }
                *out_tabs = tabs;
                *out_count = n;
            }
        }
        bw_json_free(resp);
        return true;
    }

    if (c->mode == BW_LB_WEBDRIVER && c->session_id) {
        bw_browser_tab_t active;
        if (!bw_lb_get_active_tab(c, &active)) return false;
        bw_browser_tab_t *tabs = calloc(1, sizeof(*tabs));
        if (!tabs) {
            free(active.id); free(active.title); free(active.url);
            return false;
        }
        tabs[0] = active;
        *out_tabs = tabs;
        *out_count = 1;
        return true;
    }

    return false;
}

/* Host part of a URL, lowercased, into out ("" when there is none). */
static void url_host(const char *url, char *out, size_t cap) {
    out[0] = '\0';
    if (!url) return;
    const char *p = strstr(url, "://");
    if (!p) return;
    p += 3;
    size_t n = 0;
    while (p[n] && p[n] != '/' && p[n] != ':' && p[n] != '?' && p[n] != '#' && n + 1 < cap) {
        out[n] = (char)tolower((unsigned char)p[n]);
        n++;
    }
    out[n] = '\0';
}

long bw_lb_pick_tab_for_title(const bw_browser_tab_t *tabs, size_t count,
                              const char *x11_window_title) {
    if (!tabs || count == 0) return -1;
    if (count == 1) return 0; /* only one tab: it is the one shown */
    if (!x11_window_title || !x11_window_title[0]) return -1;

    char clean[512];
    bw_strip_ladybird_title_suffix(x11_window_title, clean, sizeof(clean));

    /* Tabs whose title is exactly the window's. Several are fine only if they are all on
       the same host (they would show the same logins); otherwise the shown tab is unknown. */
    long pick = -1;
    char pick_host[256] = "";
    for (size_t i = 0; i < count; i++) {
        if (!tabs[i].title || strcmp(tabs[i].title, clean) != 0) continue;
        char host[256];
        url_host(tabs[i].url, host, sizeof(host));
        if (pick < 0) {
            pick = (long)i;
            snprintf(pick_host, sizeof(pick_host), "%s", host);
        } else if (strcmp(host, pick_host) != 0) {
            return -1;
        }
    }
    return pick;
}

bool bw_lb_find_active_tab_by_title(bw_lb_conn_t *c,
                                    const char *x11_window_title,
                                    bw_browser_tab_t *out_tab) {
    memset(out_tab, 0, sizeof(*out_tab));
    if (!c) return false;
    if (c->mode != BW_LB_DEVTOOLS || c->devtools_fd < 0) {
        return bw_lb_get_active_tab(c, out_tab);
    }

    bw_browser_tab_t *tabs = NULL;
    size_t count = 0;
    if (!bw_lb_list_tabs(c, &tabs, &count) || count == 0) {
        bw_lb_free_tabs(tabs, count);
        return false;
    }

    long picked = bw_lb_pick_tab_for_title(tabs, count, x11_window_title);
    if (picked < 0) {
        bw_lb_free_tabs(tabs, count);
        return false;
    }
    size_t pick = (size_t)picked;
    out_tab->id = bw_strdup(tabs[pick].id);
    out_tab->title = bw_strdup(tabs[pick].title);
    out_tab->url = bw_strdup(tabs[pick].url);
    bw_lb_free_tabs(tabs, count);
    return true;
}

static char *wd_get_attr(bw_lb_conn_t *c, const char *elem_id, const char *attr) {
    char path[512];
    snprintf(path, sizeof(path), "/session/%s/element/%s/attribute/%s",
             c->session_id, elem_id, attr);
    long st = 0;
    bw_json_val_t *r = NULL;
    if (!wd_request(c, "GET", path, NULL, &st, &r)) {
        bw_json_free(r);
        return NULL;
    }
    const char *v = bw_json_as_str(bw_json_obj_get(r, "value"));
    char *out = v ? bw_strdup(v) : NULL;
    bw_json_free(r);
    return out;
}

bool bw_lb_get_element_property(bw_lb_conn_t *c,
                                const char *elem_id,
                                const char *prop_name,
                                char **out_val) {
    *out_val = NULL;
    if (!c || c->mode != BW_LB_WEBDRIVER || !c->session_id || !elem_id || !prop_name) return false;
    char path[512];
    snprintf(path, sizeof(path), "/session/%s/element/%s/property/%s",
             c->session_id, elem_id, prop_name);
    long st = 0;
    bw_json_val_t *r = NULL;
    if (!wd_request(c, "GET", path, NULL, &st, &r)) {
        bw_json_free(r);
        return false;
    }
    const char *v = bw_json_as_str(bw_json_obj_get(r, "value"));
    if (v) *out_val = bw_strdup(v);
    bw_json_free(r);
    return *out_val != NULL;
}

static bool wd_is_enabled(bw_lb_conn_t *c, const char *elem_id) {
    char path[512];
    snprintf(path, sizeof(path), "/session/%s/element/%s/enabled", c->session_id, elem_id);
    long st = 0;
    bw_json_val_t *r = NULL;
    bool ok = wd_request(c, "GET", path, NULL, &st, &r) &&
              bw_json_as_bool(bw_json_obj_get(r, "value"), true);
    bw_json_free(r);
    return ok;
}

static bool is_otp_hint(const char *s) {
    return bw_str_contains_ci(s, "totp") || bw_str_contains_ci(s, "one-time-code") ||
           bw_str_contains_ci(s, "otp") || bw_str_contains_ci(s, "2fa") ||
           bw_str_contains_ci(s, "mfa") || bw_str_contains_ci(s, "authenticator");
}

static bool is_user_hint(const char *s) {
    return bw_str_contains_ci(s, "user") || bw_str_contains_ci(s, "email") ||
           bw_str_contains_ci(s, "login") || bw_str_contains_ci(s, "account") ||
           bw_str_contains_ci(s, "identifier");
}

void bw_lb_free_form_fields(bw_form_fields_t *f) {
    if (!f) return;
    free(f->username_elem_id);
    free(f->password_elem_id);
    free(f->totp_elem_id);
    bw_free_secret(f->username_value);
    bw_free_secret(f->password_value);
    memset(f, 0, sizeof(*f));
}

/* Pure W3C WebDriver DOM inspection using tag name "input" — ZERO JavaScript! */
bool bw_lb_detect_form_fields(bw_lb_conn_t *c,
                              bool capture_values,
                              bw_form_fields_t *out_fields) {
    memset(out_fields, 0, sizeof(*out_fields));
    if (!c || c->mode != BW_LB_WEBDRIVER || !c->session_id) {
        snprintf(c->last_error, sizeof(c->last_error), "form detection requires WebDriver mode");
        return false;
    }

    char path[256];
    snprintf(path, sizeof(path), "/session/%s/elements", c->session_id);
    long st = 0;
    bw_json_val_t *resp = NULL;
    if (!wd_request(c, "POST", path,
                    "{\"using\":\"tag name\",\"value\":\"input\"}",
                    &st, &resp)) {
        bw_json_free(resp);
        return false;
    }

    const bw_json_val_t *arr = bw_json_obj_get(resp, "value");
    size_t count = bw_json_arr_len(arr);
    char *fallback_user_elem = NULL;

    for (size_t i = 0; i < count; i++) {
        const bw_json_val_t *elem = bw_json_arr_get(arr, i);
        const char *eid = bw_json_as_str(bw_json_obj_get(elem, W3C_ELEM_KEY));
        if (!eid) continue;
        if (!wd_is_enabled(c, eid)) continue;

        char *type = wd_get_attr(c, eid, "type");
        char *name = wd_get_attr(c, eid, "name");
        char *id = wd_get_attr(c, eid, "id");
        char *ac = wd_get_attr(c, eid, "autocomplete");
        char *ph = wd_get_attr(c, eid, "placeholder");
        const char *t = (type && type[0]) ? type : "text";

        bool skip = bw_streq_ci(t, "hidden") || bw_streq_ci(t, "submit") ||
                    bw_streq_ci(t, "button") || bw_streq_ci(t, "checkbox") ||
                    bw_streq_ci(t, "radio") || bw_streq_ci(t, "file") ||
                    bw_streq_ci(t, "image") || bw_streq_ci(t, "reset");

        if (!skip) {
            if (bw_streq_ci(t, "password")) {
                if (!out_fields->password_elem_id) {
                    out_fields->password_elem_id = bw_strdup(eid);
                    if (!out_fields->username_elem_id && fallback_user_elem) {
                        out_fields->username_elem_id = bw_strdup(fallback_user_elem);
                    }
                }
            } else if (bw_streq_ci(t, "text") || bw_streq_ci(t, "email") ||
                       bw_streq_ci(t, "tel") || bw_streq_ci(t, "number")) {
                if (!out_fields->totp_elem_id &&
                    (is_otp_hint(ac) || is_otp_hint(name) || is_otp_hint(id) || is_otp_hint(ph))) {
                    out_fields->totp_elem_id = bw_strdup(eid);
                } else if (!out_fields->username_elem_id &&
                           (bw_streq_ci(t, "email") || is_user_hint(ac) || is_user_hint(name) ||
                            is_user_hint(id) || is_user_hint(ph))) {
                    out_fields->username_elem_id = bw_strdup(eid);
                } else if (!out_fields->password_elem_id) {
                    free(fallback_user_elem);
                    fallback_user_elem = bw_strdup(eid);
                }
            }
        }

        free(type);
        free(name);
        free(id);
        free(ac);
        free(ph);
    }

    if (!out_fields->username_elem_id && fallback_user_elem) {
        out_fields->username_elem_id = fallback_user_elem;
        fallback_user_elem = NULL;
    }
    free(fallback_user_elem);
    bw_json_free(resp);

    if (capture_values) {
        if (out_fields->username_elem_id) {
            bw_lb_get_element_property(c, out_fields->username_elem_id, "value",
                                       &out_fields->username_value);
        }
        if (out_fields->password_elem_id) {
            bw_lb_get_element_property(c, out_fields->password_elem_id, "value",
                                       &out_fields->password_value);
        }
    }
    return true;
}

static bool wd_fill_element(bw_lb_conn_t *c, const char *elem_id, const char *text) {
    if (!elem_id || !text) return false;
    char path[512];
    long st = 0;
    bw_json_val_t *resp = NULL;

    snprintf(path, sizeof(path), "/session/%s/element/%s/clear", c->session_id, elem_id);
    wd_request(c, "POST", path, "{}", &st, &resp);
    bw_json_free(resp);
    resp = NULL;

    snprintf(path, sizeof(path), "/session/%s/element/%s/value", c->session_id, elem_id);
    bw_strbuf_t body;
    bw_sb_init(&body);
    bw_sb_append(&body, "{\"text\":");
    bw_sb_append_json_str(&body, text);
    bw_sb_append_ch(&body, '}');

    bool ok = wd_request(c, "POST", path, body.buf, &st, &resp);
    if (body.buf) bw_memzero(body.buf, body.len);
    bw_sb_free(&body);
    bw_json_free(resp);
    return ok;
}

bool bw_lb_autofill(bw_lb_conn_t *c,
                    const char *username,
                    const char *password,
                    const char *totp_code,
                    int *out_filled_count) {
    if (out_filled_count) *out_filled_count = 0;
    bw_form_fields_t fields;
    if (!bw_lb_detect_form_fields(c, false, &fields)) {
        return false;
    }
    int filled = 0;
    if (fields.username_elem_id && username && username[0]) {
        if (wd_fill_element(c, fields.username_elem_id, username)) filled++;
    }
    if (fields.password_elem_id && password && password[0]) {
        if (wd_fill_element(c, fields.password_elem_id, password)) filled++;
    }
    if (fields.totp_elem_id && totp_code && totp_code[0]) {
        if (wd_fill_element(c, fields.totp_elem_id, totp_code)) filled++;
    }
    bw_lb_free_form_fields(&fields);
    if (out_filled_count) *out_filled_count = filled;
    if (filled == 0) {
        snprintf(c->last_error, sizeof(c->last_error), "no matching login inputs found on current page");
        return false;
    }
    return true;
}

bool bw_lb_autofill_cipher(bw_lb_conn_t *c,
                           const bw_cipher_t *cipher,
                           char *msg_buf,
                           size_t msg_cap) {
    if (!c || !cipher || cipher->type != BW_CIPHER_LOGIN) {
        if (msg_buf && msg_cap) snprintf(msg_buf, msg_cap, "Selected item is not a login.");
        return false;
    }
    char code[16] = {0};
    if (cipher->totp && cipher->totp[0]) {
        bw_totp_generate(cipher->totp, time(NULL), code, sizeof(code), NULL, NULL);
    }
    int filled = 0;
    bool ok = bw_lb_autofill(c, cipher->username, cipher->password,
                             code[0] ? code : NULL, &filled);
    bw_memzero(code, sizeof(code));
    if (msg_buf && msg_cap) {
        if (ok) {
            snprintf(msg_buf, msg_cap, "Autofilled %d field(s) for '%s'.",
                     filled, cipher->name ? cipher->name : "");
        } else {
            snprintf(msg_buf, msg_cap, "%s", c->last_error[0] ? c->last_error : "Autofill failed.");
        }
    }
    return ok;
}
