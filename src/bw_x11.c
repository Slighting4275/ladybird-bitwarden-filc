#include "bw_x11.h"
#include "bw_crypto.h"
#include "bw_json.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define EV_QUEUE_CAP 256

struct bw_x11_conn {
    int fd;
    uint16_t seq;
    uint32_t rid_base;
    uint32_t rid_mask;
    uint32_t rid_next;
    uint32_t root_win;
    uint32_t root_visual;
    uint8_t root_depth;
    uint8_t min_keycode;
    uint8_t max_keycode;
    uint32_t max_req_bytes;

    uint32_t atom_wm_protocols;
    uint32_t atom_wm_delete;
    uint32_t atom_utf8_string;
    uint32_t atom_net_wm_name;
    uint32_t atom_clipboard;
    uint32_t atom_targets;
    uint32_t atom_bw_sel_prop;

    /* Native X11 CLIPBOARD ownership state */
    char *clip_text;
    uint32_t clip_owner;

    bool has_xtest;
    uint8_t xtest_major_opcode;

    uint32_t *keysyms;
    uint8_t syms_per_code;
    size_t keycode_count;
    uint8_t shift_keycode;

    uint8_t queued[EV_QUEUE_CAP][32];
    size_t q_head;
    size_t q_tail;
    size_t q_count;

    uint32_t owned_wins[8];
    size_t owned_win_count;

    bool closed;
};

static bool is_owned_win(const bw_x11_conn_t *c, uint32_t win) {
    if (!c || !win) return false;
    for (size_t i = 0; i < c->owned_win_count; i++) {
        if (c->owned_wins[i] == win) return true;
    }
    return false;
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static size_t pad4(size_t n) {
    return (4 - (n % 4)) % 4;
}

static bool write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        off += (size_t)w;
    }
    return true;
}

static bool read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t r = recv(fd, p + off, len - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        off += (size_t)r;
    }
    return true;
}

/* Send one complete X11 request and increment 16-bit request sequence counter. */
static bool send_req(bw_x11_conn_t *c, const void *buf, size_t len, uint16_t *out_seq) {
    if (!c || c->closed) return false;
    if (!write_all(c->fd, buf, len)) {
        c->closed = true;
        return false;
    }
    c->seq++;
    if (out_seq) *out_seq = c->seq;
    return true;
}

static void change_property(bw_x11_conn_t *c, uint32_t win_id, uint32_t prop, uint32_t type,
                            uint8_t format, const void *data, uint32_t nelems);

static void handle_selection_request(bw_x11_conn_t *c, const uint8_t ev[32]) {
    uint32_t time_val = rd32(ev + 4);
    uint32_t requestor = rd32(ev + 12);
    uint32_t selection = rd32(ev + 16);
    uint32_t target = rd32(ev + 20);
    uint32_t property = rd32(ev + 24);
    if (property == 0) property = target;

    uint32_t reply_prop = 0;
    if (c->clip_text && selection == c->atom_clipboard) {
        if (target == c->atom_targets) {
            uint8_t atoms[12];
            wr32(atoms + 0, c->atom_targets);
            wr32(atoms + 4, c->atom_utf8_string);
            wr32(atoms + 8, 31); /* XA_STRING */
            change_property(c, requestor, property, 4 /* XA_ATOM */, 32, atoms, 3);
            reply_prop = property;
        } else if (target == c->atom_utf8_string || target == 31) {
            uint32_t t = (target == c->atom_utf8_string) ? c->atom_utf8_string : 31;
            change_property(c, requestor, property, t, 8, c->clip_text, (uint32_t)strlen(c->clip_text));
            reply_prop = property;
        }
    }

    /* SendEvent (opcode 25) SelectionNotify (event 31) */
    uint8_t req[44] = {0};
    req[0] = 25; /* SendEvent */
    req[1] = 0;  /* propagate = false */
    wr16(req + 2, 11); /* 44 / 4 */
    wr32(req + 4, requestor);
    wr32(req + 8, 0); /* event_mask */
    req[12] = 31; /* SelectionNotify */
    wr32(req + 16, time_val);
    wr32(req + 20, requestor);
    wr32(req + 24, selection);
    wr32(req + 28, target);
    wr32(req + 32, reply_prop);
    send_req(c, req, sizeof(req), NULL);
}

static void queue_event(bw_x11_conn_t *c, const uint8_t ev[32]) {
    uint8_t code = ev[0] & 0x7F;
    if (code == 30) { /* SelectionRequest — answer immediately even during sync wait! */
        handle_selection_request(c, ev);
        return;
    }
    if (code == 29) { /* SelectionClear */
        bw_free_secret(c->clip_text);
        c->clip_text = NULL;
        c->clip_owner = 0;
        return;
    }
    if (c->q_count >= EV_QUEUE_CAP) {
        /* Drop oldest MotionNotify if queue is full */
        c->q_head = (c->q_head + 1) % EV_QUEUE_CAP;
        c->q_count--;
    }
    memcpy(c->queued[c->q_tail], ev, 32);
    c->q_tail = (c->q_tail + 1) % EV_QUEUE_CAP;
    c->q_count++;
}

static bool pop_queued_event(bw_x11_conn_t *c, uint8_t out[32]) {
    if (c->q_count == 0) return false;
    memcpy(out, c->queued[c->q_head], 32);
    c->q_head = (c->q_head + 1) % EV_QUEUE_CAP;
    c->q_count--;
    return true;
}

/* Discard a stray reply's payload through a fixed stack buffer, so the stream never
   desyncs on allocation failure, and wipe it (it may hold clipboard contents). */
static bool drain_reply_payload(bw_x11_conn_t *c, uint32_t words) {
    size_t left = (size_t)words * 4;
    uint8_t skip[512];
    bool ok = true;
    while (left > 0) {
        size_t chunk = left < sizeof(skip) ? left : sizeof(skip);
        if (!read_all(c->fd, skip, chunk)) {
            c->closed = true;
            ok = false;
            break;
        }
        left -= chunk;
    }
    bw_memzero(skip, sizeof(skip));
    return ok;
}

/* Strictly sequence-matched X11 reply waiter: ignores stale async errors so stream NEVER desyncs! */
static bool wait_reply(bw_x11_conn_t *c, uint16_t expected_seq,
                       uint8_t rep[32], uint8_t **out_extra, size_t *out_extra_len) {
    if (out_extra) *out_extra = NULL;
    if (out_extra_len) *out_extra_len = 0;
    for (;;) {
        if (!read_all(c->fd, rep, 32)) {
            c->closed = true;
            return false;
        }
        uint8_t kind = rep[0];
        if (kind == 1) { /* Reply */
            uint16_t rseq = rd16(rep + 2);
            uint32_t words = rd32(rep + 4);
            size_t bytes = (size_t)words * 4;
            uint8_t *extra = NULL;
            if (bytes > 0) {
                extra = malloc(bytes);
                if (!extra || !read_all(c->fd, extra, bytes)) {
                    if (extra) bw_memzero(extra, bytes);
                    free(extra);
                    c->closed = true;
                    return false;
                }
            }
            if (rseq == expected_seq) {
                if (out_extra) {
                    *out_extra = extra;
                    if (out_extra_len) *out_extra_len = bytes;
                } else {
                    if (extra) bw_memzero(extra, bytes);
                    free(extra);
                }
                return true;
            }
            /* Stale reply for an earlier request — discard cleanly */
            if (extra) bw_memzero(extra, bytes);
            free(extra);
        } else if (kind == 0) { /* Error */
            uint16_t eseq = rd16(rep + 2);
            if (eseq == expected_seq) {
                return false;
            }
            /* Stale async error (e.g., BadWindow from an older request) — keep waiting! */
        } else {
            queue_event(c, rep);
        }
    }
}

static uint32_t alloc_id(bw_x11_conn_t *c) {
    return c->rid_base | (c->rid_next++ & c->rid_mask);
}

static bool read_be16_file(FILE *f, uint16_t *out) {
    uint8_t b[2];
    if (fread(b, 1, 2, f) != 2) return false;
    *out = (uint16_t)((b[0] << 8) | b[1]);
    return true;
}

static bool load_xauth(int display_num,
                       char *out_name, size_t name_cap, uint16_t *out_nlen,
                       uint8_t *out_data, size_t data_cap, uint16_t *out_dlen) {
    *out_nlen = 0;
    *out_dlen = 0;
    const char *path = getenv("XAUTHORITY");
    char fallback[512];
    if (!path || !path[0]) {
        const char *home = getenv("HOME");
        if (!home) return false;
        snprintf(fallback, sizeof(fallback), "%s/.Xauthority", home);
        path = fallback;
    }

    FILE *f = fopen(path, "rb");
    if (!f) return false;

    char disp_str[32];
    snprintf(disp_str, sizeof(disp_str), "%d", display_num);

    bool found = false;
    while (!found) {
        uint16_t family = 0, addr_len = 0, num_len = 0, nlen = 0, dlen = 0;
        if (!read_be16_file(f, &family)) break;
        if (!read_be16_file(f, &addr_len)) break;
        uint8_t *addr = malloc(addr_len + 1);
        if (!addr || (addr_len > 0 && fread(addr, 1, addr_len, f) != addr_len)) { free(addr); break; }
        addr[addr_len] = 0;

        if (!read_be16_file(f, &num_len)) { free(addr); break; }
        char *num = malloc(num_len + 1);
        if (!num || (num_len > 0 && fread(num, 1, num_len, f) != num_len)) { free(addr); free(num); break; }
        num[num_len] = '\0';

        if (!read_be16_file(f, &nlen)) { free(addr); free(num); break; }
        char *name = malloc(nlen + 1);
        if (!name || (nlen > 0 && fread(name, 1, nlen, f) != nlen)) { free(addr); free(num); free(name); break; }
        name[nlen] = '\0';

        if (!read_be16_file(f, &dlen)) { free(addr); free(num); free(name); break; }
        uint8_t *data = malloc(dlen + 1);
        if (!data || (dlen > 0 && fread(data, 1, dlen, f) != dlen)) {
            if (data) bw_memzero(data, dlen);
            free(addr); free(num); free(name); free(data); break;
        }

        bool disp_ok = (num_len == 0 || strcmp(num, disp_str) == 0);
        if ((family == 256 || family == 65535 || family == 0) && disp_ok &&
            nlen < name_cap && dlen <= data_cap) {
            memcpy(out_name, name, nlen);
            out_name[nlen] = '\0';
            *out_nlen = nlen;
            memcpy(out_data, data, dlen);
            *out_dlen = dlen;
            found = true;
        }
        bw_memzero(data, dlen);
        free(addr); free(num); free(name); free(data);
    }
    fclose(f);
    return found;
}

static int connect_x11_socket(const char *display_env, int *out_disp_num, char *err_buf, size_t err_cap) {
    const char *d = (display_env && display_env[0]) ? display_env : ":0";
    const char *colon = strrchr(d, ':');
    if (!colon) {
        if (err_buf) snprintf(err_buf, err_cap, "invalid DISPLAY '%s'", d);
        return -1;
    }
    int disp_num = atoi(colon + 1);
    *out_disp_num = disp_num;

    if (colon == d || strncmp(d, "unix:", 5) == 0) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            if (err_buf) snprintf(err_buf, err_cap, "AF_UNIX socket failed: %s", strerror(errno));
            return -1;
        }
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "/tmp/.X11-unix/X%d", disp_num);
        if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
            if (err_buf) snprintf(err_buf, err_cap, "connect %s failed: %s", sun.sun_path, strerror(errno));
            close(fd);
            return -1;
        }
        return fd;
    }

    char host[256];
    size_t hlen = (size_t)(colon - d);
    if (hlen >= sizeof(host)) hlen = sizeof(host) - 1;
    memcpy(host, d, hlen);
    host[hlen] = '\0';
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", 6000 + disp_num);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) {
        if (err_buf) snprintf(err_buf, err_cap, "cannot resolve X11 host '%s'", host);
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static uint32_t intern_atom(bw_x11_conn_t *c, const char *name, bool only_if_exists) {
    size_t nlen = strlen(name);
    size_t total = 8 + nlen + pad4(nlen);
    uint8_t *req = calloc(1, total);
    if (!req) return 0;
    req[0] = 16; /* InternAtom */
    req[1] = only_if_exists ? 1 : 0;
    wr16(req + 2, (uint16_t)(total / 4));
    wr16(req + 4, (uint16_t)nlen);
    memcpy(req + 8, name, nlen);
    uint16_t seq = 0;
    bool ok = send_req(c, req, total, &seq);
    free(req);
    if (!ok) return 0;

    uint8_t rep[32];
    if (!wait_reply(c, seq, rep, NULL, NULL)) return 0;
    return rd32(rep + 8);
}

static void query_xtest(bw_x11_conn_t *c) {
    const char *name = "XTEST";
    size_t nlen = 5;
    size_t total = 8 + nlen + pad4(nlen);
    uint8_t req[16] = {0};
    req[0] = 98; /* QueryExtension */
    wr16(req + 2, (uint16_t)(total / 4));
    wr16(req + 4, (uint16_t)nlen);
    memcpy(req + 8, name, nlen);
    uint16_t seq = 0;
    if (!send_req(c, req, total, &seq)) return;
    uint8_t rep[32];
    if (wait_reply(c, seq, rep, NULL, NULL) && rep[8] == 1) {
        c->has_xtest = true;
        c->xtest_major_opcode = rep[9];
    }
}

static bool fetch_keyboard_mapping(bw_x11_conn_t *c) {
    uint8_t count = (uint8_t)(c->max_keycode - c->min_keycode + 1);
    uint8_t req[8] = {0};
    req[0] = 101; /* GetKeyboardMapping */
    wr16(req + 2, 2);
    req[4] = c->min_keycode;
    req[5] = count;
    uint16_t seq = 0;
    if (!send_req(c, req, sizeof(req), &seq)) return false;

    uint8_t rep[32];
    uint8_t *raw = NULL;
    size_t bytes = 0;
    if (!wait_reply(c, seq, rep, &raw, &bytes)) return false;

    c->syms_per_code = rep[1];
    size_t words = bytes / 4;
    c->keysyms = calloc(words ? words : 1, sizeof(uint32_t));
    if (c->keysyms && raw) {
        for (size_t i = 0; i < words; i++) c->keysyms[i] = rd32(raw + i * 4);
        c->keycode_count = count;
        for (size_t k = 0; k < count; k++) {
            uint32_t sym = c->keysyms[k * c->syms_per_code];
            if (sym == 0xFFE1 || sym == 0xFFE2) {
                c->shift_keycode = (uint8_t)(c->min_keycode + k);
                break;
            }
        }
    }
    free(raw);
    return c->keysyms != NULL;
}

static void change_property(bw_x11_conn_t *c, uint32_t win_id, uint32_t prop, uint32_t type,
                            uint8_t format, const void *data, uint32_t nelems) {
    size_t dbytes = (size_t)nelems * (format / 8);
    size_t total = 24 + dbytes + pad4(dbytes);
    uint8_t *req = calloc(1, total);
    if (!req) return;
    req[0] = 18; /* ChangeProperty */
    req[1] = 0;  /* Replace */
    wr16(req + 2, (uint16_t)(total / 4));
    wr32(req + 4, win_id);
    wr32(req + 8, prop);
    wr32(req + 12, type);
    req[16] = format;
    wr32(req + 20, nelems);
    if (dbytes > 0) memcpy(req + 24, data, dbytes);
    send_req(c, req, total, NULL);
    bw_memzero(req, total);
    free(req);
}

static uint8_t *get_property_raw(bw_x11_conn_t *c, uint32_t win_id, uint32_t prop,
                                 uint32_t req_type, bool del, size_t *out_len) {
    *out_len = 0;
    uint8_t req[24] = {0};
    req[0] = 20; /* GetProperty */
    req[1] = del ? 1 : 0;
    wr16(req + 2, 6);
    wr32(req + 4, win_id);
    wr32(req + 8, prop);
    wr32(req + 12, req_type);
    wr32(req + 16, 0);
    wr32(req + 20, 4096);
    uint16_t seq = 0;
    if (!send_req(c, req, sizeof(req), &seq)) return NULL;

    uint8_t rep[32];
    uint8_t *extra = NULL;
    size_t extra_len = 0;
    if (!wait_reply(c, seq, rep, &extra, &extra_len)) return NULL;
    uint8_t format = rep[1];
    uint32_t nitems = rd32(rep + 16);
    if (format == 0 || nitems == 0 || !extra) {
        if (extra && extra_len > 0) bw_memzero(extra, extra_len);
        free(extra);
        return NULL;
    }
    size_t bytes = (size_t)nitems * (format / 8);
    if (bytes > extra_len) bytes = extra_len;
    uint8_t *out = malloc(bytes + 1);
    if (out) {
        memcpy(out, extra, bytes);
        out[bytes] = 0;
        *out_len = bytes;
    }
    if (extra_len > 0) bw_memzero(extra, extra_len);
    free(extra);
    return out;
}

bw_x11_conn_t *bw_x11_connect_fd(int fd, int disp_num, bool use_xauth, char *err_buf, size_t err_cap) {
    if (fd < 0) return NULL;

    char auth_name[64] = {0};
    uint8_t auth_data[128] = {0};
    uint16_t auth_nlen = 0, auth_dlen = 0;
    if (use_xauth) {
        load_xauth(disp_num, auth_name, sizeof(auth_name), &auth_nlen,
                   auth_data, sizeof(auth_data), &auth_dlen);
    }

    size_t npad = pad4(auth_nlen);
    size_t dpad = pad4(auth_dlen);
    size_t hlen = 12 + auth_nlen + npad + auth_dlen + dpad;
    uint8_t *hello = calloc(1, hlen);
    if (!hello) {
        bw_memzero(auth_data, sizeof(auth_data));
        bw_memzero(auth_name, sizeof(auth_name));
        close(fd);
        return NULL;
    }
    hello[0] = 'l';
    wr16(hello + 2, 11);
    wr16(hello + 6, auth_nlen);
    wr16(hello + 8, auth_dlen);
    if (auth_nlen > 0) memcpy(hello + 12, auth_name, auth_nlen);
    if (auth_dlen > 0) memcpy(hello + 12 + auth_nlen + npad, auth_data, auth_dlen);

    bool ok = write_all(fd, hello, hlen);
    bw_memzero(hello, hlen);
    free(hello);
    bw_memzero(auth_data, sizeof(auth_data));
    bw_memzero(auth_name, sizeof(auth_name));
    if (!ok) {
        if (err_buf) snprintf(err_buf, err_cap, "X11 handshake send failed");
        close(fd);
        return NULL;
    }

    uint8_t hdr[8];
    if (!read_all(fd, hdr, 8)) {
        if (err_buf) snprintf(err_buf, err_cap, "X11 handshake reply failed");
        close(fd);
        return NULL;
    }
    size_t extra_bytes = (size_t)rd16(hdr + 6) * 4;
    uint8_t *setup = malloc(extra_bytes ? extra_bytes : 1);
    if (!setup || (extra_bytes > 0 && !read_all(fd, setup, extra_bytes))) {
        free(setup); close(fd); return NULL;
    }
    if (hdr[0] != 1) {
        if (err_buf) snprintf(err_buf, err_cap, "X11 connection refused: %.*s",
                              (int)(hdr[1] < extra_bytes ? hdr[1] : extra_bytes), (const char *)setup);
        free(setup); close(fd); return NULL;
    }

    bw_x11_conn_t *c = calloc(1, sizeof(*c));
    if (!c) { free(setup); close(fd); return NULL; }
    c->fd = fd;
    c->seq = 0;
    c->rid_base = rd32(setup + 4);
    c->rid_mask = rd32(setup + 8);
    c->rid_next = 1;
    uint16_t vendor_len = rd16(setup + 16);
    c->max_req_bytes = (uint32_t)rd16(setup + 18) * 4;
    if (c->max_req_bytes < 16384) c->max_req_bytes = 16384;
    uint8_t num_formats = setup[21];
    c->min_keycode = setup[26];
    c->max_keycode = setup[27];

    size_t screen_off = 32 + vendor_len + pad4(vendor_len) + (size_t)num_formats * 8;
    if (screen_off + 40 > extra_bytes) {
        free(setup); bw_x11_disconnect(c); return NULL;
    }
    c->root_win = rd32(setup + screen_off + 0);
    c->root_visual = rd32(setup + screen_off + 32);
    c->root_depth = setup[screen_off + 38];
    free(setup);

    c->atom_wm_protocols = intern_atom(c, "WM_PROTOCOLS", false);
    c->atom_wm_delete = intern_atom(c, "WM_DELETE_WINDOW", false);
    c->atom_utf8_string = intern_atom(c, "UTF8_STRING", false);
    c->atom_net_wm_name = intern_atom(c, "_NET_WM_NAME", false);
    c->atom_clipboard = intern_atom(c, "CLIPBOARD", false);
    c->atom_targets = intern_atom(c, "TARGETS", false);
    c->atom_bw_sel_prop = intern_atom(c, "_LADYBIRD_BW_CLIP", false);
    query_xtest(c);
    fetch_keyboard_mapping(c);
    return c;
}

bw_x11_conn_t *bw_x11_connect(char *err_buf, size_t err_cap) {
    int disp_num = 0;
    int fd = connect_x11_socket(getenv("DISPLAY"), &disp_num, err_buf, err_cap);
    if (fd < 0) return NULL;
    return bw_x11_connect_fd(fd, disp_num, true, err_buf, err_cap);
}

void bw_x11_disconnect(bw_x11_conn_t *c) {
    if (!c) return;
    bw_free_secret(c->clip_text);
    if (c->fd >= 0) close(c->fd);
    free(c->keysyms);
    free(c);
}

uint32_t bw_x11_root(const bw_x11_conn_t *c) { return c ? c->root_win : 0; }
bool bw_x11_is_closed(const bw_x11_conn_t *c) { return !c || c->closed || c->fd < 0; }
bool bw_x11_has_xtest(const bw_x11_conn_t *c) { return c && c->has_xtest; }

bool bw_x11_get_geometry(bw_x11_conn_t *c, uint32_t xid, int *out_x, int *out_y, int *out_w, int *out_h) {
    if (!c || !xid) return false;
    uint8_t req[8] = {0};
    req[0] = 14; /* GetGeometry */
    wr16(req + 2, 2);
    wr32(req + 4, xid);
    uint16_t seq = 0;
    if (!send_req(c, req, sizeof(req), &seq)) return false;
    uint8_t rep[32];
    if (!wait_reply(c, seq, rep, NULL, NULL)) return false;
    if (out_x) *out_x = (int16_t)rd16(rep + 12);
    if (out_y) *out_y = (int16_t)rd16(rep + 14);
    if (out_w) *out_w = (int)rd16(rep + 16);
    if (out_h) *out_h = (int)rd16(rep + 18);
    return true;
}

static bool is_window_viewable(bw_x11_conn_t *c, uint32_t xid) {
    uint8_t req[8] = {0};
    req[0] = 3; /* GetWindowAttributes */
    wr16(req + 2, 2);
    wr32(req + 4, xid);
    uint16_t seq = 0;
    if (!send_req(c, req, sizeof(req), &seq)) return false;
    uint8_t rep[32];
    if (!wait_reply(c, seq, rep, NULL, NULL)) return false;
    return rep[26] == 2; /* IsViewable */
}

static bool has_ladybird_wm_class(bw_x11_conn_t *c, uint32_t xid) {
    size_t len = 0;
    uint8_t *raw = get_property_raw(c, xid, 67 /* XA_WM_CLASS */, 31 /* XA_STRING */, false, &len);
    if (!raw || len == 0) { free(raw); return false; }
    bool match = false;
    size_t off = 0;
    while (off < len) {
        const char *part = (const char *)(raw + off);
        if (strcmp(part, "ladybird") == 0 || strcmp(part, "Ladybird") == 0) {
            match = true;
            break;
        }
        off += strlen(part) + 1;
    }
    free(raw);
    return match;
}

static bool has_active_wm_state(bw_x11_conn_t *c, uint32_t xid, uint32_t wm_state_atom) {
    if (!wm_state_atom) return false;
    size_t len = 0;
    uint8_t *raw = get_property_raw(c, xid, wm_state_atom, wm_state_atom, false, &len);
    bool active = false;
    if (raw && len >= 4) {
        uint32_t st = rd32(raw);
        /* ICCCM WM_STATE: 1 = NormalState (e.g. other workspace), 3 = IconicState (minimized) */
        active = (st == 1 || st == 3);
    }
    free(raw);
    return active;
}

static bool find_ladybird_rec(bw_x11_conn_t *c, uint32_t win, int depth, uint32_t wm_state_atom,
                              uint32_t *best_xid, int *best_w, int *best_h, bool *best_viewable) {
    if (depth > 3) return false;
    uint8_t req[8] = {0};
    req[0] = 15; /* QueryTree */
    wr16(req + 2, 2);
    wr32(req + 4, win);
    uint16_t seq = 0;
    if (!send_req(c, req, sizeof(req), &seq)) return false;

    uint8_t rep[32];
    uint8_t *extra = NULL;
    size_t extra_len = 0;
    if (!wait_reply(c, seq, rep, &extra, &extra_len)) return false;
    uint16_t nchildren = rd16(rep + 16);
    if (nchildren * 4u > extra_len) nchildren = (uint16_t)(extra_len / 4);

    for (int i = (int)nchildren - 1; i >= 0; i--) {
        uint32_t child = rd32(extra + (size_t)i * 4);
        if (has_ladybird_wm_class(c, child)) {
            int gw = 0, gh = 0;
            if (bw_x11_get_geometry(c, child, NULL, NULL, &gw, &gh) && gw >= 400 && gh >= 300) {
                bool viewable = is_window_viewable(c, child);
                if (viewable || has_active_wm_state(c, child, wm_state_atom)) {
                    bool better = false;
                    if (!(*best_xid)) better = true;
                    else if (viewable && !(*best_viewable)) better = true;
                    else if (viewable == *best_viewable && (long)gw * gh > (long)(*best_w) * (*best_h)) better = true;
                    if (better) {
                        *best_xid = child;
                        *best_w = gw;
                        *best_h = gh;
                        *best_viewable = viewable;
                    }
                }
            }
        } else if (depth < 2) {
            find_ladybird_rec(c, child, depth + 1, wm_state_atom, best_xid, best_w, best_h, best_viewable);
        }
    }
    free(extra);
    return *best_xid != 0;
}

bool bw_x11_find_ladybird(bw_x11_conn_t *c, uint32_t *out_xid, int *out_w, int *out_h) {
    if (!c) return false;
    uint32_t wm_state_atom = intern_atom(c, "WM_STATE", true);
    uint32_t best = 0;
    int bw = 0, bh = 0;
    bool best_viewable = false;
    find_ladybird_rec(c, c->root_win, 0, wm_state_atom, &best, &bw, &bh, &best_viewable);
    if (best == 0) return false;
    if (out_xid) *out_xid = best;
    if (out_w) *out_w = bw;
    if (out_h) *out_h = bh;
    return true;
}

int bw_x11_detect_chrome_height(bw_x11_conn_t *c, uint32_t lb_xid, int lb_w) {
    if (!c || !lb_xid) return 117;
    uint8_t req[8] = {0};
    req[0] = 15; /* QueryTree */
    wr16(req + 2, 2);
    wr32(req + 4, lb_xid);
    uint16_t seq = 0;
    if (!send_req(c, req, sizeof(req), &seq)) return 117;

    uint8_t rep[32];
    uint8_t *extra = NULL;
    size_t extra_len = 0;
    if (!wait_reply(c, seq, rep, &extra, &extra_len)) return 117;
    uint16_t nchildren = rd16(rep + 16);
    if (nchildren * 4u > extra_len) nchildren = (uint16_t)(extra_len / 4);

    int detected_y = 0;
    for (uint16_t i = 0; i < nchildren; i++) {
        uint32_t ch = rd32(extra + (size_t)i * 4);
        if (is_owned_win(c, ch)) continue;
        int gx = 0, gy = 0, gw = 0, gh = 0;
        if (bw_x11_get_geometry(c, ch, &gx, &gy, &gw, &gh)) {
            if (gw >= lb_w / 2 && gh >= 200 && gy >= 60 && gy <= 200) {
                if (detected_y == 0 || gy < detected_y) detected_y = gy;
            }
        }
    }
    free(extra);
    return detected_y > 0 ? detected_y : 117;
}

char *bw_x11_get_window_title(bw_x11_conn_t *c, uint32_t xid) {
    if (!c || !xid) return NULL;
    size_t len = 0;
    uint8_t *raw = NULL;
    if (c->atom_net_wm_name && c->atom_utf8_string) {
        raw = get_property_raw(c, xid, c->atom_net_wm_name, c->atom_utf8_string, false, &len);
    }
    if (!raw) {
        raw = get_property_raw(c, xid, 39 /* XA_WM_NAME */, 31 /* XA_STRING */, false, &len);
    }
    return (char *)raw;
}

char *bw_x11_get_root_string(bw_x11_conn_t *c, const char *prop_name) {
    if (!c || !prop_name) return NULL;
    uint32_t prop = intern_atom(c, prop_name, true);
    if (!prop) return NULL;
    size_t len = 0;
    return (char *)get_property_raw(c, c->root_win, prop, 31 /* XA_STRING */, false, &len);
}

bool bw_x11_watch_window(bw_x11_conn_t *c, uint32_t xid) {
    if (!c || !xid) return false;
    uint8_t req[16] = {0};
    req[0] = 2; /* ChangeWindowAttributes */
    wr16(req + 2, 4);
    wr32(req + 4, xid);
    wr32(req + 8, 1u << 11); /* CWEventMask */
    /* StructureNotifyMask (1<<17) | SubstructureNotifyMask (1<<19)
       so tab viewport changes immediately trigger z-order re-raise! */
    wr32(req + 12, (1u << 17) | (1u << 19));
    return send_req(c, req, sizeof(req), NULL);
}

bw_x11_surface_t *bw_x11_surface_create(bw_x11_conn_t *c,
                                        uint32_t parent_xid,
                                        int x, int y,
                                        int width, int height,
                                        const char *title,
                                        bool initially_mapped) {
    if (!c || width <= 0 || height <= 0) return NULL;
    bw_x11_surface_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->conn = c;
    s->parent_id = parent_xid ? parent_xid : c->root_win;
    s->x = x;
    s->y = y;
    s->width = width;
    s->height = height;
    s->pixels = calloc((size_t)width * (size_t)height, sizeof(uint32_t));
    if (!s->pixels) { free(s); return NULL; }

    s->win_id = alloc_id(c);
    s->gc_id = alloc_id(c);

    uint32_t event_mask =
        (1u << 0)  | /* KeyPress */
        (1u << 2)  | /* ButtonPress */
        (1u << 3)  | /* ButtonRelease */
        (1u << 6)  | /* PointerMotion */
        (1u << 15) | /* Exposure */
        (1u << 17);  /* StructureNotify */

    uint8_t cw[40] = {0};
    cw[0] = 1; /* CreateWindow */
    cw[1] = 0; /* CopyFromParent depth */
    wr16(cw + 2, 10);
    wr32(cw + 4, s->win_id);
    wr32(cw + 8, s->parent_id);
    wr16(cw + 12, (uint16_t)(int16_t)x);
    wr16(cw + 14, (uint16_t)(int16_t)y);
    wr16(cw + 16, (uint16_t)width);
    wr16(cw + 18, (uint16_t)height);
    wr16(cw + 20, 0);
    wr16(cw + 22, 1); /* InputOutput */
    wr32(cw + 24, 0); /* CopyFromParent visual */
    wr32(cw + 28, (1u << 1) | (1u << 11)); /* CWBackPixel | CWEventMask */
    wr32(cw + 32, 0x0F172A);
    wr32(cw + 36, event_mask);
    if (!send_req(c, cw, sizeof(cw), NULL)) {
        free(s->pixels); free(s); return NULL;
    }

    uint8_t gc[16] = {0};
    gc[0] = 55; /* CreateGC */
    wr16(gc + 2, 4);
    wr32(gc + 4, s->gc_id);
    wr32(gc + 8, s->win_id);
    wr32(gc + 12, 0);
    send_req(c, gc, sizeof(gc), NULL);

    if (s->parent_id == c->root_win) {
        const char *win_title = (title && title[0]) ? title : "Bitwarden for Ladybird";
        change_property(c, s->win_id, 39, 31, 8, win_title, (uint32_t)strlen(win_title));
        if (c->atom_net_wm_name && c->atom_utf8_string) {
            change_property(c, s->win_id, c->atom_net_wm_name, c->atom_utf8_string, 8,
                            win_title, (uint32_t)strlen(win_title));
        }
        const char wm_class[] = "ladybird-bw\0LadybirdBitwarden";
        change_property(c, s->win_id, 67, 31, 8, wm_class, (uint32_t)sizeof(wm_class));
        if (c->atom_wm_protocols && c->atom_wm_delete) {
            uint8_t del_bytes[4];
            wr32(del_bytes, c->atom_wm_delete);
            change_property(c, s->win_id, c->atom_wm_protocols, 4, 32, del_bytes, 1);
        }
    }

    if (c->owned_win_count < 8) {
        c->owned_wins[c->owned_win_count++] = s->win_id;
    }
    if (initially_mapped) bw_x11_surface_show(s);
    return s;
}

void bw_x11_surface_destroy(bw_x11_surface_t *s) {
    if (!s) return;
    if (s->conn && s->win_id) {
        for (size_t i = 0; i < s->conn->owned_win_count; i++) {
            if (s->conn->owned_wins[i] == s->win_id) {
                s->conn->owned_wins[i] = s->conn->owned_wins[--s->conn->owned_win_count];
                break;
            }
        }
    }
    if (s->conn && s->conn->fd >= 0 && !s->conn->closed && s->win_id) {
        uint8_t dw[8] = {0};
        dw[0] = 4; /* DestroyWindow */
        wr16(dw + 2, 2);
        wr32(dw + 4, s->win_id);
        send_req(s->conn, dw, sizeof(dw), NULL);
    }
    free(s->pixels);
    free(s);
}

bool bw_x11_surface_show(bw_x11_surface_t *s) {
    if (!s || !s->conn || s->conn->closed) return false;
    uint8_t mw[8] = {0};
    mw[0] = 8; /* MapWindow */
    wr16(mw + 2, 2);
    wr32(mw + 4, s->win_id);
    if (!send_req(s->conn, mw, sizeof(mw), NULL)) return false;
    s->mapped = true;
    return bw_x11_surface_raise(s);
}

bool bw_x11_surface_hide(bw_x11_surface_t *s) {
    if (!s || !s->conn || s->conn->closed) return false;
    uint8_t uw[8] = {0};
    uw[0] = 10; /* UnmapWindow */
    wr16(uw + 2, 2);
    wr32(uw + 4, s->win_id);
    s->mapped = false;
    return send_req(s->conn, uw, sizeof(uw), NULL);
}

bool bw_x11_surface_raise(bw_x11_surface_t *s) {
    if (!s || !s->conn || s->conn->closed) return false;
    uint8_t cw[16] = {0};
    cw[0] = 12; /* ConfigureWindow */
    wr16(cw + 2, 4);
    wr32(cw + 4, s->win_id);
    wr16(cw + 8, 1u << 6); /* StackMode */
    wr32(cw + 12, 0);      /* Above */
    return send_req(s->conn, cw, sizeof(cw), NULL);
}

bool bw_x11_surface_move_resize(bw_x11_surface_t *s, int x, int y, int width, int height) {
    if (!s || !s->conn || s->conn->closed || width <= 0 || height <= 0) return false;
    if (width != s->width || height != s->height) {
        uint32_t *np = calloc((size_t)width * (size_t)height, sizeof(uint32_t));
        if (!np) return false;
        free(s->pixels);
        s->pixels = np;
        s->width = width;
        s->height = height;
    }
    s->x = x;
    s->y = y;

    uint8_t cw[28] = {0};
    cw[0] = 12; /* ConfigureWindow */
    wr16(cw + 2, 7);
    wr32(cw + 4, s->win_id);
    wr16(cw + 8, 0x0F);
    wr32(cw + 12, (uint32_t)(int32_t)x);
    wr32(cw + 16, (uint32_t)(int32_t)y);
    wr32(cw + 20, (uint32_t)width);
    wr32(cw + 24, (uint32_t)height);
    return send_req(s->conn, cw, sizeof(cw), NULL);
}

bool bw_x11_surface_present(bw_x11_surface_t *s) {
    if (!s || !s->conn || s->conn->closed || !s->mapped || !s->pixels) return false;
    bw_x11_conn_t *c = s->conn;
    size_t row_bytes = (size_t)s->width * 4;
    size_t max_payload = (c->max_req_bytes > 1024) ? (c->max_req_bytes - 256) : 16000;
    int max_rows = (int)(max_payload / row_bytes);
    if (max_rows < 1) max_rows = 1;

    int y = 0;
    while (y < s->height) {
        int rows = s->height - y;
        if (rows > max_rows) rows = max_rows;
        size_t pbytes = (size_t)rows * row_bytes;
        size_t total = 24 + pbytes;

        uint8_t hdr[24] = {0};
        hdr[0] = 72; /* PutImage */
        hdr[1] = 2;  /* ZPixmap */
        wr16(hdr + 2, (uint16_t)(total / 4));
        wr32(hdr + 4, s->win_id);
        wr32(hdr + 8, s->gc_id);
        wr16(hdr + 12, (uint16_t)s->width);
        wr16(hdr + 14, (uint16_t)rows);
        wr16(hdr + 16, 0);
        wr16(hdr + 18, (uint16_t)y);
        hdr[20] = 0;
        hdr[21] = c->root_depth ? c->root_depth : 24;

        if (!write_all(c->fd, hdr, sizeof(hdr)) ||
            !write_all(c->fd, s->pixels + (size_t)y * (size_t)s->width, pbytes)) {
            c->closed = true;
            return false;
        }
        c->seq++;
        y += rows;
    }
    return true;
}

bool bw_x11_set_focus(bw_x11_conn_t *c, uint32_t xid) {
    if (!c || c->closed || !xid) return false;
    uint8_t req[12] = {0};
    req[0] = 42; /* SetInputFocus */
    req[1] = 2;  /* RevertToParent */
    wr16(req + 2, 3);
    wr32(req + 4, xid);
    wr32(req + 8, 0);
    return send_req(c, req, sizeof(req), NULL);
}

/* Native Pure-C23 X11 CLIPBOARD ownership (instant, zero xclip forks, supports auto-clear!) */
bool bw_x11_clipboard_set(bw_x11_conn_t *c, uint32_t owner_win, const char *text) {
    if (!c || c->closed || !owner_win || !text) return false;
    bw_free_secret(c->clip_text);
    c->clip_text = bw_strdup(text);
    c->clip_owner = owner_win;
    if (!c->clip_text) return false;

    uint8_t req[16] = {0};
    req[0] = 22; /* SetSelectionOwner */
    wr16(req + 2, 4);
    wr32(req + 4, owner_win);
    wr32(req + 8, c->atom_clipboard);
    wr32(req + 12, 0); /* CurrentTime */
    return send_req(c, req, sizeof(req), NULL);
}

void bw_x11_clipboard_clear(bw_x11_conn_t *c) {
    if (!c) return;
    if (c->clip_text) {
        bw_free_secret(c->clip_text);
        c->clip_text = NULL;
    }
    if (!c->closed && c->clip_owner) {
        uint8_t req[16] = {0};
        req[0] = 22; /* SetSelectionOwner(None) */
        wr16(req + 2, 4);
        wr32(req + 4, 0);
        wr32(req + 8, c->atom_clipboard);
        wr32(req + 12, 0);
        send_req(c, req, sizeof(req), NULL);
        c->clip_owner = 0;
    }
}

char *bw_x11_clipboard_get(bw_x11_conn_t *c, uint32_t requestor_win) {
    if (!c || c->closed || !requestor_win) return NULL;
    if (c->clip_text && c->clip_owner) {
        return bw_strdup(c->clip_text);
    }

    uint8_t req[24] = {0};
    req[0] = 24; /* ConvertSelection */
    wr16(req + 2, 6);
    wr32(req + 4, requestor_win);
    wr32(req + 8, c->atom_clipboard);
    wr32(req + 12, c->atom_utf8_string);
    wr32(req + 16, c->atom_bw_sel_prop);
    wr32(req + 20, 0);
    if (!send_req(c, req, sizeof(req), NULL)) return NULL;

    /* Wait up to 400ms for SelectionNotify */
    for (int tries = 0; tries < 20; tries++) {
        struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
        if (poll(&pfd, 1, 20) <= 0) continue;
        uint8_t ev[32];
        if (!read_all(c->fd, ev, 32)) { c->closed = true; return NULL; }
        uint8_t code = ev[0] & 0x7F;
        if (code == 31) { /* SelectionNotify */
            uint32_t prop = rd32(ev + 20);
            if (prop == 0) return NULL;
            size_t len = 0;
            uint8_t *raw = get_property_raw(c, requestor_win, prop, 0 /* AnyPropertyType */, true, &len);
            return (char *)raw;
        } else if (ev[0] == 1) {
            if (!drain_reply_payload(c, rd32(ev + 4))) return NULL;
        } else if (ev[0] != 0) {
            queue_event(c, ev);
        }
    }
    return NULL;
}

static bool xtest_fake_key(bw_x11_conn_t *c, uint8_t keycode, bool press) {
    if (!c || !c->has_xtest || keycode == 0) return false;
    uint8_t req[36] = {0};
    req[0] = c->xtest_major_opcode;
    req[1] = 2; /* X_XTestFakeInput */
    wr16(req + 2, 9);
    req[4] = press ? 2 : 3;
    req[5] = keycode;
    return send_req(c, req, sizeof(req), NULL);
}

static bool find_keycode_for_sym(const bw_x11_conn_t *c, uint32_t target_sym,
                                 uint8_t *out_kc, bool *out_shift) {
    if (!c->keysyms || c->syms_per_code == 0) return false;
    for (size_t k = 0; k < c->keycode_count; k++) {
        size_t idx = k * c->syms_per_code;
        if (c->keysyms[idx] == target_sym) {
            *out_kc = (uint8_t)(c->min_keycode + k);
            *out_shift = false;
            return true;
        }
        if (c->syms_per_code >= 2 && c->keysyms[idx + 1] == target_sym) {
            *out_kc = (uint8_t)(c->min_keycode + k);
            *out_shift = true;
            return true;
        }
        if (target_sym >= 'A' && target_sym <= 'Z' && c->keysyms[idx] == (target_sym - 'A' + 'a')) {
            *out_kc = (uint8_t)(c->min_keycode + k);
            *out_shift = true;
            return true;
        }
    }
    return false;
}

bool bw_x11_type_text(bw_x11_conn_t *c, const char *text) {
    if (!c || !c->has_xtest || !text) return false;
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        uint8_t kc = 0;
        bool need_shift = false;
        if (!find_keycode_for_sym(c, (uint32_t)*p, &kc, &need_shift)) continue;
        if (need_shift && c->shift_keycode) xtest_fake_key(c, c->shift_keycode, true);
        xtest_fake_key(c, kc, true);
        xtest_fake_key(c, kc, false);
        if (need_shift && c->shift_keycode) xtest_fake_key(c, c->shift_keycode, false);
        usleep(4000);
    }
    return true;
}

bool bw_x11_press_tab(bw_x11_conn_t *c) {
    if (!c || !c->has_xtest) return false;
    uint8_t kc = 0;
    bool sh = false;
    if (!find_keycode_for_sym(c, 0xFF09, &kc, &sh)) return false;
    xtest_fake_key(c, kc, true);
    xtest_fake_key(c, kc, false);
    usleep(12000);
    return true;
}

static uint32_t lookup_keysym(const bw_x11_conn_t *c, uint8_t keycode, bool shift, bool caps) {
    if (!c->keysyms || c->syms_per_code == 0) return 0;
    if (keycode < c->min_keycode || keycode > c->max_keycode) return 0;
    size_t idx = (size_t)(keycode - c->min_keycode) * (size_t)c->syms_per_code;
    uint32_t k0 = c->keysyms[idx];
    uint32_t k1 = (c->syms_per_code >= 2 && c->keysyms[idx + 1] != 0) ? c->keysyms[idx + 1] : k0;
    if (k0 >= 'a' && k0 <= 'z') {
        bool upper = shift ^ caps;
        return upper ? (k1 >= 'A' && k1 <= 'Z' ? k1 : (k0 - 'a' + 'A')) : k0;
    }
    return shift ? k1 : k0;
}

static void decode_key(const bw_x11_conn_t *c, uint8_t keycode, uint16_t state, bw_x11_event_t *ev) {
    bool shift = (state & (1u << 0)) != 0;
    bool caps = (state & (1u << 1)) != 0;
    bool ctrl = (state & (1u << 2)) != 0;
    ev->shift = shift;
    ev->ctrl = ctrl;

    uint32_t sym = lookup_keysym(c, keycode, shift, caps);
    switch (sym) {
        case 0xFF08: ev->key = BW_KEY_BACKSPACE; return;
        case 0xFFFF: case 0xFF9F: ev->key = BW_KEY_DELETE; return;
        case 0xFF0D: case 0xFF8D: ev->key = BW_KEY_RETURN; return;
        case 0xFF09: ev->key = BW_KEY_TAB; return;
        case 0xFE20: ev->key = BW_KEY_TAB; ev->shift = true; return;
        case 0xFF1B: ev->key = BW_KEY_ESCAPE; return;
        case 0xFF51: case 0xFF96: ev->key = BW_KEY_LEFT; return;
        case 0xFF52: case 0xFF97: ev->key = BW_KEY_UP; return;
        case 0xFF53: case 0xFF98: ev->key = BW_KEY_RIGHT; return;
        case 0xFF54: case 0xFF99: ev->key = BW_KEY_DOWN; return;
        case 0xFF50: case 0xFF95: ev->key = BW_KEY_HOME; return;
        case 0xFF57: case 0xFF9C: ev->key = BW_KEY_END; return;
        case 0xFF55: case 0xFF9A: ev->key = BW_KEY_PAGE_UP; return;
        case 0xFF56: case 0xFF9B: ev->key = BW_KEY_PAGE_DOWN; return;
        default:
            /* Numpad digits KP_0..KP_9 */
            if (sym >= 0xFFB0 && sym <= 0xFFB9) {
                ev->key = BW_KEY_CHAR;
                ev->ch = (char)('0' + (sym - 0xFFB0));
                return;
            }
            if (sym >= 32 && sym <= 126) {
                ev->key = BW_KEY_CHAR;
                ev->ch = (char)sym;
            } else {
                ev->type = BW_EV_NONE;
            }
            return;
    }
}

/* Drain any immediately readable X11 packets into queue so we can coalesce MotionNotify */
static void drain_available_packets(bw_x11_conn_t *c) {
    for (int i = 0; i < 64; i++) {
        struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
        if (poll(&pfd, 1, 0) <= 0) break;
        uint8_t ev[32];
        if (!read_all(c->fd, ev, 32)) { c->closed = true; break; }
        if (ev[0] == 1) {
            if (!drain_reply_payload(c, rd32(ev + 4))) break;
        } else if (ev[0] != 0) {
            queue_event(c, ev);
        }
    }
}

static bool is_our_surface(bw_x11_surface_t **surfaces, size_t count, uint32_t win) {
    for (size_t i = 0; i < count; i++) {
        if (surfaces[i] && surfaces[i]->win_id == win) return true;
    }
    return false;
}

bool bw_x11_poll(bw_x11_conn_t *c,
                 uint32_t watched_parent,
                 bw_x11_surface_t **surfaces,
                 size_t surface_count,
                 int timeout_ms,
                 bw_x11_event_t *out_ev,
                 bool *out_closed) {
    memset(out_ev, 0, sizeof(*out_ev));
    if (out_closed) *out_closed = false;
    if (!c || c->fd < 0 || c->closed) {
        if (out_closed) *out_closed = true;
        return false;
    }

    if (c->q_count == 0) {
        struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) return false;
            c->closed = true;
            if (out_closed) *out_closed = true;
            return false;
        }
        if (pr == 0) return false;
        drain_available_packets(c);
        if (c->closed) {
            if (out_closed) *out_closed = true;
            return false;
        }
    }

    uint8_t ev[32];
    while (pop_queued_event(c, ev)) {
        uint8_t code = ev[0] & 0x7F;
        /* Coalesce consecutive MotionNotify events on the same window */
        if (code == 6) {
            uint32_t mw = rd32(ev + 12);
            while (c->q_count > 0 && (c->queued[c->q_head][0] & 0x7F) == 6 &&
                   rd32(c->queued[c->q_head] + 12) == mw) {
                pop_queued_event(c, ev);
            }
        }

        switch (code) {
            case 2: /* KeyPress */
                out_ev->type = BW_EV_KEY;
                out_ev->window = rd32(ev + 12);
                decode_key(c, ev[1], rd16(ev + 28), out_ev);
                if (out_ev->type != BW_EV_NONE) return true;
                break;
            case 4: { /* ButtonPress */
                uint8_t btn = ev[1];
                out_ev->window = rd32(ev + 12);
                int ex = (int16_t)rd16(ev + 24);
                int ey = (int16_t)rd16(ev + 26);
                if (btn == 4 || btn == 5) {
                    out_ev->type = BW_EV_SCROLL;
                    out_ev->x = ex;
                    out_ev->y = ey;
                    out_ev->scroll_dir = (btn == 4) ? -1 : 1;
                } else {
                    out_ev->type = BW_EV_MOUSE_DOWN;
                    out_ev->button = btn;
                    out_ev->x = ex;
                    out_ev->y = ey;
                }
                return true;
            }
            case 5: /* ButtonRelease */
                out_ev->type = BW_EV_MOUSE_UP;
                out_ev->window = rd32(ev + 12);
                out_ev->button = ev[1];
                out_ev->x = (int16_t)rd16(ev + 24);
                out_ev->y = (int16_t)rd16(ev + 26);
                return true;
            case 6: /* MotionNotify */
                out_ev->type = BW_EV_MOUSE_MOVE;
                out_ev->window = rd32(ev + 12);
                out_ev->x = (int16_t)rd16(ev + 24);
                out_ev->y = (int16_t)rd16(ev + 26);
                return true;
            case 12: /* Expose */
                out_ev->type = BW_EV_EXPOSE;
                out_ev->window = rd32(ev + 4);
                return true;
            case 17: { /* DestroyNotify */
                uint32_t w = rd32(ev + 8);
                if (watched_parent && w == watched_parent) {
                    out_ev->type = BW_EV_PARENT_DESTROY;
                    out_ev->window = w;
                    return true;
                }
                break;
            }
            case 19: /* MapNotify */
            case 21: /* ReparentNotify */
            case 26: /* CirculateNotify */ {
                uint32_t ev_win = rd32(ev + 4);
                uint32_t w = rd32(ev + 8);
                if (watched_parent && ev_win == watched_parent && w != watched_parent) {
                    if (!is_our_surface(surfaces, surface_count, w)) {
                        out_ev->type = BW_EV_PARENT_SUBSTRUCT;
                        out_ev->window = w;
                        return true;
                    }
                }
                break;
            }
            case 22: { /* ConfigureNotify */
                uint32_t ev_win = rd32(ev + 4);
                uint32_t w = rd32(ev + 8);
                int nw = (int)rd16(ev + 20);
                int nh = (int)rd16(ev + 22);
                if (watched_parent && w == watched_parent) {
                    out_ev->type = BW_EV_PARENT_RESIZE;
                    out_ev->window = w;
                    out_ev->width = nw;
                    out_ev->height = nh;
                    return true;
                }
                if (watched_parent && ev_win == watched_parent && w != watched_parent) {
                    if (!is_our_surface(surfaces, surface_count, w)) {
                        out_ev->type = BW_EV_PARENT_SUBSTRUCT;
                        out_ev->window = w;
                        return true;
                    }
                }
                for (size_t i = 0; i < surface_count; i++) {
                    bw_x11_surface_t *s = surfaces[i];
                    if (s && s->win_id == w && nw > 16 && nh > 16 && (nw != s->width || nh != s->height)) {
                        uint32_t *np = calloc((size_t)nw * (size_t)nh, sizeof(uint32_t));
                        if (np) {
                            free(s->pixels);
                            s->pixels = np;
                            s->width = nw;
                            s->height = nh;
                            out_ev->type = BW_EV_RESIZE;
                            out_ev->window = w;
                            out_ev->width = nw;
                            out_ev->height = nh;
                            return true;
                        }
                    }
                }
                break;
            }
            case 33: { /* ClientMessage */
                uint32_t msg_type = rd32(ev + 8);
                uint32_t data0 = rd32(ev + 12);
                if (msg_type == c->atom_wm_protocols && data0 == c->atom_wm_delete) {
                    out_ev->type = BW_EV_CLOSE;
                    out_ev->window = rd32(ev + 4);
                    return true;
                }
                break;
            }
            default:
                break;
        }
    }
    return false;
}
