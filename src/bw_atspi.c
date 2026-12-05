#include "bw_atspi.h"

#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

/* ---- D-Bus wire format (little-endian only, as every x86/ARM peer sends) ---- */

#define DBUS_CALL 1
#define DBUS_RETURN 2
#define DBUS_ERROR 3
#define IO_TIMEOUT_MS 800
#define MAX_MSG (4u << 20)
#define MAX_WALK_NODES 4000
#define MAX_DEPTH 40

/* AT-SPI state bits (AtspiStateType) */
#define ST_FOCUSED 12
#define ST_SHOWING 25
#define ST_VISIBLE 30

typedef struct {
    char bus[96];
    char path[128];
} obj_t;

struct bw_atspi {
    int fd;
    uint32_t serial;
    bool broken;
    /* The address field last found, and the window it belongs to. */
    bool have_cache;
    obj_t cache_field;
    obj_t cache_frame;
};

typedef struct {
    uint8_t *b;
    size_t len, cap;
    bool oom;
} wbuf_t;

static void w_put(wbuf_t *w, const void *p, size_t n) {
    if (w->oom) return;
    if (w->len + n > w->cap) {
        size_t nc = w->cap ? w->cap * 2 : 256;
        while (nc < w->len + n) nc *= 2;
        uint8_t *nb = realloc(w->b, nc);
        if (!nb) { w->oom = true; return; }
        w->b = nb;
        w->cap = nc;
    }
    memcpy(w->b + w->len, p, n);
    w->len += n;
}
static void w_byte(wbuf_t *w, uint8_t v) { w_put(w, &v, 1); }
static void w_align(wbuf_t *w, size_t a) { while (!w->oom && w->len % a) w_byte(w, 0); }
static void w_u32(wbuf_t *w, uint32_t v) {
    w_align(w, 4);
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    w_put(w, b, 4);
}
static void w_str(wbuf_t *w, const char *s) { /* 's' and 'o' */
    size_t n = strlen(s);
    w_u32(w, (uint32_t)n);
    w_put(w, s, n + 1);
}
static void w_sig(wbuf_t *w, const char *s) { /* 'g' */
    size_t n = strlen(s);
    w_byte(w, (uint8_t)n);
    w_put(w, s, n + 1);
}
static void w_field(wbuf_t *w, uint8_t code, char type, const char *val) {
    w_align(w, 8);
    w_byte(w, code);
    char sig[2] = { type, 0 };
    w_sig(w, sig);
    if (type == 'g') w_sig(w, val);
    else w_str(w, val);
}

typedef struct {
    const uint8_t *b;
    size_t len, pos;
    bool bad;
} rbuf_t;

static void r_align(rbuf_t *r, size_t a) {
    size_t np = (r->pos + a - 1) / a * a;
    if (np > r->len) r->bad = true;
    else r->pos = np;
}
static uint8_t r_byte(rbuf_t *r) {
    if (r->bad || r->pos + 1 > r->len) { r->bad = true; return 0; }
    return r->b[r->pos++];
}
static uint32_t r_u32(rbuf_t *r) {
    r_align(r, 4);
    if (r->bad || r->pos + 4 > r->len) { r->bad = true; return 0; }
    const uint8_t *p = r->b + r->pos;
    r->pos += 4;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static const char *r_str(rbuf_t *r) { /* 's' / 'o': points into the buffer */
    uint32_t n = r_u32(r);
    if (r->bad || n > r->len || r->pos + n + 1 > r->len || r->b[r->pos + n] != 0) { r->bad = true; return ""; }
    const char *s = (const char *)(r->b + r->pos);
    r->pos += n + 1;
    return s;
}
static const char *r_sig(rbuf_t *r) {
    uint8_t n = r_byte(r);
    if (r->bad || r->pos + n + 1 > r->len || r->b[r->pos + n] != 0) { r->bad = true; return ""; }
    const char *s = (const char *)(r->b + r->pos);
    r->pos += (size_t)n + 1;
    return s;
}

/* ---- Socket I/O with timeouts ---- */

static bool io_wait(int fd, short ev) {
    struct pollfd p = { .fd = fd, .events = ev };
    int r;
    do { r = poll(&p, 1, IO_TIMEOUT_MS); } while (r < 0 && errno == EINTR);
    return r > 0 && !(p.revents & (POLLERR | POLLNVAL)) && (p.revents & (ev | POLLHUP));
}

static bool write_all(bw_atspi_t *a, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n > 0) {
        if (!io_wait(a->fd, POLLOUT)) { a->broken = true; return false; }
        ssize_t w = send(a->fd, p, n, MSG_NOSIGNAL);
        if (w < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (w <= 0) { a->broken = true; return false; }
        p += w;
        n -= (size_t)w;
    }
    return true;
}

static bool read_all(bw_atspi_t *a, void *buf, size_t n) {
    uint8_t *p = buf;
    while (n > 0) {
        if (!io_wait(a->fd, POLLIN)) { a->broken = true; return false; }
        ssize_t r = recv(a->fd, p, n, 0);
        if (r < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (r <= 0) { a->broken = true; return false; }
        p += r;
        n -= (size_t)r;
    }
    return true;
}

static bool read_line(bw_atspi_t *a, char *out, size_t cap) {
    size_t n = 0;
    while (n + 1 < cap) {
        char ch;
        if (!read_all(a, &ch, 1)) return false;
        out[n++] = ch;
        if (n >= 2 && out[n - 2] == '\r' && out[n - 1] == '\n') {
            out[n - 2] = '\0';
            return true;
        }
    }
    a->broken = true;
    return false;
}

/* ---- Messages ---- */

typedef struct {
    uint8_t *msg;
    size_t len;
    size_t body_off;
    int type;
    char sig[64];
} reply_t;

static void reply_free(reply_t *r) {
    free(r->msg);
    memset(r, 0, sizeof(*r));
}

/* Reads one whole message; parses the header fields we need. */
static bool read_message(bw_atspi_t *a, reply_t *out, uint32_t *reply_serial) {
    memset(out, 0, sizeof(*out));
    *reply_serial = 0;
    uint8_t fixed[16];
    if (!read_all(a, fixed, sizeof(fixed))) return false;
    if (fixed[0] != 'l' || fixed[3] != 1) { a->broken = true; return false; }
    uint32_t body_len = (uint32_t)fixed[4] | ((uint32_t)fixed[5] << 8) | ((uint32_t)fixed[6] << 16) | ((uint32_t)fixed[7] << 24);
    uint32_t flen = (uint32_t)fixed[12] | ((uint32_t)fixed[13] << 8) | ((uint32_t)fixed[14] << 16) | ((uint32_t)fixed[15] << 24);
    if (flen > MAX_MSG || body_len > MAX_MSG) { a->broken = true; return false; }
    size_t hdr_end = (16 + (size_t)flen + 7) / 8 * 8;
    size_t total = hdr_end + body_len;
    uint8_t *m = malloc(total ? total : 1);
    if (!m) { a->broken = true; return false; }
    memcpy(m, fixed, 16);
    if (!read_all(a, m + 16, total - 16)) { free(m); return false; }

    out->msg = m;
    out->len = total;
    out->body_off = hdr_end;
    out->type = m[1];
    rbuf_t r = { .b = m, .len = 16 + flen, .pos = 16 };
    while (!r.bad && r.pos < r.len) {
        r_align(&r, 8);
        if (r.bad || r.pos >= r.len) break;
        uint8_t code = r_byte(&r);
        const char *t = r_sig(&r);
        if (r.bad || strlen(t) != 1) { r.bad = true; break; }
        switch (t[0]) {
        case 'u': {
            uint32_t v = r_u32(&r);
            if (code == 5) *reply_serial = v;
            break;
        }
        case 's': case 'o': (void)r_str(&r); break;
        case 'g': {
            const char *g = r_sig(&r);
            if (code == 8) snprintf(out->sig, sizeof(out->sig), "%s", g);
            break;
        }
        default: r.bad = true; break;
        }
    }
    if (r.bad) { reply_free(out); a->broken = true; return false; }
    return true;
}

/* Sends a method call and waits for its reply, skipping signals and stale replies. */
static bool call(bw_atspi_t *a, const char *dest, const char *path, const char *iface,
                 const char *member, const char *sig, const wbuf_t *body, reply_t *out) {
    if (!a || a->broken) return false;
    uint32_t serial = ++a->serial;
    if (serial == 0) serial = ++a->serial;
    wbuf_t h = {0};
    w_byte(&h, 'l');
    w_byte(&h, DBUS_CALL);
    w_byte(&h, 0);
    w_byte(&h, 1);
    w_u32(&h, body ? (uint32_t)body->len : 0);
    w_u32(&h, serial);
    w_u32(&h, 0); /* header field array length, filled in below */
    size_t arr_len_at = h.len - 4;
    w_align(&h, 8);
    size_t arr_start = h.len;
    w_field(&h, 1, 'o', path);
    if (iface) w_field(&h, 2, 's', iface);
    w_field(&h, 3, 's', member);
    w_field(&h, 6, 's', dest);
    if (sig && sig[0]) w_field(&h, 8, 'g', sig);
    if (!h.oom) {
        uint32_t al = (uint32_t)(h.len - arr_start);
        h.b[arr_len_at] = (uint8_t)al;
        h.b[arr_len_at + 1] = (uint8_t)(al >> 8);
        h.b[arr_len_at + 2] = (uint8_t)(al >> 16);
        h.b[arr_len_at + 3] = (uint8_t)(al >> 24);
    }
    w_align(&h, 8);
    if (body && body->len) w_put(&h, body->b, body->len);
    bool ok = !h.oom && write_all(a, h.b, h.len);
    free(h.b);
    if (!ok) return false;

    for (int guard = 0; guard < 256; guard++) {
        uint32_t rs = 0;
        if (!read_message(a, out, &rs)) return false;
        if ((out->type == DBUS_RETURN || out->type == DBUS_ERROR) && rs == serial) {
            if (out->type == DBUS_ERROR) { reply_free(out); return false; }
            return true;
        }
        reply_free(out); /* a signal, or the late reply to a call that timed out */
    }
    a->broken = true;
    return false;
}

static rbuf_t body_of(const reply_t *r) {
    return (rbuf_t){ .b = r->msg + r->body_off, .len = r->len - r->body_off, .pos = 0 };
}

/* ---- Connect ---- */

static bool parse_unix_address(const char *address, struct sockaddr_un *sa, socklen_t *sl) {
    /* "unix:path=/run/...,guid=..." or "unix:abstract=...,guid=..." (first unix entry) */
    const char *p = address;
    while (p && *p) {
        const char *end = strchr(p, ';');
        size_t elen = end ? (size_t)(end - p) : strlen(p);
        if (elen > 5 && strncmp(p, "unix:", 5) == 0) {
            char entry[512];
            if (elen >= sizeof(entry)) return false;
            memcpy(entry, p, elen);
            entry[elen] = '\0';
            for (char *kv = strtok(entry + 5, ","); kv; kv = strtok(NULL, ",")) {
                bool abstract = strncmp(kv, "abstract=", 9) == 0;
                if (strncmp(kv, "path=", 5) != 0 && !abstract) continue;
                const char *val = kv + (abstract ? 9 : 5);
                size_t vl = strlen(val);
                if (vl + 2 > sizeof(sa->sun_path)) return false;
                memset(sa, 0, sizeof(*sa));
                sa->sun_family = AF_UNIX;
                if (abstract) {
                    memcpy(sa->sun_path + 1, val, vl);
                    *sl = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + vl);
                } else {
                    memcpy(sa->sun_path, val, vl + 1);
                    *sl = (socklen_t)sizeof(*sa);
                }
                return true;
            }
        }
        p = end ? end + 1 : NULL;
    }
    return false;
}

bw_atspi_t *bw_atspi_connect_fd(int fd, char *err, size_t err_cap) {
    if (fd < 0) return NULL;
    bw_atspi_t *a = calloc(1, sizeof(*a));
    if (!a) { close(fd); return NULL; }
    a->fd = fd;

    /* SASL EXTERNAL: our uid, as decimal text, hex-encoded. */
    char uid[32], hex[80], line[256];
    snprintf(uid, sizeof(uid), "%u", (unsigned)getuid());
    size_t hl = 0;
    for (size_t i = 0; uid[i] && hl + 3 < sizeof(hex); i++) hl += (size_t)snprintf(hex + hl, sizeof(hex) - hl, "%02x", (unsigned char)uid[i]);
    char auth[160];
    int an = snprintf(auth, sizeof(auth), "AUTH EXTERNAL %s\r\n", hex);
    bool ok = write_all(a, "", 1) && write_all(a, auth, (size_t)an) &&
              read_line(a, line, sizeof(line)) && strncmp(line, "OK ", 3) == 0 &&
              write_all(a, "BEGIN\r\n", 7);
    reply_t r;
    if (ok) ok = call(a, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                      "Hello", NULL, NULL, &r);
    if (!ok) {
        if (err && err_cap) snprintf(err, err_cap, "accessibility bus handshake failed");
        bw_atspi_close(a);
        return NULL;
    }
    reply_free(&r);
    return a;
}

bw_atspi_t *bw_atspi_connect(const char *address, char *err, size_t err_cap) {
    struct sockaddr_un sa;
    socklen_t sl = 0;
    if (!address || !parse_unix_address(address, &sa, &sl)) {
        if (err && err_cap) snprintf(err, err_cap, "no usable accessibility bus address");
        return NULL;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (err && err_cap) snprintf(err, err_cap, "socket: %s", strerror(errno));
        return NULL;
    }
    if (connect(fd, (struct sockaddr *)&sa, sl) != 0) {
        if (err && err_cap) snprintf(err, err_cap, "connect accessibility bus: %s", strerror(errno));
        close(fd);
        return NULL;
    }
    return bw_atspi_connect_fd(fd, err, err_cap);
}

void bw_atspi_close(bw_atspi_t *a) {
    if (!a) return;
    if (a->fd >= 0) close(a->fd);
    free(a);
}

/* ---- AT-SPI queries ---- */

static size_t get_children(bw_atspi_t *a, const obj_t *o, obj_t **out) {
    *out = NULL;
    reply_t r;
    if (!call(a, o->bus, o->path, "org.a11y.atspi.Accessible", "GetChildren", NULL, NULL, &r)) return 0;
    size_t n = 0;
    if (strcmp(r.sig, "a(so)") == 0) {
        rbuf_t b = body_of(&r);
        uint32_t alen = r_u32(&b);
        r_align(&b, 8);
        size_t end = b.pos + alen;
        if (!b.bad && end <= b.len) {
            size_t cap = alen / 16 + 1;
            obj_t *list = calloc(cap, sizeof(*list));
            while (list && !b.bad && b.pos < end && n < cap) {
                r_align(&b, 8);
                const char *bus = r_str(&b);
                const char *path = r_str(&b);
                if (b.bad) break;
                snprintf(list[n].bus, sizeof(list[n].bus), "%s", bus);
                snprintf(list[n].path, sizeof(list[n].path), "%s", path);
                n++;
            }
            *out = list;
        }
    }
    reply_free(&r);
    return n;
}

static bool get_string(bw_atspi_t *a, const obj_t *o, const char *iface, const char *member,
                       const char *sig, const wbuf_t *args, char *out, size_t cap) {
    reply_t r;
    out[0] = '\0';
    if (!call(a, o->bus, o->path, iface, member, sig, args, &r)) return false;
    bool ok = false;
    if (strcmp(r.sig, "s") == 0) {
        rbuf_t b = body_of(&r);
        const char *s = r_str(&b);
        if (!b.bad) { snprintf(out, cap, "%s", s); ok = true; }
    }
    reply_free(&r);
    return ok;
}

static bool get_role(bw_atspi_t *a, const obj_t *o, char *out, size_t cap) {
    return get_string(a, o, "org.a11y.atspi.Accessible", "GetRoleName", NULL, NULL, out, cap);
}

static bool get_prop(bw_atspi_t *a, const obj_t *o, const char *iface, const char *prop,
                     const char *expected_sig, reply_t *out_r, rbuf_t *out_b) {
    wbuf_t args = {0};
    w_str(&args, iface);
    w_str(&args, prop);
    bool ok = !args.oom && call(a, o->bus, o->path, "org.freedesktop.DBus.Properties", "Get", "ss", &args, out_r);
    free(args.b);
    if (!ok) return false;
    if (strcmp(out_r->sig, "v") == 0) {
        rbuf_t b = body_of(out_r);
        const char *vs = r_sig(&b);
        if (!b.bad && strcmp(vs, expected_sig) == 0) {
            *out_b = b;
            return true;
        }
    }
    reply_free(out_r);
    return false;
}

static bool get_name(bw_atspi_t *a, const obj_t *o, char *out, size_t cap) {
    reply_t r;
    rbuf_t b;
    out[0] = '\0';
    if (!get_prop(a, o, "org.a11y.atspi.Accessible", "Name", "s", &r, &b)) return false;
    const char *s = r_str(&b);
    bool ok = !b.bad;
    if (ok) snprintf(out, cap, "%s", s);
    reply_free(&r);
    return ok;
}

static bool get_state(bw_atspi_t *a, const obj_t *o, uint64_t *bits) {
    reply_t r;
    *bits = 0;
    if (!call(a, o->bus, o->path, "org.a11y.atspi.Accessible", "GetState", NULL, NULL, &r)) return false;
    bool ok = false;
    if (strcmp(r.sig, "au") == 0) {
        rbuf_t b = body_of(&r);
        uint32_t alen = r_u32(&b);
        if (!b.bad && alen >= 8) {
            uint32_t lo = r_u32(&b), hi = r_u32(&b);
            if (!b.bad) { *bits = (uint64_t)lo | ((uint64_t)hi << 32); ok = true; }
        }
    }
    reply_free(&r);
    return ok;
}

static bool get_char_count(bw_atspi_t *a, const obj_t *o, int32_t *count) {
    reply_t r;
    rbuf_t b;
    *count = 0;
    if (!get_prop(a, o, "org.a11y.atspi.Text", "CharacterCount", "i", &r, &b)) return false;
    uint32_t v = r_u32(&b);
    bool ok = !b.bad;
    if (ok) *count = (int32_t)v;
    reply_free(&r);
    return ok;
}

/* Qt does not read an end offset of -1 as "to the end", so ask for the exact length. */
static bool get_text(bw_atspi_t *a, const obj_t *o, char *out, size_t cap) {
    int32_t count = 0;
    out[0] = '\0';
    if (!get_char_count(a, o, &count) || count < 0) return false;
    if (count == 0) return true;
    wbuf_t args = {0};
    w_u32(&args, 0);
    w_u32(&args, (uint32_t)count);
    bool ok = !args.oom && get_string(a, o, "org.a11y.atspi.Text", "GetText", "ii", &args, out, cap);
    free(args.b);
    return ok;
}

static bool get_top(bw_atspi_t *a, const obj_t *o, int *y) {
    wbuf_t args = {0};
    w_u32(&args, 0); /* ATSPI_COORD_TYPE_SCREEN */
    reply_t r;
    bool ok = !args.oom && call(a, o->bus, o->path, "org.a11y.atspi.Component", "GetExtents", "u", &args, &r);
    free(args.b);
    if (!ok) return false;
    ok = false;
    if (strcmp(r.sig, "(iiii)") == 0) {
        rbuf_t b = body_of(&r);
        r_align(&b, 8);
        (void)r_u32(&b);
        uint32_t yy = r_u32(&b);
        if (!b.bad) { *y = (int32_t)yy; ok = true; }
    }
    reply_free(&r);
    return ok;
}

static bool showing(uint64_t st) {
    return (st >> ST_SHOWING & 1) && (st >> ST_VISIBLE & 1);
}

/* ---- Finding the address bar ---- */

typedef struct {
    obj_t best;
    int best_y;
    bool found;
    size_t visited;
} walk_t;

/* Depth-first through one window: the address bar is the topmost showing text field
   (the find-in-page box, the only other one, sits lower). Fields of hidden tabs are
   not showing, so they never qualify. */
static void walk(bw_atspi_t *a, const obj_t *o, int depth, walk_t *w) {
    if (a->broken || depth > MAX_DEPTH || w->visited >= MAX_WALK_NODES) return;
    w->visited++;
    char role[64];
    if (!get_role(a, o, role, sizeof(role))) return;
    if (strcmp(role, "text") == 0 || strcmp(role, "entry") == 0) {
        uint64_t st = 0;
        int y = 0;
        if (get_state(a, o, &st) && showing(st) && get_top(a, o, &y) && (!w->found || y < w->best_y)) {
            w->best = *o;
            w->best_y = y;
            w->found = true;
        }
        return;
    }
    obj_t *kids = NULL;
    size_t n = get_children(a, o, &kids);
    for (size_t i = 0; i < n && !a->broken; i++) walk(a, &kids[i], depth + 1, w);
    free(kids);
}

static bw_atspi_result_t read_field(bw_atspi_t *a, const obj_t *field, char *out, size_t cap) {
    uint64_t st = 0;
    if (!get_state(a, field, &st) || !showing(st)) return BW_ATSPI_NOT_FOUND;
    if (st >> ST_FOCUSED & 1) return BW_ATSPI_EDITING;
    char text[4096];
    if (!get_text(a, field, text, sizeof(text))) return BW_ATSPI_NOT_FOUND;
    return bw_atspi_bar_text_to_url(text, out, cap) ? BW_ATSPI_URL : BW_ATSPI_EMPTY;
}

/* The Ladybird window (AT-SPI frame) whose name is title; frame names are the window
   titles. When title is NULL (e.g. pure Wayland with no X11 _NET_WM_NAME), matches only
   when there is a single Ladybird window on the bus — never guesses among multiple. */
static bool find_frame(bw_atspi_t *a, const char *title, obj_t *out) {
    if (title && !title[0]) return false;
    obj_t root = { .bus = "org.a11y.atspi.Registry", .path = "/org/a11y/atspi/accessible/root" };
    obj_t *apps = NULL;
    size_t napps = get_children(a, &root, &apps);
    bool found = false;
    obj_t sole = {0};
    size_t sole_count = 0;
    for (size_t i = 0; i < napps && !found && !a->broken; i++) {
        char name[256];
        if (!get_name(a, &apps[i], name, sizeof(name)) || strcmp(name, "Ladybird") != 0) continue;
        obj_t *frames = NULL;
        size_t nf = get_children(a, &apps[i], &frames);
        for (size_t f = 0; f < nf && !found && !a->broken; f++) {
            if (!title) {
                sole = frames[f];
                sole_count++;
                continue;
            }
            char fname[512];
            if (get_name(a, &frames[f], fname, sizeof(fname)) && strcmp(fname, title) == 0) {
                *out = frames[f];
                found = true;
            }
        }
        free(frames);
    }
    free(apps);
    if (!title && sole_count == 1) {
        *out = sole;
        found = true;
    }
    return found;
}

bool bw_atspi_discover_bus_address(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';

    const char *env = getenv("AT_SPI_BUS_ADDRESS");
    if (env && env[0]) {
        snprintf(out, cap, "%s", env);
        return true;
    }

    const char *sess_addr = getenv("DBUS_SESSION_BUS_ADDRESS");
    char sess_buf[512] = {0};
    const char *xdg_rt = getenv("XDG_RUNTIME_DIR");
    if ((!sess_addr || !sess_addr[0]) && xdg_rt && xdg_rt[0]) {
        snprintf(sess_buf, sizeof(sess_buf), "unix:path=%s/bus", xdg_rt);
        sess_addr = sess_buf;
    }
    if (sess_addr && sess_addr[0]) {
        bw_atspi_t *sb = bw_atspi_connect(sess_addr, NULL, 0);
        if (sb) {
            obj_t a11y = { .bus = "org.a11y.Bus", .path = "/org/a11y/bus" };
            bool ok = get_string(sb, &a11y, "org.a11y.Bus", "GetAddress", NULL, NULL, out, cap) && out[0];
            bw_atspi_close(sb);
            if (ok) return true;
            out[0] = '\0';
        }
    }

    if (xdg_rt && xdg_rt[0]) {
        static const char *const SUFFIXES[] = { "/at-spi/bus_0", "/at-spi/bus", NULL };
        for (size_t i = 0; SUFFIXES[i]; i++) {
            char sock[512];
            snprintf(sock, sizeof(sock), "%s%s", xdg_rt, SUFFIXES[i]);
            struct stat st;
            if (stat(sock, &st) == 0 && S_ISSOCK(st.st_mode)) {
                snprintf(out, cap, "unix:path=%s", sock);
                return true;
            }
        }
    }
    return false;
}

bw_atspi_result_t bw_atspi_ladybird_url(bw_atspi_t *a, const char *window_title,
                                        char *out, size_t cap) {
    if (!a || !out || cap == 0) return BW_ATSPI_ERROR;
    out[0] = '\0';
    if (a->broken) return BW_ATSPI_ERROR;

    /* Fast path: the window and field found last time, if we have a concrete window_title
       that still matches (when window_title is NULL on pure Wayland, always re-scan via
       find_frame so opening a second Ladybird window is detected as ambiguous). */
    if (a->have_cache && window_title) {
        char fname[512];
        if (get_name(a, &a->cache_frame, fname, sizeof(fname)) && strcmp(fname, window_title) == 0) {
            bw_atspi_result_t r = read_field(a, &a->cache_field, out, cap);
            if (r != BW_ATSPI_NOT_FOUND) return a->broken ? BW_ATSPI_ERROR : r;
        }
    }
    a->have_cache = false;
    if (a->broken) return BW_ATSPI_ERROR;

    obj_t frame;
    if (!find_frame(a, window_title, &frame)) return a->broken ? BW_ATSPI_ERROR : BW_ATSPI_NOT_FOUND;
    walk_t w = {0};
    walk(a, &frame, 0, &w);
    if (a->broken) return BW_ATSPI_ERROR;
    if (!w.found) return BW_ATSPI_NOT_FOUND;
    a->cache_frame = frame;
    a->cache_field = w.best;
    a->have_cache = true;
    bw_atspi_result_t r = read_field(a, &w.best, out, cap);
    return a->broken ? BW_ATSPI_ERROR : r;
}

bool bw_atspi_bar_text_to_url(const char *text, char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!text) return false;
    while (*text && isspace((unsigned char)*text)) text++;
    size_t n = strlen(text);
    while (n > 0 && isspace((unsigned char)text[n - 1])) n--;
    if (n == 0) return false;

    /* A scheme is letters/digits/+-. then ':' (RFC 3986), as in "http://", "about:". */
    bool has_scheme = false;
    if (isalpha((unsigned char)text[0])) {
        for (size_t i = 1; i < n; i++) {
            char c = text[i];
            if (c == ':') { has_scheme = true; break; }
            if (!isalnum((unsigned char)c) && c != '+' && c != '-' && c != '.') break;
        }
    }
    /* "localhost:8080/x" and "host:port" read as a scheme above; a digit after ':' means a port. */
    if (has_scheme) {
        const char *colon = memchr(text, ':', n);
        if (colon && colon + 1 < text + n && isdigit((unsigned char)colon[1])) has_scheme = false;
    }
    int w = has_scheme ? snprintf(out, cap, "%.*s", (int)n, text)
                       : snprintf(out, cap, "https://%.*s", (int)n, text);
    if (w < 0 || (size_t)w >= cap) { out[0] = '\0'; return false; }
    return true;
}
