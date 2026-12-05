#include "bw_idna.h"

#include <stdint.h>
#include <string.h>

/* RFC 3492 parameters */
enum { PC_BASE = 36, PC_TMIN = 1, PC_TMAX = 26, PC_SKEW = 38, PC_DAMP = 700,
       PC_INITIAL_BIAS = 72, PC_INITIAL_N = 0x80, PC_MAX_CP = 63 };

static uint32_t adapt(uint32_t delta, uint32_t numpoints, bool first) {
    delta = first ? delta / PC_DAMP : delta / 2;
    delta += delta / numpoints;
    uint32_t k = 0;
    while (delta > ((PC_BASE - PC_TMIN) * PC_TMAX) / 2) {
        delta /= PC_BASE - PC_TMIN;
        k += PC_BASE;
    }
    return k + (PC_BASE - PC_TMIN + 1) * delta / (delta + PC_SKEW);
}

static char digit(uint32_t d) { return (char)(d < 26 ? 'a' + d : '0' + (d - 26)); }

/* Decode one UTF-8 sequence at s (at most len bytes). Returns bytes used, 0 if invalid. */
static size_t utf8_decode(const unsigned char *s, size_t len, uint32_t *cp) {
    if (len == 0) return 0;
    unsigned char c = s[0];
    size_t n;
    uint32_t v, min;
    if (c < 0x80) { *cp = c; return 1; }
    if ((c & 0xE0) == 0xC0) { n = 2; v = c & 0x1F; min = 0x80; }
    else if ((c & 0xF0) == 0xE0) { n = 3; v = c & 0x0F; min = 0x800; }
    else if ((c & 0xF8) == 0xF0) { n = 4; v = c & 0x07; min = 0x10000; }
    else return 0;
    if (n > len) return 0;
    for (size_t i = 1; i < n; i++) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        v = (v << 6) | (s[i] & 0x3F);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return 0;
    *cp = v;
    return n;
}

/* Encode one label (len bytes of UTF-8) into out at *pos. */
static bool encode_label(const unsigned char *s, size_t len, char *out, size_t cap, size_t *pos) {
    uint32_t cps[PC_MAX_CP];
    size_t n_cp = 0;
    bool ascii = true;
    for (size_t i = 0; i < len;) {
        uint32_t cp = 0;
        size_t used = utf8_decode(s + i, len - i, &cp);
        if (used == 0 || n_cp == PC_MAX_CP) return false;
        if (cp >= 0x80) ascii = false;
        else if (cp >= 'A' && cp <= 'Z') cp += 'a' - 'A';
        cps[n_cp++] = cp;
        i += used;
    }
    if (n_cp == 0) return false;

#define PUT(ch) do { if (*pos + 1 >= cap) return false; out[(*pos)++] = (char)(ch); } while (0)
    if (ascii) {
        for (size_t i = 0; i < n_cp; i++) PUT(cps[i]);
        return true;
    }
    PUT('x'); PUT('n'); PUT('-'); PUT('-');
    size_t basic = 0;
    for (size_t i = 0; i < n_cp; i++) {
        if (cps[i] < 0x80) { PUT(cps[i]); basic++; }
    }
    size_t handled = basic;
    if (basic > 0) PUT('-');

    uint32_t n = PC_INITIAL_N, delta = 0, bias = PC_INITIAL_BIAS;
    while (handled < n_cp) {
        uint32_t m = UINT32_MAX;
        for (size_t i = 0; i < n_cp; i++)
            if (cps[i] >= n && cps[i] < m) m = cps[i];
        if ((uint64_t)(m - n) * (handled + 1) > UINT32_MAX - delta) return false;
        delta += (m - n) * (uint32_t)(handled + 1);
        n = m;
        for (size_t i = 0; i < n_cp; i++) {
            if (cps[i] < n) {
                if (++delta == 0) return false;
            } else if (cps[i] == n) {
                uint32_t q = delta;
                for (uint32_t k = PC_BASE;; k += PC_BASE) {
                    uint32_t t = k <= bias ? PC_TMIN : (k >= bias + PC_TMAX ? PC_TMAX : k - bias);
                    if (q < t) break;
                    PUT(digit(t + (q - t) % (PC_BASE - t)));
                    q = (q - t) / (PC_BASE - t);
                }
                PUT(digit(q));
                bias = adapt(delta, (uint32_t)(handled + 1), handled == basic);
                delta = 0;
                handled++;
            }
        }
        delta++;
        n++;
    }
#undef PUT
    return true;
}

bool bw_idna_host_to_ascii(const char *host, char *out, size_t cap) {
    if (!host || !out || cap == 0) return false;
    size_t pos = 0;
    const unsigned char *p = (const unsigned char *)host;
    for (;;) {
        const unsigned char *dot = (const unsigned char *)strchr((const char *)p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen((const char *)p);
        if (!encode_label(p, len, out, cap, &pos)) return false;
        if (!dot) break;
        if (pos + 1 >= cap) return false;
        out[pos++] = '.';
        p = dot + 1;
    }
    out[pos] = '\0';
    return true;
}
