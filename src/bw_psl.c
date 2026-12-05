#include "bw_psl.h"
#include "bw_idna.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PSL_MAX_LABELS 64

static int cmp_rule(const void *key, const void *elem) {
    return strcmp((const char *)key, *(const char *const *)elem);
}

static bool has_rule(const char *prefix, const char *suffix) {
    char key[300];
    int n = snprintf(key, sizeof(key), "%s%s", prefix, suffix);
    if (n < 0 || (size_t)n >= sizeof(key)) return false;
    return bsearch(key, bw_psl_rules, bw_psl_rule_count, sizeof(bw_psl_rules[0]), cmp_rule) != NULL;
}

static bool is_ip_literal(const char *h) {
    if (h[0] == '[' || strchr(h, ':')) return true; /* IPv6 */
    bool digit = false;
    for (const char *p = h; *p; p++) {
        if (*p >= '0' && *p <= '9') digit = true;
        else if (*p != '.') return false;
    }
    return digit;
}

bool bw_psl_registrable_domain(const char *host, char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!host || !host[0]) return false;

    char h[256];
    size_t hl = strlen(host);
    if (hl >= sizeof(h)) return false;
    memcpy(h, host, hl + 1);
    while (hl > 0 && h[hl - 1] == '.') h[--hl] = '\0'; /* "example.com." */
    if (!hl) return false;

    if (is_ip_literal(h) || strcmp(h, "localhost") == 0) {
        if (hl >= cap) return false;
        memcpy(out, h, hl + 1);
        return true;
    }

    char a[256];
    if (!bw_idna_host_to_ascii(h, a, sizeof(a))) return false;

    /* starts[i] = offset of label i; suffix i = a + starts[i] */
    size_t starts[PSL_MAX_LABELS], k = 0;
    starts[k++] = 0;
    for (size_t i = 0; a[i]; i++) {
        if (a[i] == '.') {
            if (k == PSL_MAX_LABELS) return false;
            starts[k++] = i + 1;
        }
    }

    /* The public suffix starts at label ps. An exception rule ("!www.ck") prevails and
       makes the suffix one label shorter than the rule; otherwise the longest matching
       normal or wildcard rule wins; with no match the default rule "*" applies. */
    size_t ps = k - 1;
    bool found = false;
    for (size_t i = 0; i < k && !found; i++) {
        if (has_rule("!", a + starts[i])) {
            ps = i + 1;
            found = true;
        }
    }
    for (size_t i = 0; i < k && !found; i++) {
        if (has_rule("", a + starts[i]) || (i + 1 < k && has_rule("*.", a + starts[i + 1]))) {
            ps = i;
            found = true;
        }
    }
    if (ps == 0 || ps > k) return false; /* host is itself a public suffix */

    const char *reg = a + starts[ps - 1];
    size_t rl = strlen(reg);
    if (rl >= cap) return false;
    memcpy(out, reg, rl + 1);
    return true;
}
