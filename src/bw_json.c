#include "bw_json.h"

#include <ctype.h>
#include <openssl/crypto.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *bw_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *out = malloc(n + 1);
    if (!out) return NULL;
    memcpy(out, s, n + 1);
    return out;
}

char *bw_strndup(const char *s, size_t n) {
    if (!s) return NULL;
    char *out = malloc(n + 1);
    if (!out) return NULL;
    memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

void bw_sb_init(bw_strbuf_t *sb) {
    sb->buf = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->oom = false;
}

void bw_sb_free(bw_strbuf_t *sb) {
    if (sb->buf) OPENSSL_cleanse(sb->buf, sb->cap);
    free(sb->buf);
    sb->buf = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->oom = false;
}

static bool sb_reserve(bw_strbuf_t *sb, size_t extra) {
    if (sb->oom) return false;
    if (extra > SIZE_MAX - sb->len - 1) {
        sb->oom = true;
        return false;
    }
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap) return true;
    size_t ncap = sb->cap ? sb->cap : 64;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    char *nbuf = malloc(ncap);
    if (!nbuf) {
        sb->oom = true;
        return false;
    }
    if (sb->buf) {
        if (sb->len > 0) memcpy(nbuf, sb->buf, sb->len);
        nbuf[sb->len] = '\0';
        OPENSSL_cleanse(sb->buf, sb->cap);
        free(sb->buf);
    } else {
        nbuf[0] = '\0';
    }
    sb->buf = nbuf;
    sb->cap = ncap;
    return true;
}

bool bw_sb_append_n(bw_strbuf_t *sb, const char *s, size_t n) {
    if (!sb_reserve(sb, n)) return false;
    if (n > 0) memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
    return true;
}

bool bw_sb_append(bw_strbuf_t *sb, const char *s) {
    if (!s) return true;
    return bw_sb_append_n(sb, s, strlen(s));
}

bool bw_sb_append_ch(bw_strbuf_t *sb, char c) {
    return bw_sb_append_n(sb, &c, 1);
}

bool bw_sb_appendf(bw_strbuf_t *sb, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return false;
    }
    if (!sb_reserve(sb, (size_t)n)) {
        va_end(ap2);
        return false;
    }
    vsnprintf(sb->buf + sb->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)n;
    return true;
}

bool bw_sb_append_json_str(bw_strbuf_t *sb, const char *s) {
    if (!bw_sb_append_ch(sb, '"')) return false;
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            switch (c) {
                case '"':  if (!bw_sb_append(sb, "\\\"")) return false; break;
                case '\\': if (!bw_sb_append(sb, "\\\\")) return false; break;
                case '\b': if (!bw_sb_append(sb, "\\b"))  return false; break;
                case '\f': if (!bw_sb_append(sb, "\\f"))  return false; break;
                case '\n': if (!bw_sb_append(sb, "\\n"))  return false; break;
                case '\r': if (!bw_sb_append(sb, "\\r"))  return false; break;
                case '\t': if (!bw_sb_append(sb, "\\t"))  return false; break;
                default:
                    if (c < 0x20) {
                        if (!bw_sb_appendf(sb, "\\u%04x", (unsigned)c)) return false;
                    } else {
                        if (!bw_sb_append_ch(sb, (char)c)) return false;
                    }
                    break;
            }
        }
    }
    return bw_sb_append_ch(sb, '"');
}

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    int depth;
} json_parser_t;

static void skip_ws(json_parser_t *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static bw_json_val_t *parse_value(json_parser_t *p);

static bw_json_val_t *alloc_val(bw_json_type_t type) {
    bw_json_val_t *v = calloc(1, sizeof(*v));
    if (v) v->type = type;
    return v;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex4(json_parser_t *p, uint32_t *out) {
    if (p->pos + 4 > p->len) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(p->src[p->pos + (size_t)i]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    p->pos += 4;
    *out = v;
    return true;
}

static bool append_utf8(bw_strbuf_t *sb, uint32_t cp) {
    if (cp <= 0x7F) {
        return bw_sb_append_ch(sb, (char)cp);
    } else if (cp <= 0x7FF) {
        char b[2] = {
            (char)(0xC0 | (cp >> 6)),
            (char)(0x80 | (cp & 0x3F))
        };
        return bw_sb_append_n(sb, b, 2);
    } else if (cp <= 0xFFFF) {
        char b[3] = {
            (char)(0xE0 | (cp >> 12)),
            (char)(0x80 | ((cp >> 6) & 0x3F)),
            (char)(0x80 | (cp & 0x3F))
        };
        return bw_sb_append_n(sb, b, 3);
    } else if (cp <= 0x10FFFF) {
        char b[4] = {
            (char)(0xF0 | (cp >> 18)),
            (char)(0x80 | ((cp >> 12) & 0x3F)),
            (char)(0x80 | ((cp >> 6) & 0x3F)),
            (char)(0x80 | (cp & 0x3F))
        };
        return bw_sb_append_n(sb, b, 4);
    }
    return false;
}

static char *parse_string_raw(json_parser_t *p) {
    if (p->pos >= p->len || p->src[p->pos] != '"') return NULL;
    p->pos++;
    bw_strbuf_t sb;
    bw_sb_init(&sb);
    if (!bw_sb_append_n(&sb, "", 0)) {
        bw_sb_free(&sb);
        return NULL;
    }
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            return sb.buf;
        }
        if (c == '\\') {
            if (p->pos >= p->len) goto fail;
            char esc = p->src[p->pos++];
            switch (esc) {
                case '"':  if (!bw_sb_append_ch(&sb, '"')) goto fail; break;
                case '\\': if (!bw_sb_append_ch(&sb, '\\')) goto fail; break;
                case '/':  if (!bw_sb_append_ch(&sb, '/')) goto fail; break;
                case 'b':  if (!bw_sb_append_ch(&sb, '\b')) goto fail; break;
                case 'f':  if (!bw_sb_append_ch(&sb, '\f')) goto fail; break;
                case 'n':  if (!bw_sb_append_ch(&sb, '\n')) goto fail; break;
                case 'r':  if (!bw_sb_append_ch(&sb, '\r')) goto fail; break;
                case 't':  if (!bw_sb_append_ch(&sb, '\t')) goto fail; break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!parse_hex4(p, &cp)) goto fail;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (p->pos + 2 <= p->len && p->src[p->pos] == '\\' && p->src[p->pos + 1] == 'u') {
                            p->pos += 2;
                            uint32_t low = 0;
                            if (!parse_hex4(p, &low)) goto fail;
                            if (low >= 0xDC00 && low <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            }
                        }
                    }
                    if (!append_utf8(&sb, cp)) goto fail;
                    break;
                }
                default:
                    goto fail;
            }
        } else if (c < 0x20) {
            goto fail;
        } else {
            if (!bw_sb_append_ch(&sb, (char)c)) goto fail;
        }
    }
fail:
    bw_sb_free(&sb);
    return NULL;
}

static bw_json_val_t *parse_array(json_parser_t *p) {
    p->pos++; /* '[' */
    bw_json_val_t *v = alloc_val(BW_JSON_ARRAY);
    if (!v) return NULL;
    skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return v;
    }
    for (;;) {
        skip_ws(p);
        bw_json_val_t *item = parse_value(p);
        if (!item) {
            bw_json_free(v);
            return NULL;
        }
        if (v->u.arr.count == v->u.arr.cap) {
            size_t ncap = v->u.arr.cap ? v->u.arr.cap * 2 : 8;
            bw_json_val_t **nitems = realloc(v->u.arr.items, ncap * sizeof(*nitems));
            if (!nitems) {
                bw_json_free(item);
                bw_json_free(v);
                return NULL;
            }
            v->u.arr.items = nitems;
            v->u.arr.cap = ncap;
        }
        v->u.arr.items[v->u.arr.count++] = item;
        skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == ']') {
            p->pos++;
            return v;
        }
        bw_json_free(v);
        return NULL;
    }
}

static bw_json_val_t *parse_object(json_parser_t *p) {
    p->pos++; /* '{' */
    bw_json_val_t *v = alloc_val(BW_JSON_OBJECT);
    if (!v) return NULL;
    skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return v;
    }
    for (;;) {
        skip_ws(p);
        char *key = parse_string_raw(p);
        if (!key) {
            bw_json_free(v);
            return NULL;
        }
        skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            OPENSSL_cleanse(key, strlen(key));
            free(key);
            bw_json_free(v);
            return NULL;
        }
        p->pos++;
        skip_ws(p);
        bw_json_val_t *val = parse_value(p);
        if (!val) {
            OPENSSL_cleanse(key, strlen(key));
            free(key);
            bw_json_free(v);
            return NULL;
        }
        if (v->u.obj.count == v->u.obj.cap) {
            size_t ncap = v->u.obj.cap ? v->u.obj.cap * 2 : 8;
            bw_json_kv_t *nentries = realloc(v->u.obj.entries, ncap * sizeof(*nentries));
            if (!nentries) {
                OPENSSL_cleanse(key, strlen(key));
                free(key);
                bw_json_free(val);
                bw_json_free(v);
                return NULL;
            }
            v->u.obj.entries = nentries;
            v->u.obj.cap = ncap;
        }
        v->u.obj.entries[v->u.obj.count].key = key;
        v->u.obj.entries[v->u.obj.count].value = val;
        v->u.obj.count++;
        skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == '}') {
            p->pos++;
            return v;
        }
        bw_json_free(v);
        return NULL;
    }
}

static bw_json_val_t *parse_number(json_parser_t *p) {
    size_t start = p->pos;
    if (p->pos < p->len && p->src[p->pos] == '-') p->pos++;
    if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) return NULL;
    if (p->src[p->pos] == '0') {
        p->pos++;
    } else {
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    if (p->pos < p->len && p->src[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) return NULL;
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) return NULL;
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    char *tmp = bw_strndup(p->src + start, p->pos - start);
    if (!tmp) return NULL;
    char *end = NULL;
    double d = strtod(tmp, &end);
    bool ok = (end && *end == '\0');
    free(tmp);
    if (!ok) return NULL;
    bw_json_val_t *v = alloc_val(BW_JSON_NUMBER);
    if (v) v->u.num = d;
    return v;
}

static bw_json_val_t *parse_value(json_parser_t *p) {
    if (p->depth > 128) return NULL;
    skip_ws(p);
    if (p->pos >= p->len) return NULL;
    char c = p->src[p->pos];
    if (c == '"') {
        char *s = parse_string_raw(p);
        if (!s) return NULL;
        bw_json_val_t *v = alloc_val(BW_JSON_STRING);
        if (!v) {
            OPENSSL_cleanse(s, strlen(s));
            free(s);
            return NULL;
        }
        v->u.str = s;
        return v;
    }
    if (c == '{') {
        p->depth++;
        bw_json_val_t *v = parse_object(p);
        p->depth--;
        return v;
    }
    if (c == '[') {
        p->depth++;
        bw_json_val_t *v = parse_array(p);
        p->depth--;
        return v;
    }
    if (c == 't' && p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) {
        p->pos += 4;
        bw_json_val_t *v = alloc_val(BW_JSON_BOOL);
        if (v) v->u.b = true;
        return v;
    }
    if (c == 'f' && p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) {
        p->pos += 5;
        bw_json_val_t *v = alloc_val(BW_JSON_BOOL);
        if (v) v->u.b = false;
        return v;
    }
    if (c == 'n' && p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) {
        p->pos += 4;
        return alloc_val(BW_JSON_NULL);
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        return parse_number(p);
    }
    return NULL;
}

bw_json_val_t *bw_json_parse(const char *text, size_t len) {
    if (!text) return NULL;
    json_parser_t p = { .src = text, .len = len, .pos = 0, .depth = 0 };
    bw_json_val_t *v = parse_value(&p);
    if (!v) return NULL;
    skip_ws(&p);
    if (p.pos != p.len) {
        bw_json_free(v);
        return NULL;
    }
    return v;
}

bw_json_val_t *bw_json_parse_cstr(const char *text) {
    if (!text) return NULL;
    return bw_json_parse(text, strlen(text));
}

void bw_json_free(bw_json_val_t *v) {
    if (!v) return;
    switch (v->type) {
        case BW_JSON_STRING:
            if (v->u.str) {
                OPENSSL_cleanse(v->u.str, strlen(v->u.str));
                free(v->u.str);
            }
            break;
        case BW_JSON_ARRAY:
            for (size_t i = 0; i < v->u.arr.count; i++) {
                bw_json_free(v->u.arr.items[i]);
            }
            free(v->u.arr.items);
            break;
        case BW_JSON_OBJECT:
            for (size_t i = 0; i < v->u.obj.count; i++) {
                free(v->u.obj.entries[i].key);
                bw_json_free(v->u.obj.entries[i].value);
            }
            free(v->u.obj.entries);
            break;
        default:
            break;
    }
    free(v);
}

const bw_json_val_t *bw_json_obj_get(const bw_json_val_t *obj, const char *key) {
    if (!obj || obj->type != BW_JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (strcmp(obj->u.obj.entries[i].key, key) == 0) {
            return obj->u.obj.entries[i].value;
        }
    }
    return NULL;
}

bool bw_streq_ci(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

bool bw_str_contains_ci(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return true;
    if (!hay || !hay[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

const bw_json_val_t *bw_json_obj_get_ci(const bw_json_val_t *obj, const char *key) {
    if (!obj || obj->type != BW_JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (bw_streq_ci(obj->u.obj.entries[i].key, key)) {
            return obj->u.obj.entries[i].value;
        }
    }
    return NULL;
}

const char *bw_json_as_str(const bw_json_val_t *v) {
    if (!v || v->type != BW_JSON_STRING) return NULL;
    return v->u.str;
}

bool bw_json_as_bool(const bw_json_val_t *v, bool fallback) {
    if (!v || v->type != BW_JSON_BOOL) return fallback;
    return v->u.b;
}

int64_t bw_json_as_i64(const bw_json_val_t *v, int64_t fallback) {
    if (!v || v->type != BW_JSON_NUMBER) return fallback;
    return (int64_t)v->u.num;
}

double bw_json_as_double(const bw_json_val_t *v, double fallback) {
    if (!v || v->type != BW_JSON_NUMBER) return fallback;
    return v->u.num;
}

size_t bw_json_arr_len(const bw_json_val_t *v) {
    if (!v || v->type != BW_JSON_ARRAY) return 0;
    return v->u.arr.count;
}

const bw_json_val_t *bw_json_arr_get(const bw_json_val_t *v, size_t idx) {
    if (!v || v->type != BW_JSON_ARRAY || idx >= v->u.arr.count) return NULL;
    return v->u.arr.items[idx];
}
