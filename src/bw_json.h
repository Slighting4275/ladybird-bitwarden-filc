#ifndef BW_JSON_H
#define BW_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    BW_JSON_NULL = 0,
    BW_JSON_BOOL,
    BW_JSON_NUMBER,
    BW_JSON_STRING,
    BW_JSON_ARRAY,
    BW_JSON_OBJECT
} bw_json_type_t;

typedef struct bw_json_val bw_json_val_t;

typedef struct {
    char *key;
    bw_json_val_t *value;
} bw_json_kv_t;

struct bw_json_val {
    bw_json_type_t type;
    union {
        bool b;
        double num;
        char *str;
        struct {
            bw_json_val_t **items;
            size_t count;
            size_t cap;
        } arr;
        struct {
            bw_json_kv_t *entries;
            size_t count;
            size_t cap;
        } obj;
    } u;
};

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    bool oom;
} bw_strbuf_t;

void bw_sb_init(bw_strbuf_t *sb);
void bw_sb_free(bw_strbuf_t *sb);
bool bw_sb_append_n(bw_strbuf_t *sb, const char *s, size_t n);
bool bw_sb_append(bw_strbuf_t *sb, const char *s);
bool bw_sb_append_ch(bw_strbuf_t *sb, char c);
bool bw_sb_appendf(bw_strbuf_t *sb, const char *fmt, ...);
bool bw_sb_append_json_str(bw_strbuf_t *sb, const char *s);

bw_json_val_t *bw_json_parse(const char *text, size_t len);
bw_json_val_t *bw_json_parse_cstr(const char *text);
void bw_json_free(bw_json_val_t *v);

const bw_json_val_t *bw_json_obj_get(const bw_json_val_t *obj, const char *key);
const bw_json_val_t *bw_json_obj_get_ci(const bw_json_val_t *obj, const char *key);
const char *bw_json_as_str(const bw_json_val_t *v);
bool bw_json_as_bool(const bw_json_val_t *v, bool fallback);
int64_t bw_json_as_i64(const bw_json_val_t *v, int64_t fallback);
double bw_json_as_double(const bw_json_val_t *v, double fallback);
size_t bw_json_arr_len(const bw_json_val_t *v);
const bw_json_val_t *bw_json_arr_get(const bw_json_val_t *v, size_t idx);

char *bw_strdup(const char *s);
char *bw_strndup(const char *s, size_t n);
bool bw_streq_ci(const char *a, const char *b);
bool bw_str_contains_ci(const char *hay, const char *needle);

#endif
