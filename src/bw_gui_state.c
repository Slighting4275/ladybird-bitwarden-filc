#include "bw_gui_state.h"
#include "bw_crypto.h"
#include "bw_vault.h"

#include <stdlib.h>
#include <string.h>

size_t bw_utf8_prev_boundary(const char *s, size_t pos) {
    if (!s || pos == 0) return 0;
    pos--;
    while (pos > 0 && ((unsigned char)s[pos] & 0xC0) == 0x80) pos--;
    return pos;
}

size_t bw_utf8_next_boundary(const char *s, size_t len, size_t pos) {
    if (!s || pos >= len) return len;
    pos++;
    while (pos < len && ((unsigned char)s[pos] & 0xC0) == 0x80) pos++;
    return pos;
}

size_t bw_utf8_count_codepoints(const char *s, size_t byte_len) {
    if (!s) return 0;
    size_t n = 0;
    for (size_t i = 0; i < byte_len; i++) {
        if (((unsigned char)s[i] & 0xC0) != 0x80) n++;
    }
    return n;
}

void bw_gui_text_clear(char *buf, size_t cap, size_t *cursor_pos, bool *select_all) {
    if (!buf || cap == 0) return;
    bw_memzero(buf, cap);
    if (cursor_pos) *cursor_pos = 0;
    if (select_all) *select_all = false;
}

void bw_gui_text_insert_char(char *buf, size_t cap, size_t *cursor_pos, bool *select_all, char ch) {
    if (!buf || cap < 2 || !cursor_pos || !select_all) return;
    if (*select_all) bw_gui_text_clear(buf, cap, cursor_pos, select_all);
    size_t len = strlen(buf);
    if (*cursor_pos > len) *cursor_pos = len;
    if (len + 1 < cap) {
        memmove(buf + *cursor_pos + 1, buf + *cursor_pos, len - *cursor_pos + 1);
        buf[(*cursor_pos)++] = ch;
    }
}

void bw_gui_text_paste(char *buf, size_t cap, size_t *cursor_pos, bool *select_all, const char *pasted) {
    if (!buf || cap < 2 || !cursor_pos || !select_all || !pasted) return;
    if (*select_all) bw_gui_text_clear(buf, cap, cursor_pos, select_all);
    size_t len = strlen(buf);
    if (*cursor_pos > len) *cursor_pos = len;
    for (size_t i = 0; pasted[i] && len + 1 < cap; i++) {
        unsigned char uc = (unsigned char)pasted[i];
        if (uc >= 32 && uc != 127) {
            memmove(buf + *cursor_pos + 1, buf + *cursor_pos, len - *cursor_pos + 1);
            buf[(*cursor_pos)++] = pasted[i];
            len++;
        }
    }
}

void bw_gui_text_backspace(char *buf, size_t cap, size_t *cursor_pos, bool *select_all) {
    if (!buf || cap == 0 || !cursor_pos || !select_all) return;
    if (*select_all) {
        bw_gui_text_clear(buf, cap, cursor_pos, select_all);
        return;
    }
    size_t len = strlen(buf);
    if (*cursor_pos > len) *cursor_pos = len;
    if (*cursor_pos > 0) {
        size_t prev = bw_utf8_prev_boundary(buf, *cursor_pos);
        memmove(buf + prev, buf + *cursor_pos, len - *cursor_pos + 1);
        *cursor_pos = prev;
    }
}

void bw_gui_text_delete(char *buf, size_t cap, size_t *cursor_pos, bool *select_all) {
    if (!buf || cap == 0 || !cursor_pos || !select_all) return;
    if (*select_all) {
        bw_gui_text_clear(buf, cap, cursor_pos, select_all);
        return;
    }
    size_t len = strlen(buf);
    if (*cursor_pos > len) *cursor_pos = len;
    if (*cursor_pos < len) {
        size_t next = bw_utf8_next_boundary(buf, len, *cursor_pos);
        memmove(buf + *cursor_pos, buf + next, len - next + 1);
    }
}

static bool cipher_passes_filter(const bw_cipher_t *c, vault_filter_t f) {
    switch (f) {
        case FILTER_FAV:      return c->favorite;
        case FILTER_LOGIN:    return c->type == BW_CIPHER_LOGIN;
        case FILTER_CARD:     return c->type == BW_CIPHER_CARD;
        case FILTER_IDENTITY: return c->type == BW_CIPHER_IDENTITY;
        case FILTER_NOTE:     return c->type == BW_CIPHER_SECURE_NOTE;
        default:              return true;
    }
}

void bw_gui_build_rows(const bw_vault_t *vault,
                       const char *tab_url,
                       const char *window_title,
                       bool nav_is_tab,
                       bool nav_is_vault,
                       const char *search_query,
                       vault_filter_t filter,
                       gui_row_t **out_rows,
                       size_t *out_row_count,
                       size_t *out_tab_match_count) {
    *out_rows = NULL;
    *out_row_count = 0;
    *out_tab_match_count = 0;
    if (!vault || !vault->unlocked || vault->cipher_count == 0) return;

    bool *is_match = calloc(vault->cipher_count, sizeof(bool));
    gui_row_t *rows = calloc(vault->cipher_count, sizeof(*rows));
    if (!rows) { free(is_match); return; }
    size_t n = 0;

    bw_match_t *m = NULL;
    size_t mc = 0;
    if (tab_url && tab_url[0]) {
        mc = bw_vault_match_url(vault, tab_url, &m);
    } else if (window_title && window_title[0]) {
        mc = bw_vault_match_title(vault, window_title, &m);
    }
    for (size_t i = 0; i < mc; i++) {
        if (is_match) is_match[m[i].cipher_index] = true;
        (*out_tab_match_count)++;
        if (nav_is_tab) {
            rows[n].cipher_idx = m[i].cipher_index;
            rows[n].is_tab_match = true;
            rows[n].score = m[i].score;
            n++;
        }
    }
    free(m);

    if (nav_is_vault) {
        size_t *idx = NULL;
        size_t cnt = bw_vault_search(vault, search_query ? search_query : "", &idx);
        for (size_t i = 0; i < cnt; i++) {
            size_t ci = idx[i];
            if (!cipher_passes_filter(&vault->ciphers[ci], filter)) continue;
            rows[n].cipher_idx = ci;
            rows[n].is_tab_match = is_match ? is_match[ci] : false;
            rows[n].score = 0;
            n++;
        }
        free(idx);
    }

    free(is_match);
    *out_rows = rows;
    *out_row_count = n;
}

const char *bw_gui_resolve_truncated(const char *orig, const char *edited,
                                     size_t buf_cap, bool was_truncated) {
    if (was_truncated && orig && edited && buf_cap > 1 &&
        strncmp(orig, edited, buf_cap - 1) == 0) {
        return orig;
    }
    return edited;
}

unsigned bw_gui_timers_tick(time_t now, time_t last_activity,
                            bool vault_unlocked, int vault_timeout_min,
                            time_t *clip_expire_at) {
    unsigned flags = BW_TIMER_NONE;
    if (clip_expire_at && *clip_expire_at > 0 && now >= *clip_expire_at) {
        *clip_expire_at = 0;
        flags |= BW_TIMER_CLEAR_CLIP;
    }
    if (vault_unlocked && vault_timeout_min > 0 &&
        (now - last_activity) >= (time_t)vault_timeout_min * 60) {
        flags |= BW_TIMER_AUTO_LOCK;
    }
    return flags;
}
