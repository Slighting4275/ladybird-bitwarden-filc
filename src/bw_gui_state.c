#include "bw_gui_state.h"
#include "bw_crypto.h"
#include "bw_vault.h"

#include <stdio.h>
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
        size_t removed = *cursor_pos - prev;
        memmove(buf + prev, buf + *cursor_pos, len - *cursor_pos + 1);
        bw_memzero(buf + (len - removed) + 1, removed);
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
        size_t removed = next - *cursor_pos;
        memmove(buf + *cursor_pos, buf + next, len - next + 1);
        bw_memzero(buf + (len - removed) + 1, removed);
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

static size_t append_tab_matches(const bw_vault_t *vault,
                                 const char *tab_url,
                                 const char *window_title,
                                 bool emit_rows,
                                 gui_row_t *rows,
                                 bool *seen,
                                 size_t *out_match_count) {
    bw_match_t *m = NULL;
    size_t mc = 0;
    if (tab_url && tab_url[0]) mc = bw_vault_match_url(vault, tab_url, &m);
    else if (window_title && window_title[0]) mc = bw_vault_match_title(vault, window_title, &m);
    size_t n = 0;
    for (size_t i = 0; i < mc; i++) {
        if (seen) seen[m[i].cipher_index] = true;
        if (out_match_count) (*out_match_count)++;
        if (emit_rows) {
            rows[n].cipher_idx = m[i].cipher_index;
            rows[n].is_tab_match = true;
            rows[n].score = m[i].score;
            n++;
        }
    }
    free(m);
    return n;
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
    size_t n = append_tab_matches(vault, tab_url, window_title, nav_is_tab,
                                  rows, is_match, out_tab_match_count);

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

void bw_gui_build_tui_rows(const bw_vault_t *vault,
                           const char *tab_url,
                           const char *window_title,
                           const char *search_query,
                           gui_row_t **out_rows,
                           size_t *out_row_count) {
    *out_rows = NULL;
    *out_row_count = 0;
    if (!vault || !vault->unlocked || vault->cipher_count == 0) return;

    if (search_query && search_query[0]) {
        size_t ignored = 0;
        bw_gui_build_rows(vault, tab_url, window_title, false, true, search_query, FILTER_ALL,
                          out_rows, out_row_count, &ignored);
        return;
    }

    bool *seen = calloc(vault->cipher_count, sizeof(bool));
    gui_row_t *rows = calloc(vault->cipher_count, sizeof(*rows));
    if (!rows) { free(seen); return; }
    size_t n = append_tab_matches(vault, tab_url, window_title, true, rows, seen, NULL);

    for (size_t i = 0; i < vault->cipher_count; i++) {
        if (seen && seen[i]) continue;
        rows[n].cipher_idx = i;
        rows[n].is_tab_match = false;
        rows[n].score = 0;
        n++;
    }
    free(seen);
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

size_t bw_gui_collect_identity_fields(const bw_cipher_t *sel, detail_kv_t out[18]) {
    if (!sel || !out) return 0;
    const struct { const char *lbl; const char *val; bool sec; } all[18] = {
        { "Title",    sel->id_title,    false },
        { "First",    sel->id_first,    false },
        { "Middle",   sel->id_middle,   false },
        { "Last",     sel->id_last,     false },
        { "Company",  sel->id_company,  false },
        { "Username", sel->id_username, false },
        { "Email",    sel->id_email,    false },
        { "Phone",    sel->id_phone,    false },
        { "Address",  sel->id_address1, false },
        { "Addr 2",   sel->id_address2, false },
        { "Addr 3",   sel->id_address3, false },
        { "City",     sel->id_city,     false },
        { "State",    sel->id_state,    false },
        { "Postal",   sel->id_postal,   false },
        { "Country",  sel->id_country,  false },
        { "SSN",      sel->id_ssn,      true  },
        { "Passport", sel->id_passport, true  },
        { "License",  sel->id_license,  true  },
    };
    size_t n = 0;
    for (size_t i = 0; i < 18; i++) {
        if (all[i].val && all[i].val[0]) {
            out[n].label = all[i].lbl;
            out[n].value = all[i].val;
            out[n].secret = all[i].sec;
            n++;
        }
    }
    return n;
}

size_t bw_gui_collect_extra_fields(const bw_cipher_t *sel, detail_kv_t *out, size_t cap) {
    if (!sel || !out || cap == 0) return 0;
    size_t n = 0;
    for (size_t i = 0; i < sel->field_count && n < cap; i++) {
        const bw_custom_field_t *f = &sel->fields[i];
        if (f->type == BW_FIELD_LINKED || !f->value || !f->value[0]) continue;
        out[n].label = (f->name && f->name[0]) ? f->name : "Field";
        out[n].value = f->value;
        out[n].secret = (f->type == BW_FIELD_HIDDEN);
        n++;
    }
    if (sel->notes && sel->notes[0] && n < cap) {
        out[n].label = "Notes";
        out[n].value = sel->notes;
        out[n].secret = false;
        n++;
    }
    return n;
}

size_t bw_gui_detail_page_count(size_t field_count, size_t per_page) {
    if (per_page == 0 || field_count == 0) return 1;
    return (field_count + per_page - 1) / per_page;
}

bw_gui_embedded_geom_t bw_gui_compute_embedded_geometry(int lb_w, int lb_h, int chrome_h,
                                                        int shield_size, int popup_w, int popup_h) {
    bw_gui_embedded_geom_t gm;
    if (chrome_h >= 108) {
        gm.shield_x = lb_w - shield_size - 10;
        gm.shield_y = chrome_h - shield_size - 5;
        gm.popup_y = chrome_h + 1;
    } else {
        gm.shield_x = lb_w - 134;
        gm.shield_y = 5;
        gm.popup_y = (chrome_h > 40 ? chrome_h : 78) + 1;
    }
    if (gm.shield_x < 8) gm.shield_x = 8;
    gm.popup_x = lb_w - popup_w - 10;
    if (gm.popup_x < 8) gm.popup_x = 8;
    gm.popup_h = popup_h;
    if (lb_h - gm.popup_y - 12 < gm.popup_h) gm.popup_h = lb_h - gm.popup_y - 12;
    if (gm.popup_h < 360) gm.popup_h = 360;
    return gm;
}

bool bw_gui_confirm_delete_click(bool *confirm_del, size_t *confirm_idx, size_t clicked_idx) {
    if (!confirm_del || !confirm_idx) return false;
    if (!*confirm_del || *confirm_idx != clicked_idx) {
        *confirm_del = true;
        *confirm_idx = clicked_idx;
        return false;
    }
    *confirm_del = false;
    return true;
}

bool bw_gui_xtest_safe_for_tab(const char *window_title, const char *tab_url) {
    if (window_title && (strcmp(window_title, "New Tab - Ladybird") == 0 ||
                         strcmp(window_title, "Ladybird") == 0)) {
        return false;
    }
    if (tab_url && strncmp(tab_url, "about:", 6) == 0) {
        return false;
    }
    return true;
}

void bw_gui_2fa_apply_challenge(bool was_on_tfa,
                                const int *offered, size_t offered_count,
                                int out_providers[4], size_t *out_provider_count,
                                int *io_chosen_provider,
                                bool *out_should_send_email) {
    size_t n = offered_count > 4 ? 4 : offered_count;
    for (size_t i = 0; i < n; i++) out_providers[i] = offered[i];
    if (out_provider_count) *out_provider_count = n;
    int prev = io_chosen_provider ? *io_chosen_provider : 0;
    bool prev_offered = false;
    for (size_t i = 0; i < n; i++) {
        if (out_providers[i] == prev) prev_offered = true;
    }
    int next = (was_on_tfa && prev_offered) ? prev : (n > 0 ? out_providers[0] : 0);
    if (io_chosen_provider) *io_chosen_provider = next;
    if (out_should_send_email) *out_should_send_email = (!was_on_tfa && next == BW_2FA_EMAIL);
}

void bw_gui_gen_push_history(char gen_current[GEN_HIST_BUF],
                             char gen_history[GEN_HIST_MAX][GEN_HIST_BUF],
                             size_t *gen_hist_count,
                             const char *new_pw) {
    if (!gen_current || !gen_history || !gen_hist_count || !new_pw) return;
    if (gen_current[0]) {
        for (size_t i = GEN_HIST_MAX - 1; i > 0; i--) {
            memcpy(gen_history[i], gen_history[i - 1], GEN_HIST_BUF);
        }
        snprintf(gen_history[0], GEN_HIST_BUF, "%s", gen_current);
        if (*gen_hist_count < GEN_HIST_MAX) (*gen_hist_count)++;
    }
    snprintf(gen_current, GEN_HIST_BUF, "%s", new_pw);
}
