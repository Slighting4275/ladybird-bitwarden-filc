#include "bw_gui.h"
#include "bw_api.h"
#include "bw_atspi.h"
#include "bw_session.h"
#include "bw_crypto.h"
#include "bw_font.h"
#include "bw_json.h"
#include "bw_keyhold.h"
#include "bw_store.h"
#include "bw_ttf.h"
#include "bw_vault.h"
#include "bw_x11.h"

#include <ctype.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_gui_sigusr1 = 0;
static volatile sig_atomic_t g_gui_sigterm = 0;
static void on_gui_sigusr1(int sig) { (void)sig; g_gui_sigusr1 = 1; }
static void on_gui_sigterm(int sig) { (void)sig; g_gui_sigterm = 1; }

/* Bitwarden Dark + Ladybird Native Chrome Palette */
#define COL_LB_CHROME_TOP 0x1F2125
#define COL_LB_CHROME_BAR 0x24262A
#define COL_BG            0x0F172A
#define COL_HEADER        0x175DDC
#define COL_HEADER_DARK   0x124AB2
#define COL_NAV_BG        0x0B1220
#define COL_CARD          0x1E293B
#define COL_CARD_HOVER    0x273549
#define COL_CARD_SEL      0x1D3A6D
#define COL_INPUT_BG      0x0B1220
#define COL_BORDER        0x334155
#define COL_BORDER_FOC    0x3B82F6
#define COL_BTN_PRI       0x175DDC
#define COL_BTN_PRI_HOV   0x2563EB
#define COL_BTN_SEC       0x2D3B50
#define COL_BTN_SEC_HOV   0x3B4C66
#define COL_BTN_GREEN     0x15803D
#define COL_BTN_GRN_HOV   0x16A34A
#define COL_BTN_RED       0x991B1B
#define COL_BTN_RED_HOV   0xB91C1C
#define COL_TEXT          0xF8FAFC
#define COL_TEXT_MUTED    0x94A3B8
#define COL_TEXT_BLUE     0x60A5FA
#define COL_TEXT_GREEN    0x4ADE80
#define COL_TEXT_WARN     0xFBBF24
#define COL_TEXT_ERR      0xFCA5A5
#define COL_BADGE_BG      0x14532D
#define COL_ERR_BG        0x450A0A
#define COL_OK_BG         0x052E16

#define SHIELD_SIZE 28
#define POPUP_W     404
#define POPUP_H     560

/* Default URI match options, in the official clients' order. */
static const int MATCH_OPTS[6] = { BW_URI_MATCH_DOMAIN, BW_URI_MATCH_HOST, BW_URI_MATCH_STARTS_WITH,
                                   BW_URI_MATCH_EXACT, BW_URI_MATCH_REGEX, BW_URI_MATCH_NEVER };
static const char *const MATCH_LBL[6] = { "Domain", "Host", "Starts", "Exact", "Regex", "Never" };

typedef struct { int x, y, w, h; } rect_t;

static bool pt_in(int px, int py, rect_t r) {
    return r.w > 0 && r.h > 0 && px >= r.x && px < r.x + r.w && py >= r.y && py < r.y + r.h;
}

typedef struct {
    uint32_t *px;
    int w;
    int h;
    bw_ttf_font_t *font_reg;
    bw_ttf_font_t *font_bold;
} canvas_t;

static inline uint32_t blend_rgb(uint32_t dst, uint32_t src, uint8_t a) {
    if (a == 0) return dst;
    if (a == 255) return src;
    uint32_t inv = 255u - a;
    uint32_t r = (((src >> 16) & 0xFF) * a + ((dst >> 16) & 0xFF) * inv) / 255u;
    uint32_t g = (((src >> 8)  & 0xFF) * a + ((dst >> 8)  & 0xFF) * inv) / 255u;
    uint32_t b = ((src         & 0xFF) * a + (dst         & 0xFF) * inv) / 255u;
    return (r << 16) | (g << 8) | b;
}

static inline void px_blend(canvas_t *c, int x, int y, uint32_t col, uint8_t a) {
    if (x >= 0 && y >= 0 && x < c->w && y < c->h) {
        size_t idx = (size_t)y * (size_t)c->w + (size_t)x;
        c->px[idx] = blend_rgb(c->px[idx], col, a);
    }
}

static void fill_rect(canvas_t *c, int x, int y, int w, int h, uint32_t col) {
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + w > c->w ? c->w : x + w;
    int y1 = y + h > c->h ? c->h : y + h;
    for (int yy = y0; yy < y1; yy++) {
        uint32_t *row = c->px + (size_t)yy * (size_t)c->w;
        for (int xx = x0; xx < x1; xx++) row[xx] = col;
    }
}

static float rrect_sdf(float px, float py, rect_t r, float rad) {
    float cx = (float)r.x + (float)r.w * 0.5f;
    float cy = (float)r.y + (float)r.h * 0.5f;
    float hx = (float)r.w * 0.5f - rad;
    float hy = (float)r.h * 0.5f - rad;
    float dx = fabsf(px - cx) - hx;
    float dy = fabsf(py - cy) - hy;
    float ox = dx > 0.0f ? dx : 0.0f;
    float oy = dy > 0.0f ? dy : 0.0f;
    return sqrtf(ox * ox + oy * oy) + fminf(fmaxf(dx, dy), 0.0f) - rad;
}

static void fill_rrect_aa(canvas_t *c, rect_t r, float rad, uint32_t col) {
    if (r.w <= 0 || r.h <= 0) return;
    int x0 = r.x - 1 < 0 ? 0 : r.x - 1;
    int y0 = r.y - 1 < 0 ? 0 : r.y - 1;
    int x1 = r.x + r.w + 1 > c->w ? c->w : r.x + r.w + 1;
    int y1 = r.y + r.h + 1 > c->h ? c->h : r.y + r.h + 1;
    for (int yy = y0; yy < y1; yy++) {
        for (int xx = x0; xx < x1; xx++) {
            float d = rrect_sdf((float)xx + 0.5f, (float)yy + 0.5f, r, rad);
            if (d <= -0.5f) c->px[(size_t)yy * (size_t)c->w + (size_t)xx] = col;
            else if (d < 0.5f) px_blend(c, xx, yy, col, (uint8_t)lroundf((0.5f - d) * 255.0f));
        }
    }
}

static void stroke_rrect_aa(canvas_t *c, rect_t r, float rad, float thickness, uint32_t col) {
    if (r.w <= 0 || r.h <= 0) return;
    int x0 = r.x - 1 < 0 ? 0 : r.x - 1;
    int y0 = r.y - 1 < 0 ? 0 : r.y - 1;
    int x1 = r.x + r.w + 1 > c->w ? c->w : r.x + r.w + 1;
    int y1 = r.y + r.h + 1 > c->h ? c->h : r.y + r.h + 1;
    for (int yy = y0; yy < y1; yy++) {
        for (int xx = x0; xx < x1; xx++) {
            float d = rrect_sdf((float)xx + 0.5f, (float)yy + 0.5f, r, rad);
            float band = fabsf(d + thickness * 0.5f) - thickness * 0.5f;
            if (band <= -0.5f) c->px[(size_t)yy * (size_t)c->w + (size_t)xx] = col;
            else if (band < 0.5f) px_blend(c, xx, yy, col, (uint8_t)lroundf((0.5f - band) * 255.0f));
        }
    }
}

static void draw_shield_aa(canvas_t *c, int x, int y, int size, uint32_t right_col) {
    const int SS = 4;
    float sz = (float)size;
    float half = sz * 0.5f;
    float split_y = sz * 0.56f;
    float border = sz * 0.12f;
    for (int py = 0; py < size; py++) {
        for (int px = 0; px < size; px++) {
            int cov_w = 0, cov_b = 0;
            for (int sy = 0; sy < SS; sy++) {
                float fy = (float)py + ((float)sy + 0.5f) / (float)SS;
                float hw = (fy < split_y)
                    ? (half - 1.0f)
                    : ((half - 1.0f) * sqrtf(fmaxf(0.0f, 1.0f - ((fy - split_y) / (sz - split_y)) * ((fy - split_y) / (sz - split_y)))));
                for (int sx = 0; sx < SS; sx++) {
                    float fx = (float)px + ((float)sx + 0.5f) / (float)SS;
                    float dx = fx - half;
                    if (fy >= 1.0f && fy <= sz - 1.0f && fabsf(dx) <= hw) {
                        bool is_b = (fy < 1.0f + border) || (fabsf(dx) > hw - border) || (fy > sz - 1.0f - border * 1.1f);
                        if (is_b || dx < 0.0f) cov_w++;
                        else cov_b++;
                    }
                }
            }
            if (cov_w > 0) px_blend(c, x + px, y + py, 0xFFFFFF, (uint8_t)((cov_w * 255) / (SS * SS)));
            if (cov_b > 0) px_blend(c, x + px, y + py, right_col, (uint8_t)((cov_b * 255) / (SS * SS)));
        }
    }
}

static int measure_text(canvas_t *c, bool bold, int px_size, const char *s) {
    bw_ttf_font_t *f = (bold && c->font_bold) ? c->font_bold : c->font_reg;
    if (f) return bw_ttf_measure_width(f, px_size, s);
    return s ? (int)strlen(s) * 8 : 0;
}

static void draw_text(canvas_t *c, bool bold, int px_size, int x, int y,
                      const char *s, uint32_t col, int max_w) {
    bw_ttf_font_t *f = (bold && c->font_bold) ? c->font_bold : c->font_reg;
    if (f) {
        bw_ttf_draw_text(f, px_size, c->px, c->w, c->h, x, y, s, col, max_w);
    } else if (s) {
        int cx = x;
        int lim = max_w > 0 ? x + max_w : c->w;
        for (const char *p = s; *p && cx + 8 <= lim; p++, cx += 8) {
            unsigned char ch = (*p >= 32 && *p <= 126) ? (unsigned char)*p : '?';
            const uint8_t *g = BW_FONT_8X8[ch - 32];
            for (int r = 0; r < 8; r++)
                for (int b = 0; b < 8; b++)
                    if (g[r] & (1u << b)) px_blend(c, cx + b, y + r, col, 255);
        }
    }
}

static void draw_text_centered(canvas_t *c, bool bold, int px_size, rect_t r, const char *s, uint32_t col) {
    int tw = measure_text(c, bold, px_size, s);
    int tx = r.x + (r.w - tw) / 2;
    /* Account for TTF ascent (~0.90*px) + descent (~0.21*px) for exact vertical centering */
    int ty = r.y + (r.h - (int)lroundf((float)px_size * 1.12f)) / 2;
    if (tx < r.x + 4) tx = r.x + 4;
    draw_text(c, bold, px_size, tx, ty, s, col, r.w - 8);
}

static bw_ttf_font_t *load_first_font(const char *const paths[]) {
    for (size_t i = 0; paths[i]; i++) {
        bw_ttf_font_t *f = bw_ttf_load(paths[i]);
        if (f) return f;
    }
    return NULL;
}

/* ==================== UI STATE ==================== */
typedef enum {
    SCREEN_LOGIN = 0,
    SCREEN_UNLOCK = 1,
    SCREEN_MAIN = 2,
    SCREEN_EDITOR = 3
} gui_screen_t;

typedef enum {
    NAV_TAB = 0,
    NAV_VAULT = 1,
    NAV_GENERATOR = 2,
    NAV_SETTINGS = 3
} nav_tab_t;

typedef enum {
    FILTER_ALL = 0,
    FILTER_FAV = 1,
    FILTER_LOGIN = 2,
    FILTER_CARD = 3,
    FILTER_IDENTITY = 4,
    FILTER_NOTE = 5
} vault_filter_t;

typedef enum {
    FIELD_NONE = -1,
    FIELD_SERVER = 0,
    FIELD_EMAIL = 1,
    FIELD_PASSWORD = 2,
    FIELD_2FA = 3,
    FIELD_API_ID = 4,
    FIELD_API_SECRET = 5,
    FIELD_UNLOCK_PW = 6,
    FIELD_SEARCH = 7,
    FIELD_ED_NAME = 8,
    FIELD_ED_URI = 9,
    FIELD_ED_USER = 10,
    FIELD_ED_PASS = 11,
    FIELD_ED_TOTP = 12,
    FIELD_ED_NOTES = 13
} focus_field_t;

typedef struct {
    size_t cipher_idx;
    bool is_tab_match;
    int score;
} gui_row_t;

#define GEN_HIST_MAX 6

typedef struct {
    gui_screen_t screen;
    nav_tab_t nav;
    vault_filter_t filter;
    focus_field_t focus;
    size_t cursor_pos;
    bool select_all;

    bool embedded;
    uint32_t lb_xid;
    int lb_w;
    int lb_h;
    int chrome_h;
    bool popup_open;
    bool shield_hover;
    size_t tab_match_count;

    bw_ttf_font_t *font_reg;
    bw_ttf_font_t *font_bold;

    /* Login / Unlock buffers */
    bool login_apikey_mode;
    char server_buf[256];
    char email_buf[256];
    char pass_buf[256];
    char tfa_buf[64];
    char api_id_buf[128];
    char api_secret_buf[128];
    char pending_device_id[64];
    char search_buf[128];
    bool show_pass;
    bool need_tfa;
    bool need_new_device_otp;
    int tfa_provider;
    int tfa_providers[4];
    size_t tfa_provider_count;

    /* Create/Edit Login buffers */
    bool ed_is_edit;
    size_t ed_orig_idx;
    char ed_cipher_id[96];
    bool ed_favorite;
    char ed_name[256];
    char ed_uri[1024];
    char ed_user[256];
    char ed_pass[512];
    char ed_totp[512];
    char ed_notes[4096];
    bool ed_uri_trunc;
    bool ed_pass_trunc;
    bool ed_totp_trunc;
    bool ed_notes_trunc;

    /* Two-click soft-delete confirmation & explicit detach flag */
    bool confirm_del;
    size_t confirm_del_idx;
    bool user_detached;

    /* Generator state */
    bool gen_passphrase_mode;
    int gen_len;
    bool gen_upper, gen_lower, gen_digits, gen_symbols;
    int gen_words;
    char gen_sep;
    bool gen_cap, gen_num;
    char gen_current[256];
    char gen_history[GEN_HIST_MAX][256];
    size_t gen_hist_count;

    /* Timers: Auto-Lock & Clipboard Auto-Clear */
    time_t last_activity;
    time_t clip_expire_at;

    char status_msg[256];
    bool status_is_err;
    bool status_is_ok;

    bw_browser_tab_t active_tab;
    char *x11_tab_title;
    bw_atspi_t *atspi;          /* accessibility bus: the shown tab's address */
    time_t atspi_retry_at;      /* next connect attempt after a failure */
    gui_row_t *rows;
    size_t row_count;
    size_t selected;
    size_t scroll_top;
    size_t detail_page;
    size_t detail_page_count;

    int mouse_x;
    int mouse_y;
    const rect_t *last_hover;
    bool dirty_popup;
    bool dirty_shield;
    bool quit;

    /* Hitbox rects */
    rect_t r_hdr_sync, r_hdr_lock, r_hdr_close, r_hdr_add;
    rect_t r_nav[4];

    /* Login / Unlock rects */
    rect_t r_login_tab_pw, r_login_tab_api;
    rect_t r_server, r_email, r_pass, r_tfa, r_tfa_prov[4], r_api_id, r_api_sec, r_show_pw;
    rect_t r_preset_us, r_preset_eu, r_preset_local;
    rect_t r_btn_submit, r_btn_switch;

    /* Tab & Vault rects */
    rect_t r_btn_refresh;
    rect_t r_search;
    rect_t r_filter[6];
    rect_t r_list_area;
    rect_t r_row_rects[16];
    rect_t r_row_fill_rects[16];
    size_t r_row_indices[16];
    size_t r_row_visible_count;
    rect_t r_btn_d_show, r_btn_d_act[6], r_btn_d_edit, r_btn_d_del;
    rect_t r_btn_d_prev, r_btn_d_next;
    rect_t r_d_line[4];
    const char *d_line_val[4];
    const char *d_line_lbl[4];

    /* Editor rects */
    rect_t r_ed_name, r_ed_uri, r_ed_user, r_ed_pass, r_ed_totp, r_ed_notes;
    rect_t r_ed_gen, r_ed_save, r_ed_cancel;

    /* Generator rects */
    rect_t r_gen_tab_pw, r_gen_tab_pp;
    rect_t r_gen_copy, r_gen_regen;
    rect_t r_gen_minus, r_gen_plus;
    rect_t r_gen_opt[4];
    rect_t r_gen_hist[GEN_HIST_MAX];

    /* Settings rects */
    rect_t r_set_lock[6];
    rect_t r_set_clip[4];
    rect_t r_set_match[6];
    rect_t r_set_sync, r_set_lock_now, r_set_logout;
} gui_state_t;

static void wipe_editor_secrets(gui_state_t *g) {
    bw_memzero(g->ed_cipher_id, sizeof(g->ed_cipher_id));
    bw_memzero(g->ed_name, sizeof(g->ed_name));
    bw_memzero(g->ed_uri, sizeof(g->ed_uri));
    bw_memzero(g->ed_user, sizeof(g->ed_user));
    bw_memzero(g->ed_pass, sizeof(g->ed_pass));
    bw_memzero(g->ed_totp, sizeof(g->ed_totp));
    bw_memzero(g->ed_notes, sizeof(g->ed_notes));
}

static void wipe_gui_secrets(gui_state_t *g) {
    bw_memzero(g->pass_buf, sizeof(g->pass_buf));
    bw_memzero(g->tfa_buf, sizeof(g->tfa_buf));
    bw_memzero(g->api_secret_buf, sizeof(g->api_secret_buf));
    wipe_editor_secrets(g);
    bw_memzero(g->gen_current, sizeof(g->gen_current));
    bw_memzero(g->gen_history, sizeof(g->gen_history));
    g->gen_hist_count = 0;
}

static void set_status(gui_state_t *g, const char *msg, bool is_err, bool is_ok) {
    snprintf(g->status_msg, sizeof(g->status_msg), "%s", msg ? msg : "");
    g->status_is_err = is_err;
    g->status_is_ok = is_ok;
    g->dirty_popup = true;
}

static char *active_input_buf(gui_state_t *g, size_t *out_cap) {
    switch (g->focus) {
        case FIELD_SERVER:     *out_cap = sizeof(g->server_buf);     return g->server_buf;
        case FIELD_EMAIL:      *out_cap = sizeof(g->email_buf);      return g->email_buf;
        case FIELD_PASSWORD:
        case FIELD_UNLOCK_PW:  *out_cap = sizeof(g->pass_buf);       return g->pass_buf;
        case FIELD_2FA:        *out_cap = sizeof(g->tfa_buf);        return g->tfa_buf;
        case FIELD_API_ID:     *out_cap = sizeof(g->api_id_buf);     return g->api_id_buf;
        case FIELD_API_SECRET: *out_cap = sizeof(g->api_secret_buf); return g->api_secret_buf;
        case FIELD_SEARCH:     *out_cap = sizeof(g->search_buf);     return g->search_buf;
        case FIELD_ED_NAME:    *out_cap = sizeof(g->ed_name);        return g->ed_name;
        case FIELD_ED_URI:     *out_cap = sizeof(g->ed_uri);         return g->ed_uri;
        case FIELD_ED_USER:    *out_cap = sizeof(g->ed_user);        return g->ed_user;
        case FIELD_ED_PASS:    *out_cap = sizeof(g->ed_pass);        return g->ed_pass;
        case FIELD_ED_TOTP:    *out_cap = sizeof(g->ed_totp);        return g->ed_totp;
        case FIELD_ED_NOTES:   *out_cap = sizeof(g->ed_notes);       return g->ed_notes;
        default:               *out_cap = 0; return NULL;
    }
}

static void focus_field(gui_state_t *g, focus_field_t f) {
    g->focus = f;
    g->select_all = false;
    size_t cap = 0;
    char *b = active_input_buf(g, &cap);
    g->cursor_pos = b ? strlen(b) : 0;
    g->dirty_popup = true;
}

/* Forget any half-finished 2FA / new-device challenge so it cannot leak into a
   login for another account, server or login method. */
static void reset_login_challenge(gui_state_t *g) {
    g->need_tfa = false;
    g->need_new_device_otp = false;
    g->pending_device_id[0] = '\0';
    g->tfa_provider_count = 0;
    g->tfa_provider = 0;
    bw_memzero(g->tfa_buf, sizeof(g->tfa_buf));
}

static void copy_with_autoclear(gui_state_t *g, bw_x11_conn_t *x11, uint32_t win_id,
                                const bw_vault_t *vault, const char *text, const char *label) {
    if (!text || !text[0]) {
        char msg[96];
        snprintf(msg, sizeof(msg), "No %s available to copy.", label);
        set_status(g, msg, true, false);
        return;
    }
    if (bw_x11_clipboard_set(x11, win_id, text)) {
        int secs = vault->settings.clipboard_clear_sec;
        g->clip_expire_at = (secs > 0) ? (time(NULL) + secs) : 0;
        char msg[128];
        if (secs > 0) snprintf(msg, sizeof(msg), "Copied %s (auto-clears in %ds).", label, secs);
        else snprintf(msg, sizeof(msg), "Copied %s to clipboard.", label);
        set_status(g, msg, false, true);
    } else {
        set_status(g, "Failed to set X11 clipboard.", true, false);
    }
}

static void regen_current(gui_state_t *g) {
    char *pw = g->gen_passphrase_mode
        ? bw_generate_passphrase((size_t)g->gen_words, g->gen_sep, g->gen_cap, g->gen_num)
        : bw_generate_password((size_t)g->gen_len, g->gen_upper, g->gen_lower, g->gen_digits, g->gen_symbols);
    if (!pw) return;
    if (g->gen_current[0]) {
        for (size_t i = GEN_HIST_MAX - 1; i > 0; i--) {
            memcpy(g->gen_history[i], g->gen_history[i - 1], sizeof(g->gen_history[0]));
        }
        snprintf(g->gen_history[0], sizeof(g->gen_history[0]), "%s", g->gen_current);
        if (g->gen_hist_count < GEN_HIST_MAX) g->gen_hist_count++;
    }
    snprintf(g->gen_current, sizeof(g->gen_current), "%s", pw);
    bw_free_secret(pw);
    g->dirty_popup = true;
}

static size_t utf8_prev_boundary(const char *s, size_t pos) {
    if (pos == 0) return 0;
    pos--;
    while (pos > 0 && ((unsigned char)s[pos] & 0xC0) == 0x80) pos--;
    return pos;
}

static size_t utf8_next_boundary(const char *s, size_t len, size_t pos) {
    if (pos >= len) return len;
    pos++;
    while (pos < len && ((unsigned char)s[pos] & 0xC0) == 0x80) pos++;
    return pos;
}

static size_t utf8_count_codepoints(const char *s, size_t byte_len) {
    size_t n = 0;
    for (size_t i = 0; i < byte_len; i++) {
        if (((unsigned char)s[i] & 0xC0) != 0x80) n++;
    }
    return n;
}

static void fill_bullets(char *out, size_t cap, size_t count) {
    size_t off = 0;
    if (count > 80) count = 80;
    for (size_t i = 0; i < count && off + 4 < cap; i++) {
        out[off++] = (char)0xE2;
        out[off++] = (char)0x80;
        out[off++] = (char)0xA2;
    }
    out[off] = '\0';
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

static void rebuild_rows(gui_state_t *g, const bw_vault_t *vault) {
    free(g->rows);
    g->rows = NULL;
    g->row_count = 0;
    g->tab_match_count = 0;
    if (!vault || !vault->unlocked || vault->cipher_count == 0) {
        g->selected = 0; g->scroll_top = 0; g->dirty_shield = true;
        return;
    }

    /* Always compute tab matches for the toolbar shield badge */
    bool *is_match = calloc(vault->cipher_count, sizeof(bool));
    gui_row_t *rows = calloc(vault->cipher_count, sizeof(*rows));
    if (!rows) { free(is_match); return; }
    size_t n = 0;

    if (g->active_tab.url && g->active_tab.url[0]) {
        bw_match_t *m = NULL;
        size_t mc = bw_vault_match_url(vault, g->active_tab.url, &m);
        for (size_t i = 0; i < mc; i++) {
            if (is_match) is_match[m[i].cipher_index] = true;
            g->tab_match_count++;
            if (g->nav == NAV_TAB) {
                rows[n].cipher_idx = m[i].cipher_index;
                rows[n].is_tab_match = true;
                rows[n].score = m[i].score;
                n++;
            }
        }
        free(m);
    } else if (g->x11_tab_title && g->x11_tab_title[0]) {
        bw_match_t *m = NULL;
        size_t mc = bw_vault_match_title(vault, g->x11_tab_title, &m);
        for (size_t i = 0; i < mc; i++) {
            if (is_match) is_match[m[i].cipher_index] = true;
            g->tab_match_count++;
            if (g->nav == NAV_TAB) {
                rows[n].cipher_idx = m[i].cipher_index;
                rows[n].is_tab_match = true;
                rows[n].score = m[i].score;
                n++;
            }
        }
        free(m);
    }

    if (g->nav == NAV_VAULT) {
        size_t *idx = NULL;
        size_t cnt = bw_vault_search(vault, g->search_buf, &idx);
        for (size_t i = 0; i < cnt; i++) {
            size_t ci = idx[i];
            if (!cipher_passes_filter(&vault->ciphers[ci], g->filter)) continue;
            rows[n].cipher_idx = ci;
            rows[n].is_tab_match = is_match ? is_match[ci] : false;
            rows[n].score = 0;
            n++;
        }
        free(idx);
    }

    free(is_match);
    g->rows = rows;
    g->row_count = n;
    if (g->selected >= n) g->selected = n > 0 ? n - 1 : 0;
    if (g->scroll_top > g->selected) g->scroll_top = g->selected;
    g->dirty_shield = true;
}


typedef struct {
    const char *label;
    const char *value;
    bool secret;
} detail_kv_t;

static size_t collect_identity_fields(const bw_cipher_t *sel, detail_kv_t out[18]) {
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

#define DETAIL_KV_MAX 64

/* Custom fields then notes, the extras every cipher type can carry. Linked fields point at
   another field rather than holding a value, so they are skipped. */
static size_t collect_extra_fields(const bw_cipher_t *sel, detail_kv_t *out, size_t cap) {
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

static size_t wrap_utf8_lines(const char *text, canvas_t *c, int px_size, int max_w,
                              size_t *starts, size_t *lens, size_t max_lines) {
    if (!text || !text[0] || max_lines == 0) return 0;
    size_t tlen = strlen(text);
    size_t pos = 0, count = 0;
    while (pos < tlen && count < max_lines) {
        size_t line_start = pos;
        size_t last_fit = pos;
        size_t last_space = (size_t)-1;
        char seg[256];
        while (pos < tlen) {
            if (text[pos] == '\r') { pos++; continue; }
            if (text[pos] == '\n') { pos++; break; }
            size_t next = utf8_next_boundary(text, tlen, pos);
            size_t slen = next - line_start;
            if (slen >= sizeof(seg)) break;
            memcpy(seg, text + line_start, slen);
            seg[slen] = '\0';
            if (measure_text(c, false, px_size, seg) > max_w && last_fit > line_start) {
                if (last_space != (size_t)-1 && last_space > line_start) {
                    last_fit = last_space;
                    pos = last_space + 1;
                } else {
                    pos = last_fit;
                }
                break;
            }
            if (text[pos] == ' ' || text[pos] == '\t') last_space = pos;
            pos = next;
            last_fit = pos;
        }
        if (last_fit == line_start && pos == line_start) {
            pos = utf8_next_boundary(text, tlen, pos);
            last_fit = pos;
        }
        starts[count] = line_start;
        lens[count] = last_fit - line_start;
        count++;
        bw_memzero(seg, sizeof(seg));
    }
    return count;
}

static void draw_shield_button(bw_x11_surface_t *s, const gui_state_t *g, const bw_vault_t *vault) {
    if (!s || !s->mapped) return;
    canvas_t c = { .px = s->pixels, .w = s->width, .h = s->height,
                   .font_reg = g->font_reg, .font_bold = g->font_bold };
    uint32_t chrome_bg = (g->chrome_h >= 108) ? COL_LB_CHROME_BAR : COL_LB_CHROME_TOP;
    fill_rect(&c, 0, 0, c.w, c.h, chrome_bg);

    rect_t btn = { 1, 1, c.w - 2, c.h - 2 };
    uint32_t bg = g->popup_open ? 0x1E3A8A : (g->shield_hover ? 0x32363E : chrome_bg);
    fill_rrect_aa(&c, btn, 6.0f, bg);
    if (g->popup_open || g->shield_hover) {
        stroke_rrect_aa(&c, btn, 6.0f, 1.0f, g->popup_open ? COL_BORDER_FOC : 0x4B5563);
    }

    draw_shield_aa(&c, 5, 4, 18, vault->unlocked ? COL_HEADER : 0x64748B);
    if (!vault->unlocked) {
        fill_rrect_aa(&c, (rect_t){ c.w - 9, c.h - 9, 7, 7 }, 3.5f, COL_TEXT_WARN);
    } else if (g->tab_match_count > 0) {
        char badge[8];
        if (g->tab_match_count > 9) snprintf(badge, sizeof(badge), "9+");
        else snprintf(badge, sizeof(badge), "%zu", g->tab_match_count);
        rect_t br = { c.w - 13, c.h - 12, 12, 11 };
        fill_rrect_aa(&c, br, 3.0f, COL_BTN_GREEN);
        draw_text_centered(&c, true, 9, br, badge, COL_TEXT);
    }
    bw_x11_surface_present(s);
}

static void draw_btn(canvas_t *c, rect_t r, const char *label, uint32_t bg, uint32_t hov,
                     int mx, int my, uint32_t fg, bool bold, int px) {
    fill_rrect_aa(c, r, 6.0f, pt_in(mx, my, r) ? hov : bg);
    draw_text_centered(c, bold, px, r, label, fg);
}

static void draw_input(canvas_t *c, rect_t r, const char *text, const char *placeholder,
                       bool masked, bool focused, size_t cursor_pos, bool select_all) {
    fill_rrect_aa(c, r, 6.0f, COL_INPUT_BG);
    stroke_rrect_aa(c, r, 6.0f, focused ? 1.5f : 1.0f, focused ? COL_BORDER_FOC : COL_BORDER);

    char disp[512];
    const char *shown = text;
    uint32_t fg = COL_TEXT;
    size_t raw_len = text ? strlen(text) : 0;
    size_t cpos = cursor_pos > raw_len ? raw_len : cursor_pos;

    size_t disp_cpos = cpos;
    if (!text || !text[0]) {
        shown = placeholder;
        fg = COL_TEXT_MUTED;
    } else if (masked) {
        size_t total_cp = utf8_count_codepoints(text, raw_len);
        size_t cur_cp = utf8_count_codepoints(text, cpos);
        fill_bullets(disp, sizeof(disp), total_cp);
        shown = disp;
        disp_cpos = (cur_cp > 80 ? 80 : cur_cp) * 3;
    }

    int pad_x = 10;
    int avail_w = r.w - pad_x * 2 - 2;
    size_t vis_off = 0;
    size_t shown_len = shown ? strlen(shown) : 0;
    if (text && text[0]) {
        /* Advance vis_off by whole UTF-8 codepoints until [vis_off .. disp_cpos] fits */
        while (vis_off < disp_cpos && vis_off < shown_len) {
            size_t seg_len = disp_cpos - vis_off;
            char seg[512];
            if (seg_len >= sizeof(seg)) seg_len = sizeof(seg) - 1;
            memcpy(seg, shown + vis_off, seg_len);
            seg[seg_len] = '\0';
            int w = measure_text(c, false, 13, seg);
            bw_memzero(seg, sizeof(seg));
            if (w <= avail_w) break;
            vis_off = utf8_next_boundary(shown, shown_len, vis_off);
        }
    }
    const char *vis = shown ? (shown + vis_off) : "";

    if (focused && select_all && text && text[0]) {
        int sw = measure_text(c, false, 13, vis);
        if (sw > avail_w) sw = avail_w;
        fill_rect(c, r.x + pad_x, r.y + 5, sw + 2, r.h - 10, 0x1D4ED8);
    }

    int ty = r.y + (r.h - 15) / 2;
    draw_text(c, false, 13, r.x + pad_x, ty, vis, fg, avail_w);

    if (focused && !select_all) {
        int cur_x = r.x + pad_x;
        if (text && text[0] && disp_cpos > vis_off) {
            size_t plen = disp_cpos - vis_off;
            char prefix[512];
            if (plen >= sizeof(prefix)) plen = sizeof(prefix) - 1;
            memcpy(prefix, vis, plen);
            prefix[plen] = '\0';
            cur_x += measure_text(c, false, 13, prefix);
            bw_memzero(prefix, sizeof(prefix));
        }
        if (cur_x > r.x + r.w - 6) cur_x = r.x + r.w - 6;
        fill_rect(c, cur_x, r.y + 6, 2, r.h - 12, COL_TEXT_BLUE);
    }
    bw_memzero(disp, sizeof(disp));
}

static void draw_popup(bw_x11_surface_t *s, gui_state_t *g, const bw_vault_t *vault,
                       const bw_lb_conn_t *lb, const bw_x11_conn_t *x11) {
    if (!s || !s->mapped) return;
    canvas_t c = { .px = s->pixels, .w = s->width, .h = s->height,
                   .font_reg = g->font_reg, .font_bold = g->font_bold };
    fill_rect(&c, 0, 0, c.w, c.h, COL_BG);

    /* Header Bar */
    fill_rect(&c, 0, 0, c.w, 50, COL_HEADER);
    fill_rect(&c, 0, 50, c.w, 1, COL_HEADER_DARK);
    draw_shield_aa(&c, 12, 11, 28, COL_HEADER);
    draw_text(&c, true, 16, 46, 8, "Bitwarden", COL_TEXT, 140);
    draw_text(&c, false, 11, 46, 28,
              g->embedded ? "Ladybird Extension (Fil-C)" : "Ladybird (Fil-C)", 0xDBEAFE, 190);

    int rx = c.w - 10;
    if (g->embedded) {
        g->r_hdr_close = (rect_t){ rx - 24, 13, 24, 24 };
        draw_btn(&c, g->r_hdr_close, "x", COL_HEADER_DARK, COL_BTN_RED_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 13);
        rx -= 30;
    } else g->r_hdr_close = (rect_t){0,0,0,0};

    if (g->screen == SCREEN_MAIN) {
        g->r_hdr_lock = (rect_t){ rx - 44, 13, 44, 24 };
        g->r_hdr_sync = (rect_t){ rx - 94, 13, 44, 24 };
        g->r_hdr_add  = (rect_t){ rx - 126, 13, 26, 24 };
        draw_btn(&c, g->r_hdr_add,  "+",    COL_HEADER_DARK, COL_BTN_GRN_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 15);
        draw_btn(&c, g->r_hdr_sync, "Sync", COL_HEADER_DARK, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 11);
        draw_btn(&c, g->r_hdr_lock, "Lock", COL_HEADER_DARK, COL_BTN_RED_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 11);
    } else {
        g->r_hdr_add = g->r_hdr_sync = g->r_hdr_lock = (rect_t){0,0,0,0};
    }

    /* ==================== LOGIN / UNLOCK ==================== */
    if (g->screen == SCREEN_LOGIN || g->screen == SCREEN_UNLOCK) {
        int pad = 16, cw = c.w - pad * 2, y = 64;
        int card_h = (g->screen == SCREEN_UNLOCK)
                         ? 238
                         : (g->login_apikey_mode ? 386 : ((g->need_tfa || g->need_new_device_otp) ? 416 : 360));
        rect_t card = { pad, y, cw, card_h };
        fill_rrect_aa(&c, card, 10.0f, COL_CARD);
        stroke_rrect_aa(&c, card, 10.0f, 1.0f, COL_BORDER);

        int ix = pad + 14, iw = cw - 28, cy = y + 14;
        if (g->screen == SCREEN_LOGIN) {
            draw_text(&c, true, 16, ix, cy, "Log in to Bitwarden", COL_TEXT, iw);
            cy += 24;

            /* Mode Switcher: Password vs API Key */
            int half = (iw - 6) / 2;
            g->r_login_tab_pw  = (rect_t){ ix, cy, half, 24 };
            g->r_login_tab_api = (rect_t){ ix + half + 6, cy, half, 24 };
            draw_btn(&c, g->r_login_tab_pw,  "Master Password",
                     !g->login_apikey_mode ? COL_BTN_PRI : COL_BTN_SEC, COL_BTN_PRI_HOV,
                     g->mouse_x, g->mouse_y, COL_TEXT, !g->login_apikey_mode, 11);
            draw_btn(&c, g->r_login_tab_api, "API Key Login",
                     g->login_apikey_mode ? COL_BTN_PRI : COL_BTN_SEC, COL_BTN_PRI_HOV,
                     g->mouse_x, g->mouse_y, COL_TEXT, g->login_apikey_mode, 11);
            cy += 32;

            draw_text(&c, true, 11, ix, cy, "Server URL", COL_TEXT_MUTED, iw);
            cy += 15;
            g->r_server = (rect_t){ ix, cy, iw, 30 };
            draw_input(&c, g->r_server, g->server_buf, "https://vault.bitwarden.com", false,
                       g->focus == FIELD_SERVER, g->cursor_pos, g->select_all);
            cy += 34;

            g->r_preset_us    = (rect_t){ ix, cy, 80, 22 };
            g->r_preset_eu    = (rect_t){ ix + 86, cy, 80, 22 };
            g->r_preset_local = (rect_t){ ix + 172, cy, 94, 22 };
            draw_btn(&c, g->r_preset_us,    "US Cloud",    COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            draw_btn(&c, g->r_preset_eu,    "EU Cloud",    COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            draw_btn(&c, g->r_preset_local, "Self-Hosted", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            cy += 28;

            draw_text(&c, true, 11, ix, cy, "Email address", COL_TEXT_MUTED, iw);
            cy += 15;
            g->r_email = (rect_t){ ix, cy, iw, 30 };
            draw_input(&c, g->r_email, g->email_buf, "you@example.com", false,
                       g->focus == FIELD_EMAIL, g->cursor_pos, g->select_all);
            cy += 36;

            if (g->login_apikey_mode) {
                draw_text(&c, true, 11, ix, cy, "API client_id", COL_TEXT_MUTED, iw);
                cy += 15;
                g->r_api_id = (rect_t){ ix, cy, iw, 28 };
                draw_input(&c, g->r_api_id, g->api_id_buf, "user.xxxxxxxx-...", false,
                           g->focus == FIELD_API_ID, g->cursor_pos, g->select_all);
                cy += 34;
                draw_text(&c, true, 11, ix, cy, "API client_secret", COL_TEXT_MUTED, iw);
                cy += 15;
                g->r_api_sec = (rect_t){ ix, cy, iw, 28 };
                draw_input(&c, g->r_api_sec, g->api_secret_buf, "Client secret", !g->show_pass,
                           g->focus == FIELD_API_SECRET, g->cursor_pos, g->select_all);
                cy += 34;
                g->r_tfa = (rect_t){0,0,0,0};
            } else {
                g->r_api_id = g->r_api_sec = (rect_t){0,0,0,0};
            }

            draw_text(&c, true, 11, ix, cy, "Bitwarden master password", COL_TEXT_MUTED, iw);
            cy += 15;
            g->r_pass = (rect_t){ ix, cy, iw - 56, 30 };
            g->r_show_pw = (rect_t){ ix + iw - 50, cy, 50, 30 };
            draw_input(&c, g->r_pass, g->pass_buf, "Master password", !g->show_pass,
                       g->focus == FIELD_PASSWORD, g->cursor_pos, g->select_all);
            draw_btn(&c, g->r_show_pw, g->show_pass ? "Hide" : "Show",
                     COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            cy += 38;

            if (!g->login_apikey_mode && (g->need_tfa || g->need_new_device_otp)) {
                draw_text(&c, true, 11, ix, cy,
                          g->need_new_device_otp ? "New device email OTP" : "2FA verification code",
                          COL_TEXT_WARN, iw);
                if (g->need_tfa && g->tfa_provider_count > 1) {
                    int px = ix + 135;
                    for (size_t pi = 0; pi < g->tfa_provider_count && pi < 4; pi++) {
                        int pr = g->tfa_providers[pi];
                        const char *pl = (pr == 0) ? "App" : (pr == 1) ? "Email" : "YubiKey";
                        g->r_tfa_prov[pi] = (rect_t){ px, cy - 3, 46, 18 };
                        draw_btn(&c, g->r_tfa_prov[pi], pl,
                                 g->tfa_provider == pr ? COL_BTN_PRI : COL_BTN_SEC, COL_BTN_PRI_HOV,
                                 g->mouse_x, g->mouse_y, COL_TEXT, g->tfa_provider == pr, 10);
                        px += 50;
                    }
                    for (size_t pi = g->tfa_provider_count; pi < 4; pi++) g->r_tfa_prov[pi] = (rect_t){0,0,0,0};
                } else {
                    for (int pi = 0; pi < 4; pi++) g->r_tfa_prov[pi] = (rect_t){0,0,0,0};
                }
                cy += 16;
                g->r_tfa = (rect_t){ ix, cy, iw, 30 };
                draw_input(&c, g->r_tfa, g->tfa_buf, "Enter verification code", false,
                           g->focus == FIELD_2FA, g->cursor_pos, g->select_all);
                cy += 38;
            } else if (!g->login_apikey_mode) {
                g->r_tfa = (rect_t){0,0,0,0};
                for (int pi = 0; pi < 4; pi++) g->r_tfa_prov[pi] = (rect_t){0,0,0,0};
            }

            g->r_btn_submit = (rect_t){ ix, cy, iw, 34 };
            draw_btn(&c, g->r_btn_submit, "Log in & Sync Vault",
                     COL_BTN_PRI, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 13);
            g->r_btn_switch = (rect_t){0,0,0,0};
        } else {
            draw_text(&c, true, 16, ix, cy, "Unlock Vault", COL_TEXT, iw);
            cy += 24;
            draw_text(&c, true, 13, ix, cy, g->email_buf, COL_TEXT_BLUE, iw);
            cy += 17;
            draw_text(&c, false, 11, ix, cy, g->server_buf, COL_TEXT_MUTED, iw);
            cy += 24;
            draw_text(&c, true, 11, ix, cy, "Bitwarden master password", COL_TEXT_MUTED, iw);
            cy += 15;
            g->r_pass = (rect_t){ ix, cy, iw - 56, 32 };
            g->r_show_pw = (rect_t){ ix + iw - 50, cy, 50, 32 };
            draw_input(&c, g->r_pass, g->pass_buf, "Enter master password", !g->show_pass,
                       g->focus == FIELD_UNLOCK_PW, g->cursor_pos, g->select_all);
            draw_btn(&c, g->r_show_pw, g->show_pass ? "Hide" : "Show",
                     COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            cy += 42;
            g->r_btn_submit = (rect_t){ ix, cy, iw, 34 };
            draw_btn(&c, g->r_btn_submit, "Unlock Vault",
                     COL_BTN_PRI, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 13);
            cy += 42;
            g->r_btn_switch = (rect_t){ ix, cy, iw, 28 };
            draw_btn(&c, g->r_btn_switch, "Switch account / Log out",
                     COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 12);
        }

        if (g->status_msg[0]) {
            rect_t sb = { pad, card.y + card.h + 10, cw, 38 };
            fill_rrect_aa(&c, sb, 8.0f, g->status_is_err ? COL_ERR_BG : (g->status_is_ok ? COL_OK_BG : COL_CARD));
            stroke_rrect_aa(&c, sb, 8.0f, 1.0f,
                            g->status_is_err ? COL_TEXT_ERR : (g->status_is_ok ? COL_TEXT_GREEN : COL_BORDER));
            draw_text(&c, false, 11, sb.x + 10, sb.y + 12, g->status_msg,
                      g->status_is_err ? COL_TEXT_ERR : (g->status_is_ok ? COL_TEXT_GREEN : COL_TEXT), sb.w - 20);
        }
        draw_text(&c, false, 11, pad + 2, c.h - 20,
                  "Tab/Shift+Tab: Switch   Enter: Submit   Ctrl+V: Paste", COL_TEXT_MUTED, cw - 4);
        stroke_rrect_aa(&c, (rect_t){ 0, 0, c.w, c.h }, 0.0f, 1.0f, COL_BORDER);
        bw_x11_surface_present(s);
        return;
    }

    /* ==================== CREATE / EDIT LOGIN MODAL ==================== */
    if (g->screen == SCREEN_EDITOR) {
        int pad = 14, cw = c.w - pad * 2, y = 60;
        draw_text(&c, true, 15, pad, y, g->ed_is_edit ? "Edit Login Item" : "New Login Item", COL_TEXT, cw);
        y += 24;

        draw_text(&c, true, 11, pad, y, "Name", COL_TEXT_MUTED, cw); y += 14;
        g->r_ed_name = (rect_t){ pad, y, cw, 30 };
        draw_input(&c, g->r_ed_name, g->ed_name, "Site or app name", false, g->focus == FIELD_ED_NAME, g->cursor_pos, g->select_all);
        y += 38;

        draw_text(&c, true, 11, pad, y, "Website URI", COL_TEXT_MUTED, cw); y += 14;
        g->r_ed_uri = (rect_t){ pad, y, cw, 30 };
        draw_input(&c, g->r_ed_uri, g->ed_uri, "https://example.com", false, g->focus == FIELD_ED_URI, g->cursor_pos, g->select_all);
        y += 38;

        draw_text(&c, true, 11, pad, y, "Username", COL_TEXT_MUTED, cw); y += 14;
        g->r_ed_user = (rect_t){ pad, y, cw, 30 };
        draw_input(&c, g->r_ed_user, g->ed_user, "Username or email", false, g->focus == FIELD_ED_USER, g->cursor_pos, g->select_all);
        y += 38;

        draw_text(&c, true, 11, pad, y, "Password", COL_TEXT_MUTED, cw); y += 14;
        g->r_ed_pass = (rect_t){ pad, y, cw - 62, 30 };
        g->r_ed_gen  = (rect_t){ pad + cw - 56, y, 56, 30 };
        draw_input(&c, g->r_ed_pass, g->ed_pass, "Password", false, g->focus == FIELD_ED_PASS, g->cursor_pos, g->select_all);
        draw_btn(&c, g->r_ed_gen, "Gen", COL_BTN_PRI, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 12);
        y += 38;

        draw_text(&c, true, 11, pad, y, "TOTP Secret (optional)", COL_TEXT_MUTED, cw); y += 14;
        g->r_ed_totp = (rect_t){ pad, y, cw, 30 };
        draw_input(&c, g->r_ed_totp, g->ed_totp, "Base32 secret or otpauth://...", false, g->focus == FIELD_ED_TOTP, g->cursor_pos, g->select_all);
        y += 38;

        draw_text(&c, true, 11, pad, y, "Notes", COL_TEXT_MUTED, cw); y += 14;
        g->r_ed_notes = (rect_t){ pad, y, cw, 30 };
        draw_input(&c, g->r_ed_notes, g->ed_notes, "Optional notes", false, g->focus == FIELD_ED_NOTES, g->cursor_pos, g->select_all);
        y += 42;

        int half = (cw - 10) / 2;
        g->r_ed_save   = (rect_t){ pad, y, half, 34 };
        g->r_ed_cancel = (rect_t){ pad + half + 10, y, half, 34 };
        draw_btn(&c, g->r_ed_save,   "Save to Bitwarden", COL_BTN_GREEN, COL_BTN_GRN_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 12);
        draw_btn(&c, g->r_ed_cancel, "Cancel",            COL_BTN_SEC,   COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 12);

        if (g->status_msg[0]) {
            draw_text(&c, false, 11, pad, c.h - 24, g->status_msg,
                      g->status_is_err ? COL_TEXT_ERR : COL_TEXT_MUTED, cw);
        }
        stroke_rrect_aa(&c, (rect_t){ 0, 0, c.w, c.h }, 0.0f, 1.0f, COL_BORDER);
        bw_x11_surface_present(s);
        return;
    }

    /* ==================== MAIN 4-TAB EXTENSION VIEW ==================== */
    int pad = 10, cw = c.w - pad * 2;
    int nav_h = 44;
    int status_h = 24;
    int content_bottom = c.h - nav_h - status_h;

    if (g->nav == NAV_TAB || g->nav == NAV_VAULT) {
        int y = 58;
        if (g->nav == NAV_TAB) {
            rect_t tc = { pad, y, cw, 46 };
            fill_rrect_aa(&c, tc, 8.0f, COL_CARD);
            stroke_rrect_aa(&c, tc, 8.0f, 1.0f, COL_BORDER);
            const char *mode_s = (lb && lb->mode == BW_LB_WEBDRIVER) ? "Ladybird WebDriver (DOM Autofill)"
                               : (lb && lb->mode == BW_LB_DEVTOOLS)  ? "Ladybird DevTools (Live URL Match)"
                               : (g->embedded && bw_x11_has_xtest(x11)) ? "Attached to Ladybird (Auto-Type Ready)"
                               : "Attached to Ladybird";
            draw_text(&c, true, 11, tc.x + 10, tc.y + 6, mode_s, COL_TEXT_GREEN, cw - 80);
            g->r_btn_refresh = (rect_t){ tc.x + cw - 66, tc.y + 5, 58, 20 };
            draw_btn(&c, g->r_btn_refresh, "Refresh", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            const char *disp = (g->active_tab.url && g->active_tab.url[0]) ? g->active_tab.url
                             : (g->x11_tab_title && g->x11_tab_title[0]) ? g->x11_tab_title
                             : "(current Ladybird tab)";
            draw_text(&c, false, 12, tc.x + 10, tc.y + 24, disp, COL_TEXT, cw - 20);
            y += 54;
            g->r_search = (rect_t){0,0,0,0};
            for (int f = 0; f < 6; f++) g->r_filter[f] = (rect_t){0,0,0,0};
        } else {
            g->r_btn_refresh = (rect_t){0,0,0,0};
            g->r_search = (rect_t){ pad, y, cw, 28 };
            draw_input(&c, g->r_search, g->search_buf, "Search logins, cards, identities, notes...", false,
                       g->focus == FIELD_SEARCH, g->cursor_pos, g->select_all);
            y += 34;

            static const char *const FLBL[6] = { "All", "Fav", "Login", "Card", "ID", "Note" };
            int fw = (cw - 20) / 6;
            for (int f = 0; f < 6; f++) {
                g->r_filter[f] = (rect_t){ pad + f * (fw + 4), y, fw, 22 };
                bool act = ((int)g->filter == f);
                draw_btn(&c, g->r_filter[f], FLBL[f],
                         act ? COL_BTN_PRI : COL_BTN_SEC, act ? COL_BTN_PRI_HOV : COL_BTN_SEC_HOV,
                         g->mouse_x, g->mouse_y, COL_TEXT, act, 11);
            }
            y += 28;
        }

        int detail_h = 166;
        int list_h = content_bottom - y - detail_h - 10;
        if (list_h < 84) list_h = 84;
        g->r_list_area = (rect_t){ pad, y, cw, list_h };
        fill_rrect_aa(&c, g->r_list_area, 8.0f, COL_CARD);
        stroke_rrect_aa(&c, g->r_list_area, 8.0f, 1.0f, COL_BORDER);

        int row_h = 40;
        size_t max_vis = (size_t)((list_h - 8) / row_h);
        if (max_vis > 16) max_vis = 16;
        if (max_vis < 1) max_vis = 1;
        g->r_row_visible_count = 0;

        if (g->row_count == 0) {
            draw_text(&c, false, 12, pad + 14, y + 16,
                      g->nav == NAV_TAB ? "No logins match this tab. Click + to add or switch to Vault."
                                        : "No matching vault items.",
                      COL_TEXT_MUTED, cw - 28);
        } else {
            if (g->selected < g->scroll_top) g->scroll_top = g->selected;
            if (g->selected >= g->scroll_top + max_vis) g->scroll_top = g->selected - max_vis + 1;
            int sb_w = (g->row_count > max_vis) ? 8 : 0;

            for (size_t r = 0; r < max_vis && (g->scroll_top + r) < g->row_count; r++) {
                size_t idx = g->scroll_top + r;
                const bw_cipher_t *ci = &vault->ciphers[g->rows[idx].cipher_idx];
                rect_t rr = { pad + 4, y + 4 + (int)r * row_h, cw - 8 - sb_w, row_h - 4 };
                bool is_sel = (idx == g->selected);
                bool is_hov = pt_in(g->mouse_x, g->mouse_y, rr);
                fill_rrect_aa(&c, rr, 6.0f, is_sel ? COL_CARD_SEL : (is_hov ? COL_CARD_HOVER : COL_CARD));
                if (is_sel) stroke_rrect_aa(&c, rr, 6.0f, 1.0f, COL_BORDER_FOC);

                /* Type pill */
                const char *tag = ci->type == BW_CIPHER_LOGIN ? "KEY"
                                : ci->type == BW_CIPHER_CARD ? "CRD"
                                : ci->type == BW_CIPHER_IDENTITY ? "ID" : "TXT";
                rect_t tp = { rr.x + 6, rr.y + 8, 30, 18 };
                fill_rrect_aa(&c, tp, 4.0f, g->rows[idx].is_tab_match ? COL_BADGE_BG : COL_INPUT_BG);
                draw_text_centered(&c, true, 9, tp, tag, g->rows[idx].is_tab_match ? COL_TEXT_GREEN : COL_TEXT_BLUE);

                int tx = rr.x + 42;
                char title_buf[180];
                snprintf(title_buf, sizeof(title_buf), "%s%s", ci->favorite ? "* " : "", ci->name ? ci->name : "(unnamed)");
                draw_text(&c, true, 12, tx, rr.y + 4, title_buf, COL_TEXT, rr.w - 94);
                bw_memzero(title_buf, sizeof(title_buf));

                const char *sub = "";
                if (ci->type == BW_CIPHER_LOGIN) sub = ci->username ? ci->username : "";
                else if (ci->type == BW_CIPHER_CARD) sub = ci->card_brand ? ci->card_brand : (ci->card_holder ? ci->card_holder : "Payment Card");
                else if (ci->type == BW_CIPHER_IDENTITY) sub = ci->id_email ? ci->id_email : (ci->id_first ? ci->id_first : "Identity");
                else sub = "Secure Note";
                draw_text(&c, false, 11, tx, rr.y + 20, sub, COL_TEXT_MUTED, rr.w - 94);

                rect_t fb = (ci->type == BW_CIPHER_LOGIN)
                    ? (rect_t){ rr.x + rr.w - 44, rr.y + 6, 38, 24 }
                    : (rect_t){0,0,0,0};
                if (fb.w > 0) draw_btn(&c, fb, "Fill", COL_BTN_PRI, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 11);

                g->r_row_rects[g->r_row_visible_count] = rr;
                g->r_row_fill_rects[g->r_row_visible_count] = fb;
                g->r_row_indices[g->r_row_visible_count] = idx;
                g->r_row_visible_count++;
            }

            /* Scrollbar track & thumb */
            if (sb_w > 0) {
                int track_x = pad + cw - 8;
                int track_y = y + 6;
                int track_h = list_h - 12;
                fill_rrect_aa(&c, (rect_t){ track_x, track_y, 5, track_h }, 2.5f, COL_INPUT_BG);
                int thumb_h = (int)((max_vis * (size_t)track_h) / g->row_count);
                if (thumb_h < 18) thumb_h = 18;
                int max_scroll = (int)(g->row_count - max_vis);
                int thumb_y = track_y + (max_scroll > 0 ? (int)((g->scroll_top * (size_t)(track_h - thumb_h)) / (size_t)max_scroll) : 0);
                fill_rrect_aa(&c, (rect_t){ track_x, thumb_y, 5, thumb_h }, 2.5f, COL_BORDER_FOC);
            }
        }

        /* Type-Aware Detail Card */
        int dy = y + list_h + 6;
        rect_t dcard = { pad, dy, cw, detail_h };
        fill_rrect_aa(&c, dcard, 8.0f, COL_CARD);
        stroke_rrect_aa(&c, dcard, 8.0f, 1.0f, COL_BORDER);
        for (int a = 0; a < 6; a++) g->r_btn_d_act[a] = (rect_t){0,0,0,0};
        g->r_btn_d_show = g->r_btn_d_edit = g->r_btn_d_del = (rect_t){0,0,0,0};
        g->r_btn_d_prev = g->r_btn_d_next = (rect_t){0,0,0,0};
        g->detail_page_count = 1;
        for (int a = 0; a < 4; a++) {
            g->r_d_line[a] = (rect_t){0,0,0,0};
            g->d_line_val[a] = NULL;
            g->d_line_lbl[a] = NULL;
        }

        if (g->row_count > 0 && vault->unlocked) {
            const bw_cipher_t *sel = &vault->ciphers[g->rows[g->selected].cipher_idx];
            int dx = dcard.x + 10, dw = dcard.w - 20;
            draw_text(&c, true, 13, dx, dy + 7, sel->name ? sel->name : "(unnamed)", COL_TEXT, dw - 96);

            if (sel->type == BW_CIPHER_LOGIN) {
                bool armed = g->confirm_del && g->confirm_del_idx == g->rows[g->selected].cipher_idx;
                g->r_btn_d_edit = (rect_t){ dcard.x + dcard.w - 102, dy + 5, 42, 20 };
                g->r_btn_d_del  = (rect_t){ dcard.x + dcard.w - 56, dy + 5, 48, 20 };
                draw_btn(&c, g->r_btn_d_edit, "Edit", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                draw_btn(&c, g->r_btn_d_del, armed ? "Sure?" : "Trash",
                         armed ? COL_BTN_RED_HOV : COL_BTN_RED, COL_BTN_RED_HOV, g->mouse_x, g->mouse_y, COL_TEXT, armed, 11);

                char line[300];
                snprintf(line, sizeof(line), "User: %s", sel->username ? sel->username : "(none)");
                draw_text(&c, false, 12, dx, dy + 25, line, COL_TEXT_MUTED, dw);
                snprintf(line, sizeof(line), "Pass: %s",
                         !sel->password ? "(none)" : (g->show_pass ? sel->password : "\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2"));
                draw_text(&c, false, 12, dx, dy + 42, line, COL_TEXT_MUTED, dw - 54);
                g->r_btn_d_show = (rect_t){ dcard.x + dcard.w - 54, dy + 38, 46, 20 };
                draw_btn(&c, g->r_btn_d_show, g->show_pass ? "Hide" : "Show", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);

                /* Row 3: TOTP live code OR cyclable URIs + custom fields + notes */
                bool has_totp = (sel->totp && sel->totp[0]);
                bool has_notes = (sel->notes && sel->notes[0]);
                size_t extra_total = (has_totp ? 1 : 0) + sel->uri_count + sel->field_count + (has_notes ? 1 : 0);
                if (extra_total > 0) {
                    g->detail_page_count = extra_total;
                    if (g->detail_page >= extra_total) g->detail_page = 0;
                    int row_w = extra_total > 1 ? dw - 48 : dw;
                    if (extra_total > 1) {
                        g->r_btn_d_prev = (rect_t){ dcard.x + dcard.w - 54, dy + 60, 22, 18 };
                        g->r_btn_d_next = (rect_t){ dcard.x + dcard.w - 30, dy + 60, 22, 18 };
                        draw_btn(&c, g->r_btn_d_prev, "<", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                        draw_btn(&c, g->r_btn_d_next, ">", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                    }
                    size_t idx = g->detail_page;
                    if (has_totp && idx == 0) {
                        char code[16] = {0};
                        int rem = 0, per = 30;
                        if (bw_totp_generate(sel->totp, time(NULL), code, sizeof(code), &rem, &per)) {
                            snprintf(line, sizeof(line), "TOTP: %s (%ds)", code, rem);
                            draw_text(&c, true, 12, dx, dy + 62, line, COL_TEXT_GREEN, row_w);
                            int bx = dx + 142, bw = row_w - 146;
                            if (bw > 24) {
                                fill_rrect_aa(&c, (rect_t){ bx, dy + 66, bw, 6 }, 3.0f, COL_INPUT_BG);
                                int fw = per > 0 ? (bw * rem) / per : 0;
                                if (fw > 2) fill_rrect_aa(&c, (rect_t){ bx, dy + 66, fw, 6 }, 3.0f, COL_TEXT_GREEN);
                            }
                        }
                        bw_memzero(code, sizeof(code));
                    } else {
                        size_t eidx = has_totp ? (idx - 1) : idx;
                        if (eidx < sel->uri_count) {
                            const char *uval = sel->uris[eidx].uri ? sel->uris[eidx].uri : "";
                            snprintf(line, sizeof(line), "URI %zu/%zu: %s", eidx + 1, sel->uri_count, uval);
                            g->r_d_line[0] = (rect_t){ dx, dy + 59, row_w, 19 };
                            g->d_line_val[0] = uval;
                            g->d_line_lbl[0] = "URI";
                            draw_text(&c, false, 11, dx, dy + 62, line, COL_TEXT_BLUE, row_w);
                        } else if (eidx < sel->uri_count + sel->field_count) {
                            size_t fi = eidx - sel->uri_count;
                            bool hidden = (sel->fields[fi].type == BW_FIELD_HIDDEN && !g->show_pass);
                            const char *fname = sel->fields[fi].name ? sel->fields[fi].name : "Field";
                            const char *fval = sel->fields[fi].value ? sel->fields[fi].value : "";
                            snprintf(line, sizeof(line), "Field %zu/%zu %s: %s",
                                     fi + 1, sel->field_count, fname, hidden ? "********" : fval);
                            g->r_d_line[0] = (rect_t){ dx, dy + 59, row_w, 19 };
                            g->d_line_val[0] = fval;
                            g->d_line_lbl[0] = fname;
                            draw_text(&c, false, 11, dx, dy + 62, line, COL_TEXT_MUTED, row_w);
                        } else if (has_notes) {
                            snprintf(line, sizeof(line), "Note: %s", sel->notes);
                            g->r_d_line[0] = (rect_t){ dx, dy + 59, row_w, 19 };
                            g->d_line_val[0] = sel->notes;
                            g->d_line_lbl[0] = "notes";
                            draw_text(&c, false, 11, dx, dy + 62, line, COL_TEXT_MUTED, row_w);
                        }
                    }
                }
                bw_memzero(line, sizeof(line));

                int bw3 = (dw - 12) / 3;
                g->r_btn_d_act[0] = (rect_t){ dx, dy + 88, bw3, 28 };
                g->r_btn_d_act[1] = (rect_t){ dx + bw3 + 6, dy + 88, bw3, 28 };
                g->r_btn_d_act[2] = (rect_t){ dx + (bw3 + 6) * 2, dy + 88, bw3, 28 };
                g->r_btn_d_act[3] = (rect_t){ dx, dy + 122, bw3, 28 };
                g->r_btn_d_act[4] = (rect_t){ dx + bw3 + 6, dy + 122, bw3, 28 };
                g->r_btn_d_act[5] = (rect_t){ dx + (bw3 + 6) * 2, dy + 122, bw3, 28 };
                draw_btn(&c, g->r_btn_d_act[0], "Autofill",  COL_BTN_GREEN, COL_BTN_GRN_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 12);
                draw_btn(&c, g->r_btn_d_act[1], "Copy User", COL_BTN_SEC,   COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                draw_btn(&c, g->r_btn_d_act[2], "Copy Pass", COL_BTN_SEC,   COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                draw_btn(&c, g->r_btn_d_act[3], "Copy TOTP", COL_BTN_SEC,   COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                draw_btn(&c, g->r_btn_d_act[4], "Copy URI",  COL_BTN_SEC,   COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                draw_btn(&c, g->r_btn_d_act[5], "Copy Note", COL_BTN_SEC,   COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            } else if (sel->type == BW_CIPHER_CARD) {
                char line[256];
                snprintf(line, sizeof(line), "Holder: %s (%s)", sel->card_holder ? sel->card_holder : "-", sel->card_brand ? sel->card_brand : "Card");
                draw_text(&c, false, 12, dx, dy + 28, line, COL_TEXT_MUTED, dw);
                const char *num_s = "(none)";
                char masked_num[64] = {0};
                if (sel->card_number) {
                    if (g->show_pass) num_s = sel->card_number;
                    else {
                        size_t nl = strlen(sel->card_number);
                        snprintf(masked_num, sizeof(masked_num), "**** **** **** %s", nl > 4 ? sel->card_number + nl - 4 : sel->card_number);
                        num_s = masked_num;
                    }
                }
                snprintf(line, sizeof(line), "Number: %s", num_s);
                draw_text(&c, true, 12, dx, dy + 48, line, COL_TEXT, dw - 56);
                g->r_btn_d_show = (rect_t){ dcard.x + dcard.w - 54, dy + 44, 46, 20 };
                draw_btn(&c, g->r_btn_d_show, g->show_pass ? "Hide" : "Show", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);

                snprintf(line, sizeof(line), "Exp: %s/%s   CVV: %s",
                         sel->card_exp_month ? sel->card_exp_month : "--",
                         sel->card_exp_year ? sel->card_exp_year : "----",
                         !sel->card_code ? "---" : (g->show_pass ? sel->card_code : "***"));
                draw_text(&c, false, 12, dx, dy + 68, line, COL_TEXT_BLUE, dw);

                /* Custom fields + notes, one per page; click the line to copy it. */
                detail_kv_t extras[DETAIL_KV_MAX];
                size_t exn = collect_extra_fields(sel, extras, DETAIL_KV_MAX);
                if (exn > 0) {
                    g->detail_page_count = exn;
                    if (g->detail_page >= exn) g->detail_page = 0;
                    int row_w = exn > 1 ? dw - 52 : dw;
                    if (exn > 1) {
                        g->r_btn_d_prev = (rect_t){ dcard.x + dcard.w - 54, dy + 84, 22, 18 };
                        g->r_btn_d_next = (rect_t){ dcard.x + dcard.w - 30, dy + 84, 22, 18 };
                        draw_btn(&c, g->r_btn_d_prev, "<", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                        draw_btn(&c, g->r_btn_d_next, ">", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                    }
                    const detail_kv_t *kv = &extras[g->detail_page];
                    g->r_d_line[0] = (rect_t){ dx, dy + 83, row_w, 19 };
                    g->d_line_val[0] = kv->value;
                    g->d_line_lbl[0] = kv->label;
                    bool hov = pt_in(g->mouse_x, g->mouse_y, g->r_d_line[0]);
                    if (hov) fill_rrect_aa(&c, g->r_d_line[0], 4.0f, COL_CARD_HOVER);
                    if (exn > 1) {
                        snprintf(line, sizeof(line), "%zu/%zu %s: %s", g->detail_page + 1, exn, kv->label,
                                 (kv->secret && !g->show_pass) ? "********" : kv->value);
                    } else {
                        snprintf(line, sizeof(line), "%s: %s", kv->label,
                                 (kv->secret && !g->show_pass) ? "********" : kv->value);
                    }
                    draw_text(&c, false, 11, dx + 2, dy + 86, line, hov ? COL_TEXT : COL_TEXT_MUTED, row_w - 4);
                }
                bw_memzero(line, sizeof(line));
                bw_memzero(masked_num, sizeof(masked_num));

                int bw4 = (dw - 18) / 4;
                g->r_btn_d_act[0] = (rect_t){ dx, dy + 104, bw4, 30 };
                g->r_btn_d_act[1] = (rect_t){ dx + bw4 + 6, dy + 104, bw4, 30 };
                g->r_btn_d_act[2] = (rect_t){ dx + (bw4 + 6) * 2, dy + 104, bw4, 30 };
                g->r_btn_d_act[3] = (rect_t){ dx + (bw4 + 6) * 3, dy + 104, bw4, 30 };
                draw_btn(&c, g->r_btn_d_act[0], "Copy Num",  COL_BTN_PRI, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 11);
                draw_btn(&c, g->r_btn_d_act[1], "Copy CVV",  COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                draw_btn(&c, g->r_btn_d_act[2], "Copy Exp",  COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                draw_btn(&c, g->r_btn_d_act[3], "Copy Name", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            } else if (sel->type == BW_CIPHER_IDENTITY) {
                detail_kv_t kvs[DETAIL_KV_MAX];
                size_t kvn = collect_identity_fields(sel, kvs);
                kvn += collect_extra_fields(sel, kvs + kvn, DETAIL_KV_MAX - kvn);
                size_t pages = kvn > 0 ? (kvn + 3) / 4 : 1;
                g->detail_page_count = pages;
                if (g->detail_page >= pages) g->detail_page = 0;

                g->r_btn_d_show = (rect_t){ dcard.x + dcard.w - 102, dy + 5, 42, 20 };
                draw_btn(&c, g->r_btn_d_show, g->show_pass ? "Hide" : "Show", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                if (pages > 1) {
                    g->r_btn_d_prev = (rect_t){ dcard.x + dcard.w - 56, dy + 5, 22, 20 };
                    g->r_btn_d_next = (rect_t){ dcard.x + dcard.w - 30, dy + 5, 22, 20 };
                    draw_btn(&c, g->r_btn_d_prev, "<", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                    draw_btn(&c, g->r_btn_d_next, ">", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                }

                char line[256];
                size_t base = g->detail_page * 4;
                if (kvn == 0) {
                    draw_text(&c, false, 12, dx, dy + 32, "(empty identity)", COL_TEXT_MUTED, dw);
                } else {
                    for (size_t r = 0; r < 4 && base + r < kvn; r++) {
                        const detail_kv_t *kv = &kvs[base + r];
                        int ly = dy + 28 + (int)r * 19;
                        g->r_d_line[r] = (rect_t){ dx, ly - 2, dw, 18 };
                        g->d_line_val[r] = kv->value;
                        g->d_line_lbl[r] = kv->label;
                        bool hov = pt_in(g->mouse_x, g->mouse_y, g->r_d_line[r]);
                        if (hov) fill_rrect_aa(&c, g->r_d_line[r], 4.0f, COL_CARD_HOVER);
                        snprintf(line, sizeof(line), "%s: %s", kv->label,
                                 (kv->secret && !g->show_pass) ? "********" : kv->value);
                        draw_text(&c, false, 11, dx + 2, ly, line, hov ? COL_TEXT : (r % 2 ? COL_TEXT_BLUE : COL_TEXT_MUTED), dw - 4);
                    }
                }
                bw_memzero(line, sizeof(line));

                int bw3 = (dw - 12) / 3;
                g->r_btn_d_act[0] = (rect_t){ dx, dy + 110, bw3, 28 };
                g->r_btn_d_act[1] = (rect_t){ dx + bw3 + 6, dy + 110, bw3, 28 };
                g->r_btn_d_act[2] = (rect_t){ dx + (bw3 + 6) * 2, dy + 110, bw3, 28 };
                draw_btn(&c, g->r_btn_d_act[0], "Copy Email", COL_BTN_PRI, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 11);
                draw_btn(&c, g->r_btn_d_act[1], "Copy Phone", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                draw_btn(&c, g->r_btn_d_act[2], "Copy Addr",  COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
            } else {
                /* Secure Note: UTF-8 & newline-aware wrapped lines with paging */
                const char *nt = (sel->notes && sel->notes[0]) ? sel->notes : "(empty note)";
                size_t starts[64], lens[64];
                size_t lcnt = wrap_utf8_lines(nt, &c, 12, dw, starts, lens, 64);
                size_t pages = lcnt > 0 ? (lcnt + 3) / 4 : 1;
                g->detail_page_count = pages;
                if (g->detail_page >= pages) g->detail_page = 0;

                if (pages > 1) {
                    char pbuf[24];
                    snprintf(pbuf, sizeof(pbuf), "%zu/%zu", g->detail_page + 1, pages);
                    draw_text(&c, false, 11, dcard.x + dcard.w - 92, dy + 8, pbuf, COL_TEXT_MUTED, 34);
                    g->r_btn_d_prev = (rect_t){ dcard.x + dcard.w - 56, dy + 5, 22, 20 };
                    g->r_btn_d_next = (rect_t){ dcard.x + dcard.w - 30, dy + 5, 22, 20 };
                    draw_btn(&c, g->r_btn_d_prev, "<", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                    draw_btn(&c, g->r_btn_d_next, ">", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, false, 11);
                }
                char seg[256];
                size_t base = g->detail_page * 4;
                for (size_t r = 0; r < 4 && base + r < lcnt; r++) {
                    size_t sl = lens[base + r];
                    if (sl >= sizeof(seg)) sl = sizeof(seg) - 1;
                    memcpy(seg, nt + starts[base + r], sl);
                    seg[sl] = '\0';
                    draw_text(&c, false, 12, dx, dy + 28 + (int)r * 19, seg, COL_TEXT_MUTED, dw);
                }
                bw_memzero(seg, sizeof(seg));
                g->r_btn_d_act[0] = (rect_t){ dx, dy + 110, 120, 28 };
                draw_btn(&c, g->r_btn_d_act[0], "Copy Note", COL_BTN_PRI, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 12);
            }
        } else {
            draw_text(&c, false, 12, dcard.x + 12, dy + 22, "Select a vault item to inspect, autofill, or copy.", COL_TEXT_MUTED, cw - 24);
        }
    } else if (g->nav == NAV_GENERATOR) {
        int y = 60;
        int half = (cw - 8) / 2;
        g->r_gen_tab_pw = (rect_t){ pad, y, half, 28 };
        g->r_gen_tab_pp = (rect_t){ pad + half + 8, y, half, 28 };
        draw_btn(&c, g->r_gen_tab_pw, "Password",   !g->gen_passphrase_mode ? COL_BTN_PRI : COL_BTN_SEC, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, !g->gen_passphrase_mode, 12);
        draw_btn(&c, g->r_gen_tab_pp, "Passphrase", g->gen_passphrase_mode ? COL_BTN_PRI : COL_BTN_SEC, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, g->gen_passphrase_mode, 12);
        y += 38;

        rect_t out_box = { pad, y, cw, 54 };
        fill_rrect_aa(&c, out_box, 8.0f, COL_INPUT_BG);
        stroke_rrect_aa(&c, out_box, 8.0f, 1.0f, COL_BORDER_FOC);
        draw_text(&c, true, 14, out_box.x + 12, out_box.y + 18, g->gen_current, COL_TEXT_GREEN, out_box.w - 24);
        y += 62;

        g->r_gen_copy  = (rect_t){ pad, y, half, 32 };
        g->r_gen_regen = (rect_t){ pad + half + 8, y, half, 32 };
        draw_btn(&c, g->r_gen_copy,  "Copy",       COL_BTN_GREEN, COL_BTN_GRN_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 13);
        draw_btn(&c, g->r_gen_regen, "Regenerate", COL_BTN_PRI,   COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 13);
        y += 42;

        rect_t opt_card = { pad, y, cw, 112 };
        fill_rrect_aa(&c, opt_card, 8.0f, COL_CARD);
        stroke_rrect_aa(&c, opt_card, 8.0f, 1.0f, COL_BORDER);

        char lbl[64];
        if (!g->gen_passphrase_mode) snprintf(lbl, sizeof(lbl), "Length: %d characters", g->gen_len);
        else snprintf(lbl, sizeof(lbl), "Word count: %d words (sep '%c')", g->gen_words, g->gen_sep);
        draw_text(&c, true, 12, opt_card.x + 12, opt_card.y + 14, lbl, COL_TEXT, 220);

        g->r_gen_minus = (rect_t){ opt_card.x + opt_card.w - 82, opt_card.y + 9, 32, 26 };
        g->r_gen_plus  = (rect_t){ opt_card.x + opt_card.w - 44, opt_card.y + 9, 32, 26 };
        draw_btn(&c, g->r_gen_minus, "-", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 14);
        draw_btn(&c, g->r_gen_plus,  "+", COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 14);

        int ow = (opt_card.w - 24 - 18) / 4;
        if (!g->gen_passphrase_mode) {
            const char *ol[4] = { "A-Z", "a-z", "0-9", "!@#$" };
            bool ov[4] = { g->gen_upper, g->gen_lower, g->gen_digits, g->gen_symbols };
            for (int i = 0; i < 4; i++) {
                g->r_gen_opt[i] = (rect_t){ opt_card.x + 12 + i * (ow + 6), opt_card.y + 52, ow, 32 };
                draw_btn(&c, g->r_gen_opt[i], ol[i], ov[i] ? COL_BTN_PRI : COL_BTN_SEC,
                         ov[i] ? COL_BTN_PRI_HOV : COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, ov[i], 12);
            }
        } else {
            const char *ol[4] = { "Cap", "Num", "Sep -", "Sep _" };
            bool ov[4] = { g->gen_cap, g->gen_num, g->gen_sep == '-', g->gen_sep == '_' };
            for (int i = 0; i < 4; i++) {
                g->r_gen_opt[i] = (rect_t){ opt_card.x + 12 + i * (ow + 6), opt_card.y + 52, ow, 32 };
                draw_btn(&c, g->r_gen_opt[i], ol[i], ov[i] ? COL_BTN_PRI : COL_BTN_SEC,
                         ov[i] ? COL_BTN_PRI_HOV : COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, ov[i], 12);
            }
        }
        y += 124;

        draw_text(&c, true, 12, pad + 2, y, "Recent History (click to copy)", COL_TEXT_MUTED, cw);
        y += 18;
        for (size_t i = 0; i < GEN_HIST_MAX; i++) {
            if (i < g->gen_hist_count && y + 26 < content_bottom) {
                g->r_gen_hist[i] = (rect_t){ pad, y, cw, 24 };
                fill_rrect_aa(&c, g->r_gen_hist[i], 5.0f, pt_in(g->mouse_x, g->mouse_y, g->r_gen_hist[i]) ? COL_CARD_HOVER : COL_CARD);
                draw_text(&c, false, 11, pad + 10, y + 6, g->gen_history[i], COL_TEXT, cw - 20);
                y += 28;
            } else {
                g->r_gen_hist[i] = (rect_t){0,0,0,0};
            }
        }
    } else if (g->nav == NAV_SETTINGS) {
        int y = 60;
        rect_t ac = { pad, y, cw, 74 };
        fill_rrect_aa(&c, ac, 8.0f, COL_CARD);
        stroke_rrect_aa(&c, ac, 8.0f, 1.0f, COL_BORDER);
        draw_text(&c, true, 13, ac.x + 12, ac.y + 10, vault->email ? vault->email : "(offline)", COL_TEXT, cw - 24);
        draw_text(&c, false, 11, ac.x + 12, ac.y + 30, vault->server_url ? vault->server_url : BW_DEFAULT_SERVER, COL_TEXT_BLUE, cw - 24);
        char stats[96];
        snprintf(stats, sizeof(stats), "%zu vault items   |   %zu folders   |   Fil-C C23", vault->cipher_count, vault->folder_count);
        draw_text(&c, false, 11, ac.x + 12, ac.y + 50, stats, COL_TEXT_MUTED, cw - 24);
        y += 86;

        draw_text(&c, true, 12, pad + 2, y, "Vault Auto-Lock Timeout", COL_TEXT_MUTED, cw);
        y += 18;
        static const int LOCK_MINS[6] = { 1, 5, 15, 30, 60, 0 };
        static const char *const LOCK_LBL[6] = { "1m", "5m", "15m", "30m", "1h", "Never" };
        int lw = (cw - 20) / 6;
        for (int i = 0; i < 6; i++) {
            g->r_set_lock[i] = (rect_t){ pad + i * (lw + 4), y, lw, 28 };
            bool act = (vault->settings.vault_timeout_min == LOCK_MINS[i]);
            draw_btn(&c, g->r_set_lock[i], LOCK_LBL[i], act ? COL_BTN_PRI : COL_BTN_SEC,
                     act ? COL_BTN_PRI_HOV : COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, act, 11);
        }
        y += 40;

        draw_text(&c, true, 12, pad + 2, y, "Auto-Clear Clipboard", COL_TEXT_MUTED, cw);
        y += 18;
        static const int CLIP_SECS[4] = { 15, 30, 60, 0 };
        static const char *const CLIP_LBL[4] = { "15s", "30s", "60s", "Never" };
        int clw = (cw - 12) / 4;
        for (int i = 0; i < 4; i++) {
            g->r_set_clip[i] = (rect_t){ pad + i * (clw + 4), y, clw, 28 };
            bool act = (vault->settings.clipboard_clear_sec == CLIP_SECS[i]);
            draw_btn(&c, g->r_set_clip[i], CLIP_LBL[i], act ? COL_BTN_PRI : COL_BTN_SEC,
                     act ? COL_BTN_PRI_HOV : COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, act, 11);
        }
        y += 40;

        bool by_policy = vault->policy_uri_match != BW_URI_MATCH_DEFAULT;
        draw_text(&c, true, 12, pad + 2, y,
                  by_policy ? "Default URI Match (set by organization)" : "Default URI Match Detection",
                  COL_TEXT_MUTED, cw);
        y += 18;
        bw_uri_match_t cur_match = by_policy ? vault->policy_uri_match : vault->settings.default_uri_match;
        int mw = (cw - 20) / 6;
        for (int i = 0; i < 6; i++) {
            g->r_set_match[i] = (rect_t){ pad + i * (mw + 4), y, mw, 28 };
            bool act = (cur_match == MATCH_OPTS[i]);
            draw_btn(&c, g->r_set_match[i], MATCH_LBL[i], act ? COL_BTN_PRI : COL_BTN_SEC,
                     act ? COL_BTN_PRI_HOV : COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, act, 10);
        }
        y += 46;

        g->r_set_sync     = (rect_t){ pad, y, cw, 34 }; y += 42;
        g->r_set_lock_now = (rect_t){ pad, y, cw, 34 }; y += 42;
        g->r_set_logout   = (rect_t){ pad, y, cw, 34 };
        draw_btn(&c, g->r_set_sync,     "Sync Vault Now",          COL_BTN_PRI, COL_BTN_PRI_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 13);
        draw_btn(&c, g->r_set_lock_now, "Lock Vault Now",          COL_BTN_SEC, COL_BTN_SEC_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 13);
        draw_btn(&c, g->r_set_logout,   "Log Out & Wipe Cache",    COL_BTN_RED, COL_BTN_RED_HOV, g->mouse_x, g->mouse_y, COL_TEXT, true, 13);
    }

    /* Status strip */
    int sy = c.h - nav_h - status_h;
    fill_rect(&c, 0, sy, c.w, status_h, g->status_is_err ? COL_ERR_BG : (g->status_is_ok ? COL_OK_BG : 0x0B1220));
    draw_text(&c, false, 11, 10, sy + 6, g->status_msg,
              g->status_is_err ? COL_TEXT_ERR : (g->status_is_ok ? COL_TEXT_GREEN : COL_TEXT_MUTED), c.w - 20);

    /* Bottom 4-Tab Bitwarden Navigation Bar */
    int ny = c.h - nav_h;
    fill_rect(&c, 0, ny, c.w, nav_h, COL_NAV_BG);
    fill_rect(&c, 0, ny, c.w, 1, COL_BORDER);
    static const char *const NAV_LBL[4] = { "Tab", "Vault", "Generator", "Settings" };
    int nw = c.w / 4;
    for (int i = 0; i < 4; i++) {
        g->r_nav[i] = (rect_t){ i * nw, ny + 1, nw, nav_h - 1 };
        bool act = ((int)g->nav == i);
        if (act) fill_rect(&c, g->r_nav[i].x, ny, g->r_nav[i].w, 3, COL_BORDER_FOC);
        draw_text_centered(&c, act, 12, g->r_nav[i], NAV_LBL[i],
                           act ? COL_TEXT_BLUE : (pt_in(g->mouse_x, g->mouse_y, g->r_nav[i]) ? COL_TEXT : COL_TEXT_MUTED));
    }

    stroke_rrect_aa(&c, (rect_t){ 0, 0, c.w, c.h }, 0.0f, 1.0f, COL_BORDER);
    bw_x11_surface_present(s);
}


/* The server ended the session: lock, and open the login form for the same account so
   one password (and 2FA) entry restores syncing, as the official clients do. */
static void gui_session_expired(gui_state_t *g, bw_vault_t *vault, bw_x11_conn_t *x11) {
    char server[sizeof(g->server_buf)], email[sizeof(g->email_buf)];
    snprintf(server, sizeof(server), "%s", vault->server_url ? vault->server_url : BW_DEFAULT_SERVER);
    snprintf(email, sizeof(email), "%s", vault->email ? vault->email : "");
    bw_vault_lock(vault);
    if (x11) bw_x11_clipboard_clear(x11);
    wipe_gui_secrets(g);
    reset_login_challenge(g);
    g->clip_expire_at = 0;
    g->confirm_del = false;
    rebuild_rows(g, vault);
    snprintf(g->server_buf, sizeof(g->server_buf), "%s", server);
    snprintf(g->email_buf, sizeof(g->email_buf), "%s", email);
    g->login_apikey_mode = false;
    g->screen = SCREEN_LOGIN;
    focus_field(g, FIELD_PASSWORD);
    g->dirty_shield = true;
    set_status(g, BW_SESSION_EXPIRED_MSG, true, false);
}

static bool gui_sync_vault(gui_state_t *g, bw_vault_t *vault, const char *db_path, bw_x11_conn_t *x11) {
    char msg[256] = {0};
    bool ok = bw_session_sync(vault, db_path, msg, sizeof(msg));
    if (ok) rebuild_rows(g, vault);
    if (!ok && vault->unlocked && !bw_session_online(vault)) {
        gui_session_expired(g, vault, x11);
        return false;
    }
    set_status(g, msg, !ok, ok);
    return ok;
}

static void gui_trigger_email_2fa(gui_state_t *g) {
    if (!g->email_buf[0] || !g->pass_buf[0]) return;
    const char *server = g->server_buf[0] ? g->server_buf : BW_DEFAULT_SERVER;
    bw_kdf_params_t kdf;
    char err[256] = {0};
    if (!bw_api_prelogin(server, g->email_buf, &kdf, err, sizeof(err))) {
        set_status(g, err, true, false);
        return;
    }
    uint8_t mk[BW_KEY_LEN];
    if (!bw_derive_master_key(g->pass_buf, g->email_buf, &kdf, mk)) return;
    char *pw_hash = bw_derive_master_password_hash(mk, g->pass_buf);
    bw_memzero(mk, sizeof(mk));
    if (!pw_hash) return;
    bool ok = bw_api_send_email_2fa(server, g->email_buf, pw_hash, err, sizeof(err));
    bw_free_secret(pw_hash);
    if (ok) set_status(g, "Email 2FA code sent — check your inbox.", false, true);
    else set_status(g, err[0] ? err : "Failed to send Email 2FA code.", true, false);
}

static void gui_attempt_login(gui_state_t *g, bw_vault_t *vault, const bw_lb_conn_t *lb,
                              const bw_gui_opts_t *opts, bw_x11_surface_t *popup, const bw_x11_conn_t *x11) {
    if (!g->email_buf[0] || !g->pass_buf[0]) {
        set_status(g, "Enter your Bitwarden email and master password.", true, false);
        return;
    }
    if (g->login_apikey_mode && (!g->api_id_buf[0] || !g->api_secret_buf[0])) {
        set_status(g, "Enter both API client_id and client_secret.", true, false);
        return;
    }
    const char *server = g->server_buf[0] ? g->server_buf : BW_DEFAULT_SERVER;
    set_status(g, "Authenticating with Bitwarden...", false, false);
    draw_popup(popup, g, vault, lb, x11);

    /* Persist/reuse device_id across 2FA / New Device OTP retries and saved sessions */
    char *dev_id = NULL;
    if (g->pending_device_id[0]) {
        dev_id = bw_strdup(g->pending_device_id);
    } else if (opts->db_path) {
        bw_stored_account_t prev;
        if (bw_store_load(opts->db_path, &prev, NULL, 0)) {
            if (prev.device_id && prev.device_id[0]) dev_id = bw_strdup(prev.device_id);
            bw_stored_account_free(&prev);
        }
    }
    if (!dev_id) dev_id = bw_generate_uuid_v4();
    if (dev_id) snprintf(g->pending_device_id, sizeof(g->pending_device_id), "%s", dev_id);

    bw_kdf_params_t kdf;
    char err[256] = {0};
    if (!bw_api_prelogin(server, g->email_buf, &kdf, err, sizeof(err))) {
        free(dev_id);
        set_status(g, err, true, false);
        return;
    }

    bw_login_resp_t lresp;
    bool ok = false;
    if (g->login_apikey_mode) {
        ok = bw_api_login_apikey(server, g->api_id_buf, g->api_secret_buf, dev_id, &lresp);
    } else {
        uint8_t mk[BW_KEY_LEN];
        if (!bw_derive_master_key(g->pass_buf, g->email_buf, &kdf, mk)) {
            free(dev_id);
            set_status(g, "Master key derivation failed.", true, false);
            return;
        }
        char *pw_hash = bw_derive_master_password_hash(mk, g->pass_buf);
        bw_memzero(mk, sizeof(mk));
        if (!pw_hash) {
            free(dev_id);
            set_status(g, "Password hash failed.", true, false);
            return;
        }
        int tfa_prov = g->need_tfa ? g->tfa_provider : -1;
        ok = bw_api_login_password(server, g->email_buf, pw_hash, dev_id,
                                   tfa_prov, g->need_tfa ? g->tfa_buf : NULL,
                                   g->need_new_device_otp ? g->tfa_buf : NULL, &lresp);
        bw_free_secret(pw_hash);
    }

    if (!ok) {
        free(dev_id);
        if (lresp.two_factor_required) {
            bool retry = g->need_tfa; /* already on the 2FA step: the code was wrong */
            int chosen = g->tfa_provider;
            g->need_tfa = true;
            g->need_new_device_otp = false;
            g->tfa_provider_count = bw_2fa_parse_providers(lresp.two_factor_providers, g->tfa_providers, 4);
            if (g->tfa_provider_count == 0) {
                g->need_tfa = false;
                set_status(g, "This account only offers Duo/WebAuthn two-step login, which needs a web "
                              "browser. Enable an authenticator app or email code in Bitwarden.", true, false);
                bw_login_resp_free(&lresp);
                return;
            }
            /* Keep the provider the user picked if the server still offers it. */
            bool chosen_offered = false;
            for (size_t i = 0; i < g->tfa_provider_count; i++) {
                if (g->tfa_providers[i] == chosen) chosen_offered = true;
            }
            g->tfa_provider = (retry && chosen_offered) ? chosen
                              : (g->tfa_provider_count > 0 ? g->tfa_providers[0] : 0);
            bw_memzero(g->tfa_buf, sizeof(g->tfa_buf));
            focus_field(g, FIELD_2FA);
            char tmsg[160];
            snprintf(tmsg, sizeof(tmsg), "%s Enter the code from: %s.",
                     retry ? "That code was not accepted." : "Two-step login required.",
                     bw_2fa_provider_name(g->tfa_provider));
            set_status(g, tmsg, retry, false);
            /* Send the email code only on entering 2FA; the user can re-pick Email to resend. */
            if (!retry && g->tfa_provider == 1) gui_trigger_email_2fa(g);
        } else if (lresp.new_device_otp_required) {
            g->need_new_device_otp = true;
            g->need_tfa = false;
            focus_field(g, FIELD_2FA);
            set_status(g, lresp.error, false, false);
        } else {
            set_status(g, lresp.error[0] ? lresp.error : "Login failed.", true, false);
        }
        bw_login_resp_free(&lresp);
        return;
    }

    if (!bw_vault_unlock_with_password(vault, g->pass_buf, g->email_buf, &kdf,
                                       lresp.protected_sym_key, lresp.protected_private_key,
                                       NULL, err, sizeof(err))) {
        free(dev_id);
        bw_login_resp_free(&lresp);
        set_status(g, err, true, false);
        return;
    }

    bw_memzero(g->pass_buf, sizeof(g->pass_buf));
    bw_memzero(g->tfa_buf, sizeof(g->tfa_buf));
    bw_memzero(g->api_secret_buf, sizeof(g->api_secret_buf));
    g->pending_device_id[0] = '\0';
    g->need_tfa = false;
    g->need_new_device_otp = false;

    free(vault->server_url); vault->server_url = bw_strdup(server);
    free(vault->email); vault->email = bw_strdup(g->email_buf);
    free(vault->device_id); vault->device_id = dev_id;
    vault->access_token = lresp.access_token; lresp.access_token = NULL;
    vault->refresh_token = lresp.refresh_token; lresp.refresh_token = NULL;
    vault->protected_sym_key = lresp.protected_sym_key; lresp.protected_sym_key = NULL;
    vault->protected_private_key = lresp.protected_private_key; lresp.protected_private_key = NULL;
    vault->kdf = kdf;
    bw_login_resp_free(&lresp);

    g->screen = SCREEN_MAIN;
    g->nav = NAV_TAB;
    focus_field(g, FIELD_NONE);
    g->dirty_shield = true;
    /* Persist authenticated account immediately so a transient sync error never drops login */
    bw_session_persist(vault, NULL, opts->db_path, NULL, 0);
    gui_sync_vault(g, vault, opts->db_path, NULL); /* just logged in: session is fresh */
    if (g->tab_match_count == 0) {
        g->nav = NAV_VAULT;
        rebuild_rows(g, vault);
        focus_field(g, FIELD_SEARCH);
    }
}

static void gui_attempt_unlock(gui_state_t *g, bw_vault_t *vault, const bw_lb_conn_t *lb,
                               const bw_gui_opts_t *opts, bw_x11_surface_t *popup, const bw_x11_conn_t *x11) {
    if (!g->pass_buf[0]) {
        set_status(g, "Enter your Bitwarden master password.", true, false);
        return;
    }
    set_status(g, "Unlocking vault...", false, false);
    draw_popup(popup, g, vault, lb, x11);

    char err[256] = {0};
    bw_stored_account_t probe;
    if (!bw_store_load(opts->db_path, &probe, err, sizeof(err))) {
        g->screen = SCREEN_LOGIN;
        focus_field(g, FIELD_EMAIL);
        set_status(g, err, true, false);
        return;
    }
    bw_stored_account_free(&probe);
    if (!bw_session_unlock(vault, opts->db_path, g->pass_buf, err, sizeof(err))) {
        set_status(g, err, true, false);
        return;
    }
    bw_memzero(g->pass_buf, sizeof(g->pass_buf));

    g->screen = SCREEN_MAIN;
    g->nav = NAV_TAB;
    rebuild_rows(g, vault);
    if (g->tab_match_count == 0) {
        g->nav = NAV_VAULT;
        rebuild_rows(g, vault);
        focus_field(g, FIELD_SEARCH);
    } else {
        focus_field(g, FIELD_NONE);
    }
    g->dirty_shield = true;
    char msg[160];
    snprintf(msg, sizeof(msg), "Vault unlocked (%zu items).", vault->cipher_count);
    set_status(g, msg, false, true);
}

static void toggle_popup(gui_state_t *g, bw_x11_conn_t *x11, bw_x11_surface_t *popup, bool open) {
    if (!g->embedded) return;
    g->popup_open = open;
    if (open) {
        bw_x11_surface_show(popup);
        bw_x11_surface_raise(popup);
        bw_x11_set_focus(x11, popup->win_id);
        g->dirty_popup = true;
    } else {
        bw_x11_surface_hide(popup);
        if (g->lb_xid) bw_x11_set_focus(x11, g->lb_xid);
    }
    g->dirty_shield = true;
}

static void open_new_login_editor(gui_state_t *g, size_t orig_idx, const bw_cipher_t *existing) {
    wipe_editor_secrets(g);

    g->ed_uri_trunc = g->ed_pass_trunc = g->ed_totp_trunc = g->ed_notes_trunc = false;
    if (existing) {
        g->ed_is_edit = true;
        g->ed_orig_idx = orig_idx;
        g->ed_favorite = existing->favorite;
        if (existing->id) snprintf(g->ed_cipher_id, sizeof(g->ed_cipher_id), "%s", existing->id);
        if (existing->name) snprintf(g->ed_name, sizeof(g->ed_name), "%s", existing->name);
        if (existing->uri_count > 0 && existing->uris[0].uri) {
            g->ed_uri_trunc = strlen(existing->uris[0].uri) >= sizeof(g->ed_uri);
            snprintf(g->ed_uri, sizeof(g->ed_uri), "%s", existing->uris[0].uri);
        }
        if (existing->username) snprintf(g->ed_user, sizeof(g->ed_user), "%s", existing->username);
        if (existing->password) {
            g->ed_pass_trunc = strlen(existing->password) >= sizeof(g->ed_pass);
            snprintf(g->ed_pass, sizeof(g->ed_pass), "%s", existing->password);
        }
        if (existing->totp) {
            g->ed_totp_trunc = strlen(existing->totp) >= sizeof(g->ed_totp);
            snprintf(g->ed_totp, sizeof(g->ed_totp), "%s", existing->totp);
        }
        if (existing->notes) {
            g->ed_notes_trunc = strlen(existing->notes) >= sizeof(g->ed_notes);
            snprintf(g->ed_notes, sizeof(g->ed_notes), "%s", existing->notes);
        }
    } else {
        g->ed_is_edit = false;
        g->ed_favorite = false;
        if (g->active_tab.url && g->active_tab.url[0]) {
            snprintf(g->ed_uri, sizeof(g->ed_uri), "%s", g->active_tab.url);
        }
        if (g->active_tab.title && g->active_tab.title[0]) {
            snprintf(g->ed_name, sizeof(g->ed_name), "%s", g->active_tab.title);
        } else if (g->x11_tab_title && g->x11_tab_title[0]) {
            snprintf(g->ed_name, sizeof(g->ed_name), "%s", g->x11_tab_title);
        }
    }
    g->screen = SCREEN_EDITOR;
    focus_field(g, FIELD_ED_NAME);
    g->dirty_popup = true;
}

static void do_autofill_selected(gui_state_t *g, const bw_vault_t *vault,
                                 bw_lb_conn_t *lb, bw_x11_conn_t *x11, bw_x11_surface_t *popup) {
    if (!vault->unlocked || g->row_count == 0) return;
    const bw_cipher_t *sel = &vault->ciphers[g->rows[g->selected].cipher_idx];
    if (sel->type != BW_CIPHER_LOGIN) return;

    if (lb && lb->mode == BW_LB_WEBDRIVER) {
        char code[16] = {0};
        if (sel->totp && sel->totp[0]) {
            bw_totp_generate(sel->totp, time(NULL), code, sizeof(code), NULL, NULL);
        }
        int filled = 0;
        if (bw_lb_autofill(lb, sel->username, sel->password, code[0] ? code : NULL, &filled)) {
            char msg[160];
            snprintf(msg, sizeof(msg), "Autofilled %d field(s) for '%s'.", filled, sel->name);
            set_status(g, msg, false, true);
        } else {
            set_status(g, lb->last_error, true, false);
        }
        bw_memzero(code, sizeof(code));
        return;
    }

    if (g->embedded && bw_x11_has_xtest(x11)) {
        /* Refuse to XTEST-type into a blank/New Tab page so plaintext password never lands in URL bar */
        if ((g->x11_tab_title && (strcmp(g->x11_tab_title, "New Tab - Ladybird") == 0 ||
                                  strcmp(g->x11_tab_title, "Ladybird") == 0)) ||
            (g->active_tab.url && strncmp(g->active_tab.url, "about:", 6) == 0)) {
            set_status(g, "Navigate to a login page & click the username box first.", true, false);
            return;
        }
        toggle_popup(g, x11, popup, false);
        usleep(90000);
        if (sel->username && sel->username[0]) {
            bw_x11_type_text(x11, sel->username);
            if (sel->password && sel->password[0]) {
                bw_x11_press_tab(x11);
                bw_x11_type_text(x11, sel->password);
            }
        } else if (sel->password && sel->password[0]) {
            bw_x11_type_text(x11, sel->password);
        }
        set_status(g, "Auto-typed credentials into Ladybird.", false, true);
        return;
    }

    set_status(g, "Use Copy buttons or launch via ladybird-bw launch.", true, false);
}

static void refresh_browser_tab(gui_state_t *g, const bw_vault_t *vault,
                                bw_lb_conn_t *lb, bw_x11_conn_t *x11) {
    bool changed = false;
    if (g->embedded && g->lb_xid) {
        char *title = bw_x11_get_window_title(x11, g->lb_xid);
        if (title) {
            if (!g->x11_tab_title || strcmp(g->x11_tab_title, title) != 0) {
                free(g->x11_tab_title);
                g->x11_tab_title = title;
                changed = true;
            } else free(title);
        }
    }
    /* First choice: the address bar of the shown tab, over the accessibility bus. Exact,
       and needs no DevTools server (so no "DevTools is enabled" banner, no open port). */
    bool from_atspi = false;
    if (g->embedded && g->lb_xid && x11 && g->x11_tab_title) {
        time_t now = time(NULL);
        if (!g->atspi && now >= g->atspi_retry_at) {
            char *addr = bw_x11_get_root_string(x11, "AT_SPI_BUS");
            if (addr) g->atspi = bw_atspi_connect(addr, NULL, 0);
            free(addr);
            if (!g->atspi) g->atspi_retry_at = now + 10;
        }
        if (g->atspi) {
            char url[4096];
            bw_atspi_result_t r = bw_atspi_ladybird_url(g->atspi, g->x11_tab_title, url, sizeof(url));
            if (r == BW_ATSPI_ERROR) {
                bw_atspi_close(g->atspi);
                g->atspi = NULL;
                g->atspi_retry_at = now + 2;
            } else if (r == BW_ATSPI_EDITING) {
                from_atspi = true; /* you are typing in the bar: keep the page's address */
            } else if (r == BW_ATSPI_URL || r == BW_ATSPI_EMPTY) {
                from_atspi = true;
                const char *nu = (r == BW_ATSPI_URL) ? url : NULL;
                bool differs = nu ? (!g->active_tab.url || strcmp(g->active_tab.url, nu) != 0)
                                  : (g->active_tab.url != NULL);
                if (differs) {
                    free(g->active_tab.id); free(g->active_tab.title); free(g->active_tab.url);
                    memset(&g->active_tab, 0, sizeof(g->active_tab));
                    if (nu) {
                        g->active_tab.url = bw_strdup(nu);
                        g->active_tab.title = bw_strdup(g->x11_tab_title);
                    }
                    changed = true;
                }
            }
        }
    }
    if (!from_atspi) {
        if (lb && lb->mode != BW_LB_NONE) {
            bw_browser_tab_t nt;
            if (bw_lb_find_active_tab_by_title(lb, g->x11_tab_title, &nt)) {
                if ((!g->active_tab.url && nt.url) ||
                    (g->active_tab.url && nt.url && strcmp(g->active_tab.url, nt.url) != 0)) {
                    changed = true;
                }
                free(g->active_tab.id); free(g->active_tab.title); free(g->active_tab.url);
                g->active_tab = nt;
            } else if (g->active_tab.url) {
                /* The shown tab can't be told right now (loading, or two tabs share a title):
                   forget the old URL rather than keep showing the previous site's logins. */
                free(g->active_tab.id); free(g->active_tab.title); free(g->active_tab.url);
                memset(&g->active_tab, 0, sizeof(g->active_tab));
                changed = true;
            }
        } else if (g->active_tab.url) {
            /* AT-SPI missed or errored and DevTools is disabled: forget the old URL rather
               than keep showing the previous site's logins. */
            free(g->active_tab.id); free(g->active_tab.title); free(g->active_tab.url);
            memset(&g->active_tab, 0, sizeof(g->active_tab));
            changed = true;
        }
    }
    if (changed) {
        rebuild_rows(g, vault);
        g->dirty_popup = true;
        g->dirty_shield = true;
    }
}

static void compute_embedded_geometry(const gui_state_t *g,
                                      int *sx, int *sy,
                                      int *px, int *py, int *ph) {
    if (g->chrome_h >= 108) {
        *sx = g->lb_w - SHIELD_SIZE - 10;
        *sy = g->chrome_h - SHIELD_SIZE - 5;
        *py = g->chrome_h + 1;
    } else {
        *sx = g->lb_w - 134;
        *sy = 5;
        *py = (g->chrome_h > 40 ? g->chrome_h : 78) + 1;
    }
    if (*sx < 8) *sx = 8;
    *px = g->lb_w - POPUP_W - 10;
    if (*px < 8) *px = 8;
    *ph = POPUP_H;
    if (g->lb_h - *py - 12 < *ph) *ph = g->lb_h - *py - 12;
    if (*ph < 360) *ph = 360;
}

static void position_embedded_surfaces(const gui_state_t *g, bw_x11_surface_t *shield, bw_x11_surface_t *popup) {
    int sx, sy, px, py, ph;
    compute_embedded_geometry(g, &sx, &sy, &px, &py, &ph);
    if (shield) {
        bw_x11_surface_move_resize(shield, sx, sy, SHIELD_SIZE, SHIELD_SIZE);
        bw_x11_surface_raise(shield);
    }
    if (popup) {
        bw_x11_surface_move_resize(popup, px, py, POPUP_W, ph);
        if (g->popup_open) bw_x11_surface_raise(popup);
    }
}

/* Compute an integer hover zone ID so MotionNotify only repaints when hover actually changes */
/* The clickable rectangle under the pointer, or NULL. Its address identifies the target,
   so a change of hover target (and the redraw it needs) is a pointer comparison. */
static const rect_t *hovered_rect(const gui_state_t *g, int mx, int my) {
    if (pt_in(mx, my, g->r_hdr_close)) return &g->r_hdr_close;
    if (pt_in(mx, my, g->r_hdr_lock)) return &g->r_hdr_lock;
    if (pt_in(mx, my, g->r_hdr_sync)) return &g->r_hdr_sync;
    if (pt_in(mx, my, g->r_hdr_add)) return &g->r_hdr_add;
    for (int i = 0; i < 4; i++) if (pt_in(mx, my, g->r_nav[i])) return &g->r_nav[i];
    if (g->screen == SCREEN_LOGIN || g->screen == SCREEN_UNLOCK) {
        if (pt_in(mx, my, g->r_btn_submit)) return &g->r_btn_submit;
        if (pt_in(mx, my, g->r_btn_switch)) return &g->r_btn_switch;
        if (pt_in(mx, my, g->r_show_pw)) return &g->r_show_pw;
        if (pt_in(mx, my, g->r_preset_us)) return &g->r_preset_us;
        if (pt_in(mx, my, g->r_preset_eu)) return &g->r_preset_eu;
        if (pt_in(mx, my, g->r_preset_local)) return &g->r_preset_local;
        if (pt_in(mx, my, g->r_login_tab_pw)) return &g->r_login_tab_pw;
        if (pt_in(mx, my, g->r_login_tab_api)) return &g->r_login_tab_api;
        return NULL;
    }
    if (g->screen == SCREEN_EDITOR) {
        if (pt_in(mx, my, g->r_ed_gen)) return &g->r_ed_gen;
        if (pt_in(mx, my, g->r_ed_save)) return &g->r_ed_save;
        if (pt_in(mx, my, g->r_ed_cancel)) return &g->r_ed_cancel;
        return NULL;
    }
    if (g->nav == NAV_TAB || g->nav == NAV_VAULT) {
        if (pt_in(mx, my, g->r_btn_refresh)) return &g->r_btn_refresh;
        for (int i = 0; i < 6; i++) if (pt_in(mx, my, g->r_filter[i])) return &g->r_filter[i];
        for (size_t i = 0; i < g->r_row_visible_count; i++) {
            if (pt_in(mx, my, g->r_row_fill_rects[i])) return &g->r_row_fill_rects[i];
            if (pt_in(mx, my, g->r_row_rects[i])) return &g->r_row_rects[i];
        }
        if (pt_in(mx, my, g->r_btn_d_show)) return &g->r_btn_d_show;
        if (pt_in(mx, my, g->r_btn_d_prev)) return &g->r_btn_d_prev;
        if (pt_in(mx, my, g->r_btn_d_next)) return &g->r_btn_d_next;
        for (int i = 0; i < 4; i++) if (pt_in(mx, my, g->r_d_line[i])) return &g->r_d_line[i];
        if (pt_in(mx, my, g->r_btn_d_edit)) return &g->r_btn_d_edit;
        if (pt_in(mx, my, g->r_btn_d_del)) return &g->r_btn_d_del;
        for (int i = 0; i < 6; i++) if (pt_in(mx, my, g->r_btn_d_act[i])) return &g->r_btn_d_act[i];
    } else if (g->nav == NAV_GENERATOR) {
        if (pt_in(mx, my, g->r_gen_tab_pw)) return &g->r_gen_tab_pw;
        if (pt_in(mx, my, g->r_gen_tab_pp)) return &g->r_gen_tab_pp;
        if (pt_in(mx, my, g->r_gen_copy)) return &g->r_gen_copy;
        if (pt_in(mx, my, g->r_gen_regen)) return &g->r_gen_regen;
        if (pt_in(mx, my, g->r_gen_minus)) return &g->r_gen_minus;
        if (pt_in(mx, my, g->r_gen_plus)) return &g->r_gen_plus;
        for (int i = 0; i < 4; i++) if (pt_in(mx, my, g->r_gen_opt[i])) return &g->r_gen_opt[i];
        for (int i = 0; i < GEN_HIST_MAX; i++) if (pt_in(mx, my, g->r_gen_hist[i])) return &g->r_gen_hist[i];
    } else if (g->nav == NAV_SETTINGS) {
        for (int i = 0; i < 6; i++) if (pt_in(mx, my, g->r_set_lock[i])) return &g->r_set_lock[i];
        for (int i = 0; i < 4; i++) if (pt_in(mx, my, g->r_set_clip[i])) return &g->r_set_clip[i];
        for (int i = 0; i < 6; i++) if (pt_in(mx, my, g->r_set_match[i])) return &g->r_set_match[i];
        if (pt_in(mx, my, g->r_set_sync)) return &g->r_set_sync;
        if (pt_in(mx, my, g->r_set_lock_now)) return &g->r_set_lock_now;
        if (pt_in(mx, my, g->r_set_logout)) return &g->r_set_logout;
    }
    return NULL;
}

static void lock_now(gui_state_t *g, bw_vault_t *vault, bw_x11_conn_t *x11, const char *reason) {
    bw_vault_lock(vault);
    bw_x11_clipboard_clear(x11);
    wipe_gui_secrets(g);
    g->clip_expire_at = 0;
    g->confirm_del = false;
    rebuild_rows(g, vault);
    g->screen = SCREEN_UNLOCK;
    focus_field(g, FIELD_UNLOCK_PW);
    g->dirty_shield = true;
    set_status(g, reason, false, false);
}

typedef struct {
    bool known;
    bool unlocked;
    int timeout_min;
    bw_symkey_t key;
} kh_sync_state_t;

static void kh_sync_init(kh_sync_state_t *st, const bw_vault_t *vault) {
    st->known = vault->unlocked;
    st->unlocked = vault->unlocked;
    st->timeout_min = vault->settings.vault_timeout_min;
    st->key = vault->user_key;
}

static void kh_sync_step(kh_sync_state_t *st, const bw_vault_t *vault, const bw_gui_opts_t *opts) {
    if (!opts || !opts->key_link) return;
    if (st->known && st->unlocked == vault->unlocked &&
        st->timeout_min == vault->settings.vault_timeout_min &&
        (!vault->unlocked || memcmp(&st->key, &vault->user_key, sizeof(st->key)) == 0)) {
        return;
    }
    bw_keyhold_rec_t rec = { .has_key = vault->unlocked,
                             .timeout_min = vault->settings.vault_timeout_min };
    if (vault->unlocked) rec.key = vault->user_key;
    bw_keyhold_send(opts->key_fd, &rec);
    bw_keyhold_clear(&rec);
    st->known = true;
    st->unlocked = vault->unlocked;
    st->timeout_min = vault->settings.vault_timeout_min;
    bw_memzero(&st->key, sizeof(st->key));
    if (vault->unlocked) st->key = vault->user_key;
}

int bw_gui_run(bw_vault_t *vault, bw_lb_conn_t *lb, const bw_gui_opts_t *opts) {
    g_gui_sigusr1 = 0;
    g_gui_sigterm = 0;
    signal(SIGUSR1, on_gui_sigusr1);
    signal(SIGTERM, on_gui_sigterm);

    char err[256] = {0};
    bw_x11_conn_t *x11 = bw_x11_connect(err, sizeof(err));
    if (!x11) {
        fprintf(stderr, "X11 connect failed: %s\n", err);
        return 1;
    }

    gui_state_t g;
    memset(&g, 0, sizeof(g));
    g.gen_len = 24;
    g.gen_upper = g.gen_lower = g.gen_digits = g.gen_symbols = true;
    g.gen_words = 5;
    g.gen_sep = '-';
    g.gen_cap = true;
    g.gen_num = true;
    g.last_activity = time(NULL);
    regen_current(&g);

    snprintf(g.server_buf, sizeof(g.server_buf), "%s",
             (opts->initial_server && opts->initial_server[0]) ? opts->initial_server : BW_DEFAULT_SERVER);
    if (opts->initial_email && opts->initial_email[0]) {
        snprintf(g.email_buf, sizeof(g.email_buf), "%s", opts->initial_email);
    }

    static const char *const REG_FONTS[] = {
        "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf",
        NULL
    };
    static const char *const BOLD_FONTS[] = {
        "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        NULL
    };
    g.font_reg = load_first_font(REG_FONTS);
    g.font_bold = load_first_font(BOLD_FONTS);

    if (!opts->standalone) {
        if (bw_x11_find_ladybird(x11, &g.lb_xid, &g.lb_w, &g.lb_h)) {
            g.embedded = true;
            g.chrome_h = bw_x11_detect_chrome_height(x11, g.lb_xid, g.lb_w);
            bw_x11_watch_window(x11, g.lb_xid);
        }
    }

    if (vault->unlocked) {
        g.screen = SCREEN_MAIN;
        g.nav = NAV_VAULT;
        focus_field(&g, FIELD_SEARCH);
        if (vault->email) snprintf(g.email_buf, sizeof(g.email_buf), "%s", vault->email);
        if (vault->server_url) snprintf(g.server_buf, sizeof(g.server_buf), "%s", vault->server_url);
        set_status(&g, "Vault unlocked.", false, true);
    } else {
        bw_stored_account_t cached;
        if (opts->db_path && bw_store_load(opts->db_path, &cached, NULL, 0)) {
            g.screen = SCREEN_UNLOCK;
            if (cached.email) snprintf(g.email_buf, sizeof(g.email_buf), "%s", cached.email);
            if (cached.server_url) snprintf(g.server_buf, sizeof(g.server_buf), "%s", cached.server_url);
            vault->settings = cached.settings;
            bw_stored_account_free(&cached);
            focus_field(&g, FIELD_UNLOCK_PW);
            set_status(&g, "Enter your Bitwarden master password to unlock.", false, false);
        } else {
            g.screen = SCREEN_LOGIN;
            focus_field(&g, g.email_buf[0] ? FIELD_PASSWORD : FIELD_EMAIL);
            set_status(&g, "Sign in with your Bitwarden account.", false, false);
        }
    }

    if (lb && lb->mode == BW_LB_NONE && opts->auto_attach_devtools) {
        bw_lb_connect_devtools(lb, "127.0.0.1",
                               opts->devtools_port ? opts->devtools_port : BW_DEFAULT_DEVTOOLS_PORT);
    }

    bw_x11_surface_t *shield = NULL;
    bw_x11_surface_t *popup = NULL;

    if (g.embedded) {
        int sx, sy, px, py, ph;
        compute_embedded_geometry(&g, &sx, &sy, &px, &py, &ph);
        shield = bw_x11_surface_create(x11, g.lb_xid, sx, sy, SHIELD_SIZE, SHIELD_SIZE, NULL, true);
        g.popup_open = !opts->start_collapsed;
        popup = bw_x11_surface_create(x11, g.lb_xid, px, py, POPUP_W, ph, NULL, g.popup_open);
        if (popup && g.popup_open) {
            bw_x11_surface_raise(popup);
            bw_x11_set_focus(x11, popup->win_id);
        }
    } else if (opts->standalone || opts->headless_smoke_frames) {
        g.popup_open = true;
        popup = bw_x11_surface_create(x11, 0, 120, 100, POPUP_W, POPUP_H,
                                      "Bitwarden for Ladybird (Fil-C)", true);
    } else {
        fprintf(stderr, "Ladybird window not found (pass --standalone to open a detached window).\n");
        wipe_gui_secrets(&g);
        bw_ttf_free(g.font_reg); bw_ttf_free(g.font_bold);
        bw_x11_disconnect(x11);
        return 1;
    }

    if (!popup) {
        wipe_gui_secrets(&g);
        bw_x11_surface_destroy(shield);
        bw_ttf_free(g.font_reg); bw_ttf_free(g.font_bold);
        bw_x11_disconnect(x11);
        return 1;
    }

    refresh_browser_tab(&g, vault, lb, x11);
    rebuild_rows(&g, vault);
    g.dirty_popup = true;
    g.dirty_shield = true;

    if (opts->headless_smoke_frames) {
        if (shield) draw_shield_button(shield, &g, vault);
        draw_popup(popup, &g, vault, lb, x11);
        bw_x11_surface_t *surfs[2] = { popup, shield };
        bw_x11_event_t ev;
        bool closed = false;
        bw_x11_poll(x11, g.lb_xid, surfs, shield ? 2 : 1, 50, &ev, &closed);
        wipe_gui_secrets(&g);
        bw_x11_surface_destroy(popup);
        bw_x11_surface_destroy(shield);
        bw_ttf_free(g.font_reg); bw_ttf_free(g.font_bold);
        bw_x11_disconnect(x11);
        free(g.rows); free(g.x11_tab_title); bw_atspi_close(g.atspi);
        free(g.active_tab.id); free(g.active_tab.title); free(g.active_tab.url);
        return closed ? 1 : 0;
    }

    time_t last_tick = time(NULL);
    time_t last_tab_poll = time(NULL);
    time_t last_dt_retry = time(NULL);
    bw_x11_surface_t *surfs[2] = { popup, shield };
    size_t surf_cnt = shield ? 2 : 1;

    /* The item shown in the detail pane, as a cipher index (SIZE_MAX = none). A change of
       item from any path (keys, wheel, click, search) resets its page and delete confirm. */
    size_t shown_cipher = SIZE_MAX;

    /* What the watch daemon last heard (bw_keyhold.h): a report goes out on any change of
       lock state, key or timeout, so every lock path (button, auto-lock, expired session,
       logout) makes it forget the key, and every unlock lets the next window skip the
       password. It starts as what main() unlocked with, which the daemon already holds. */
    kh_sync_state_t kh_state;
    kh_sync_init(&kh_state, vault);

    while (!g.quit) {
        kh_sync_step(&kh_state, vault, opts);
        if (g_gui_sigusr1) {
            g.user_detached = true;
            g.quit = true;
            break;
        }
        if (g_gui_sigterm) {
            g.quit = true;
            break;
        }
        time_t now = time(NULL);
        if (now != last_tick) {
            last_tick = now;
            if (g.screen == SCREEN_MAIN && g.popup_open && (g.nav == NAV_TAB || g.nav == NAV_VAULT)) {
                g.dirty_popup = true;
            }
            if (g.clip_expire_at > 0 && now >= g.clip_expire_at) {
                bw_x11_clipboard_clear(x11);
                g.clip_expire_at = 0;
                set_status(&g, "Clipboard auto-cleared for security.", false, false);
            }
            if (vault->unlocked && vault->settings.vault_timeout_min > 0 &&
                (now - g.last_activity) >= (time_t)vault->settings.vault_timeout_min * 60) {
                lock_now(&g, vault, x11, "Vault auto-locked due to inactivity.");
            }
        }
        if (lb && lb->mode == BW_LB_NONE && opts->auto_attach_devtools && (now - last_dt_retry) >= 3) {
            last_dt_retry = now;
            if (bw_lb_connect_devtools(lb, "127.0.0.1",
                                       opts->devtools_port ? opts->devtools_port : BW_DEFAULT_DEVTOOLS_PORT)) {
                refresh_browser_tab(&g, vault, lb, x11);
            }
        }
        if ((now - last_tab_poll) >= 1) {
            last_tab_poll = now;
            refresh_browser_tab(&g, vault, lb, x11);
            if (g.embedded && g.lb_xid) {
                int new_ch = bw_x11_detect_chrome_height(x11, g.lb_xid, g.lb_w);
                if (new_ch != g.chrome_h) {
                    g.chrome_h = new_ch;
                    position_embedded_surfaces(&g, shield, popup);
                    g.dirty_shield = true;
                    g.dirty_popup = true;
                }
            }
        }

        size_t now_cipher = (g.selected < g.row_count) ? g.rows[g.selected].cipher_idx : SIZE_MAX;
        if (now_cipher != shown_cipher) {
            shown_cipher = now_cipher;
            g.detail_page = 0;
            g.confirm_del = false;
            g.dirty_popup = true;
        }

        if (g.dirty_shield && shield) {
            draw_shield_button(shield, &g, vault);
            g.dirty_shield = false;
        }
        if (g.dirty_popup && g.popup_open) {
            draw_popup(popup, &g, vault, lb, x11);
            g.dirty_popup = false;
        }

        bw_x11_event_t ev;
        bool closed = false;
        if (!bw_x11_poll(x11, g.lb_xid, surfs, surf_cnt, 150, &ev, &closed)) {
            if (closed) break;
            continue;
        }

        if (ev.type == BW_EV_PARENT_DESTROY) {
            g.quit = true;
            break;
        }
        if (ev.type == BW_EV_PARENT_SUBSTRUCT && g.embedded) {
            /* Ladybird switched tabs or mapped a viewport child — keep our shield & open popup on top! */
            bw_x11_surface_raise(shield);
            if (g.popup_open) bw_x11_surface_raise(popup);
            continue;
        }
        if (ev.type == BW_EV_PARENT_RESIZE && g.embedded) {
            if (ev.width >= 300 && ev.height >= 200) {
                g.lb_w = ev.width;
                g.lb_h = ev.height;
                g.chrome_h = bw_x11_detect_chrome_height(x11, g.lb_xid, g.lb_w);
                position_embedded_surfaces(&g, shield, popup);
                g.dirty_shield = true;
                g.dirty_popup = true;
            }
            continue;
        }

        /* Shield toolbar button events */
        if (shield && ev.window == shield->win_id) {
            if (ev.type == BW_EV_EXPOSE) g.dirty_shield = true;
            else if (ev.type == BW_EV_MOUSE_MOVE) {
                if (!g.shield_hover) { g.shield_hover = true; g.dirty_shield = true; }
            } else if (ev.type == BW_EV_MOUSE_DOWN && ev.button == 1) {
                g.last_activity = time(NULL);
                toggle_popup(&g, x11, popup, !g.popup_open);
            } else if (ev.type == BW_EV_MOUSE_DOWN && ev.button == 3) {
                g.user_detached = true;
                g.quit = true;
            }
            continue;
        }

        /* Popup window events */
        switch (ev.type) {
            case BW_EV_CLOSE:
                g.quit = true;
                break;
            case BW_EV_EXPOSE:
            case BW_EV_RESIZE:
                g.dirty_popup = true;
                break;
            case BW_EV_MOUSE_MOVE: {
                if (g.shield_hover) { g.shield_hover = false; g.dirty_shield = true; }
                g.mouse_x = ev.x;
                g.mouse_y = ev.y;
                const rect_t *hov = hovered_rect(&g, ev.x, ev.y);
                if (hov != g.last_hover) {
                    g.last_hover = hov;
                    g.dirty_popup = true;
                }
                break;
            }
            case BW_EV_SCROLL:
                g.last_activity = time(NULL);
                if (g.screen == SCREEN_MAIN && (g.nav == NAV_TAB || g.nav == NAV_VAULT) && g.row_count > 0) {
                    int step = ev.scroll_dir * 3;
                    if (step < 0) {
                        size_t d = (size_t)(-step);
                        g.scroll_top = (g.scroll_top > d) ? (g.scroll_top - d) : 0;
                        g.selected = (g.selected > d) ? (g.selected - d) : 0;
                    } else {
                        size_t d = (size_t)step;
                        g.selected = (g.selected + d < g.row_count) ? (g.selected + d) : (g.row_count - 1);
                    }
                    g.dirty_popup = true;
                }
                break;
            case BW_EV_MOUSE_DOWN: {
                if (ev.button != 1) break;
                g.last_activity = time(NULL);
                if (g.embedded) bw_x11_set_focus(x11, popup->win_id);
                int mx = ev.x, my = ev.y;
                g.dirty_popup = true;

                if (g.embedded && pt_in(mx, my, g.r_hdr_close)) {
                    toggle_popup(&g, x11, popup, false);
                    break;
                }

                if (g.screen == SCREEN_LOGIN) {
                    if (pt_in(mx, my, g.r_login_tab_pw)) {
                        if (g.login_apikey_mode) reset_login_challenge(&g);
                        g.login_apikey_mode = false;
                        focus_field(&g, FIELD_EMAIL);
                    } else if (pt_in(mx, my, g.r_login_tab_api)) {
                        if (!g.login_apikey_mode) reset_login_challenge(&g);
                        g.login_apikey_mode = true;
                        focus_field(&g, FIELD_API_ID);
                    }
                    else if (pt_in(mx, my, g.r_server)) focus_field(&g, FIELD_SERVER);
                    else if (pt_in(mx, my, g.r_email)) focus_field(&g, FIELD_EMAIL);
                    else if (pt_in(mx, my, g.r_pass)) focus_field(&g, FIELD_PASSWORD);
                    else if (pt_in(mx, my, g.r_api_id)) focus_field(&g, FIELD_API_ID);
                    else if (pt_in(mx, my, g.r_api_sec)) focus_field(&g, FIELD_API_SECRET);
                    else if (pt_in(mx, my, g.r_tfa)) focus_field(&g, FIELD_2FA);
                    else if (pt_in(mx, my, g.r_show_pw)) g.show_pass = !g.show_pass;
                    else if (pt_in(mx, my, g.r_preset_us)) snprintf(g.server_buf, sizeof(g.server_buf), "https://vault.bitwarden.com");
                    else if (pt_in(mx, my, g.r_preset_eu)) snprintf(g.server_buf, sizeof(g.server_buf), "https://vault.bitwarden.eu");
                    else if (pt_in(mx, my, g.r_preset_local)) { snprintf(g.server_buf, sizeof(g.server_buf), "https://"); focus_field(&g, FIELD_SERVER); }
                    else if (pt_in(mx, my, g.r_btn_submit)) gui_attempt_login(&g, vault, lb, opts, popup, x11);
                    else {
                        for (size_t pi = 0; pi < g.tfa_provider_count && pi < 4; pi++) {
                            if (pt_in(mx, my, g.r_tfa_prov[pi])) {
                                g.tfa_provider = g.tfa_providers[pi];
                                if (g.tfa_provider == 1) gui_trigger_email_2fa(&g);
                                break;
                            }
                        }
                    }
                    break;
                }

                if (g.screen == SCREEN_UNLOCK) {
                    if (pt_in(mx, my, g.r_pass)) focus_field(&g, FIELD_UNLOCK_PW);
                    else if (pt_in(mx, my, g.r_show_pw)) g.show_pass = !g.show_pass;
                    else if (pt_in(mx, my, g.r_btn_submit)) gui_attempt_unlock(&g, vault, lb, opts, popup, x11);
                    else if (pt_in(mx, my, g.r_btn_switch)) {
                        bw_memzero(g.pass_buf, sizeof(g.pass_buf));
                        reset_login_challenge(&g);
                        g.screen = SCREEN_LOGIN;
                        focus_field(&g, FIELD_EMAIL);
                        set_status(&g, "Log in with another Bitwarden account.", false, false);
                    }
                    break;
                }

                if (g.screen == SCREEN_EDITOR) {
                    if (pt_in(mx, my, g.r_ed_name)) focus_field(&g, FIELD_ED_NAME);
                    else if (pt_in(mx, my, g.r_ed_uri)) focus_field(&g, FIELD_ED_URI);
                    else if (pt_in(mx, my, g.r_ed_user)) focus_field(&g, FIELD_ED_USER);
                    else if (pt_in(mx, my, g.r_ed_pass)) focus_field(&g, FIELD_ED_PASS);
                    else if (pt_in(mx, my, g.r_ed_totp)) focus_field(&g, FIELD_ED_TOTP);
                    else if (pt_in(mx, my, g.r_ed_notes)) focus_field(&g, FIELD_ED_NOTES);
                    else if (pt_in(mx, my, g.r_ed_gen)) {
                        char *pw = bw_generate_password(24, true, true, true, true);
                        if (pw) { snprintf(g.ed_pass, sizeof(g.ed_pass), "%s", pw); bw_free_secret(pw); }
                    } else if (pt_in(mx, my, g.r_ed_cancel)) {
                        wipe_editor_secrets(&g);
                        g.screen = SCREEN_MAIN;
                        focus_field(&g, FIELD_NONE);
                    } else if (pt_in(mx, my, g.r_ed_save)) {
                        if (!g.ed_name[0]) {
                            set_status(&g, "Item name is required.", true, false);
                        } else if (!vault->access_token) {
                            set_status(&g, "Online login required to save changes.", true, false);
                        } else {
                            char serr[256] = {0};
                            bool is_edit = (g.ed_is_edit && g.ed_orig_idx < vault->cipher_count);
                            const bw_cipher_t *orig = is_edit ? &vault->ciphers[g.ed_orig_idx] : NULL;
                            const bw_symkey_t *ckey = is_edit
                                ? bw_vault_cipher_key(vault, orig->org_id)
                                : &vault->user_key;
                            if (!ckey || !ckey->valid) {
                                set_status(&g, "Missing organization key — cannot encrypt this item.", true, false);
                                break;
                            }
                            if (orig && orig->key_enc && !orig->item_key.valid) {
                                /* Its fields could not be read; saving would erase them. */
                                set_status(&g, "This item's key could not be read; it cannot be edited.", true, false);
                                break;
                            }
                            const char *use_uri = g.ed_uri;
                            const char *use_pass = g.ed_pass;
                            const char *use_totp = g.ed_totp;
                            const char *use_notes = g.ed_notes;
                            if (is_edit) {
                                if (g.ed_uri_trunc && orig->uri_count > 0 && orig->uris[0].uri &&
                                    strncmp(orig->uris[0].uri, g.ed_uri, sizeof(g.ed_uri) - 1) == 0)
                                    use_uri = orig->uris[0].uri;
                                if (g.ed_pass_trunc && orig->password &&
                                    strncmp(orig->password, g.ed_pass, sizeof(g.ed_pass) - 1) == 0)
                                    use_pass = orig->password;
                                if (g.ed_totp_trunc && orig->totp &&
                                    strncmp(orig->totp, g.ed_totp, sizeof(g.ed_totp) - 1) == 0)
                                    use_totp = orig->totp;
                                if (g.ed_notes_trunc && orig->notes &&
                                    strncmp(orig->notes, g.ed_notes, sizeof(g.ed_notes) - 1) == 0)
                                    use_notes = orig->notes;
                            }
                            bw_login_draft_t draft = {
                                .name = g.ed_name,
                                .uri = use_uri,
                                .username = g.ed_user,
                                .password = use_pass,
                                .totp = use_totp,
                                .notes = use_notes,
                                .favorite = g.ed_favorite
                            };
                            bool ok = is_edit
                                ? bw_api_update_login_cipher(vault->server_url, vault->access_token, ckey,
                                                             orig, &draft, serr, sizeof(serr))
                                : bw_api_create_login_cipher(vault->server_url, vault->access_token, ckey,
                                                             &draft, serr, sizeof(serr));
                            if (!ok && strstr(serr, "HTTP 401") != NULL) {
                                char rerr[128] = {0};
                                if (bw_session_refresh_token(vault, opts->db_path, rerr, sizeof(rerr))) {
                                    serr[0] = '\0';
                                    ok = is_edit
                                        ? bw_api_update_login_cipher(vault->server_url, vault->access_token, ckey,
                                                                     orig, &draft, serr, sizeof(serr))
                                        : bw_api_create_login_cipher(vault->server_url, vault->access_token, ckey,
                                                                     &draft, serr, sizeof(serr));
                                }
                            }
                            if (!ok && !bw_session_online(vault))
                                snprintf(serr, sizeof(serr), "%s", BW_SESSION_EXPIRED_MSG);
                            if (ok) {
                                wipe_editor_secrets(&g);
                                g.screen = SCREEN_MAIN;
                                focus_field(&g, FIELD_NONE);
                                gui_sync_vault(&g, vault, opts->db_path, x11);
                            } else {
                                set_status(&g, serr, true, false);
                            }
                        }
                    }
                    break;
                }

                /* SCREEN_MAIN header & bottom nav */
                if (!pt_in(mx, my, g.r_btn_d_del)) g.confirm_del = false;
                if (pt_in(mx, my, g.r_hdr_add)) { open_new_login_editor(&g, 0, NULL); break; }
                if (pt_in(mx, my, g.r_hdr_sync)) { gui_sync_vault(&g, vault, opts->db_path, x11); break; }
                if (pt_in(mx, my, g.r_hdr_lock)) { lock_now(&g, vault, x11, "Vault locked; keys wiped."); break; }

                bool nav_hit = false;
                for (int i = 0; i < 4; i++) {
                    if (pt_in(mx, my, g.r_nav[i])) {
                        g.nav = (nav_tab_t)i;
                        g.selected = 0; g.scroll_top = 0;
                        rebuild_rows(&g, vault);
                        focus_field(&g, g.nav == NAV_VAULT ? FIELD_SEARCH : FIELD_NONE);
                        nav_hit = true;
                        break;
                    }
                }
                if (nav_hit) break;

                if (g.nav == NAV_TAB || g.nav == NAV_VAULT) {
                    if (pt_in(mx, my, g.r_btn_refresh)) {
                        refresh_browser_tab(&g, vault, lb, x11);
                        set_status(&g, "Refreshed active Ladybird tab.", false, true);
                    } else if (pt_in(mx, my, g.r_search)) {
                        focus_field(&g, FIELD_SEARCH);
                    } else if (pt_in(mx, my, g.r_btn_d_show)) {
                        g.show_pass = !g.show_pass;
                    } else if (pt_in(mx, my, g.r_btn_d_prev) && g.detail_page_count > 1) {
                        g.detail_page = (g.detail_page == 0) ? (g.detail_page_count - 1) : (g.detail_page - 1);
                    } else if (pt_in(mx, my, g.r_btn_d_next) && g.detail_page_count > 1) {
                        g.detail_page = (g.detail_page + 1) % g.detail_page_count;
                    } else if (g.row_count > 0 && pt_in(mx, my, g.r_btn_d_edit)) {
                        size_t cidx = g.rows[g.selected].cipher_idx;
                        open_new_login_editor(&g, cidx, &vault->ciphers[cidx]);
                    } else if (g.row_count > 0 && pt_in(mx, my, g.r_btn_d_del)) {
                        size_t cidx = g.rows[g.selected].cipher_idx;
                        if (!g.confirm_del || g.confirm_del_idx != cidx) {
                            g.confirm_del = true;
                            g.confirm_del_idx = cidx;
                            set_status(&g, "Click 'Sure?' again to move item to Bitwarden Trash.", false, false);
                        } else {
                            g.confirm_del = false;
                            const bw_cipher_t *sel = &vault->ciphers[cidx];
                            char derr[256] = {0};
                            bool dok = vault->access_token &&
                                       bw_api_soft_delete_cipher(vault->server_url, vault->access_token, sel->id, derr, sizeof(derr));
                            if (!dok && vault->access_token && strstr(derr, "HTTP 401") != NULL) {
                                char rerr[128] = {0};
                                if (bw_session_refresh_token(vault, opts->db_path, rerr, sizeof(rerr))) {
                                    derr[0] = '\0';
                                    dok = bw_api_soft_delete_cipher(vault->server_url, vault->access_token, sel->id, derr, sizeof(derr));
                                }
                            }
                            if (!dok && !bw_session_online(vault))
                                snprintf(derr, sizeof(derr), "%s", BW_SESSION_EXPIRED_MSG);
                            if (dok) {
                                gui_sync_vault(&g, vault, opts->db_path, x11);
                            } else {
                                set_status(&g, derr[0] ? derr : "Move to Trash requires online session.", true, false);
                            }
                        }
                    } else {
                        bool handled = false;
                        for (int dl = 0; dl < 4; dl++) {
                            if (g.d_line_val[dl] && pt_in(mx, my, g.r_d_line[dl])) {
                                copy_with_autoclear(&g, x11, popup->win_id, vault,
                                                    g.d_line_val[dl], g.d_line_lbl[dl] ? g.d_line_lbl[dl] : "field");
                                handled = true;
                                break;
                            }
                        }
                        if (!handled) for (int f = 0; f < 6; f++) {
                            if (pt_in(mx, my, g.r_filter[f])) {
                                g.filter = (vault_filter_t)f;
                                g.selected = 0; g.scroll_top = 0; g.detail_page = 0;
                                rebuild_rows(&g, vault);
                                handled = true;
                                break;
                            }
                        }
                        if (!handled && g.row_count > 0) {
                            const bw_cipher_t *sel = &vault->ciphers[g.rows[g.selected].cipher_idx];
                            if (sel->type == BW_CIPHER_LOGIN) {
                                if (pt_in(mx, my, g.r_btn_d_act[0])) { do_autofill_selected(&g, vault, lb, x11, popup); handled = true; }
                                else if (pt_in(mx, my, g.r_btn_d_act[1])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->username, "username"); handled = true; }
                                else if (pt_in(mx, my, g.r_btn_d_act[2])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->password, "password"); handled = true; }
                                else if (pt_in(mx, my, g.r_btn_d_act[3])) {
                                    char code[16] = {0};
                                    if (sel->totp && bw_totp_generate(sel->totp, time(NULL), code, sizeof(code), NULL, NULL)) {
                                        copy_with_autoclear(&g, x11, popup->win_id, vault, code, "TOTP code");
                                    } else set_status(&g, "No TOTP configured on this item.", true, false);
                                    bw_memzero(code, sizeof(code));
                                    handled = true;
                                } else if (pt_in(mx, my, g.r_btn_d_act[4])) {
                                    copy_with_autoclear(&g, x11, popup->win_id, vault,
                                                        sel->uri_count > 0 ? sel->uris[0].uri : NULL, "URI");
                                    handled = true;
                                } else if (pt_in(mx, my, g.r_btn_d_act[5])) {
                                    copy_with_autoclear(&g, x11, popup->win_id, vault, sel->notes, "notes");
                                    handled = true;
                                }
                            } else if (sel->type == BW_CIPHER_CARD) {
                                if (pt_in(mx, my, g.r_btn_d_act[0])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->card_number, "card number"); handled = true; }
                                else if (pt_in(mx, my, g.r_btn_d_act[1])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->card_code, "CVV"); handled = true; }
                                else if (pt_in(mx, my, g.r_btn_d_act[2])) {
                                    char exp[32] = {0};
                                    if (sel->card_exp_month || sel->card_exp_year) {
                                        snprintf(exp, sizeof(exp), "%s/%s",
                                                 sel->card_exp_month ? sel->card_exp_month : "",
                                                 sel->card_exp_year ? sel->card_exp_year : "");
                                    }
                                    copy_with_autoclear(&g, x11, popup->win_id, vault, exp[0] ? exp : NULL, "expiry");
                                    bw_memzero(exp, sizeof(exp));
                                    handled = true;
                                } else if (pt_in(mx, my, g.r_btn_d_act[3])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->card_holder, "cardholder name"); handled = true; }
                            } else if (sel->type == BW_CIPHER_IDENTITY) {
                                if (pt_in(mx, my, g.r_btn_d_act[0])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->id_email, "email"); handled = true; }
                                else if (pt_in(mx, my, g.r_btn_d_act[1])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->id_phone, "phone"); handled = true; }
                                else if (pt_in(mx, my, g.r_btn_d_act[2])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->id_address1, "address"); handled = true; }
                            } else {
                                if (pt_in(mx, my, g.r_btn_d_act[0])) { copy_with_autoclear(&g, x11, popup->win_id, vault, sel->notes, "note"); handled = true; }
                            }
                        }
                        if (!handled) {
                            for (size_t i = 0; i < g.r_row_visible_count; i++) {
                                if (pt_in(mx, my, g.r_row_fill_rects[i])) {
                                    g.selected = g.r_row_indices[i];
                                    g.detail_page = 0;
                                    do_autofill_selected(&g, vault, lb, x11, popup);
                                    break;
                                }
                                if (pt_in(mx, my, g.r_row_rects[i])) {
                                    g.selected = g.r_row_indices[i];
                                    g.detail_page = 0;
                                    focus_field(&g, FIELD_NONE);
                                    break;
                                }
                            }
                        }
                    }
                } else if (g.nav == NAV_GENERATOR) {
                    if (pt_in(mx, my, g.r_gen_tab_pw)) { g.gen_passphrase_mode = false; regen_current(&g); }
                    else if (pt_in(mx, my, g.r_gen_tab_pp)) { g.gen_passphrase_mode = true; regen_current(&g); }
                    else if (pt_in(mx, my, g.r_gen_copy)) copy_with_autoclear(&g, x11, popup->win_id, vault, g.gen_current, "generated password");
                    else if (pt_in(mx, my, g.r_gen_regen)) regen_current(&g);
                    else if (pt_in(mx, my, g.r_gen_minus)) {
                        if (!g.gen_passphrase_mode && g.gen_len > 8) g.gen_len -= 2;
                        else if (g.gen_passphrase_mode && g.gen_words > 3) g.gen_words--;
                        regen_current(&g);
                    } else if (pt_in(mx, my, g.r_gen_plus)) {
                        if (!g.gen_passphrase_mode && g.gen_len < 128) g.gen_len += 2;
                        else if (g.gen_passphrase_mode && g.gen_words < 12) g.gen_words++;
                        regen_current(&g);
                    } else {
                        for (int i = 0; i < 4; i++) {
                            if (pt_in(mx, my, g.r_gen_opt[i])) {
                                if (!g.gen_passphrase_mode) {
                                    if (i == 0) g.gen_upper = !g.gen_upper;
                                    else if (i == 1) g.gen_lower = !g.gen_lower;
                                    else if (i == 2) g.gen_digits = !g.gen_digits;
                                    else g.gen_symbols = !g.gen_symbols;
                                } else {
                                    if (i == 0) g.gen_cap = !g.gen_cap;
                                    else if (i == 1) g.gen_num = !g.gen_num;
                                    else if (i == 2) g.gen_sep = '-';
                                    else g.gen_sep = '_';
                                }
                                regen_current(&g);
                            }
                        }
                        for (size_t i = 0; i < g.gen_hist_count; i++) {
                            if (pt_in(mx, my, g.r_gen_hist[i])) {
                                copy_with_autoclear(&g, x11, popup->win_id, vault, g.gen_history[i], "history password");
                            }
                        }
                    }
                } else if (g.nav == NAV_SETTINGS) {
                    static const int LOCK_MINS[6] = { 1, 5, 15, 30, 60, 0 };
                    static const int CLIP_SECS[4] = { 15, 30, 60, 0 };
                    for (int i = 0; i < 6; i++) {
                        if (pt_in(mx, my, g.r_set_lock[i])) {
                            vault->settings.vault_timeout_min = LOCK_MINS[i];
                            bw_session_persist(vault, NULL, opts->db_path, NULL, 0);
                            set_status(&g, "Updated vault auto-lock timeout.", false, true);
                        }
                    }
                    for (int i = 0; i < 4; i++) {
                        if (pt_in(mx, my, g.r_set_clip[i])) {
                            vault->settings.clipboard_clear_sec = CLIP_SECS[i];
                            bw_session_persist(vault, NULL, opts->db_path, NULL, 0);
                            set_status(&g, "Updated clipboard auto-clear timeout.", false, true);
                        }
                    }
                    for (int i = 0; i < 6; i++) {
                        if (!pt_in(mx, my, g.r_set_match[i])) continue;
                        if (vault->policy_uri_match != BW_URI_MATCH_DEFAULT) {
                            set_status(&g, "Your organization's policy sets the default URI match.", true, false);
                        } else {
                            vault->settings.default_uri_match = (bw_uri_match_t)MATCH_OPTS[i];
                            bw_session_persist(vault, NULL, opts->db_path, NULL, 0);
                            rebuild_rows(&g, vault);
                            set_status(&g, "Updated default URI match detection.", false, true);
                        }
                    }
                    if (pt_in(mx, my, g.r_set_sync)) gui_sync_vault(&g, vault, opts->db_path, x11);
                    else if (pt_in(mx, my, g.r_set_lock_now)) lock_now(&g, vault, x11, "Vault locked.");
                    else if (pt_in(mx, my, g.r_set_logout)) {
                        bw_vault_lock(vault);
                        bw_x11_clipboard_clear(x11);
                        wipe_gui_secrets(&g);
                        bw_store_clear(opts->db_path, NULL, 0);
                        reset_login_challenge(&g);
                        rebuild_rows(&g, vault);
                        g.screen = SCREEN_LOGIN;
                        focus_field(&g, FIELD_EMAIL);
                        set_status(&g, "Logged out and wiped local vault cache.", false, false);
                    }
                }
                break;
            }
            case BW_EV_KEY: {
                g.last_activity = time(NULL);
                g.dirty_popup = true;
                size_t cap = 0;
                char *buf = active_input_buf(&g, &cap);

                if (ev.key == BW_KEY_TAB) {
                    if (g.screen == SCREEN_LOGIN) {
                        focus_field_t order[6];
                        int n = 0;
                        order[n++] = FIELD_SERVER;
                        order[n++] = FIELD_EMAIL;
                        if (g.login_apikey_mode) { order[n++] = FIELD_API_ID; order[n++] = FIELD_API_SECRET; }
                        order[n++] = FIELD_PASSWORD;
                        if (!g.login_apikey_mode && (g.need_tfa || g.need_new_device_otp)) order[n++] = FIELD_2FA;
                        int cur = 0;
                        for (int i = 0; i < n; i++) if (order[i] == g.focus) cur = i;
                        focus_field(&g, order[(cur + (ev.shift ? n - 1 : 1)) % n]);
                    } else if (g.screen == SCREEN_EDITOR) {
                        static const focus_field_t EO[6] = {
                            FIELD_ED_NAME, FIELD_ED_URI, FIELD_ED_USER, FIELD_ED_PASS, FIELD_ED_TOTP, FIELD_ED_NOTES
                        };
                        int cur = 0;
                        for (int i = 0; i < 6; i++) if (EO[i] == g.focus) cur = i;
                        focus_field(&g, EO[(cur + (ev.shift ? 5 : 1)) % 6]);
                    }
                } else if (ev.key == BW_KEY_RETURN) {
                    if (g.screen == SCREEN_LOGIN) gui_attempt_login(&g, vault, lb, opts, popup, x11);
                    else if (g.screen == SCREEN_UNLOCK) gui_attempt_unlock(&g, vault, lb, opts, popup, x11);
                    else if (g.screen == SCREEN_MAIN && (g.nav == NAV_TAB || g.nav == NAV_VAULT))
                        do_autofill_selected(&g, vault, lb, x11, popup);
                } else if (ev.key == BW_KEY_ESCAPE) {
                    if (g.screen == SCREEN_EDITOR) { wipe_editor_secrets(&g); g.screen = SCREEN_MAIN; focus_field(&g, FIELD_NONE); }
                    else if (g.screen == SCREEN_MAIN && g.search_buf[0]) {
                        g.search_buf[0] = '\0'; g.cursor_pos = 0; rebuild_rows(&g, vault);
                    } else if (g.embedded) toggle_popup(&g, x11, popup, false);
                } else if (ev.key == BW_KEY_UP && g.screen == SCREEN_MAIN && g.row_count > 0) {
                    if (g.selected > 0) g.selected--;
                } else if (ev.key == BW_KEY_DOWN && g.screen == SCREEN_MAIN && g.row_count > 0) {
                    if (g.selected + 1 < g.row_count) g.selected++;
                } else if (ev.key == BW_KEY_PAGE_UP && g.screen == SCREEN_MAIN && g.row_count > 0) {
                    g.selected = g.selected > 6 ? g.selected - 6 : 0;
                } else if (ev.key == BW_KEY_PAGE_DOWN && g.screen == SCREEN_MAIN && g.row_count > 0) {
                    g.selected = (g.selected + 6 < g.row_count) ? (g.selected + 6) : (g.row_count - 1);
                } else if (buf) {
                    size_t len = strlen(buf);
                    if (g.cursor_pos > len) g.cursor_pos = len;

                    if (ev.key == BW_KEY_LEFT) { g.select_all = false; g.cursor_pos = utf8_prev_boundary(buf, g.cursor_pos); }
                    else if (ev.key == BW_KEY_RIGHT) { g.select_all = false; g.cursor_pos = utf8_next_boundary(buf, len, g.cursor_pos); }
                    else if (ev.key == BW_KEY_HOME) { g.select_all = false; g.cursor_pos = 0; }
                    else if (ev.key == BW_KEY_END) { g.select_all = false; g.cursor_pos = len; }
                    else if (ev.ctrl && (ev.ch == 'a' || ev.ch == 'A')) { g.select_all = true; }
                    else if (ev.ctrl && (ev.ch == 'c' || ev.ch == 'C')) {
                        if (buf[0]) copy_with_autoclear(&g, x11, popup->win_id, vault, buf, "field text");
                    } else if (ev.ctrl && (ev.ch == 'u' || ev.ch == 'U')) {
                        bw_memzero(buf, cap); g.cursor_pos = 0; g.select_all = false;
                        if (g.focus == FIELD_SEARCH) rebuild_rows(&g, vault);
                    } else if (ev.ctrl && (ev.ch == 'v' || ev.ch == 'V')) {
                        char *pasted = bw_x11_clipboard_get(x11, popup->win_id);
                        if (pasted) {
                            if (g.select_all) { bw_memzero(buf, cap); len = 0; g.cursor_pos = 0; g.select_all = false; }
                            for (size_t i = 0; pasted[i] && len + 1 < cap; i++) {
                                unsigned char uc = (unsigned char)pasted[i];
                                if (uc >= 32 && uc != 127) {
                                    memmove(buf + g.cursor_pos + 1, buf + g.cursor_pos, len - g.cursor_pos + 1);
                                    buf[g.cursor_pos++] = pasted[i];
                                    len++;
                                }
                            }
                            bw_free_secret(pasted);
                            if (g.focus == FIELD_SEARCH) rebuild_rows(&g, vault);
                        }
                    } else if (ev.key == BW_KEY_BACKSPACE) {
                        if (g.select_all) { bw_memzero(buf, cap); g.cursor_pos = 0; g.select_all = false; }
                        else if (g.cursor_pos > 0) {
                            size_t prev = utf8_prev_boundary(buf, g.cursor_pos);
                            memmove(buf + prev, buf + g.cursor_pos, len - g.cursor_pos + 1);
                            g.cursor_pos = prev;
                        }
                        if (g.focus == FIELD_SEARCH) rebuild_rows(&g, vault);
                    } else if (ev.key == BW_KEY_DELETE) {
                        if (g.select_all) { bw_memzero(buf, cap); g.cursor_pos = 0; g.select_all = false; }
                        else if (g.cursor_pos < len) {
                            size_t next = utf8_next_boundary(buf, len, g.cursor_pos);
                            memmove(buf + g.cursor_pos, buf + next, len - next + 1);
                        }
                        if (g.focus == FIELD_SEARCH) rebuild_rows(&g, vault);
                    } else if (!ev.ctrl && ev.key == BW_KEY_CHAR && ev.ch >= 32 && ev.ch <= 126) {
                        if (g.select_all) { bw_memzero(buf, cap); len = 0; g.cursor_pos = 0; g.select_all = false; }
                        if (len + 1 < cap) {
                            memmove(buf + g.cursor_pos + 1, buf + g.cursor_pos, len - g.cursor_pos + 1);
                            buf[g.cursor_pos++] = ev.ch;
                            if (g.focus == FIELD_SEARCH) rebuild_rows(&g, vault);
                        }
                    }
                }
                break;
            }
            default:
                break;
        }
    }

    int exit_rc = g.user_detached ? BW_EXIT_USER_DETACH : 0;
    if (opts && opts->out_lb_xid) *opts->out_lb_xid = g.lb_xid;
    wipe_gui_secrets(&g);
    bw_x11_clipboard_clear(x11);
    free(g.rows);
    free(g.x11_tab_title);
    bw_memzero(&kh_state.key, sizeof(kh_state.key));
    bw_atspi_close(g.atspi);
    free(g.active_tab.id); free(g.active_tab.title); free(g.active_tab.url);
    bw_x11_surface_destroy(popup);
    bw_x11_surface_destroy(shield);
    bw_ttf_free(g.font_reg);
    bw_ttf_free(g.font_bold);
    bw_x11_disconnect(x11);
    return exit_rc;
}
