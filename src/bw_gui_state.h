#ifndef BW_GUI_STATE_H
#define BW_GUI_STATE_H

/* Headless GUI state and actions (zero X11 dependencies): vault row filtering,
   UTF-8 text buffer editing, editor truncation preservation, and timer expiry.
   Directly testable in-process without a display server. */

#include "bw_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <time.h>

typedef enum {
    FILTER_ALL = 0,
    FILTER_FAV = 1,
    FILTER_LOGIN = 2,
    FILTER_CARD = 3,
    FILTER_IDENTITY = 4,
    FILTER_NOTE = 5
} vault_filter_t;

typedef struct {
    size_t cipher_idx;
    bool is_tab_match;
    int score;
} gui_row_t;

/* UTF-8 cursor navigation & editing (zeroes buffer on clear/select-all replace). */
size_t bw_utf8_prev_boundary(const char *s, size_t pos);
size_t bw_utf8_next_boundary(const char *s, size_t len, size_t pos);
size_t bw_utf8_count_codepoints(const char *s, size_t byte_len);

void bw_gui_text_clear(char *buf, size_t cap, size_t *cursor_pos, bool *select_all);
void bw_gui_text_insert_char(char *buf, size_t cap, size_t *cursor_pos, bool *select_all, char ch);
void bw_gui_text_paste(char *buf, size_t cap, size_t *cursor_pos, bool *select_all, const char *pasted);
void bw_gui_text_backspace(char *buf, size_t cap, size_t *cursor_pos, bool *select_all);
void bw_gui_text_delete(char *buf, size_t cap, size_t *cursor_pos, bool *select_all);

/* Builds filtered/matched row list for either the Tab view or Vault search view,
   always computing *out_tab_match_count for the toolbar shield badge. */
void bw_gui_build_rows(const bw_vault_t *vault,
                       const char *tab_url,
                       const char *window_title,
                       bool nav_is_tab,
                       bool nav_is_vault,
                       const char *search_query,
                       vault_filter_t filter,
                       gui_row_t **out_rows,
                       size_t *out_row_count,
                       size_t *out_tab_match_count);

/* Builds TUI rows: when search_query is empty, places score-ranked tab matches first
   (URL or window-title fallback) followed by the remaining vault items; when search_query
   is non-empty, returns vault search matches. */
void bw_gui_build_tui_rows(const bw_vault_t *vault,
                           const char *tab_url,
                           const char *window_title,
                           const char *search_query,
                           gui_row_t **out_rows,
                           size_t *out_row_count);

/* Preserves an unmodified truncated field from the original cipher when saving edits. */
const char *bw_gui_resolve_truncated(const char *orig, const char *edited,
                                     size_t buf_cap, bool was_truncated);

/* Headless timer tick flags. */
enum {
    BW_TIMER_NONE = 0,
    BW_TIMER_CLEAR_CLIP = 1 << 0,
    BW_TIMER_AUTO_LOCK = 1 << 1
};

unsigned bw_gui_timers_tick(time_t now, time_t last_activity,
                            bool vault_unlocked, int vault_timeout_min,
                            time_t *clip_expire_at);

/* Detail-pane field projection & pagination. */
#define DETAIL_KV_MAX 64

typedef struct {
    const char *label;
    const char *value;
    bool secret;
} detail_kv_t;

size_t bw_gui_collect_identity_fields(const bw_cipher_t *sel, detail_kv_t out[18]);
size_t bw_gui_collect_extra_fields(const bw_cipher_t *sel, detail_kv_t *out, size_t cap);
size_t bw_gui_detail_page_count(size_t field_count, size_t per_page);

/* Embedded toolbar shield & anchored dropdown popup layout geometry. */
typedef struct {
    int shield_x;
    int shield_y;
    int popup_x;
    int popup_y;
    int popup_h;
} bw_gui_embedded_geom_t;

bw_gui_embedded_geom_t bw_gui_compute_embedded_geometry(int lb_w, int lb_h, int chrome_h,
                                                        int shield_size, int popup_w, int popup_h);

/* Two-click delete confirmation state machine: first click arms and returns false,
   second click on the same cipher index disarms and returns true. */
bool bw_gui_confirm_delete_click(bool *confirm_del, size_t *confirm_idx, size_t clicked_idx);

/* XTEST autofill safety guard: refuses blank/New Tab/about: pages so plaintext passwords
   never get typed into the address bar. */
bool bw_gui_xtest_safe_for_tab(const char *window_title, const char *tab_url);

/* 2FA challenge selection: updates provider list and chosen provider (preserving the user's
   choice on retry if still offered). Sets *out_should_send_email when entering Email 2FA. */
void bw_gui_2fa_apply_challenge(bool was_on_tfa,
                                const int *offered, size_t offered_count,
                                int out_providers[4], size_t *out_provider_count,
                                int *io_chosen_provider,
                                bool *out_should_send_email);

/* Password generator history ring push (shifts previous password into history[0]). */
#define GEN_HIST_MAX 6
#define GEN_HIST_BUF 256
void bw_gui_gen_push_history(char gen_current[GEN_HIST_BUF],
                             char gen_history[GEN_HIST_MAX][GEN_HIST_BUF],
                             size_t *gen_hist_count,
                             const char *new_pw);

#endif
