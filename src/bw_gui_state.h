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

#endif
