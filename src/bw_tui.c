#include "bw_tui.h"
#include "bw_api.h"
#include "bw_crypto.h"
#include "bw_json.h"
#include "bw_vault.h"

#include <ctype.h>
#include <ncurses/ncurses.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    size_t cipher_idx;
    bool is_tab_match;
    int score;
} tui_row_t;

static void build_rows(const bw_vault_t *vault,
                       const char *tab_url,
                       const char *query,
                       tui_row_t **out_rows,
                       size_t *out_count) {
    *out_rows = NULL;
    *out_count = 0;
    if (!vault || !vault->unlocked || vault->cipher_count == 0) return;

    tui_row_t *rows = calloc(vault->cipher_count, sizeof(*rows));
    if (!rows) return;
    size_t n = 0;

    if (query && query[0]) {
        size_t *idx = NULL;
        size_t cnt = bw_vault_search(vault, query, &idx);
        for (size_t i = 0; i < cnt; i++) {
            rows[n].cipher_idx = idx[i];
            rows[n].is_tab_match = false;
            rows[n].score = 0;
            n++;
        }
        free(idx);
    } else {
        bool *seen = calloc(vault->cipher_count, sizeof(bool));
        if (tab_url && tab_url[0]) {
            bw_match_t *matches = NULL;
            size_t mcnt = bw_vault_match_url(vault, tab_url, &matches);
            for (size_t i = 0; i < mcnt; i++) {
                rows[n].cipher_idx = matches[i].cipher_index;
                rows[n].is_tab_match = true;
                rows[n].score = matches[i].score;
                if (seen) seen[matches[i].cipher_index] = true;
                n++;
            }
            free(matches);
        }
        for (size_t i = 0; i < vault->cipher_count; i++) {
            if (seen && seen[i]) continue;
            rows[n].cipher_idx = i;
            rows[n].is_tab_match = false;
            rows[n].score = 0;
            n++;
        }
        free(seen);
    }

    *out_rows = rows;
    *out_count = n;
}

static void draw_bar(int y, int cols, int color_pair, const char *left, const char *right) {
    attron(COLOR_PAIR(color_pair) | A_BOLD);
    mvhline(y, 0, ' ', cols);
    if (left) mvaddnstr(y, 1, left, cols - 2);
    if (right) {
        int rlen = (int)strlen(right);
        int rx = cols - rlen - 1;
        if (rx > 1) mvaddnstr(y, rx, right, cols - rx - 1);
    }
    attroff(COLOR_PAIR(color_pair) | A_BOLD);
}

int bw_tui_run(bw_vault_t *vault,
               bw_lb_conn_t *lb,
               const char *db_path,
               bw_sync_cb_t on_sync) {
    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    timeout(500);

    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(1, COLOR_WHITE, COLOR_BLUE);   /* Bitwarden header */
        init_pair(2, COLOR_BLACK, COLOR_CYAN);   /* Selected row */
        init_pair(3, COLOR_GREEN, -1);           /* Tab match / TOTP */
        init_pair(4, COLOR_YELLOW, -1);          /* Status / warnings */
        init_pair(5, COLOR_CYAN, -1);            /* Section / labels */
        init_pair(6, COLOR_WHITE, COLOR_BLACK);  /* Footer bar */
    }

    bw_browser_tab_t active_tab;
    memset(&active_tab, 0, sizeof(active_tab));
    if (lb && lb->mode != BW_LB_NONE) {
        bw_lb_get_active_tab(lb, &active_tab);
    }

    char query[128] = {0};
    bool search_mode = false;
    bool reveal_pass = false;
    char status_msg[256] = "Ready. Press [Enter/a] Autofill, [u/p/t] Copy, [/] Search, [r] Refresh tab, [q] Quit.";

    tui_row_t *rows = NULL;
    size_t row_count = 0;
    size_t selected = 0;
    size_t scroll_top = 0;
    build_rows(vault, active_tab.url, query, &rows, &row_count);

    time_t last_tab_poll = time(NULL);
    bool running = true;

    while (running) {
        time_t now = time(NULL);
        if (lb && lb->mode != BW_LB_NONE && (now - last_tab_poll) >= 2) {
            bw_browser_tab_t next_tab;
            if (bw_lb_get_active_tab(lb, &next_tab)) {
                bool changed = (!active_tab.url && next_tab.url) ||
                               (active_tab.url && next_tab.url && strcmp(active_tab.url, next_tab.url) != 0);
                free(active_tab.id); free(active_tab.title); free(active_tab.url);
                active_tab = next_tab;
                if (changed && !search_mode) {
                    bw_memzero(status_msg, sizeof(status_msg));
    free(rows);
                    build_rows(vault, active_tab.url, query, &rows, &row_count);
                    selected = 0;
                    scroll_top = 0;
                }
            }
            last_tab_poll = now;
        }

        int max_y = 0, max_x = 0;
        getmaxyx(stdscr, max_y, max_x);
        erase();

        const char *mode_lbl = "Standalone";
        if (lb && lb->mode == BW_LB_WEBDRIVER) mode_lbl = "Ladybird WebDriver";
        else if (lb && lb->mode == BW_LB_DEVTOOLS) mode_lbl = "Ladybird DevTools";

        char hdr_left[256];
        snprintf(hdr_left, sizeof(hdr_left), "Bitwarden for Ladybird (Fil-C) | %s", mode_lbl);
        char hdr_right[160];
        snprintf(hdr_right, sizeof(hdr_right), "%s [%s]",
                 vault->email ? vault->email : "offline",
                 vault->unlocked ? "UNLOCKED" : "LOCKED");
        draw_bar(0, max_x, 1, hdr_left, hdr_right);

        /* Active tab bar */
        attron(COLOR_PAIR(5));
        mvprintw(1, 1, "Tab: ");
        attroff(COLOR_PAIR(5));
        if (active_tab.url && active_tab.url[0]) {
            mvaddnstr(1, 6, active_tab.url, max_x - 8);
        } else {
            mvaddnstr(1, 6, "(no active Ladybird tab detected)", max_x - 8);
        }

        /* Search bar */
        if (search_mode || query[0]) {
            attron(COLOR_PAIR(4));
            mvprintw(2, 1, "Search%s: %s", search_mode ? " (typing, Enter/Esc done)" : "", query);
            attroff(COLOR_PAIR(4));
        } else {
            mvprintw(2, 1, "Vault items: %zu | Press [/] to search", row_count);
        }

        mvhline(3, 0, ACS_HLINE, max_x);

        int footer_y = max_y - 2;
        int list_top = 4;
        int detail_h = 8;
        int list_bottom = footer_y - detail_h - 1;
        if (list_bottom < list_top + 2) list_bottom = list_top + 2;
        int visible_rows = list_bottom - list_top;

        if (row_count == 0) {
            selected = 0;
            scroll_top = 0;
            mvprintw(list_top + 1, 2, vault->unlocked ? "(no matching vault items)" : "(vault locked)");
        } else {
            if (selected >= row_count) selected = row_count - 1;
            if (selected < scroll_top) scroll_top = selected;
            if (selected >= scroll_top + (size_t)visible_rows) {
                scroll_top = selected - (size_t)visible_rows + 1;
            }

            for (int r = 0; r < visible_rows; r++) {
                size_t idx = scroll_top + (size_t)r;
                if (idx >= row_count) break;
                const bw_cipher_t *c = &vault->ciphers[rows[idx].cipher_idx];
                bool is_sel = (idx == selected);

                if (is_sel) attron(COLOR_PAIR(2) | A_BOLD);
                else if (rows[idx].is_tab_match) attron(COLOR_PAIR(3));

                mvhline(list_top + r, 0, ' ', max_x);
                char line[512];
                snprintf(line, sizeof(line), " %s %-28.28s  %-26.26s  %s",
                         rows[idx].is_tab_match ? "[MATCH]" : "       ",
                         c->name ? c->name : "(unnamed)",
                         c->username ? c->username : "",
                         (c->uri_count > 0 && c->uris[0].uri) ? c->uris[0].uri : "");
                mvaddnstr(list_top + r, 0, line, max_x - 1);
                bw_memzero(line, sizeof(line));

                if (is_sel) attroff(COLOR_PAIR(2) | A_BOLD);
                else if (rows[idx].is_tab_match) attroff(COLOR_PAIR(3));
            }
        }

        /* Details panel */
        int dy = list_bottom;
        mvhline(dy, 0, ACS_HLINE, max_x);
        if (row_count > 0 && vault->unlocked) {
            const bw_cipher_t *c = &vault->ciphers[rows[selected].cipher_idx];
            const char *folder = bw_vault_folder_name(vault, c->folder_id);
            attron(COLOR_PAIR(5) | A_BOLD);
            mvprintw(dy + 1, 1, "Selected: ");
            attroff(COLOR_PAIR(5) | A_BOLD);
            mvaddnstr(dy + 1, 11, c->name ? c->name : "", max_x - 12);
            if (folder) {
                mvprintw(dy + 1, max_x / 2, "Folder: %.30s", folder);
            }
            mvprintw(dy + 2, 1, "Username: %.*s", max_x - 12, c->username ? c->username : "(none)");
            mvprintw(dy + 3, 1, "Password: %.*s", max_x - 12,
                     !c->password ? "(none)" : (reveal_pass ? c->password : "**************** (press v to show)"));
            mvprintw(dy + 4, 1, "URI:      %.*s", max_x - 12,
                     (c->uri_count > 0 && c->uris[0].uri) ? c->uris[0].uri : "(none)");
            if (c->totp && c->totp[0]) {
                char code[16] = {0};
                int rem = 0, per = 30;
                if (bw_totp_generate(c->totp, now, code, sizeof(code), &rem, &per)) {
                    int bars = (per > 0) ? (rem * 10) / per : 0;
                    if (bars < 0) bars = 0;
                    if (bars > 10) bars = 10;
                    char gauge[16];
                    for (int b = 0; b < 10; b++) gauge[b] = (b < bars) ? '#' : '-';
                    gauge[10] = '\0';
                    attron(COLOR_PAIR(3) | A_BOLD);
                    mvprintw(dy + 5, 1, "TOTP:     %s  [%s] %2ds", code, gauge, rem);
                    attroff(COLOR_PAIR(3) | A_BOLD);
                }
                bw_memzero(code, sizeof(code));
            } else {
                mvprintw(dy + 5, 1, "TOTP:     (none)");
            }
        }

        /* Status & keybar */
        attron(COLOR_PAIR(4));
        mvhline(footer_y, 0, ' ', max_x);
        mvaddnstr(footer_y, 1, status_msg, max_x - 2);
        attroff(COLOR_PAIR(4));

        draw_bar(max_y - 1, max_x, 6,
                 "[Enter/a] Autofill  [u] User  [p] Pass  [t] TOTP  [v] Show  [/] Search  [g] Gen  [n] Save  [s] Sync  [r] Refresh  [l] Lock  [q] Quit",
                 NULL);

        refresh();

        int ch = getch();
        if (ch == ERR) continue;

        if (search_mode) {
            if (ch == 27) { /* Esc */
                search_mode = false;
                query[0] = '\0';
                bw_memzero(status_msg, sizeof(status_msg));
    free(rows);
                build_rows(vault, active_tab.url, query, &rows, &row_count);
                selected = 0;
                scroll_top = 0;
            } else if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
                search_mode = false;
            } else if (ch == KEY_BACKSPACE || ch == 127 || ch == 8) {
                size_t ql = strlen(query);
                if (ql > 0) {
                    query[ql - 1] = '\0';
                    bw_memzero(status_msg, sizeof(status_msg));
    free(rows);
                    build_rows(vault, active_tab.url, query, &rows, &row_count);
                    selected = 0;
                    scroll_top = 0;
                }
            } else if (ch >= 32 && ch < 127) {
                size_t ql = strlen(query);
                if (ql + 1 < sizeof(query)) {
                    query[ql] = (char)ch;
                    query[ql + 1] = '\0';
                    bw_memzero(status_msg, sizeof(status_msg));
    free(rows);
                    build_rows(vault, active_tab.url, query, &rows, &row_count);
                    selected = 0;
                    scroll_top = 0;
                }
            }
            continue;
        }

        switch (ch) {
            case 'q':
            case 'Q':
                running = false;
                break;
            case KEY_DOWN:
            case 'j':
                if (row_count > 0 && selected + 1 < row_count) selected++;
                break;
            case KEY_UP:
            case 'k':
                if (selected > 0) selected--;
                break;
            case '/':
                search_mode = true;
                break;
            case 'v':
                reveal_pass = !reveal_pass;
                break;
            case 'r':
                if (lb && lb->mode != BW_LB_NONE) {
                    bw_browser_tab_t nt;
                    if (bw_lb_get_active_tab(lb, &nt)) {
                        free(active_tab.id); free(active_tab.title); free(active_tab.url);
                        active_tab = nt;
                        bw_memzero(status_msg, sizeof(status_msg));
    free(rows);
                        build_rows(vault, active_tab.url, query, &rows, &row_count);
                        selected = 0;
                        scroll_top = 0;
                        snprintf(status_msg, sizeof(status_msg), "Refreshed active Ladybird tab.");
                    } else {
                        snprintf(status_msg, sizeof(status_msg), "Tab refresh failed: %s", lb->last_error);
                    }
                }
                break;
            case '\n':
            case '\r':
            case KEY_ENTER:
            case 'a':
                if (!vault->unlocked || row_count == 0) break;
                if (!lb || lb->mode != BW_LB_WEBDRIVER) {
                    snprintf(status_msg, sizeof(status_msg),
                             "Direct autofill requires WebDriver mode (use [u]/[p]/[t] to copy in DevTools mode).");
                } else {
                    const bw_cipher_t *c = &vault->ciphers[rows[selected].cipher_idx];
                    char totp_code[16] = {0};
                    if (c->totp && c->totp[0]) {
                        bw_totp_generate(c->totp, time(NULL), totp_code, sizeof(totp_code), NULL, NULL);
                    }
                    int filled = 0;
                    if (bw_lb_autofill(lb, c->username, c->password,
                                       totp_code[0] ? totp_code : NULL, &filled)) {
                        snprintf(status_msg, sizeof(status_msg),
                                 "Autofilled %d field(s) in Ladybird for '%s'.",
                                 filled, c->name ? c->name : "");
                    } else {
                        snprintf(status_msg, sizeof(status_msg), "Autofill failed: %s", lb->last_error);
                    }
                    bw_memzero(totp_code, sizeof(totp_code));
                }
                break;
            case 'u':
                if (vault->unlocked && row_count > 0) {
                    const bw_cipher_t *c = &vault->ciphers[rows[selected].cipher_idx];
                    if (c->username && bw_clipboard_copy(c->username)) {
                        snprintf(status_msg, sizeof(status_msg), "Copied username for '%s'.", c->name);
                    } else {
                        snprintf(status_msg, sizeof(status_msg), "No username or clipboard unavailable.");
                    }
                }
                break;
            case 'p':
                if (vault->unlocked && row_count > 0) {
                    const bw_cipher_t *c = &vault->ciphers[rows[selected].cipher_idx];
                    if (c->password && bw_clipboard_copy(c->password)) {
                        snprintf(status_msg, sizeof(status_msg), "Copied password for '%s'.", c->name);
                    } else {
                        snprintf(status_msg, sizeof(status_msg), "No password or clipboard unavailable.");
                    }
                }
                break;
            case 't':
                if (vault->unlocked && row_count > 0) {
                    const bw_cipher_t *c = &vault->ciphers[rows[selected].cipher_idx];
                    char code[16] = {0};
                    if (c->totp && bw_totp_generate(c->totp, time(NULL), code, sizeof(code), NULL, NULL)) {
                        bw_clipboard_copy(code);
                        snprintf(status_msg, sizeof(status_msg), "Copied TOTP %s for '%s'.", code, c->name);
                    } else {
                        snprintf(status_msg, sizeof(status_msg), "No TOTP configured on '%s'.", c->name);
                    }
                    bw_memzero(code, sizeof(code));
                }
                break;
            case 'g': {
                char *pw = bw_generate_password(24, true, true, true, true);
                if (pw) {
                    bw_clipboard_copy(pw);
                    snprintf(status_msg, sizeof(status_msg), "Generated & copied 24-char password.");
                    bw_free_secret(pw);
                }
                break;
            }
            case 'n':
                if (!vault->unlocked || !vault->access_token) {
                    snprintf(status_msg, sizeof(status_msg), "Login and unlock required to save a new item.");
                } else if (!lb || lb->mode != BW_LB_WEBDRIVER) {
                    snprintf(status_msg, sizeof(status_msg), "Capturing page form requires WebDriver mode.");
                } else {
                    bw_form_fields_t f;
                    if (bw_lb_detect_form_fields(lb, true, &f) &&
                        ((f.username_value && f.username_value[0]) || (f.password_value && f.password_value[0]))) {
                        const char *title = (active_tab.title && active_tab.title[0])
                                                ? active_tab.title
                                                : (active_tab.url ? active_tab.url : "New Login");
                        char err[256] = {0};
                        bw_login_draft_t draft = {
                            .name = title, .uri = active_tab.url,
                            .username = f.username_value, .password = f.password_value,
                            .totp = NULL, .notes = "Saved from Ladybird (Fil-C)", .favorite = false
                        };
                        if (bw_api_create_login_cipher(vault->server_url, vault->access_token,
                                                       &vault->user_key, &draft,
                                                       err, sizeof(err))) {
                            snprintf(status_msg, sizeof(status_msg),
                                     "Saved '%s' to Bitwarden! Press [s] to sync.", title);
                        } else {
                            snprintf(status_msg, sizeof(status_msg), "Save failed: %s", err);
                        }
                    } else {
                        snprintf(status_msg, sizeof(status_msg), "No filled username/password found on page.");
                    }
                    bw_lb_free_form_fields(&f);
                }
                break;
            case 's':
                if (on_sync && vault->unlocked) {
                    if (on_sync(vault, db_path, status_msg, sizeof(status_msg))) {
                        bw_memzero(status_msg, sizeof(status_msg));
    free(rows);
                        build_rows(vault, active_tab.url, query, &rows, &row_count);
                        selected = 0;
                        scroll_top = 0;
                    }
                } else {
                    snprintf(status_msg, sizeof(status_msg), "Vault must be unlocked to sync.");
                }
                break;
            case 'l':
                bw_vault_lock(vault);
                bw_memzero(status_msg, sizeof(status_msg));
    free(rows);
                rows = NULL;
                row_count = 0;
                selected = 0;
                scroll_top = 0;
                snprintf(status_msg, sizeof(status_msg), "Vault locked; all keys wiped from memory.");
                break;
            default:
                break;
        }
    }

    bw_memzero(status_msg, sizeof(status_msg));
    free(rows);
    free(active_tab.id);
    free(active_tab.title);
    free(active_tab.url);
    endwin();
    return 0;
}
