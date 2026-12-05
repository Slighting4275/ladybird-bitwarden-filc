#ifndef BW_TAB_H
#define BW_TAB_H

/* Deep active-tab tracker: owns the source-priority cascade (X11 window title ->
   AT-SPI address bar with reconnect backoff and editing hold -> DevTools/WebDriver
   fallback) and enforces the single stale-URL clearing invariant across GUI and TUI. */

#include "bw_atspi.h"
#include "bw_ladybird.h"
#include "bw_types.h"
#include "bw_x11.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct {
    void *ctx;
    /* Returns heap-allocated X11 window title, or NULL if unavailable. */
    char *(*get_window_title)(void *ctx);
    /* Polls AT-SPI for the active tab URL. Sets *out_connected = false if no AT-SPI
       connection could be established (triggers 10s backoff). */
    bw_atspi_result_t (*poll_atspi)(void *ctx, const char *window_title,
                                    char *url_out, size_t url_cap, bool *out_connected);
    /* Optional DevTools/WebDriver fallback. Returns true if active tab was resolved. */
    bool (*find_fallback_tab)(void *ctx, const char *window_title, bw_browser_tab_t *out_tab);
    bool has_fallback;
    /* Optional clock injection for deterministic tests (NULL -> time(NULL)). */
    time_t (*now_sec)(void *ctx);
} bw_tab_source_t;

typedef struct {
    char *window_title;
    bw_browser_tab_t active_tab;
    time_t atspi_retry_at;
} bw_tab_tracker_t;

void bw_tab_tracker_init(bw_tab_tracker_t *t);
void bw_tab_tracker_free(bw_tab_tracker_t *t);

/* Poll the injected source cascade. Returns true if window_title or active_tab.url changed. */
bool bw_tab_tracker_refresh(bw_tab_tracker_t *t, const bw_tab_source_t *src);

/* Production adapter binding X11 + AT-SPI + Ladybird DevTools/WebDriver. */
typedef struct {
    bw_x11_conn_t *x11;
    uint32_t lb_xid;
    bool embedded;
    bw_atspi_t **atspi_slot;
    bw_lb_conn_t *lb;
} bw_tab_prod_ctx_t;

bw_tab_source_t bw_tab_prod_source(bw_tab_prod_ctx_t *pctx);

#endif
