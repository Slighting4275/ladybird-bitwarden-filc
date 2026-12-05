#include "bw_tab.h"
#include "bw_json.h"

#include <stdlib.h>
#include <string.h>

void bw_tab_tracker_init(bw_tab_tracker_t *t) {
    if (t) memset(t, 0, sizeof(*t));
}

static void clear_active_tab(bw_tab_tracker_t *t) {
    free(t->active_tab.id);
    free(t->active_tab.title);
    free(t->active_tab.url);
    memset(&t->active_tab, 0, sizeof(t->active_tab));
}

void bw_tab_tracker_free(bw_tab_tracker_t *t) {
    if (!t) return;
    free(t->window_title);
    clear_active_tab(t);
    memset(t, 0, sizeof(*t));
}

bool bw_tab_tracker_refresh(bw_tab_tracker_t *t, const bw_tab_source_t *src) {
    if (!t || !src) return false;
    bool changed = false;

    if (src->get_window_title) {
        char *title = src->get_window_title(src->ctx);
        if (title) {
            if (!t->window_title || strcmp(t->window_title, title) != 0) {
                free(t->window_title);
                t->window_title = title;
                changed = true;
            } else {
                free(title);
            }
        }
    }

    time_t now = src->now_sec ? src->now_sec(src->ctx) : time(NULL);
    bool from_atspi = false;
    if (src->poll_atspi && now >= t->atspi_retry_at) {
        char url[4096] = {0};
        bool connected = true;
        bw_atspi_result_t r = src->poll_atspi(src->ctx, t->window_title, url, sizeof(url), &connected);
        if (!connected) {
            t->atspi_retry_at = now + 10;
        } else if (r == BW_ATSPI_ERROR) {
            t->atspi_retry_at = now + 2;
        } else if (r == BW_ATSPI_EDITING) {
            from_atspi = true; /* user is typing in the address bar: keep current page URL */
        } else if (r == BW_ATSPI_URL || r == BW_ATSPI_EMPTY) {
            from_atspi = true;
            const char *nu = (r == BW_ATSPI_URL) ? url : NULL;
            bool differs = nu ? (!t->active_tab.url || strcmp(t->active_tab.url, nu) != 0)
                              : (t->active_tab.url != NULL);
            if (differs) {
                clear_active_tab(t);
                if (nu) {
                    t->active_tab.url = bw_strdup(nu);
                    t->active_tab.title = bw_strdup(t->window_title);
                }
                changed = true;
            }
        }
    }

    if (!from_atspi) {
        if (src->has_fallback && src->find_fallback_tab) {
            bw_browser_tab_t nt;
            memset(&nt, 0, sizeof(nt));
            if (src->find_fallback_tab(src->ctx, t->window_title, &nt)) {
                if ((!t->active_tab.url && nt.url) ||
                    (t->active_tab.url && !nt.url) ||
                    (t->active_tab.url && nt.url && strcmp(t->active_tab.url, nt.url) != 0)) {
                    changed = true;
                }
                clear_active_tab(t);
                t->active_tab = nt;
            } else if (t->active_tab.url) {
                clear_active_tab(t);
                changed = true;
            }
        } else if (t->active_tab.url) {
            /* No URL source succeeded this frame: forget the old URL rather than keep
               showing logins for a previous site. */
            clear_active_tab(t);
            changed = true;
        }
    }

    return changed;
}

static char *prod_get_title(void *ctx) {
    bw_tab_prod_ctx_t *p = (bw_tab_prod_ctx_t *)ctx;
    if (!p || !p->embedded || !p->lb_xid || !p->x11) return NULL;
    return bw_x11_get_window_title(p->x11, p->lb_xid);
}

static bw_atspi_result_t prod_poll_atspi(void *ctx, const char *window_title,
                                         char *url_out, size_t url_cap, bool *out_connected) {
    bw_tab_prod_ctx_t *p = (bw_tab_prod_ctx_t *)ctx;
    *out_connected = false;
    if (!p || !p->atspi_slot) return BW_ATSPI_NOT_FOUND;
    if (p->embedded && (!p->lb_xid || !window_title)) return BW_ATSPI_NOT_FOUND;
    if (!*p->atspi_slot) {
        char *addr = (p->x11) ? bw_x11_get_root_string(p->x11, "AT_SPI_BUS") : NULL;
        char discovered[512] = {0};
        const char *use_addr = addr;
        if ((!use_addr || !use_addr[0]) &&
            bw_atspi_discover_bus_address(discovered, sizeof(discovered))) {
            use_addr = discovered;
        }
        if (use_addr && use_addr[0]) *p->atspi_slot = bw_atspi_connect(use_addr, NULL, 0);
        free(addr);
        if (!*p->atspi_slot) return BW_ATSPI_NOT_FOUND;
    }
    *out_connected = true;
    bw_atspi_result_t r = bw_atspi_ladybird_url(*p->atspi_slot, window_title, url_out, url_cap);
    if (r == BW_ATSPI_ERROR) {
        bw_atspi_close(*p->atspi_slot);
        *p->atspi_slot = NULL;
    }
    return r;
}

static bool prod_find_fallback(void *ctx, const char *window_title, bw_browser_tab_t *out_tab) {
    bw_tab_prod_ctx_t *p = (bw_tab_prod_ctx_t *)ctx;
    if (!p || !p->lb || p->lb->mode == BW_LB_NONE) return false;
    if (window_title && window_title[0])
        return bw_lb_find_active_tab_by_title(p->lb, window_title, out_tab);
    return bw_lb_get_active_tab(p->lb, out_tab);
}

bw_tab_source_t bw_tab_prod_source(bw_tab_prod_ctx_t *pctx) {
    bw_tab_source_t s;
    memset(&s, 0, sizeof(s));
    s.ctx = pctx;
    if (pctx && pctx->embedded && pctx->x11) {
        s.get_window_title = prod_get_title;
    }
    if (pctx && pctx->atspi_slot) {
        s.poll_atspi = prod_poll_atspi;
    }
    if (pctx && pctx->lb && pctx->lb->mode != BW_LB_NONE) {
        s.find_fallback_tab = prod_find_fallback;
        s.has_fallback = true;
    }
    return s;
}
