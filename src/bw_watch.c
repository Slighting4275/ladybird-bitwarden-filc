#include "bw_watch.h"

#include <string.h>

void bw_watch_init(bw_watch_t *w, time_t now) {
    if (!w) return;
    memset(w, 0, sizeof(*w));
    w->child = -1;
    bw_keyhold_holder_init(&w->kh, now);
}

static void stop_and_detach_child(bw_watch_t *w, const bw_watch_host_t *host, time_t now) {
    if (w->child > 0 && host->stop_child) host->stop_child(host->ctx, w->child);
    w->child = -1;
    w->attached_xid = 0;
    bw_keyhold_holder_on_child_exit(&w->kh, now);
}

void bw_watch_step(bw_watch_t *w, const bw_watch_host_t *host) {
    if (!w || !host) return;
    time_t now = host->now_sec ? host->now_sec(host->ctx) : time(NULL);

    bw_keyhold_holder_drain(&w->kh);
    if (w->child > 0 && host->poll_child) {
        bw_watch_child_state_t cs = host->poll_child(host->ctx, w->child);
        if (cs != BW_CHILD_RUNNING) {
            if (cs == BW_CHILD_USER_DETACHED) w->detached_xid = w->attached_xid;
            w->child = -1;
            w->attached_xid = 0;
            bw_keyhold_holder_on_child_exit(&w->kh, now);
        }
    }

    bw_keyhold_holder_tick_expiry(&w->kh, w->child > 0, now);

    uint32_t lb_xid = 0;
    bool display_ready = false;
    bool found = host->probe_ladybird
                     ? host->probe_ladybird(host->ctx, &lb_xid, &display_ready)
                     : false;
    if (!display_ready) return;

    if (!found) {
        if (w->detached_xid && host->clear_detached) host->clear_detached(host->ctx);
        w->detached_xid = 0;
    } else if (host->read_detached) {
        uint32_t marked = host->read_detached(host->ctx);
        if (marked && marked == lb_xid) w->detached_xid = lb_xid;
        else if (marked && host->clear_detached) host->clear_detached(host->ctx);
    }

    bool other_owner = host->has_other_owner
                           ? host->has_other_owner(host->ctx, w->child > 0 ? w->child : 0)
                           : false;

    if (found && w->child <= 0 && lb_xid != w->detached_xid && !other_owner) {
        if (host->spawn_child) {
            int kfd = -1;
            pid_t p = host->spawn_child(host->ctx, &kfd);
            if (p > 0) {
                w->child = p;
                w->attached_xid = lb_xid;
                bw_keyhold_holder_attach_child(&w->kh, kfd);
            }
        }
    } else if (!found && w->child > 0) {
        stop_and_detach_child(w, host, now);
    } else if (found && w->child > 0 && w->attached_xid != 0 && lb_xid != w->attached_xid) {
        stop_and_detach_child(w, host, now);
    }
}

void bw_watch_shutdown(bw_watch_t *w, const bw_watch_host_t *host) {
    if (!w) return;
    if (w->child > 0 && host && host->stop_child) host->stop_child(host->ctx, w->child);
    w->child = -1;
    w->attached_xid = 0;
    bw_keyhold_holder_free(&w->kh);
}
