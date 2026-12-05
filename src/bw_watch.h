#ifndef BW_WATCH_H
#define BW_WATCH_H

/* Deep watcher supervisor module: owns attach/detach/takeover/window-switch transitions
   and coordinates bw_keyhold_holder_t expiry behind an injectable host adapter seam.
   Production binds POSIX/X11; tests drive every race transition deterministically. */

#include "bw_keyhold.h"

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

typedef enum {
    BW_CHILD_RUNNING = 0,
    BW_CHILD_EXITED = 1,
    BW_CHILD_USER_DETACHED = 2
} bw_watch_child_state_t;

typedef struct {
    void *ctx;
    /* Probe display server for live Ladybird window. Returns true with *out_xid if found,
       false if none or display unavailable (*out_display_ready = false). */
    bool (*probe_ladybird)(void *ctx, uint32_t *out_xid, bool *out_display_ready);
    uint32_t (*read_detached)(void *ctx);
    void (*clear_detached)(void *ctx);
    bool (*has_other_owner)(void *ctx, pid_t our_child);
    /* Spawn extension child; sets *out_key_fd (>= 0 if socketpair created) and returns pid (> 0). */
    pid_t (*spawn_child)(void *ctx, int *out_key_fd);
    bw_watch_child_state_t (*poll_child)(void *ctx, pid_t child);
    void (*stop_child)(void *ctx, pid_t child);
    time_t (*now_sec)(void *ctx);
} bw_watch_host_t;

typedef struct {
    pid_t child;
    uint32_t attached_xid;
    uint32_t detached_xid;
    bw_keyhold_holder_t kh;
} bw_watch_t;

void bw_watch_init(bw_watch_t *w, time_t now);
void bw_watch_step(bw_watch_t *w, const bw_watch_host_t *host);
void bw_watch_shutdown(bw_watch_t *w, const bw_watch_host_t *host);

#endif
