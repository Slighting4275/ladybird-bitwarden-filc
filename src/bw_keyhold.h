#ifndef BW_KEYHOLD_H
#define BW_KEYHOLD_H

/* Unlock once per desktop session: the watch daemon keeps the vault key in memory (never
   on disk) while Ladybird is closed and hands it to the next extension instance, so a new
   Ladybird window does not ask for the master password again.

   This deep module owns both sides of the handoff lifecycle over a SOCK_SEQPACKET
   socketpair: watcher-side retention/draining/idle-timeout expiry (bw_keyhold_holder_t)
   and child-side startup adoption/stale-key rejection/change reporting
   (bw_keyhold_reporter_t). */

#include "bw_types.h"

#include <stdbool.h>
#include <time.h>

typedef struct {
    bool has_key;
    int timeout_min;   /* the vault timeout in force: 0 = never */
    bw_symkey_t key;
} bw_keyhold_rec_t;

typedef enum {
    BW_KH_RECV_ERR = -1,
    BW_KH_RECV_TIMEOUT = 0,
    BW_KH_RECV_OK = 1
} bw_keyhold_recv_t;

/* Low-level framing (retained for tests and internal use). */
bool bw_keyhold_send(int fd, const bw_keyhold_rec_t *rec);
bw_keyhold_recv_t bw_keyhold_recv(int fd, bw_keyhold_rec_t *rec, int timeout_ms);
void bw_keyhold_clear(bw_keyhold_rec_t *rec);

/* Makes this process undumpable (no core dumps, no same-user ptrace or /proc/pid/mem). */
void bw_keyhold_harden_process(void);

/* Watcher-side key holder lifecycle. */
typedef struct {
    bw_keyhold_rec_t held;
    int sock_fd;
    time_t idle_since;
} bw_keyhold_holder_t;

void bw_keyhold_holder_init(bw_keyhold_holder_t *h, time_t now);
void bw_keyhold_holder_attach_child(bw_keyhold_holder_t *h, int parent_fd);
void bw_keyhold_holder_drain(bw_keyhold_holder_t *h);
void bw_keyhold_holder_on_child_exit(bw_keyhold_holder_t *h, time_t now);
void bw_keyhold_holder_tick_expiry(bw_keyhold_holder_t *h, bool child_running, time_t now);
void bw_keyhold_holder_free(bw_keyhold_holder_t *h);

/* Child-side startup adoption & live change reporter. */
typedef struct {
    int fd;
    bool enabled;
    bool known;
    bool unlocked;
    int timeout_min;
    bw_symkey_t key;
} bw_keyhold_reporter_t;

/* Receives the watcher's initial handoff record on fd, unlocks vault from db_path if valid,
   or notifies the watcher to drop a stale key. Returns true if vault was unlocked. */
bool bw_keyhold_adopt(int fd, bw_vault_t *vault, const char *db_path);

void bw_keyhold_reporter_init(bw_keyhold_reporter_t *r, bool enabled, int fd, const bw_vault_t *vault);
void bw_keyhold_reporter_sync(bw_keyhold_reporter_t *r, const bw_vault_t *vault);
void bw_keyhold_reporter_clear(bw_keyhold_reporter_t *r);

#endif
