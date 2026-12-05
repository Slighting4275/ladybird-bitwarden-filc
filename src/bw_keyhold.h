#ifndef BW_KEYHOLD_H
#define BW_KEYHOLD_H

/* Unlock once per desktop session: the watch daemon keeps the vault key in memory (never
   on disk) while Ladybird is closed and hands it to the next extension instance, so a new
   Ladybird window does not ask for the master password again. The extension reports every
   lock and unlock, so locking (button, auto-lock, expired session, logout) makes the
   daemon forget the key. With a vault timeout set, the daemon also forgets it once Ladybird
   has been closed for that long. Logging out of the desktop or rebooting clears it.

   Transport: one end of a SOCK_SEQPACKET socketpair, inherited by the child. One record
   per packet. */

#include "bw_types.h"

#include <stdbool.h>

typedef struct {
    bool has_key;
    int timeout_min;   /* the vault timeout in force: 0 = never */
    bw_symkey_t key;
} bw_keyhold_rec_t;

/* Sends one record. */
bool bw_keyhold_send(int fd, const bw_keyhold_rec_t *rec);

/* Waits up to timeout_ms for one record. 1 = got one, 0 = none yet, -1 = peer gone or bad
   data. rec is wiped when nothing valid was read. */
int bw_keyhold_recv(int fd, bw_keyhold_rec_t *rec, int timeout_ms);

/* Wipes a record. */
void bw_keyhold_clear(bw_keyhold_rec_t *rec);

/* Makes this process undumpable (no core dumps, no same-user ptrace or /proc/pid/mem
   reads), for processes that hold the key. */
void bw_keyhold_harden_process(void);

#endif
