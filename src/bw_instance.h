#ifndef BW_INSTANCE_H
#define BW_INSTANCE_H

/* Single-instance process coordination: XDG state directory resolution, atomic pidfile
   ownership/takeover, user-detach window markers, and bounded child termination.
   All operations accept an explicit state_dir (NULL = default XDG directory) so tests
   exercise the full module in a temp directory without touching ~/.local/share. */

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

/* Returns heap-allocated default state directory ($XDG_DATA_HOME/ladybird-bitwarden,
   $HOME/.local/share/ladybird-bitwarden, or "."). Caller frees. */
char *bw_instance_default_dir(void);

/* Returns heap-allocated path to `filename` inside state_dir (NULL = default dir). */
char *bw_instance_state_path(const char *state_dir, const char *filename);

/* PID of a live extension instance other than `except` (and other than getpid()), or 0. */
pid_t bw_instance_live_owner(const char *state_dir, pid_t except);

/* Signal the running extension instance (SIGUSR1 = user detach) and wait up to 1.5s. */
void bw_instance_stop_existing(const char *state_dir, int sig);

/* Atomically claim the pidfile for getpid(), then terminate any previous live owner. */
void bw_instance_take_over(const char *state_dir);

/* Remove the pidfile only if it still names getpid(). */
void bw_instance_release(const char *state_dir);

/* Record, read, and clear the Ladybird X11 window ID the user detached from. */
void bw_instance_mark_detached(const char *state_dir, uint32_t lb_xid);
uint32_t bw_instance_read_detached(const char *state_dir);
void bw_instance_clear_detached(const char *state_dir);

/* Send SIGTERM, wait briefly, then SIGKILL and reap child. */
void bw_instance_stop_child(pid_t pid);

/* Create directory and parents (like mkdir -p) with the given mode on the leaf. */
bool bw_instance_mkdir_p(const char *dir, mode_t mode);

/* Discover an executable across env_override -> $PATH -> NULL-terminated fallbacks. */
bool bw_find_executable(const char *env_override, const char *name,
                        const char *const *fallbacks, char *out, size_t cap);

#endif
