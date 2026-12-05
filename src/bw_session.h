#ifndef BW_SESSION_H
#define BW_SESSION_H

/* The one place that ties the in-memory vault to the local encrypted store and the
   Bitwarden server: unlock from the store, refresh tokens, sync, and save. Shared by
   the GUI, the terminal UI and the CLI so they cannot drift apart. */

#include "bw_types.h"

#include <stdbool.h>
#include <stddef.h>

#define BW_SESSION_EXPIRED_MSG "Your Bitwarden session expired. Log in again to sync."

/* Save the account, tokens and (when given) the sync payload, all encrypted with the
   user key. With sync_json NULL the cached vault is kept if the store holds the same
   account on the same server, so saving settings or a rotated token never drops it. */
bool bw_session_persist(const bw_vault_t *v, const char *sync_json, const char *db_path,
                        char *err_buf, size_t err_cap);

/* Unlock from the local store with the master password and load the cached vault. */
bool bw_session_unlock(bw_vault_t *v, const char *db_path, const char *password,
                       char *err_buf, size_t err_cap);

/* Unlock from the local store with a user key handed over by the watch daemon, which
   keeps it in memory between Ladybird sessions. Refused unless the key decrypts this
   account's saved data. */
bool bw_session_unlock_with_key(bw_vault_t *v, const char *db_path, const bw_symkey_t *user_key,
                                char *err_buf, size_t err_cap);

/* Exchange the refresh token for a new access token and save the rotated tokens at once,
   so a later network failure cannot strand a refresh token the server has retired. */
bool bw_session_refresh_token(bw_vault_t *v, const char *db_path, char *err_buf, size_t err_cap);

/* Pull the vault from the server (refreshing an expired access token once), load it and
   save it. Writes a user-facing result into msg either way. */
bool bw_session_sync(bw_vault_t *v, const char *db_path, char *msg, size_t msg_cap);

/* True while the vault holds a server session (it can sync and save changes). */
bool bw_session_online(const bw_vault_t *v);

#endif
