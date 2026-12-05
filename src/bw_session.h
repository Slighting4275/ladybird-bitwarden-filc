#ifndef BW_SESSION_H
#define BW_SESSION_H

/* The one place that ties the in-memory vault to the local encrypted store and the
   Bitwarden server: login, 2FA, unlock, token refresh, sync, and cipher mutations.
   Shared by the GUI, the terminal UI and the CLI so they cannot drift apart. */

#include "bw_types.h"

#include <stdbool.h>
#include <stddef.h>

#define BW_SESSION_EXPIRED_MSG "Your Bitwarden session expired. Log in again to sync."

typedef enum {
    BW_LOGIN_OK = 0,
    BW_LOGIN_ERR = 1,
    BW_LOGIN_NEED_2FA = 2,
    BW_LOGIN_NEED_NEW_DEVICE_OTP = 3
} bw_session_login_status_t;

typedef struct {
    const char *server_url;
    const char *email;
    const char *password;
    bool use_api_key;
    const char *api_client_id;
    const char *api_client_secret;
    const char *device_id;          /* optional: reused from store or generated if NULL/empty */
    int two_factor_provider;        /* -1 if none */
    const char *two_factor_token;   /* NULL if none */
    const char *new_device_otp;     /* NULL if none */
} bw_session_login_req_t;

typedef struct {
    bw_session_login_status_t status;
    int two_factor_providers[8];
    size_t two_factor_provider_count;
    char device_id[64];             /* device_id used; pass back on 2FA/OTP retry */
    char message[256];
} bw_session_login_result_t;

/* Request a Bitwarden Email 2FA code (prelogin + KDF + password hash handled internally). */
bool bw_session_send_email_2fa(const char *server_url, const char *email, const char *password,
                               char *err_buf, size_t err_cap);

/* Authenticate (password or API key), unlock the vault with the master password, and
   persist the authenticated account immediately. Caller may sync afterwards. */
bw_session_login_result_t bw_session_login(bw_vault_t *v, const char *db_path,
                                           const bw_session_login_req_t *req);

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

/* Authenticated cipher mutations with key validation and one-shot 401 refresh-retry. */
bool bw_session_create_login(bw_vault_t *v, const char *db_path,
                             const bw_login_draft_t *draft,
                             char *err_buf, size_t err_cap);
bool bw_session_update_login(bw_vault_t *v, const char *db_path,
                             size_t cipher_index, const bw_login_draft_t *draft,
                             char *err_buf, size_t err_cap);
bool bw_session_delete_cipher(bw_vault_t *v, const char *db_path,
                              size_t cipher_index,
                              char *err_buf, size_t err_cap);

/* True while the vault holds a server session (it can sync and save changes). */
bool bw_session_online(const bw_vault_t *v);

#endif
