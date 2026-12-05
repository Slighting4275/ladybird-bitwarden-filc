#include "bw_session.h"
#include "bw_api.h"
#include "bw_crypto.h"
#include "bw_json.h"
#include "bw_store.h"
#include "bw_vault.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool bw_session_persist(const bw_vault_t *v, const char *sync_json, const char *db_path,
                        char *err_buf, size_t err_cap) {
    if (!v || !db_path) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "no vault store path");
        return false;
    }
    const char *cur_srv = v->server_url ? v->server_url : BW_DEFAULT_SERVER;
    bw_stored_account_t acct;
    memset(&acct, 0, sizeof(acct));
    if (!sync_json) {
        bw_stored_account_t prev;
        if (bw_store_load(db_path, &prev, NULL, 0)) {
            const char *prev_srv = prev.server_url ? prev.server_url : BW_DEFAULT_SERVER;
            if (prev.email && v->email && bw_streq_ci(prev.email, v->email) &&
                bw_streq_ci(prev_srv, cur_srv)) {
                acct.sync_json_enc = prev.sync_json_enc;
                prev.sync_json_enc = NULL;
            }
            bw_stored_account_free(&prev);
        }
    }
    acct.server_url = bw_strdup(cur_srv);
    acct.email = bw_strdup(v->email);
    acct.device_id = bw_strdup(v->device_id);
    acct.protected_sym_key = bw_strdup(v->protected_sym_key);
    acct.protected_private_key = v->protected_private_key ? bw_strdup(v->protected_private_key) : NULL;
    acct.kdf = v->kdf;
    acct.settings = v->settings;
    if (v->access_token) acct.access_token_enc = bw_encrypt_encstring_str(v->access_token, &v->user_key);
    if (v->refresh_token) acct.refresh_token_enc = bw_encrypt_encstring_str(v->refresh_token, &v->user_key);
    if (sync_json) acct.sync_json_enc = bw_encrypt_encstring_str(sync_json, &v->user_key);
    bool ok = bw_store_save(db_path, &acct, err_buf, err_cap);
    bw_stored_account_free(&acct);
    return ok;
}

/* After the user key is in place: account details, saved tokens and the cached vault. */
static void finish_unlock(bw_vault_t *v, bw_stored_account_t *acct);

bool bw_session_unlock(bw_vault_t *v, const char *db_path, const char *password,
                       char *err_buf, size_t err_cap) {
    if (!password || !password[0]) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "master password required");
        return false;
    }
    bw_stored_account_t acct;
    if (!bw_store_load(db_path, &acct, err_buf, err_cap)) return false;
    if (!bw_vault_unlock_with_password(v, password, acct.email, &acct.kdf,
                                       acct.protected_sym_key, acct.protected_private_key,
                                       NULL, err_buf, err_cap)) {
        bw_stored_account_free(&acct);
        return false;
    }
    finish_unlock(v, &acct);
    bw_stored_account_free(&acct);
    return true;
}

bool bw_session_unlock_with_key(bw_vault_t *v, const char *db_path, const bw_symkey_t *user_key,
                                char *err_buf, size_t err_cap) {
    if (!user_key || !user_key->valid) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "no vault key");
        return false;
    }
    bw_stored_account_t acct;
    if (!bw_store_load(db_path, &acct, err_buf, err_cap)) return false;
    /* The key must open this account's saved data (authenticated encryption), or it is
       the wrong key: another account, or a store replaced since it was handed over. */
    const char *probe = acct.sync_json_enc ? acct.sync_json_enc
                      : acct.refresh_token_enc ? acct.refresh_token_enc : acct.access_token_enc;
    char *pt = probe ? bw_decrypt_encstring_str(probe, user_key, NULL, 0) : NULL;
    bool verified = pt != NULL;
    bw_free_secret(pt);
    if (!verified || !bw_vault_unlock_with_key(v, user_key, acct.protected_private_key, NULL,
                                               err_buf, err_cap)) {
        if (err_buf && err_cap && !verified) snprintf(err_buf, err_cap, "vault key does not match this account");
        bw_stored_account_free(&acct);
        return false;
    }
    finish_unlock(v, &acct);
    bw_stored_account_free(&acct);
    return true;
}

static void finish_unlock(bw_vault_t *v, bw_stored_account_t *acct_in) {
    const bw_stored_account_t acct = *acct_in; /* borrowed; the caller frees it */
    free(v->server_url); v->server_url = bw_strdup(acct.server_url ? acct.server_url : BW_DEFAULT_SERVER);
    free(v->email); v->email = bw_strdup(acct.email);
    free(v->device_id); v->device_id = bw_strdup(acct.device_id);
    free(v->protected_sym_key); v->protected_sym_key = bw_strdup(acct.protected_sym_key);
    free(v->protected_private_key);
    v->protected_private_key = acct.protected_private_key ? bw_strdup(acct.protected_private_key) : NULL;
    v->kdf = acct.kdf;
    v->settings = acct.settings;

    bw_free_secret(v->access_token);
    v->access_token = acct.access_token_enc
                          ? bw_decrypt_encstring_str(acct.access_token_enc, &v->user_key, NULL, 0) : NULL;
    bw_free_secret(v->refresh_token);
    v->refresh_token = acct.refresh_token_enc
                           ? bw_decrypt_encstring_str(acct.refresh_token_enc, &v->user_key, NULL, 0) : NULL;
    if (acct.sync_json_enc) {
        char *sj = bw_decrypt_encstring_str(acct.sync_json_enc, &v->user_key, NULL, 0);
        if (sj) {
            /* A cache that fails to decode leaves an empty but unlocked vault; a sync repairs it. */
            char lerr[128] = {0};
            bw_vault_load_sync_json(v, sj, lerr, sizeof(lerr));
            bw_free_secret(sj);
        }
    }
}

bool bw_session_refresh_token(bw_vault_t *v, const char *db_path, char *err_buf, size_t err_cap) {
    if (!v || !v->refresh_token) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "no refresh token; log in again");
        return false;
    }
    char *nat = NULL, *nrt = NULL;
    char rerr[256] = {0};
    bw_refresh_status_t st = bw_api_refresh_token(v->server_url, v->refresh_token,
                                                  &nat, &nrt, rerr, sizeof(rerr));
    if (st != BW_REFRESH_OK) {
        if (st == BW_REFRESH_INVALID_GRANT) {
            /* The server has ended this session (expired or revoked refresh token). As in
               the official clients, drop it for good, saved copy included, so it is never
               retried; the offline vault cache stays usable. */
            bw_free_secret(v->access_token);
            v->access_token = NULL;
            bw_free_secret(v->refresh_token);
            v->refresh_token = NULL;
            if (db_path && v->unlocked) bw_session_persist(v, NULL, db_path, NULL, 0);
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "%s", BW_SESSION_EXPIRED_MSG);
        } else if (err_buf && err_cap) {
            snprintf(err_buf, err_cap, "%s", rerr);
        }
        bw_memzero(rerr, sizeof(rerr));
        return false;
    }
    bw_free_secret(v->access_token);
    v->access_token = nat;
    if (nrt) {
        bw_free_secret(v->refresh_token);
        v->refresh_token = nrt;
    }
    if (db_path && v->unlocked) bw_session_persist(v, NULL, db_path, NULL, 0);
    return true;
}

bool bw_session_sync(bw_vault_t *v, const char *db_path, char *msg, size_t msg_cap) {
    if (!v || !v->unlocked || !v->access_token) {
        snprintf(msg, msg_cap, "Vault must be unlocked and logged in to sync.");
        return false;
    }
    char *sync_json = NULL;
    char err[256] = {0};
    if (!bw_api_sync(v->server_url, v->access_token, &sync_json, err, sizeof(err)) &&
        strstr(err, "HTTP 401") != NULL) {
        char rerr[256] = {0};
        if (bw_session_refresh_token(v, db_path, rerr, sizeof(rerr))) {
            err[0] = '\0';
            bw_api_sync(v->server_url, v->access_token, &sync_json, err, sizeof(err));
        } else if (!bw_session_online(v)) {
            snprintf(msg, msg_cap, "%s", BW_SESSION_EXPIRED_MSG);
            return false;
        } else {
            snprintf(err, sizeof(err), "could not renew the session (%s)", rerr);
        }
    }
    if (!sync_json) {
        snprintf(msg, msg_cap, "Sync failed: %s", err[0] ? err : "unknown error");
        return false;
    }
    bool ok = bw_vault_load_sync_json(v, sync_json, err, sizeof(err));
    if (ok) {
        bw_session_persist(v, sync_json, db_path, NULL, 0);
        snprintf(msg, msg_cap, "Synced %zu vault item(s).", v->cipher_count);
    } else {
        snprintf(msg, msg_cap, "Sync decrypt failed: %s", err);
    }
    bw_free_secret(sync_json);
    return ok;
}

bool bw_session_online(const bw_vault_t *v) {
    return v && (v->access_token || v->refresh_token);
}
