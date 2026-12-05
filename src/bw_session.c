#include "bw_session.h"
#include "bw_api.h"
#include "bw_crypto.h"
#include "bw_json.h"
#include "bw_store.h"
#include "bw_vault.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *resolve_device_id(const char *requested, const char *db_path) {
    if (requested && requested[0]) return bw_strdup(requested);
    if (db_path) {
        bw_stored_account_t prev;
        if (bw_store_load(db_path, &prev, NULL, 0)) {
            char *id = (prev.device_id && prev.device_id[0]) ? bw_strdup(prev.device_id) : NULL;
            bw_stored_account_free(&prev);
            if (id) return id;
        }
    }
    return bw_generate_uuid_v4();
}

static char *derive_pw_hash(const char *password, const char *email, const bw_kdf_params_t *kdf,
                            char *err_buf, size_t err_cap) {
    uint8_t mk[BW_KEY_LEN];
    if (!bw_derive_master_key(password, email, kdf, mk)) {
        bw_memzero(mk, sizeof(mk));
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Master key derivation failed.");
        return NULL;
    }
    char *pw_hash = bw_derive_master_password_hash(mk, password);
    bw_memzero(mk, sizeof(mk));
    if (!pw_hash && err_buf && err_cap) snprintf(err_buf, err_cap, "Password hash failed.");
    return pw_hash;
}

bool bw_session_send_email_2fa(const char *server_url, const char *email, const char *password,
                               char *err_buf, size_t err_cap) {
    if (!email || !email[0] || !password || !password[0]) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Email and master password required.");
        return false;
    }
    const char *server = (server_url && server_url[0]) ? server_url : BW_DEFAULT_SERVER;
    bw_kdf_params_t kdf;
    if (!bw_api_prelogin(server, email, &kdf, err_buf, err_cap)) return false;
    char *pw_hash = derive_pw_hash(password, email, &kdf, err_buf, err_cap);
    if (!pw_hash) return false;
    bool ok = bw_api_send_email_2fa(server, email, pw_hash, err_buf, err_cap);
    bw_free_secret(pw_hash);
    return ok;
}

bw_session_login_result_t bw_session_login(bw_vault_t *v, const char *db_path,
                                           const bw_session_login_req_t *req) {
    bw_session_login_result_t res;
    memset(&res, 0, sizeof(res));
    res.status = BW_LOGIN_ERR;
    if (!v || !req || !req->email || !req->email[0] || !req->password || !req->password[0]) {
        snprintf(res.message, sizeof(res.message), "Enter your Bitwarden email and master password.");
        return res;
    }
    if (req->use_api_key && (!req->api_client_id || !req->api_client_id[0] ||
                             !req->api_client_secret || !req->api_client_secret[0])) {
        snprintf(res.message, sizeof(res.message), "Enter both API client_id and client_secret.");
        return res;
    }

    const char *server = (req->server_url && req->server_url[0]) ? req->server_url : BW_DEFAULT_SERVER;
    char *dev_id = resolve_device_id(req->device_id, db_path);
    if (dev_id) snprintf(res.device_id, sizeof(res.device_id), "%s", dev_id);

    bw_kdf_params_t kdf;
    if (!bw_api_prelogin(server, req->email, &kdf, res.message, sizeof(res.message))) {
        free(dev_id);
        return res;
    }

    bw_login_resp_t lresp;
    memset(&lresp, 0, sizeof(lresp));
    bool ok = false;
    if (req->use_api_key) {
        ok = bw_api_login_apikey(server, req->api_client_id, req->api_client_secret, dev_id, &lresp);
    } else {
        char *pw_hash = derive_pw_hash(req->password, req->email, &kdf,
                                       res.message, sizeof(res.message));
        if (!pw_hash) {
            free(dev_id);
            return res;
        }
        ok = bw_api_login_password(server, req->email, pw_hash, dev_id,
                                   req->two_factor_provider, req->two_factor_token,
                                   req->new_device_otp, &lresp);
        bw_free_secret(pw_hash);
    }

    if (!ok) {
        free(dev_id);
        if (lresp.two_factor_required) {
            res.two_factor_provider_count = bw_2fa_parse_providers(
                lresp.two_factor_providers, res.two_factor_providers, 8);
            if (res.two_factor_provider_count == 0) {
                snprintf(res.message, sizeof(res.message),
                         "This account only offers Duo/WebAuthn two-step login, which needs a web "
                         "browser. Enable an authenticator app or email code in Bitwarden.");
            } else {
                res.status = BW_LOGIN_NEED_2FA;
                snprintf(res.message, sizeof(res.message), "%s",
                         lresp.error[0] ? lresp.error : "Two-step login required.");
            }
        } else if (lresp.new_device_otp_required) {
            res.status = BW_LOGIN_NEED_NEW_DEVICE_OTP;
            snprintf(res.message, sizeof(res.message), "%s",
                     lresp.error[0] ? lresp.error : "New device verification required. Check your email.");
        } else {
            snprintf(res.message, sizeof(res.message), "%s",
                     lresp.error[0] ? lresp.error : "Login failed.");
        }
        bw_login_resp_free(&lresp);
        return res;
    }

    if (!bw_vault_unlock_with_password(v, req->password, req->email, &kdf,
                                       lresp.protected_sym_key, lresp.protected_private_key,
                                       NULL, res.message, sizeof(res.message))) {
        free(dev_id);
        bw_login_resp_free(&lresp);
        return res;
    }

    free(v->server_url); v->server_url = bw_strdup(server);
    free(v->email); v->email = bw_strdup(req->email);
    free(v->device_id); v->device_id = dev_id;
    bw_free_secret(v->access_token); v->access_token = lresp.access_token; lresp.access_token = NULL;
    bw_free_secret(v->refresh_token); v->refresh_token = lresp.refresh_token; lresp.refresh_token = NULL;
    free(v->protected_sym_key); v->protected_sym_key = lresp.protected_sym_key; lresp.protected_sym_key = NULL;
    free(v->protected_private_key); v->protected_private_key = lresp.protected_private_key; lresp.protected_private_key = NULL;
    v->kdf = kdf;
    bw_login_resp_free(&lresp);

    if (db_path) bw_session_persist(v, NULL, db_path, NULL, 0);
    res.status = BW_LOGIN_OK;
    return res;
}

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

static bool retry_after_401(bw_vault_t *v, const char *db_path, char *err_buf, size_t err_cap) {
    char rerr[256] = {0};
    if (bw_session_refresh_token(v, db_path, rerr, sizeof(rerr))) {
        if (err_buf && err_cap) err_buf[0] = '\0';
        return true;
    }
    if (!bw_session_online(v)) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "%s", BW_SESSION_EXPIRED_MSG);
    } else if (err_buf && err_cap) {
        snprintf(err_buf, err_cap, "could not renew the session (%s)", rerr);
    }
    return false;
}

bool bw_session_sync(bw_vault_t *v, const char *db_path, char *msg, size_t msg_cap) {
    if (!v || !v->unlocked || !v->access_token) {
        snprintf(msg, msg_cap, "Vault must be unlocked and logged in to sync.");
        return false;
    }
    char *sync_json = NULL;
    char err[256] = {0};
    bw_api_status_t st = bw_api_sync(v->server_url, v->access_token, &sync_json, err, sizeof(err));
    if (st == BW_API_UNAUTHORIZED) {
        if (retry_after_401(v, db_path, err, sizeof(err))) {
            st = bw_api_sync(v->server_url, v->access_token, &sync_json, err, sizeof(err));
        } else if (!bw_session_online(v)) {
            snprintf(msg, msg_cap, "%s", BW_SESSION_EXPIRED_MSG);
            return false;
        }
    }
    if (st != BW_API_OK || !sync_json) {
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

bool bw_session_create_login(bw_vault_t *v, const char *db_path,
                             const bw_login_draft_t *draft,
                             char *err_buf, size_t err_cap) {
    if (!v || !v->unlocked || !v->access_token) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Online login required to save changes.");
        return false;
    }
    if (!v->user_key.valid) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Missing user key — cannot encrypt this item.");
        return false;
    }
    bw_api_status_t st = bw_api_create_login_cipher(v->server_url, v->access_token,
                                                    &v->user_key, draft, err_buf, err_cap);
    if (st == BW_API_UNAUTHORIZED && retry_after_401(v, db_path, err_buf, err_cap)) {
        st = bw_api_create_login_cipher(v->server_url, v->access_token,
                                        &v->user_key, draft, err_buf, err_cap);
    }
    return st == BW_API_OK;
}

bool bw_session_update_login(bw_vault_t *v, const char *db_path,
                             size_t cipher_index, const bw_login_draft_t *draft,
                             char *err_buf, size_t err_cap) {
    if (!v || !v->unlocked || !v->access_token) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Online login required to save changes.");
        return false;
    }
    if (cipher_index >= v->cipher_count) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Invalid vault item.");
        return false;
    }
    const bw_cipher_t *orig = &v->ciphers[cipher_index];
    const bw_symkey_t *ckey = bw_vault_cipher_key(v, orig->org_id);
    if (!ckey || !ckey->valid) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Missing organization key — cannot encrypt this item.");
        return false;
    }
    if (orig->key_enc && !orig->item_key.valid) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "This item's key could not be read; it cannot be edited.");
        return false;
    }
    bw_api_status_t st = bw_api_update_login_cipher(v->server_url, v->access_token,
                                                    ckey, orig, draft, err_buf, err_cap);
    if (st == BW_API_UNAUTHORIZED && retry_after_401(v, db_path, err_buf, err_cap)) {
        st = bw_api_update_login_cipher(v->server_url, v->access_token,
                                        ckey, orig, draft, err_buf, err_cap);
    }
    return st == BW_API_OK;
}

bool bw_session_delete_cipher(bw_vault_t *v, const char *db_path,
                              size_t cipher_index,
                              char *err_buf, size_t err_cap) {
    if (!v || !v->unlocked || !v->access_token) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Move to Trash requires online session.");
        return false;
    }
    if (cipher_index >= v->cipher_count || !v->ciphers[cipher_index].id) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Invalid vault item.");
        return false;
    }
    const char *cid = v->ciphers[cipher_index].id;
    bw_api_status_t st = bw_api_soft_delete_cipher(v->server_url, v->access_token, cid, err_buf, err_cap);
    if (st == BW_API_UNAUTHORIZED && retry_after_401(v, db_path, err_buf, err_cap)) {
        st = bw_api_soft_delete_cipher(v->server_url, v->access_token, cid, err_buf, err_cap);
    }
    return st == BW_API_OK;
}

bool bw_session_online(const bw_vault_t *v) {
    return v && (v->access_token || v->refresh_token);
}
