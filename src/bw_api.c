#include "bw_api.h"
#include "bw_crypto.h"
#include "bw_json.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bw_http_resp_free(bw_http_resp_t *r) {
    if (!r) return;
    if (r->body) {
        bw_memzero(r->body, r->body_len);
        free(r->body);
    }
    memset(r, 0, sizeof(*r));
}

void bw_login_resp_free(bw_login_resp_t *r) {
    if (!r) return;
    bw_free_secret(r->access_token);
    bw_free_secret(r->refresh_token);
    free(r->protected_sym_key);
    free(r->protected_private_key);
    memset(r, 0, sizeof(*r));
}

static size_t curl_write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t total = size * nmemb;
    bw_strbuf_t *sb = (bw_strbuf_t *)userp;
    if (!bw_sb_append_n(sb, (const char *)contents, total)) return 0;
    return total;
}

static void trim_trailing_slash(char *s) {
    size_t n = strlen(s);
    while (n > 0 && s[n - 1] == '/') s[--n] = '\0';
}

void bw_api_resolve_urls(const char *server_url,
                         char *api_base, size_t api_cap,
                         char *identity_base, size_t id_cap) {
    const char *base = (server_url && server_url[0]) ? server_url : BW_DEFAULT_SERVER;
    char clean[512];
    snprintf(clean, sizeof(clean), "%s", base);
    trim_trailing_slash(clean);

    if (strcmp(clean, "https://vault.bitwarden.com") == 0 ||
        strcmp(clean, "https://bitwarden.com") == 0) {
        snprintf(api_base, api_cap, "https://api.bitwarden.com");
        snprintf(identity_base, id_cap, "https://identity.bitwarden.com");
    } else if (strcmp(clean, "https://vault.bitwarden.eu") == 0 ||
               strcmp(clean, "https://bitwarden.eu") == 0) {
        snprintf(api_base, api_cap, "https://api.bitwarden.eu");
        snprintf(identity_base, id_cap, "https://identity.bitwarden.eu");
    } else {
        snprintf(api_base, api_cap, "%s/api", clean);
        snprintf(identity_base, id_cap, "%s/identity", clean);
    }
}

static const char *extract_bw_error(const bw_json_val_t *root) {
    if (!root || root->type != BW_JSON_OBJECT) return NULL;
    const bw_json_val_t *em = bw_json_obj_get_ci(root, "ErrorModel");
    if (em && em->type == BW_JSON_OBJECT) {
        const char *m = bw_json_as_str(bw_json_obj_get_ci(em, "Message"));
        if (m && m[0]) return m;
    }
    const char *desc = bw_json_as_str(bw_json_obj_get_ci(root, "error_description"));
    if (desc && desc[0]) return desc;
    const char *msg = bw_json_as_str(bw_json_obj_get_ci(root, "message"));
    if (msg && msg[0]) return msg;
    return bw_json_as_str(bw_json_obj_get_ci(root, "error"));
}

static void free_curl_headers(struct curl_slist *headers) {
    for (struct curl_slist *n = headers; n; n = n->next) {
        if (n->data) bw_memzero(n->data, strlen(n->data));
    }
    curl_slist_free_all(headers);
}

static bw_api_http_fn g_http_transport = NULL;
static void *g_http_transport_ctx = NULL;

void bw_api_set_http_transport(bw_api_http_fn fn, void *ctx) {
    g_http_transport = fn;
    g_http_transport_ctx = ctx;
}

static bool http_request(const char *method,
                         const char *url,
                         const char *content_type,
                         const char *bearer_token,
                         const char *extra_header,
                         const char *body,
                         bw_http_resp_t *out) {
    memset(out, 0, sizeof(*out));
    if (g_http_transport) {
        return g_http_transport(g_http_transport_ctx, method, url, content_type,
                                bearer_token, extra_header, body,
                                &out->http_status, &out->body, &out->body_len,
                                out->error, sizeof(out->error));
    }
    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(out->error, sizeof(out->error), "curl_easy_init failed");
        return false;
    }

    bw_strbuf_t sb;
    bw_sb_init(&sb);
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Accept: application/json");
    headers = curl_slist_append(headers, "Bitwarden-Client-Name: browser");
    headers = curl_slist_append(headers, "Bitwarden-Client-Version: 2026.2.0");
    headers = curl_slist_append(headers, "Device-Type: 2"); /* as the official clients send */
    if (content_type) {
        char hbuf[256];
        snprintf(hbuf, sizeof(hbuf), "Content-Type: %s", content_type);
        headers = curl_slist_append(headers, hbuf);
    }
    if (bearer_token) {
        bw_strbuf_t auth;
        bw_sb_init(&auth);
        bw_sb_append(&auth, "Authorization: Bearer ");
        bw_sb_append(&auth, bearer_token);
        if (!auth.oom && auth.buf) headers = curl_slist_append(headers, auth.buf);
        if (auth.buf) bw_memzero(auth.buf, auth.len);
        bw_sb_free(&auth);
    }
    if (extra_header) headers = curl_slist_append(headers, extra_header);

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sb);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Ladybird-Bitwarden-FilC/2.0.0");
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    if (strcmp(method, "POST") == 0) {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)(body ? strlen(body) : 0));
    } else if (strcmp(method, "PUT") == 0) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "PUT");
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)(body ? strlen(body) : 0));
    } else if (strcmp(method, "DELETE") == 0) {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "DELETE");
    }

    CURLcode res = curl_easy_perform(curl);
    if (res != CURLE_OK) {
        snprintf(out->error, sizeof(out->error), "%s", curl_easy_strerror(res));
        free_curl_headers(headers);
        curl_easy_cleanup(curl);
        if (sb.buf) bw_memzero(sb.buf, sb.len);
        bw_sb_free(&sb);
        return false;
    }

    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &out->http_status);
    free_curl_headers(headers);
    curl_easy_cleanup(curl);

    if (sb.oom) {
        if (sb.buf) bw_memzero(sb.buf, sb.len);
        bw_sb_free(&sb);
        snprintf(out->error, sizeof(out->error), "out of memory");
        return false;
    }
    out->body = sb.buf ? sb.buf : bw_strdup("");
    out->body_len = sb.len;
    return true;
}

static bool append_pct_encoded(bw_strbuf_t *sb, const char *s) {
    static const char HEX[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            if (!bw_sb_append_ch(sb, (char)c)) return false;
        } else {
            char enc[4] = { '%', HEX[c >> 4], HEX[c & 0x0F], '\0' };
            if (!bw_sb_append_n(sb, enc, 3)) return false;
        }
    }
    return true;
}

static bool append_form_kv(bw_strbuf_t *sb, const char *k, const char *v) {
    if (sb->len > 0 && !bw_sb_append_ch(sb, '&')) return false;
    return append_pct_encoded(sb, k) && bw_sb_append_ch(sb, '=') && append_pct_encoded(sb, v);
}

bool bw_api_prelogin(const char *server_url,
                     const char *email,
                     bw_kdf_params_t *out_kdf,
                     char *err_buf, size_t err_cap) {
    if (!email || !out_kdf) return false;
    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[600];
    snprintf(url, sizeof(url), "%s/accounts/prelogin", id_base);

    bw_strbuf_t req;
    bw_sb_init(&req);
    bw_sb_append(&req, "{\"email\":");
    bw_sb_append_json_str(&req, email);
    bw_sb_append_ch(&req, '}');

    bw_http_resp_t resp;
    bool ok = http_request("POST", url, "application/json", NULL, NULL, req.buf, &resp);
    bw_sb_free(&req);
    if (!ok) {
        if (err_buf) snprintf(err_buf, err_cap, "prelogin failed: %s", resp.error);
        bw_http_resp_free(&resp);
        return false;
    }
    if (resp.http_status < 200 || resp.http_status >= 300) {
        bw_json_val_t *er = bw_json_parse(resp.body, resp.body_len);
        const char *em = extract_bw_error(er);
        if (err_buf) snprintf(err_buf, err_cap, "prelogin HTTP %ld: %.160s", resp.http_status, em ? em : resp.body);
        bw_json_free(er);
        bw_http_resp_free(&resp);
        return false;
    }

    bw_json_val_t *root = bw_json_parse(resp.body, resp.body_len);
    bw_http_resp_free(&resp);
    if (!root || root->type != BW_JSON_OBJECT) {
        bw_json_free(root);
        if (err_buf) snprintf(err_buf, err_cap, "invalid prelogin JSON");
        return false;
    }

    out_kdf->kdf = (bw_kdf_type_t)bw_json_as_i64(bw_json_obj_get_ci(root, "kdf"), 0);
    out_kdf->iterations = (int)bw_json_as_i64(bw_json_obj_get_ci(root, "kdfIterations"), 600000);
    out_kdf->memory_mb = (int)bw_json_as_i64(bw_json_obj_get_ci(root, "kdfMemory"), 64);
    out_kdf->parallelism = (int)bw_json_as_i64(bw_json_obj_get_ci(root, "kdfParallelism"), 4);

    bw_json_free(root);
    return true;
}

static bool parse_token_response(const bw_http_resp_t *resp, bw_login_resp_t *out_resp) {
    bw_json_val_t *root = bw_json_parse(resp->body, resp->body_len);
    if (!root || root->type != BW_JSON_OBJECT) {
        snprintf(out_resp->error, sizeof(out_resp->error), "HTTP %ld: %.160s", resp->http_status, resp->body);
        bw_json_free(root);
        return false;
    }

    const bw_json_val_t *tfa = bw_json_obj_get_ci(root, "TwoFactorProviders");
    if (tfa && tfa->type == BW_JSON_ARRAY && bw_json_arr_len(tfa) > 0) {
        out_resp->two_factor_required = true;
        bw_strbuf_t psb;
        bw_sb_init(&psb);
        for (size_t i = 0; i < bw_json_arr_len(tfa); i++) {
            const bw_json_val_t *p = bw_json_arr_get(tfa, i);
            if (i > 0) bw_sb_append(&psb, ",");
            const char *ps = bw_json_as_str(p);
            if (ps) bw_sb_append(&psb, ps);
            else bw_sb_appendf(&psb, "%lld", (long long)bw_json_as_i64(p, 0));
        }
        snprintf(out_resp->two_factor_providers, sizeof(out_resp->two_factor_providers),
                 "%s", psb.buf ? psb.buf : "0");
        bw_sb_free(&psb);
        snprintf(out_resp->error, sizeof(out_resp->error),
                 "Two-factor code required (provider %s)", out_resp->two_factor_providers);
        bw_json_free(root);
        return false;
    }

    const char *err_code = bw_json_as_str(bw_json_obj_get_ci(root, "error"));
    const char *err_desc = extract_bw_error(root);
    if (resp->http_status < 200 || resp->http_status >= 300) {
        if ((err_code && bw_str_contains_ci(err_code, "device_error")) ||
            (err_desc && (bw_str_contains_ci(err_desc, "new device") ||
                          bw_str_contains_ci(err_desc, "newdeviceotp")))) {
            out_resp->new_device_otp_required = true;
            snprintf(out_resp->error, sizeof(out_resp->error),
                     "New device verification required: enter the email OTP code.");
        } else {
            snprintf(out_resp->error, sizeof(out_resp->error), "HTTP %ld: %s",
                     resp->http_status, err_desc ? err_desc : resp->body);
        }
        bw_json_free(root);
        return false;
    }

    const char *at = bw_json_as_str(bw_json_obj_get_ci(root, "access_token"));
    const char *rt = bw_json_as_str(bw_json_obj_get_ci(root, "refresh_token"));
    const char *key = bw_json_as_str(bw_json_obj_get_ci(root, "Key"));
    const char *priv = bw_json_as_str(bw_json_obj_get_ci(root, "PrivateKey"));

    if (!at || !key) {
        snprintf(out_resp->error, sizeof(out_resp->error), "missing access_token or Key in response");
        bw_json_free(root);
        return false;
    }

    out_resp->access_token = bw_strdup(at);
    out_resp->refresh_token = rt ? bw_strdup(rt) : NULL;
    out_resp->protected_sym_key = bw_strdup(key);
    out_resp->protected_private_key = priv ? bw_strdup(priv) : NULL;
    out_resp->kdf.kdf = (bw_kdf_type_t)bw_json_as_i64(bw_json_obj_get_ci(root, "Kdf"), 0);
    out_resp->kdf.iterations = (int)bw_json_as_i64(bw_json_obj_get_ci(root, "KdfIterations"), 600000);
    out_resp->kdf.memory_mb = (int)bw_json_as_i64(bw_json_obj_get_ci(root, "KdfMemory"), 64);
    out_resp->kdf.parallelism = (int)bw_json_as_i64(bw_json_obj_get_ci(root, "KdfParallelism"), 4);

    bw_json_free(root);
    return true;
}

bool bw_api_login_password(const char *server_url,
                           const char *email,
                           const char *master_password_hash,
                           const char *device_id,
                           int two_factor_provider,
                           const char *two_factor_token,
                           const char *new_device_otp,
                           bw_login_resp_t *out_resp) {
    memset(out_resp, 0, sizeof(*out_resp));
    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[600];
    snprintf(url, sizeof(url), "%s/connect/token", id_base);

    bw_strbuf_t form;
    bw_sb_init(&form);
    append_form_kv(&form, "scope", "api offline_access");
    append_form_kv(&form, "client_id", "browser");
    append_form_kv(&form, "deviceType", "2");
    append_form_kv(&form, "deviceIdentifier", device_id ? device_id : "ladybird-filc-0001");
    append_form_kv(&form, "deviceName", "Ladybird-FilC");
    append_form_kv(&form, "grant_type", "password");
    append_form_kv(&form, "username", email);
    append_form_kv(&form, "password", master_password_hash);
    if (two_factor_provider >= 0 && two_factor_token && two_factor_token[0]) {
        char pbuf[16];
        snprintf(pbuf, sizeof(pbuf), "%d", two_factor_provider);
        append_form_kv(&form, "twoFactorProvider", pbuf);
        append_form_kv(&form, "twoFactorToken", two_factor_token);
        append_form_kv(&form, "twoFactorRemember", "0");
    }
    if (new_device_otp && new_device_otp[0]) {
        append_form_kv(&form, "newDeviceOtp", new_device_otp);
    }

    char *email_b64 = bw_b64url_encode((const uint8_t *)email, strlen(email));
    char auth_email_hdr[512];
    snprintf(auth_email_hdr, sizeof(auth_email_hdr), "Auth-Email: %s", email_b64 ? email_b64 : "");
    free(email_b64);

    bw_http_resp_t resp;
    bool ok = http_request("POST", url, "application/x-www-form-urlencoded",
                           NULL, auth_email_hdr, form.buf, &resp);
    if (form.buf) bw_memzero(form.buf, form.len);
    bw_sb_free(&form);

    if (!ok) {
        snprintf(out_resp->error, sizeof(out_resp->error), "token request failed: %s", resp.error);
        bw_http_resp_free(&resp);
        return false;
    }
    bool parsed = parse_token_response(&resp, out_resp);
    bw_http_resp_free(&resp);
    return parsed;
}

const char *bw_2fa_provider_name(int provider) {
    switch (provider) {
        case 0: return "Authenticator app";
        case 1: return "Email";
        case 2: return "Duo";
        case 3: return "YubiKey OTP";
        case 4: return "U2F";
        case 6: return "Duo (organization)";
        case 7: return "WebAuthn / passkey";
        default: return "Unknown";
    }
}

bool bw_2fa_provider_supported(int provider) {
    return provider == 0 || provider == 1 || provider == 3;
}

size_t bw_2fa_parse_providers(const char *list, int *out, size_t cap) {
    size_t n = 0;
    const char *p = list;
    while (p && *p && n < cap) {
        while (*p == ' ') p++;
        if (*p >= '0' && *p <= '9') {
            int prov = atoi(p);
            bool dup = false;
            for (size_t i = 0; i < n; i++) dup = dup || out[i] == prov;
            if (bw_2fa_provider_supported(prov) && !dup) out[n++] = prov;
        }
        p = strchr(p, ',');
        if (p) p++;
    }
    return n;
}

bool bw_api_send_email_2fa(const char *server_url,
                           const char *email,
                           const char *master_password_hash,
                           char *err_buf, size_t err_cap) {
    if (!email || !master_password_hash) return false;
    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[600];
    snprintf(url, sizeof(url), "%s/two-factor/send-email-login", api_base);

    bw_strbuf_t req;
    bw_sb_init(&req);
    bw_sb_append(&req, "{\"email\":");
    bw_sb_append_json_str(&req, email);
    bw_sb_append(&req, ",\"masterPasswordHash\":");
    bw_sb_append_json_str(&req, master_password_hash);
    bw_sb_append_ch(&req, '}');
    if (req.oom || !req.buf) {
        if (req.buf) bw_memzero(req.buf, req.len);
        bw_sb_free(&req);
        if (err_buf) snprintf(err_buf, err_cap, "out of memory");
        return false;
    }

    bw_http_resp_t resp;
    bool ok = http_request("POST", url, "application/json", NULL, NULL, req.buf, &resp);
    bw_memzero(req.buf, req.len);
    bw_sb_free(&req);
    if (!ok || resp.http_status < 200 || resp.http_status >= 300) {
        if (err_buf) snprintf(err_buf, err_cap, "send-email-login HTTP %ld: %.140s",
                              resp.http_status, resp.error[0] ? resp.error : (resp.body ? resp.body : ""));
        bw_http_resp_free(&resp);
        return false;
    }
    bw_http_resp_free(&resp);
    return true;
}

bool bw_api_login_apikey(const char *server_url,
                         const char *client_id,
                         const char *client_secret,
                         const char *device_id,
                         bw_login_resp_t *out_resp) {
    memset(out_resp, 0, sizeof(*out_resp));
    if (!client_id || !client_secret) return false;
    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[600];
    snprintf(url, sizeof(url), "%s/connect/token", id_base);

    bw_strbuf_t form;
    bw_sb_init(&form);
    append_form_kv(&form, "scope", "api");
    append_form_kv(&form, "grant_type", "client_credentials");
    append_form_kv(&form, "client_id", client_id);
    append_form_kv(&form, "client_secret", client_secret);
    append_form_kv(&form, "deviceType", "2");
    append_form_kv(&form, "deviceIdentifier", device_id ? device_id : "ladybird-filc-0001");
    append_form_kv(&form, "deviceName", "Ladybird-FilC");

    bw_http_resp_t resp;
    bool ok = http_request("POST", url, "application/x-www-form-urlencoded",
                           NULL, NULL, form.buf, &resp);
    if (form.buf) bw_memzero(form.buf, form.len);
    bw_sb_free(&form);

    if (!ok) {
        snprintf(out_resp->error, sizeof(out_resp->error), "API key login failed: %s", resp.error);
        bw_http_resp_free(&resp);
        return false;
    }
    bool parsed = parse_token_response(&resp, out_resp);
    bw_http_resp_free(&resp);
    return parsed;
}

bw_refresh_status_t bw_api_refresh_token(const char *server_url,
                                         const char *refresh_token,
                                         char **out_access_token,
                                         char **out_refresh_token,
                                         char *err_buf, size_t err_cap) {
    if (!refresh_token || !out_access_token) return BW_REFRESH_ERR;
    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[600];
    snprintf(url, sizeof(url), "%s/connect/token", id_base);

    bw_strbuf_t form;
    bw_sb_init(&form);
    append_form_kv(&form, "grant_type", "refresh_token");
    append_form_kv(&form, "client_id", "browser");
    append_form_kv(&form, "refresh_token", refresh_token);

    bw_http_resp_t resp;
    bool ok = http_request("POST", url, "application/x-www-form-urlencoded",
                           NULL, NULL, form.buf, &resp);
    if (form.buf) bw_memzero(form.buf, form.len);
    bw_sb_free(&form);

    if (!ok || resp.http_status < 200 || resp.http_status >= 300) {
        bw_refresh_status_t st = BW_REFRESH_ERR;
        if (ok && resp.body && resp.body_len > 0) {
            bw_json_val_t *eroot = bw_json_parse(resp.body, resp.body_len);
            if (eroot) {
                const char *e = bw_json_as_str(bw_json_obj_get_ci(eroot, "error"));
                if (e && strcmp(e, "invalid_grant") == 0) st = BW_REFRESH_INVALID_GRANT;
                bw_json_free(eroot);
            }
        }
        if (err_buf) snprintf(err_buf, err_cap, "refresh HTTP %ld: %s",
                              resp.http_status, resp.error[0] ? resp.error : (resp.body ? resp.body : ""));
        bw_http_resp_free(&resp);
        return st;
    }

    bw_json_val_t *root = bw_json_parse(resp.body, resp.body_len);
    bw_http_resp_free(&resp);
    if (!root) return BW_REFRESH_ERR;

    const char *at = bw_json_as_str(bw_json_obj_get_ci(root, "access_token"));
    const char *rt = bw_json_as_str(bw_json_obj_get_ci(root, "refresh_token"));
    if (!at) { bw_json_free(root); return BW_REFRESH_ERR; }
    *out_access_token = bw_strdup(at);
    if (out_refresh_token && rt) *out_refresh_token = bw_strdup(rt);
    bw_json_free(root);
    return BW_REFRESH_OK;
}

bw_api_status_t bw_api_sync(const char *server_url,
                            const char *access_token,
                            char **out_sync_json,
                            char *err_buf, size_t err_cap) {
    if (!access_token || !out_sync_json) return BW_API_ERR;
    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[600];
    snprintf(url, sizeof(url), "%s/sync?excludeDomains=false", api_base);

    bw_http_resp_t resp;
    bool ok = http_request("GET", url, NULL, access_token, NULL, NULL, &resp);
    if (!ok) {
        if (err_buf) snprintf(err_buf, err_cap, "sync failed: %s", resp.error);
        bw_http_resp_free(&resp);
        return BW_API_ERR;
    }
    if (resp.http_status < 200 || resp.http_status >= 300) {
        bw_api_status_t st = (resp.http_status == 401) ? BW_API_UNAUTHORIZED : BW_API_ERR;
        if (err_buf) snprintf(err_buf, err_cap, "sync HTTP %ld: %.160s", resp.http_status, resp.body);
        bw_http_resp_free(&resp);
        return st;
    }
    *out_sync_json = resp.body;
    resp.body = NULL;
    bw_http_resp_free(&resp);
    return BW_API_OK;
}

static char *build_login_cipher_json(const bw_symkey_t *user_key,
                                     const bw_cipher_t *orig,
                                     const bw_login_draft_t *draft) {
    if (!draft || !draft->name) return NULL;
    /* An item with its own key keeps it: every field is encrypted with the item key and
       the wrapped key goes back unchanged, so its attachments stay readable too. */
    const bool item_keyed = orig && orig->key_enc && orig->item_key.valid;
    if (item_keyed) user_key = &orig->item_key;
    char *enc_name = bw_encrypt_encstring_str(draft->name, user_key);
    char *enc_user = (draft->username && draft->username[0]) ? bw_encrypt_encstring_str(draft->username, user_key) : NULL;
    char *enc_pass = (draft->password && draft->password[0]) ? bw_encrypt_encstring_str(draft->password, user_key) : NULL;
    char *enc_totp = (draft->totp && draft->totp[0]) ? bw_encrypt_encstring_str(draft->totp, user_key) : NULL;
    char *enc_uri = (draft->uri && draft->uri[0]) ? bw_encrypt_encstring_str(draft->uri, user_key) : NULL;
    char *enc_notes = (draft->notes && draft->notes[0]) ? bw_encrypt_encstring_str(draft->notes, user_key) : NULL;
    if (!enc_name) {
        free(enc_user); free(enc_pass); free(enc_totp); free(enc_uri); free(enc_notes);
        return NULL;
    }

    bw_strbuf_t body;
    bw_sb_init(&body);
    bw_sb_append(&body, "{\"type\":1,\"name\":");
    bw_sb_append_json_str(&body, enc_name);
    if (item_keyed) {
        bw_sb_append(&body, ",\"key\":");
        bw_sb_append_json_str(&body, orig->key_enc);
    }
    if (orig && orig->folder_id && orig->folder_id[0]) {
        bw_sb_append(&body, ",\"folderId\":");
        bw_sb_append_json_str(&body, orig->folder_id);
    }
    if (orig && orig->org_id && orig->org_id[0]) {
        bw_sb_append(&body, ",\"organizationId\":");
        bw_sb_append_json_str(&body, orig->org_id);
    }
    if (orig && orig->reprompt != 0) {
        bw_sb_appendf(&body, ",\"reprompt\":%d", orig->reprompt);
    }
    if (orig && orig->collection_id_count > 0 && orig->collection_ids) {
        bw_sb_append(&body, ",\"collectionIds\":[");
        for (size_t ci = 0; ci < orig->collection_id_count; ci++) {
            if (ci > 0) bw_sb_append_ch(&body, ',');
            bw_sb_append_json_str(&body, orig->collection_ids[ci]);
        }
        bw_sb_append_ch(&body, ']');
    }
    if (enc_notes) {
        bw_sb_append(&body, ",\"notes\":");
        bw_sb_append_json_str(&body, enc_notes);
    } else {
        bw_sb_append(&body, ",\"notes\":null");
    }
    bw_sb_appendf(&body, ",\"favorite\":%s,\"login\":{\"username\":", draft->favorite ? "true" : "false");
    if (enc_user) bw_sb_append_json_str(&body, enc_user); else bw_sb_append(&body, "null");
    bw_sb_append(&body, ",\"password\":");
    if (enc_pass) bw_sb_append_json_str(&body, enc_pass); else bw_sb_append(&body, "null");
    bw_sb_append(&body, ",\"totp\":");
    if (enc_totp) bw_sb_append_json_str(&body, enc_totp); else bw_sb_append(&body, "null");

    /* Preserve primary URI + any additional URIs (uris[1..]) on edit */
    bw_sb_append(&body, ",\"uris\":[");
    bool wrote_uri = false;
    if (enc_uri) {
        int m0 = (orig && orig->uri_count > 0) ? orig->uris[0].match_type : BW_URI_MATCH_DEFAULT;
        if (m0 >= 0) bw_sb_appendf(&body, "{\"match\":%d,\"uri\":", m0);
        else bw_sb_append(&body, "{\"match\":null,\"uri\":");
        bw_sb_append_json_str(&body, enc_uri);
        bw_sb_append_ch(&body, '}');
        wrote_uri = true;
    }
    if (orig && orig->uri_count > 1) {
        for (size_t u = 1; u < orig->uri_count; u++) {
            if (!orig->uris[u].uri) continue;
            char *eu = bw_encrypt_encstring_str(orig->uris[u].uri, user_key);
            if (!eu) continue;
            if (wrote_uri) bw_sb_append_ch(&body, ',');
            if (orig->uris[u].match_type >= 0) bw_sb_appendf(&body, "{\"match\":%d,\"uri\":", orig->uris[u].match_type);
            else bw_sb_append(&body, "{\"match\":null,\"uri\":");
            bw_sb_append_json_str(&body, eu);
            bw_sb_append_ch(&body, '}');
            free(eu);
            wrote_uri = true;
        }
    }
    bw_sb_append(&body, "]}");

    /* Preserve custom fields (including linkedId) on edit */
    if (orig && orig->field_count > 0) {
        bw_sb_append(&body, ",\"fields\":[");
        bool wf = false;
        for (size_t fi = 0; fi < orig->field_count; fi++) {
            char *efn = orig->fields[fi].name ? bw_encrypt_encstring_str(orig->fields[fi].name, user_key) : NULL;
            char *efv = orig->fields[fi].value ? bw_encrypt_encstring_str(orig->fields[fi].value, user_key) : NULL;
            if (wf) bw_sb_append_ch(&body, ',');
            bw_sb_appendf(&body, "{\"type\":%d,\"name\":", orig->fields[fi].type);
            if (efn) bw_sb_append_json_str(&body, efn); else bw_sb_append(&body, "null");
            bw_sb_append(&body, ",\"value\":");
            if (efv) bw_sb_append_json_str(&body, efv); else bw_sb_append(&body, "null");
            if (orig->fields[fi].has_linked_id) {
                bw_sb_appendf(&body, ",\"linkedId\":%d", orig->fields[fi].linked_id);
            } else {
                bw_sb_append(&body, ",\"linkedId\":null");
            }
            bw_sb_append_ch(&body, '}');
            free(efn); free(efv);
            wf = true;
        }
        bw_sb_append_ch(&body, ']');
    }
    bw_sb_append_ch(&body, '}');

    free(enc_name); free(enc_user); free(enc_pass); free(enc_totp); free(enc_uri); free(enc_notes);
    return body.oom ? (bw_sb_free(&body), (char *)NULL) : body.buf;
}

bw_api_status_t bw_api_create_login_cipher(const char *server_url,
                                           const char *access_token,
                                           const bw_symkey_t *user_key,
                                           const bw_login_draft_t *draft,
                                           char *err_buf, size_t err_cap) {
    if (!access_token || !user_key || !user_key->valid || !draft || !draft->name) return BW_API_ERR;
    char *body = build_login_cipher_json(user_key, NULL, draft);
    if (!body) return BW_API_ERR;

    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[600];
    snprintf(url, sizeof(url), "%s/ciphers", api_base);

    bw_http_resp_t resp;
    bool ok = http_request("POST", url, "application/json", access_token, NULL, body, &resp);
    bw_memzero(body, strlen(body));
    free(body);
    if (!ok || resp.http_status < 200 || resp.http_status >= 300) {
        bw_api_status_t st = (ok && resp.http_status == 401) ? BW_API_UNAUTHORIZED : BW_API_ERR;
        if (err_buf) snprintf(err_buf, err_cap, "create cipher HTTP %ld: %.140s",
                              resp.http_status, resp.error[0] ? resp.error : (resp.body ? resp.body : ""));
        bw_http_resp_free(&resp);
        return st;
    }
    bw_http_resp_free(&resp);
    return BW_API_OK;
}

bw_api_status_t bw_api_update_login_cipher(const char *server_url,
                                           const char *access_token,
                                           const bw_symkey_t *user_key,
                                           const bw_cipher_t *orig,
                                           const bw_login_draft_t *draft,
                                           char *err_buf, size_t err_cap) {
    if (!access_token || !user_key || !user_key->valid || !orig || !orig->id || !draft || !draft->name) return BW_API_ERR;
    char *body = build_login_cipher_json(user_key, orig, draft);
    if (!body) return BW_API_ERR;

    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[640];
    snprintf(url, sizeof(url), "%s/ciphers/%s", api_base, orig->id);

    bw_http_resp_t resp;
    bool ok = http_request("PUT", url, "application/json", access_token, NULL, body, &resp);
    bw_memzero(body, strlen(body));
    free(body);
    if (!ok || resp.http_status < 200 || resp.http_status >= 300) {
        bw_api_status_t st = (ok && resp.http_status == 401) ? BW_API_UNAUTHORIZED : BW_API_ERR;
        if (err_buf) snprintf(err_buf, err_cap, "update cipher HTTP %ld: %.140s",
                              resp.http_status, resp.error[0] ? resp.error : (resp.body ? resp.body : ""));
        bw_http_resp_free(&resp);
        return st;
    }
    bw_http_resp_free(&resp);
    return BW_API_OK;
}

/* Soft-delete (moves cipher to Bitwarden Trash instead of permanent destruction) */
bw_api_status_t bw_api_soft_delete_cipher(const char *server_url,
                                          const char *access_token,
                                          const char *cipher_id,
                                          char *err_buf, size_t err_cap) {
    if (!access_token || !cipher_id || !cipher_id[0]) return BW_API_ERR;
    char api_base[512], id_base[512];
    bw_api_resolve_urls(server_url, api_base, sizeof(api_base), id_base, sizeof(id_base));
    char url[640];
    snprintf(url, sizeof(url), "%s/ciphers/%s/delete", api_base, cipher_id);

    bw_http_resp_t resp;
    bool ok = http_request("PUT", url, "application/json", access_token, NULL, "{}", &resp);
    if (!ok || resp.http_status < 200 || resp.http_status >= 300) {
        bw_api_status_t st = (ok && resp.http_status == 401) ? BW_API_UNAUTHORIZED : BW_API_ERR;
        if (err_buf) snprintf(err_buf, err_cap, "trash cipher HTTP %ld: %.140s",
                              resp.http_status, resp.error[0] ? resp.error : (resp.body ? resp.body : ""));
        bw_http_resp_free(&resp);
        return st;
    }
    bw_http_resp_free(&resp);
    return BW_API_OK;
}
