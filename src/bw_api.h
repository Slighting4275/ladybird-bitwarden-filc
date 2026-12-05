#ifndef BW_API_H
#define BW_API_H

#include "bw_types.h"

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    long http_status;
    char *body;
    size_t body_len;
    char error[256];
} bw_http_resp_t;

typedef struct {
    char *access_token;
    char *refresh_token;
    char *protected_sym_key;
    char *protected_private_key;
    bw_kdf_params_t kdf;
    bool two_factor_required;
    bool new_device_otp_required;
    char two_factor_providers[128];
    char error[256];
} bw_login_resp_t;

void bw_http_resp_free(bw_http_resp_t *r);
void bw_login_resp_free(bw_login_resp_t *r);

void bw_api_resolve_urls(const char *server_url,
                         char *api_base, size_t api_cap,
                         char *identity_base, size_t id_cap);

bool bw_api_prelogin(const char *server_url,
                     const char *email,
                     bw_kdf_params_t *out_kdf,
                     char *err_buf, size_t err_cap);

bool bw_api_login_password(const char *server_url,
                           const char *email,
                           const char *master_password_hash,
                           const char *device_id,
                           int two_factor_provider,
                           const char *two_factor_token,
                           const char *new_device_otp,
                           bw_login_resp_t *out_resp);

/* Bitwarden two-step login providers. Only the ones answered by typing a code can be
   completed here; Duo and WebAuthn need a browser flow this native client lacks. */
const char *bw_2fa_provider_name(int provider);
bool bw_2fa_provider_supported(int provider);

/* Parse the server's comma-separated provider list, keeping only supported providers.
   Returns how many were stored in out (at most cap). */
size_t bw_2fa_parse_providers(const char *list, int *out, size_t cap);

bool bw_api_send_email_2fa(const char *server_url,
                           const char *email,
                           const char *master_password_hash,
                           char *err_buf, size_t err_cap);

bool bw_api_login_apikey(const char *server_url,
                         const char *client_id,
                         const char *client_secret,
                         const char *device_id,
                         bw_login_resp_t *out_resp);

typedef enum {
    BW_REFRESH_OK = 0,
    BW_REFRESH_ERR = 1,
    BW_REFRESH_INVALID_GRANT = 2
} bw_refresh_status_t;

bw_refresh_status_t bw_api_refresh_token(const char *server_url,
                                         const char *refresh_token,
                                         char **out_access_token,
                                         char **out_refresh_token,
                                         char *err_buf, size_t err_cap);

typedef enum {
    BW_API_OK = 0,
    BW_API_ERR = 1,
    BW_API_UNAUTHORIZED = 2
} bw_api_status_t;

bw_api_status_t bw_api_sync(const char *server_url,
                            const char *access_token,
                            char **out_sync_json,
                            char *err_buf, size_t err_cap);

bw_api_status_t bw_api_create_login_cipher(const char *server_url,
                                           const char *access_token,
                                           const bw_symkey_t *user_key,
                                           const bw_login_draft_t *draft,
                                           char *err_buf, size_t err_cap);

bw_api_status_t bw_api_update_login_cipher(const char *server_url,
                                           const char *access_token,
                                           const bw_symkey_t *user_key,
                                           const bw_cipher_t *orig,
                                           const bw_login_draft_t *draft,
                                           char *err_buf, size_t err_cap);

bw_api_status_t bw_api_soft_delete_cipher(const char *server_url,
                                          const char *access_token,
                                          const char *cipher_id,
                                          char *err_buf, size_t err_cap);

/* Optional HTTP transport seam for in-process testing (NULL restores libcurl default). */
typedef bool (*bw_api_http_fn)(void *ctx,
                               const char *method,
                               const char *url,
                               const char *content_type,
                               const char *bearer_token,
                               const char *extra_header,
                               const char *body,
                               long *out_status,
                               char **out_body,
                               size_t *out_body_len,
                               char *err_buf, size_t err_cap);

void bw_api_set_http_transport(bw_api_http_fn fn, void *ctx);

#endif
