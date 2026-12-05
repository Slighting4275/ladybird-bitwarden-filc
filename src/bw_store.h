#ifndef BW_STORE_H
#define BW_STORE_H

#include "bw_types.h"

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    char *server_url;
    char *email;
    char *device_id;
    char *access_token_enc;
    char *refresh_token_enc;
    char *protected_sym_key;
    char *protected_private_key;
    char *sync_json_enc;
    bw_kdf_params_t kdf;
    bw_settings_t settings;
} bw_stored_account_t;

void bw_stored_account_free(bw_stored_account_t *acct);
char *bw_store_default_path(void);

bool bw_store_save(const char *db_path,
                   const bw_stored_account_t *acct,
                   char *err_buf, size_t err_cap);

bool bw_store_load(const char *db_path,
                   bw_stored_account_t *out_acct,
                   char *err_buf, size_t err_cap);

bool bw_store_clear(const char *db_path, char *err_buf, size_t err_cap);

#endif
