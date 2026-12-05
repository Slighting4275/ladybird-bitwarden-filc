#ifndef BW_TYPES_H
#define BW_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BW_APP_NAME "ladybird-bw"
#define BW_APP_VERSION "2.0.0"
#define BW_DEFAULT_SERVER "https://vault.bitwarden.com"
#define BW_DEFAULT_WEBDRIVER_PORT 9515
#define BW_DEFAULT_DEVTOOLS_PORT 6000

#define BW_KEY_LEN 32
#define BW_STRETCHED_KEY_LEN 64
#define BW_IV_LEN 16
#define BW_MAC_LEN 32

typedef enum {
    BW_KDF_PBKDF2_SHA256 = 0,
    BW_KDF_ARGON2ID = 1
} bw_kdf_type_t;

typedef enum {
    BW_CIPHER_LOGIN = 1,
    BW_CIPHER_SECURE_NOTE = 2,
    BW_CIPHER_CARD = 3,
    BW_CIPHER_IDENTITY = 4
} bw_cipher_type_t;

typedef enum {
    BW_URI_MATCH_DEFAULT = -1,
    BW_URI_MATCH_DOMAIN = 0,
    BW_URI_MATCH_HOST = 1,
    BW_URI_MATCH_STARTS_WITH = 2,
    BW_URI_MATCH_EXACT = 3,
    BW_URI_MATCH_REGEX = 4,
    BW_URI_MATCH_NEVER = 5
} bw_uri_match_t;

typedef enum {
    BW_FIELD_TEXT = 0,
    BW_FIELD_HIDDEN = 1,
    BW_FIELD_BOOLEAN = 2,
    BW_FIELD_LINKED = 3
} bw_field_type_t;

typedef enum {
    BW_2FA_NONE = -1,
    BW_2FA_AUTHENTICATOR = 0,
    BW_2FA_EMAIL = 1,
    BW_2FA_YUBIKEY = 3
} bw_2fa_provider_t;

typedef struct {
    bw_kdf_type_t kdf;
    int iterations;
    int memory_mb;
    int parallelism;
} bw_kdf_params_t;

typedef struct {
    int vault_timeout_min;           /* 0 = never (default: unlock once per desktop session) */
    int clipboard_clear_sec;         /* 0 = never, default 30 */
    bw_uri_match_t default_uri_match; /* used by URIs with no rule; default Domain */
} bw_settings_t;

/* Sites Bitwarden treats as one for "Base domain" matching (google.com, youtube.com, ...):
   the account's own equivalent domains plus Bitwarden's global ones, from the sync. */
typedef struct {
    char **domains;           /* registrable domains, ASCII lowercase */
    size_t count;
} bw_domain_group_t;

typedef struct {
    uint8_t enc_key[BW_KEY_LEN];
    uint8_t mac_key[BW_KEY_LEN];
    bool has_mac_key;
    bool valid;
} bw_symkey_t;

typedef struct {
    char *uri;
    int match_type;
} bw_login_uri_t;

typedef struct {
    char *name;
    char *value;
    int type;
    bool has_linked_id;
    int linked_id;
} bw_custom_field_t;

typedef struct {
    const char *name;
    const char *uri;
    const char *username;
    const char *password;
    const char *totp;
    const char *notes;
    bool favorite;
} bw_login_draft_t;

typedef struct {
    char *id;
    char *org_id;
    char *folder_id;
    int type;
    bool favorite;
    int reprompt;
    char **collection_ids;
    size_t collection_id_count;
    char *name;
    char *notes;

    /* Type 1: Login */
    char *username;
    char *password;
    char *totp;
    bw_login_uri_t *uris;
    size_t uri_count;

    /* Type 3: Card */
    char *card_holder;
    char *card_brand;
    char *card_number;
    char *card_exp_month;
    char *card_exp_year;
    char *card_code;

    /* Type 4: Identity */
    char *id_title;
    char *id_first;
    char *id_middle;
    char *id_last;
    char *id_company;
    char *id_email;
    char *id_phone;
    char *id_address1;
    char *id_address2;
    char *id_address3;
    char *id_city;
    char *id_state;
    char *id_postal;
    char *id_country;
    char *id_username;
    char *id_ssn;
    char *id_passport;
    char *id_license;

    bw_custom_field_t *fields;
    size_t field_count;

    /* Item key ("cipher key encryption" in the official clients): the cipher's own key,
       which encrypts all its fields. key_enc is the server's copy, wrapped in the user or
       organization key, sent back unchanged on edit. NULL/invalid for older items. */
    char *key_enc;
    bw_symkey_t item_key;
} bw_cipher_t;

typedef struct {
    char *id;
    char *name;
} bw_folder_t;

typedef struct {
    char *org_id;
    bw_symkey_t key;
} bw_org_key_t;

typedef struct {
    char *server_url;
    char *email;
    char *device_id;
    char *access_token;
    char *refresh_token;
    char *protected_sym_key;
    char *protected_private_key;
    bw_kdf_params_t kdf;
    bw_settings_t settings;
    bw_symkey_t user_key;
    uint8_t *private_key_der;
    size_t private_key_der_len;
    bw_org_key_t *org_keys;
    size_t org_key_count;
    bw_folder_t *folders;
    size_t folder_count;
    bw_cipher_t *ciphers;
    size_t cipher_count;
    bw_domain_group_t *equiv_domains;
    size_t equiv_domain_count;
    bw_uri_match_t policy_uri_match; /* organization "Default URI match detection" policy, BW_URI_MATCH_DEFAULT = none */
    bool unlocked;
} bw_vault_t;

typedef struct {
    char *id;
    char *title;
    char *url;
} bw_browser_tab_t;

typedef struct {
    char *username_elem_id;
    char *password_elem_id;
    char *totp_elem_id;
    char *username_value;
    char *password_value;
} bw_form_fields_t;

typedef struct {
    size_t cipher_index;
    int score;
} bw_match_t;

#endif
