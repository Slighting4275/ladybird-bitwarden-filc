#ifndef BW_CRYPTO_H
#define BW_CRYPTO_H

#include "bw_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

void bw_memzero(void *ptr, size_t len);
void bw_free_secret(char *s);

char *bw_b64_encode(const uint8_t *data, size_t len);
uint8_t *bw_b64_decode(const char *b64, size_t *out_len);
char *bw_b64url_encode(const uint8_t *data, size_t len);
uint8_t *bw_b32_decode(const char *b32, size_t *out_len);

bool bw_derive_master_key(const char *password,
                          const char *email,
                          const bw_kdf_params_t *kdf,
                          uint8_t out_key[BW_KEY_LEN]);

char *bw_derive_master_password_hash(const uint8_t master_key[BW_KEY_LEN],
                                     const char *password);

bool bw_stretch_master_key(const uint8_t master_key[BW_KEY_LEN],
                           bw_symkey_t *out_stretched);

bool bw_decrypt_encstring_bytes(const char *enc_str,
                                const bw_symkey_t *symkey,
                                const uint8_t *rsa_priv_der,
                                size_t rsa_priv_der_len,
                                uint8_t **out_plain,
                                size_t *out_plain_len);

char *bw_decrypt_encstring_str(const char *enc_str,
                               const bw_symkey_t *symkey,
                               const uint8_t *rsa_priv_der,
                               size_t rsa_priv_der_len);

char *bw_encrypt_encstring_bytes(const uint8_t *plain,
                                 size_t plain_len,
                                 const bw_symkey_t *symkey);

char *bw_encrypt_encstring_str(const char *plain,
                               const bw_symkey_t *symkey);

bool bw_unwrap_user_key(const char *protected_sym_key,
                        const bw_symkey_t *stretched_master_key,
                        bw_symkey_t *out_user_key);

bool bw_generate_symkey(bw_symkey_t *out_key);
char *bw_generate_uuid_v4(void);

bool bw_totp_generate(const char *totp_spec,
                      time_t now,
                      char *out_code,
                      size_t out_code_cap,
                      int *out_remaining_sec,
                      int *out_period_sec);

char *bw_generate_password(size_t length,
                           bool use_upper,
                           bool use_lower,
                           bool use_digits,
                           bool use_symbols);

char *bw_generate_passphrase(size_t word_count,
                             char separator,
                             bool capitalize,
                             bool include_number);

#endif
