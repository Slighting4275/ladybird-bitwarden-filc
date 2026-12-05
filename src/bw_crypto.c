#include "bw_crypto.h"
#include "bw_json.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

void bw_memzero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        OPENSSL_cleanse(ptr, len);
    }
}

void bw_free_secret(char *s) {
    if (!s) return;
    bw_memzero(s, strlen(s));
    free(s);
}

static const char B64_TAB[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *bw_b64_encode(const uint8_t *data, size_t len) {
    size_t out_len = ((len + 2) / 3) * 4;
    char *out = malloc(out_len + 1);
    if (!out) return NULL;
    size_t i = 0, j = 0;
    while (i < len) {
        uint32_t a = data[i++];
        uint32_t b = (i < len) ? data[i++] : 0;
        uint32_t c = (i < len) ? data[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = B64_TAB[(triple >> 18) & 0x3F];
        out[j++] = B64_TAB[(triple >> 12) & 0x3F];
        out[j++] = B64_TAB[(triple >> 6) & 0x3F];
        out[j++] = B64_TAB[triple & 0x3F];
    }
    size_t mod = len % 3;
    if (mod == 1) {
        out[out_len - 1] = '=';
        out[out_len - 2] = '=';
    } else if (mod == 2) {
        out[out_len - 1] = '=';
    }
    out[out_len] = '\0';
    return out;
}

char *bw_b64url_encode(const uint8_t *data, size_t len) {
    char *s = bw_b64_encode(data, len);
    if (!s) return NULL;
    size_t n = strlen(s);
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '+') s[i] = '-';
        else if (s[i] == '/') s[i] = '_';
    }
    while (n > 0 && s[n - 1] == '=') {
        s[--n] = '\0';
    }
    return s;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

uint8_t *bw_b64_decode(const char *b64, size_t *out_len) {
    if (!b64 || !out_len) return NULL;
    size_t slen = strlen(b64);
    uint8_t *out = malloc((slen * 3) / 4 + 4);
    if (!out) return NULL;
    uint32_t buf = 0;
    int bits = 0;
    size_t n = 0;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)b64[i];
        if (c == '=' || isspace(c)) continue;
        int v = b64_val(c);
        if (v < 0) {
            bw_memzero(out, n);
            bw_memzero(&buf, sizeof(buf));
            free(out);
            return NULL;
        }
        buf = (buf << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n++] = (uint8_t)((buf >> bits) & 0xFF);
        }
    }
    *out_len = n;
    return out;
}

uint8_t *bw_b32_decode(const char *b32, size_t *out_len) {
    if (!b32 || !out_len) return NULL;
    size_t slen = strlen(b32);
    uint8_t *out = malloc((slen * 5) / 8 + 4);
    if (!out) return NULL;
    uint32_t buf = 0;
    int bits = 0;
    size_t n = 0;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)b32[i];
        if (c == '=' || c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n') continue;
        int v = -1;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a';
        else if (c >= '2' && c <= '7') v = c - '2' + 26;
        if (v < 0) {
            bw_memzero(out, n);
            bw_memzero(&buf, sizeof(buf));
            free(out);
            return NULL;
        }
        buf = (buf << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out[n++] = (uint8_t)((buf >> bits) & 0xFF);
        }
    }
    *out_len = n;
    return out;
}

static char *normalize_email(const char *email) {
    if (!email) return NULL;
    while (*email && isspace((unsigned char)*email)) email++;
    size_t len = strlen(email);
    while (len > 0 && isspace((unsigned char)email[len - 1])) len--;
    char *lower = malloc(len + 1);
    if (!lower) return NULL;
    for (size_t i = 0; i < len; i++) {
        lower[i] = (char)tolower((unsigned char)email[i]);
    }
    lower[len] = '\0';
    return lower;
}

bool bw_derive_master_key(const char *password,
                          const char *email,
                          const bw_kdf_params_t *kdf,
                          uint8_t out_key[BW_KEY_LEN]) {
    if (!password || !email || !kdf || !out_key) return false;
    char *norm_email = normalize_email(email);
    if (!norm_email) return false;
    size_t email_len = strlen(norm_email);
    size_t pass_len = strlen(password);
    bool ok = false;

    if (kdf->kdf == BW_KDF_PBKDF2_SHA256) {
        int iter = kdf->iterations > 0 ? kdf->iterations : 600000;
        if (PKCS5_PBKDF2_HMAC(password, (int)pass_len,
                              (const unsigned char *)norm_email, (int)email_len,
                              iter, EVP_sha256(), BW_KEY_LEN, out_key) == 1) {
            ok = true;
        }
    } else if (kdf->kdf == BW_KDF_ARGON2ID) {
        uint8_t salt_hash[SHA256_DIGEST_LENGTH];
        SHA256((const unsigned char *)norm_email, email_len, salt_hash);

        EVP_KDF *evp_kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
        if (evp_kdf) {
            EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(evp_kdf);
            if (kctx) {
                uint32_t iter = (uint32_t)(kdf->iterations > 0 ? kdf->iterations : 3);
                uint32_t mem_kib = (uint32_t)(kdf->memory_mb > 0 ? kdf->memory_mb : 64) * 1024u;
                uint32_t lanes = (uint32_t)(kdf->parallelism > 0 ? kdf->parallelism : 4);
                uint32_t threads = 1;
                uint32_t version = 0x13;

                OSSL_PARAM params[8];
                size_t p = 0;
                params[p++] = OSSL_PARAM_construct_octet_string(
                    OSSL_KDF_PARAM_PASSWORD, (void *)password, pass_len);
                params[p++] = OSSL_PARAM_construct_octet_string(
                    OSSL_KDF_PARAM_SALT, salt_hash, sizeof(salt_hash));
                params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter);
                params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem_kib);
                params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
                params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads);
                params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &version);
                params[p++] = OSSL_PARAM_construct_end();

                if (EVP_KDF_derive(kctx, out_key, BW_KEY_LEN, params) == 1) {
                    ok = true;
                }
                EVP_KDF_CTX_free(kctx);
            }
            EVP_KDF_free(evp_kdf);
        }
        bw_memzero(salt_hash, sizeof(salt_hash));
    }

    bw_memzero(norm_email, email_len);
    free(norm_email);
    return ok;
}

char *bw_derive_master_password_hash(const uint8_t master_key[BW_KEY_LEN],
                                     const char *password) {
    if (!master_key || !password) return NULL;
    uint8_t hash[BW_KEY_LEN];
    if (PKCS5_PBKDF2_HMAC((const char *)master_key, BW_KEY_LEN,
                          (const unsigned char *)password, (int)strlen(password),
                          1, EVP_sha256(), BW_KEY_LEN, hash) != 1) {
        return NULL;
    }
    char *b64 = bw_b64_encode(hash, sizeof(hash));
    bw_memzero(hash, sizeof(hash));
    return b64;
}

/* Bitwarden HKDF-Expand-SHA256 (direct expand without extract):
   T(1) = HMAC-SHA256(PRK, info || 0x01) */
static bool hkdf_expand_sha256_32(const uint8_t prk[BW_KEY_LEN],
                                  const char *info,
                                  uint8_t out[BW_KEY_LEN]) {
    size_t info_len = strlen(info);
    uint8_t msg[64];
    if (info_len + 1 > sizeof(msg)) return false;
    memcpy(msg, info, info_len);
    msg[info_len] = 0x01;
    unsigned int out_len = 0;
    unsigned char *res = HMAC(EVP_sha256(), prk, BW_KEY_LEN,
                              msg, info_len + 1, out, &out_len);
    bw_memzero(msg, sizeof(msg));
    return res != NULL && out_len == BW_KEY_LEN;
}

bool bw_stretch_master_key(const uint8_t master_key[BW_KEY_LEN],
                           bw_symkey_t *out_stretched) {
    if (!master_key || !out_stretched) return false;
    memset(out_stretched, 0, sizeof(*out_stretched));
    if (!hkdf_expand_sha256_32(master_key, "enc", out_stretched->enc_key)) return false;
    if (!hkdf_expand_sha256_32(master_key, "mac", out_stretched->mac_key)) {
        bw_memzero(out_stretched, sizeof(*out_stretched));
        return false;
    }
    out_stretched->has_mac_key = true;
    out_stretched->valid = true;
    return true;
}

static bool compute_bw_mac(const uint8_t mac_key[BW_KEY_LEN],
                           const uint8_t *iv, size_t iv_len,
                           const uint8_t *ct, size_t ct_len,
                           uint8_t out_mac[BW_MAC_LEN]) {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) return false;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!ctx) return false;

    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0);
    params[1] = OSSL_PARAM_construct_end();

    size_t out_len = 0;
    bool ok = EVP_MAC_init(ctx, mac_key, BW_KEY_LEN, params) == 1 &&
              (iv_len == 0 || EVP_MAC_update(ctx, iv, iv_len) == 1) &&
              EVP_MAC_update(ctx, ct, ct_len) == 1 &&
              EVP_MAC_final(ctx, out_mac, &out_len, BW_MAC_LEN) == 1 &&
              out_len == BW_MAC_LEN;
    EVP_MAC_CTX_free(ctx);
    return ok;
}

static bool decrypt_rsa_oaep(const uint8_t *ct, size_t ct_len,
                             const uint8_t *priv_der, size_t priv_der_len,
                             const EVP_MD *md,
                             uint8_t **out_plain, size_t *out_plain_len) {
    const unsigned char *p = priv_der;
    EVP_PKEY *pkey = d2i_AutoPrivateKey(NULL, &p, (long)priv_der_len);
    if (!pkey) return false;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return false;
    }

    bool ok = false;
    size_t plain_len = 0;
    if (EVP_PKEY_decrypt_init(ctx) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) == 1 &&
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) == 1 &&
        EVP_PKEY_decrypt(ctx, NULL, &plain_len, ct, ct_len) == 1) {
        uint8_t *buf = malloc(plain_len + 1);
        if (buf) {
            if (EVP_PKEY_decrypt(ctx, buf, &plain_len, ct, ct_len) == 1) {
                buf[plain_len] = 0;
                *out_plain = buf;
                *out_plain_len = plain_len;
                ok = true;
            } else {
                bw_memzero(buf, plain_len);
                free(buf);
            }
        }
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

bool bw_decrypt_encstring_bytes(const char *enc_str,
                                const bw_symkey_t *symkey,
                                const uint8_t *rsa_priv_der,
                                size_t rsa_priv_der_len,
                                uint8_t **out_plain,
                                size_t *out_plain_len) {
    if (!enc_str || !out_plain || !out_plain_len) return false;
    *out_plain = NULL;
    *out_plain_len = 0;

    const char *dot = strchr(enc_str, '.');
    if (!dot || dot == enc_str) return false;
    char *type_s = bw_strndup(enc_str, (size_t)(dot - enc_str));
    if (!type_s) return false;
    int enc_type = atoi(type_s);
    free(type_s);

    const char *rest = dot + 1;

    /* Symmetric AES-256-CBC types: 0 (no MAC) and 2 (HMAC-SHA256) */
    if (enc_type == 0 || enc_type == 2) {
        if (!symkey || !symkey->valid) return false;
        const char *p1 = strchr(rest, '|');
        if (!p1) return false;
        char *iv_b64 = bw_strndup(rest, (size_t)(p1 - rest));
        if (!iv_b64) return false;

        char *ct_b64 = NULL;
        char *mac_b64 = NULL;
        if (enc_type == 2) {
            const char *p2 = strchr(p1 + 1, '|');
            if (!p2) {
                free(iv_b64);
                return false;
            }
            ct_b64 = bw_strndup(p1 + 1, (size_t)(p2 - (p1 + 1)));
            mac_b64 = bw_strdup(p2 + 1);
            if (!ct_b64 || !mac_b64) {
                free(iv_b64);
                free(ct_b64);
                free(mac_b64);
                return false;
            }
        } else {
            ct_b64 = bw_strdup(p1 + 1);
            if (!ct_b64) {
                free(iv_b64);
                return false;
            }
        }

        size_t iv_len = 0, ct_len = 0, mac_len = 0;
        uint8_t *iv = bw_b64_decode(iv_b64, &iv_len);
        uint8_t *ct = bw_b64_decode(ct_b64, &ct_len);
        uint8_t *mac = mac_b64 ? bw_b64_decode(mac_b64, &mac_len) : NULL;
        free(iv_b64);
        free(ct_b64);
        free(mac_b64);

        bool ok = false;
        if (iv && ct && iv_len == BW_IV_LEN) {
            bool mac_ok = true;
            if (enc_type == 2) {
                if (!symkey->has_mac_key || !mac || mac_len != BW_MAC_LEN) {
                    mac_ok = false;
                } else {
                    uint8_t expected[BW_MAC_LEN];
                    if (!compute_bw_mac(symkey->mac_key, iv, iv_len, ct, ct_len, expected) ||
                        CRYPTO_memcmp(expected, mac, BW_MAC_LEN) != 0) {
                        mac_ok = false;
                    }
                    bw_memzero(expected, sizeof(expected));
                }
            }
            if (mac_ok) {
                EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
                if (cctx) {
                    uint8_t *plain = malloc(ct_len + BW_IV_LEN + 1);
                    if (plain) {
                        int out1 = 0, out2 = 0;
                        if (EVP_DecryptInit_ex(cctx, EVP_aes_256_cbc(), NULL,
                                               symkey->enc_key, iv) == 1 &&
                            EVP_DecryptUpdate(cctx, plain, &out1, ct, (int)ct_len) == 1 &&
                            EVP_DecryptFinal_ex(cctx, plain + out1, &out2) == 1) {
                            size_t total = (size_t)(out1 + out2);
                            plain[total] = 0;
                            *out_plain = plain;
                            *out_plain_len = total;
                            ok = true;
                        } else {
                            bw_memzero(plain, ct_len + BW_IV_LEN + 1);
                            free(plain);
                        }
                    }
                    EVP_CIPHER_CTX_free(cctx);
                }
            }
        }
        free(iv);
        free(ct);
        free(mac);
        return ok;
    }

    /* Asymmetric RSA-2048-OAEP types: 3 (SHA256), 4 (SHA1), 5 (SHA256+HMAC), 6 (SHA1+HMAC) */
    if (enc_type == 3 || enc_type == 4 || enc_type == 5 || enc_type == 6) {
        if (!rsa_priv_der || rsa_priv_der_len == 0) return false;
        const char *pipe = strchr(rest, '|');
        char *ct_b64 = pipe ? bw_strndup(rest, (size_t)(pipe - rest)) : bw_strdup(rest);
        if (!ct_b64) return false;
        size_t ct_len = 0;
        uint8_t *ct = bw_b64_decode(ct_b64, &ct_len);
        free(ct_b64);
        if (!ct) return false;

        if (enc_type == 5 || enc_type == 6) {
            if (!pipe || !symkey || !symkey->has_mac_key) {
                free(ct);
                return false;
            }
            size_t mac_len = 0;
            uint8_t *mac = bw_b64_decode(pipe + 1, &mac_len);
            uint8_t expected[BW_MAC_LEN];
            bool mac_ok = mac && mac_len == BW_MAC_LEN &&
                          compute_bw_mac(symkey->mac_key, NULL, 0, ct, ct_len, expected) &&
                          CRYPTO_memcmp(expected, mac, BW_MAC_LEN) == 0;
            bw_memzero(expected, sizeof(expected));
            free(mac);
            if (!mac_ok) {
                free(ct);
                return false;
            }
        }

        const EVP_MD *md = (enc_type == 3 || enc_type == 5) ? EVP_sha256() : EVP_sha1();
        bool ok = decrypt_rsa_oaep(ct, ct_len, rsa_priv_der, rsa_priv_der_len,
                                   md, out_plain, out_plain_len);
        free(ct);
        return ok;
    }

    return false;
}

char *bw_decrypt_encstring_str(const char *enc_str,
                               const bw_symkey_t *symkey,
                               const uint8_t *rsa_priv_der,
                               size_t rsa_priv_der_len) {
    uint8_t *plain = NULL;
    size_t len = 0;
    if (!bw_decrypt_encstring_bytes(enc_str, symkey, rsa_priv_der, rsa_priv_der_len,
                                    &plain, &len)) {
        return NULL;
    }
    return (char *)plain;
}

char *bw_encrypt_encstring_bytes(const uint8_t *plain,
                                 size_t plain_len,
                                 const bw_symkey_t *symkey) {
    if (!plain || !symkey || !symkey->valid || !symkey->has_mac_key) return NULL;
    uint8_t iv[BW_IV_LEN];
    if (RAND_bytes(iv, sizeof(iv)) != 1) return NULL;

    uint8_t *ct = malloc(plain_len + BW_IV_LEN + 16);
    if (!ct) return NULL;

    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    if (!cctx) {
        free(ct);
        return NULL;
    }
    int out1 = 0, out2 = 0;
    bool ok = EVP_EncryptInit_ex(cctx, EVP_aes_256_cbc(), NULL, symkey->enc_key, iv) == 1 &&
              EVP_EncryptUpdate(cctx, ct, &out1, plain, (int)plain_len) == 1 &&
              EVP_EncryptFinal_ex(cctx, ct + out1, &out2) == 1;
    EVP_CIPHER_CTX_free(cctx);
    if (!ok) {
        free(ct);
        return NULL;
    }

    size_t ct_len = (size_t)(out1 + out2);
    uint8_t mac[BW_MAC_LEN];
    if (!compute_bw_mac(symkey->mac_key, iv, sizeof(iv), ct, ct_len, mac)) {
        free(ct);
        return NULL;
    }

    char *iv_b64 = bw_b64_encode(iv, sizeof(iv));
    char *ct_b64 = bw_b64_encode(ct, ct_len);
    char *mac_b64 = bw_b64_encode(mac, sizeof(mac));
    free(ct);
    bw_memzero(mac, sizeof(mac));

    if (!iv_b64 || !ct_b64 || !mac_b64) {
        free(iv_b64);
        free(ct_b64);
        free(mac_b64);
        return NULL;
    }

    bw_strbuf_t sb;
    bw_sb_init(&sb);
    bw_sb_append(&sb, "2.");
    bw_sb_append(&sb, iv_b64);
    bw_sb_append_ch(&sb, '|');
    bw_sb_append(&sb, ct_b64);
    bw_sb_append_ch(&sb, '|');
    bw_sb_append(&sb, mac_b64);

    free(iv_b64);
    free(ct_b64);
    free(mac_b64);
    if (sb.oom) {
        if (sb.buf) bw_memzero(sb.buf, sb.len);
        bw_sb_free(&sb);
        return NULL;
    }
    return sb.buf;
}

char *bw_encrypt_encstring_str(const char *plain, const bw_symkey_t *symkey) {
    if (!plain) return NULL;
    return bw_encrypt_encstring_bytes((const uint8_t *)plain, strlen(plain), symkey);
}

bool bw_unwrap_user_key(const char *protected_sym_key,
                        const bw_symkey_t *stretched_master_key,
                        bw_symkey_t *out_user_key) {
    if (!protected_sym_key || !stretched_master_key || !out_user_key) return false;
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (!bw_decrypt_encstring_bytes(protected_sym_key, stretched_master_key,
                                    NULL, 0, &raw, &raw_len)) {
        return false;
    }
    memset(out_user_key, 0, sizeof(*out_user_key));
    bool ok = false;
    if (raw_len == BW_STRETCHED_KEY_LEN) {
        memcpy(out_user_key->enc_key, raw, BW_KEY_LEN);
        memcpy(out_user_key->mac_key, raw + BW_KEY_LEN, BW_KEY_LEN);
        out_user_key->has_mac_key = true;
        out_user_key->valid = true;
        ok = true;
    } else if (raw_len == BW_KEY_LEN) {
        memcpy(out_user_key->enc_key, raw, BW_KEY_LEN);
        out_user_key->has_mac_key = false;
        out_user_key->valid = true;
        ok = true;
    }
    bw_memzero(raw, raw_len);
    free(raw);
    return ok;
}

bool bw_generate_symkey(bw_symkey_t *out_key) {
    if (!out_key) return false;
    memset(out_key, 0, sizeof(*out_key));
    if (RAND_bytes(out_key->enc_key, BW_KEY_LEN) != 1 ||
        RAND_bytes(out_key->mac_key, BW_KEY_LEN) != 1) {
        bw_memzero(out_key, sizeof(*out_key));
        return false;
    }
    out_key->has_mac_key = true;
    out_key->valid = true;
    return true;
}

char *bw_generate_uuid_v4(void) {
    uint8_t b[16];
    if (RAND_bytes(b, sizeof(b)) != 1) return NULL;
    b[6] = (uint8_t)((b[6] & 0x0F) | 0x40);
    b[8] = (uint8_t)((b[8] & 0x3F) | 0x80);
    char *out = malloc(37);
    if (!out) return NULL;
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return out;
}

static bool streq_ci_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (!a[i] || !b[i]) return false;
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    }
    return true;
}

bool bw_totp_generate(const char *totp_spec,
                      time_t now,
                      char *out_code,
                      size_t out_code_cap,
                      int *out_remaining_sec,
                      int *out_period_sec) {
    if (!totp_spec || !out_code || out_code_cap < 10) return false;
    int digits = 6;
    int period = 30;
    const EVP_MD *md = EVP_sha1();
    char *secret_b32 = NULL;

    bool is_steam = false;
    if (strncmp(totp_spec, "steam://", 8) == 0) {
        is_steam = true;
        secret_b32 = bw_strdup(totp_spec + 8);
    } else if (strncmp(totp_spec, "otpauth://", 10) == 0) {
        const char *q = strchr(totp_spec, '?');
        if (!q) return false;
        const char *p = q + 1;
        while (*p) {
            const char *amp = strchr(p, '&');
            size_t part_len = amp ? (size_t)(amp - p) : strlen(p);
            const char *eq = memchr(p, '=', part_len);
            if (eq) {
                size_t klen = (size_t)(eq - p);
                const char *val = eq + 1;
                size_t vlen = part_len - klen - 1;
                if (klen == 6 && streq_ci_n(p, "secret", 6)) {
                    bw_free_secret(secret_b32);
                    secret_b32 = bw_strndup(val, vlen);
                } else if (klen == 6 && streq_ci_n(p, "digits", 6)) {
                    char *ds = bw_strndup(val, vlen);
                    if (ds) {
                        int d = atoi(ds);
                        if (d >= 6 && d <= 10) digits = d;
                        free(ds);
                    }
                } else if (klen == 6 && streq_ci_n(p, "period", 6)) {
                    char *ps = bw_strndup(val, vlen);
                    if (ps) {
                        int per = atoi(ps);
                        if (per > 0 && per <= 3600) period = per;
                        free(ps);
                    }
                } else if (klen == 9 && streq_ci_n(p, "algorithm", 9)) {
                    if (vlen == 6 && streq_ci_n(val, "sha256", 6)) md = EVP_sha256();
                    else if (vlen == 6 && streq_ci_n(val, "sha512", 6)) md = EVP_sha512();
                    else md = EVP_sha1();
                }
            }
            if (!amp) break;
            p = amp + 1;
        }
    } else {
        secret_b32 = bw_strdup(totp_spec);
    }

    if (!secret_b32) return false;
    size_t key_len = 0;
    uint8_t *key = bw_b32_decode(secret_b32, &key_len);
    bw_free_secret(secret_b32);
    if (!key || key_len == 0) {
        free(key);
        return false;
    }

    uint64_t counter = (uint64_t)(now / period);
    uint8_t msg[8];
    for (int i = 7; i >= 0; i--) {
        msg[i] = (uint8_t)(counter & 0xFF);
        counter >>= 8;
    }

    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    unsigned char *res = HMAC(md, key, (int)key_len, msg, sizeof(msg), digest, &dlen);
    bw_memzero(key, key_len);
    free(key);
    if (!res || dlen < 20) return false;

    size_t offset = digest[dlen - 1] & 0x0F;
    uint32_t bin_code = ((uint32_t)(digest[offset] & 0x7F) << 24) |
                        ((uint32_t)digest[offset + 1] << 16) |
                        ((uint32_t)digest[offset + 2] << 8) |
                        ((uint32_t)digest[offset + 3]);
    bw_memzero(digest, sizeof(digest));

    if (is_steam) {
        static const char STEAM_CHARS[] = "23456789BCDFGHJKMNPQRTVWXY";
        uint32_t v = bin_code;
        for (int i = 0; i < 5; i++) {
            out_code[i] = STEAM_CHARS[v % 26];
            v /= 26;
        }
        out_code[5] = '\0';
    } else {
        uint64_t mod = 1;
        for (int i = 0; i < digits; i++) mod *= 10;
        uint32_t code = (uint32_t)(bin_code % mod);
        snprintf(out_code, out_code_cap, "%0*u", digits, code);
    }
    if (out_remaining_sec) *out_remaining_sec = period - (int)(now % period);
    if (out_period_sec) *out_period_sec = period;
    return true;
}

static uint32_t rand_uniform(uint32_t bound) {
    if (bound <= 1) return 0;
    uint32_t limit = UINT32_MAX - (UINT32_MAX % bound);
    uint32_t r = 0;
    do {
        if (RAND_bytes((unsigned char *)&r, sizeof(r)) != 1) return 0;
    } while (r >= limit);
    return r % bound;
}

char *bw_generate_password(size_t length,
                           bool use_upper,
                           bool use_lower,
                           bool use_digits,
                           bool use_symbols) {
    if (length < 4) length = 4;
    if (length > 256) length = 256;
    if (!use_upper && !use_lower && !use_digits && !use_symbols) {
        use_upper = use_lower = use_digits = true;
    }

    const char *UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char *LOWER = "abcdefghijklmnopqrstuvwxyz";
    const char *DIGITS = "0123456789";
    const char *SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?";

    char pool[128];
    size_t pool_len = 0;
    const char *sets[4];
    size_t set_count = 0;

    if (use_upper) {
        sets[set_count++] = UPPER;
        memcpy(pool + pool_len, UPPER, strlen(UPPER));
        pool_len += strlen(UPPER);
    }
    if (use_lower) {
        sets[set_count++] = LOWER;
        memcpy(pool + pool_len, LOWER, strlen(LOWER));
        pool_len += strlen(LOWER);
    }
    if (use_digits) {
        sets[set_count++] = DIGITS;
        memcpy(pool + pool_len, DIGITS, strlen(DIGITS));
        pool_len += strlen(DIGITS);
    }
    if (use_symbols) {
        sets[set_count++] = SYMBOLS;
        memcpy(pool + pool_len, SYMBOLS, strlen(SYMBOLS));
        pool_len += strlen(SYMBOLS);
    }

    char *out = malloc(length + 1);
    if (!out) return NULL;
    size_t idx = 0;
    for (size_t s = 0; s < set_count && idx < length; s++) {
        size_t slen = strlen(sets[s]);
        out[idx++] = sets[s][rand_uniform((uint32_t)slen)];
    }
    while (idx < length) {
        out[idx++] = pool[rand_uniform((uint32_t)pool_len)];
    }
    /* Fisher-Yates shuffle */
    for (size_t i = length - 1; i > 0; i--) {
        size_t j = rand_uniform((uint32_t)(i + 1));
        char tmp = out[i];
        out[i] = out[j];
        out[j] = tmp;
    }
    out[length] = '\0';
    return out;
}

static const char *const BW_WORDS[] = {
    "acorn","amber","anchor","apple","apron","arbor","arrow","aspen","atlas","autumn",
    "badge","baker","bamboo","banner","basil","beacon","berry","birch","bison","blade",
    "bloom","bluff","board","boulder","branch","breeze","brick","bridge","brook","brush",
    "cabin","cable","cactus","camel","canal","candle","canyon","canvas","cargo","carve",
    "cedar","chalk","charm","chase","cherry","chime","cider","cipher","citadel","clay",
    "cliff","clock","cloud","clover","cobalt","comet","compass","copper","coral","cotton",
    "crane","creek","crest","crimson","crown","crystal","current","cypress","dagger","daisy",
    "dawn","delta","desert","diamond","dolphin","draft","dragon","drift","drizzle","dune",
    "eagle","earth","echo","eclipse","elder","elm","ember","emerald","engine","epoch",
    "falcon","feather","fern","ferry","field","finch","fjord","flame","flint","flora",
    "flute","forest","forge","fossil","fountain","frost","galaxy","garden","garnet","gate",
    "geyser","ginger","glacier","glade","gleam","glider","globe","granite","gravel","grove",
    "harbor","harvest","haven","hawk","hazel","hearth","heather","helmet","heron","hilltop",
    "hollow","honey","horizon","hunter","icicle","indigo","inlet","iron","island","ivory",
    "jacket","jade","jasper","jet","jigsaw","juniper","kayak","kernel","kestrel","kettle",
    "kingdom","kite","knight","lagoon","lantern","larch","lark","laurel","lava","leaf",
    "ledger","lemon","leopard","lichen","lighthouse","lilac","linden","linen","lizard","lodge",
    "lotus","lumber","lunar","lynx","magnet","magpie","mahogany","maple","marble","marigold",
    "marina","marsh","meadow","melody","mercury","mesa","meteor","mica","mill","mineral",
    "mint","mirage","mirror","mist","monarch","monolith","moon","moor","moss","mountain",
    "mulberry","myrtle","nebula","nectar","needle","nest","nickel","nimbus","north","nutmeg",
    "oak","oasis","obsidian","ocean","ochre","olive","onyx","opal","orbit","orchard",
    "orchid","oriole","osprey","otter","outpost","owl","oyster","paddle","palace","palm",
    "panther","paper","parchment","parrot","pass","pasture","path","pebble","pelican","pendulum",
    "peony","pepper","perch","petal","pewter","phoenix","piano","picnic","pigeon","pillar",
    "pilot","pine","pioneer","pixel","plain","planet","plaza","plume","plunge","pocket",
    "polar","pollen","pond","poplar","porch","portal","pottery","prairie","prism","prospect",
    "puffin","pulse","puma","pumpkin","pyramid","quail","quarry","quartz","quest","quiver",
    "rabbit","radar","radish","raft","rain","rainbow","rambler","ranch","ranger","rapids",
    "raven","reef","relic","remedy","resin","ridge","ripple","river","robin","rocket",
    "rosemary","rowan","ruby","rudder","runway","russet","sable","saddle","saffron","sage",
    "sail","salmon","sand","sandstone","sapphire","saturn","savanna","scarlet","schooner","scepter",
    "scout","scroll","seabird","seal","season","sequoia","serpent","shadow","shale","shell",
    "shelter","shield","shimmer","shore","shrine","sierra","signal","silk","silver","siskin",
    "sketch","skyline","slate","sledge","slope","smoke","snow","solar","solstice","songbird",
    "sorrel","sound","sparrow","spark","specter","sphere","spice","spider","spire","spruce",
    "squirrel","starlight","station","statue","steam","steel","steppe","stone","stork","storm",
    "strait","strand","stream","stride","strider","summit","sunbeam","sundial","sunrise","sunset",
    "surf","swallow","swan","swift","sycamore","symbol","tablet","taiga","talon","tangerine",
    "tangle","tapestry","tarn","tartan","tavern","teak","teal","tempest","temple","terrace",
    "thicket","thistle","thorn","thrush","thunder","thyme","tide","tiger","timber","tinder",
    "tinsel","titan","toad","topaz","torch","torrent","tortoise","totem","tower","track",
    "trail","trapeze","treasure","treaty","trellis","tremor","tribute","trident","trillium","trinket",
    "trio","trophy","tropic","trout","trowel","trumpet","tulip","tundra","tunnel","turban",
    "turbine","turret","turtle","tusk","twilight","twine","typhoon","umber","umbrella","unicorn",
    "union","upland","urchin","urn","valley","valor","valve","vanguard","vanilla","vapor",
    "vault","vector","velvet","venture","veranda","verbena","verdant","vermilion","vessel","vestige",
    "vibe","victory","vigor","villa","village","vine","vintage","viola","violet","viper",
    "vireo","virtue","vision","vista","vivid","vixen","volcano","volley","vortex","voyage",
    "waffle","wagon","walnut","walrus","wander","warden","warbler","waterfall","wave","waxwing",
    "wayfarer","weather","weaver","wedge","weir","welcome","well","west","whale","wheat",
    "wheel","whirl","whisper","whistle","wicket","wildcat","wildfire","willow","wind","windmill",
    "window","wing","winter","wire","wisdom","wisp","wisteria","wizard","wolf","wombat",
    "wonder","woodland","wool","wren","wreath","yarrow","yawl","yearling","yellow","yew",
    "yodel","yoke","yucca","zenith","zephyr","zinc","zinnia","zircon","zodiac","zone"
};

char *bw_generate_passphrase(size_t word_count,
                             char separator,
                             bool capitalize,
                             bool include_number) {
    if (word_count < 3) word_count = 3;
    if (word_count > 12) word_count = 12;
    if (separator == '\0') separator = '-';

    size_t dict_len = sizeof(BW_WORDS) / sizeof(BW_WORDS[0]);
    size_t num_word = include_number ? (size_t)rand_uniform((uint32_t)word_count) : word_count;

    bw_strbuf_t sb;
    bw_sb_init(&sb);
    for (size_t i = 0; i < word_count; i++) {
        if (i > 0) bw_sb_append_ch(&sb, separator);
        const char *w = BW_WORDS[rand_uniform((uint32_t)dict_len)];
        if (capitalize && w[0]) {
            bw_sb_append_ch(&sb, (char)toupper((unsigned char)w[0]));
            bw_sb_append(&sb, w + 1);
        } else {
            bw_sb_append(&sb, w);
        }
        if (include_number && i == num_word) {
            bw_sb_appendf(&sb, "%u", rand_uniform(10));
        }
    }
    if (sb.oom) {
        if (sb.buf) bw_memzero(sb.buf, sb.len);
        bw_sb_free(&sb);
        return NULL;
    }
    return sb.buf;
}
