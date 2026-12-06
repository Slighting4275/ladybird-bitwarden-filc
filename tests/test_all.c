#include "../src/bw_api.h"
#include "../src/bw_atspi.h"
#include "../src/bw_crypto.h"
#include "../src/bw_gui.h"
#include "../src/bw_gui_state.h"
#include "../src/bw_instance.h"
#include "../src/bw_json.h"
#include "../src/bw_keyhold.h"
#include "../src/bw_ladybird.h"
#include "../src/bw_session.h"
#include "../src/bw_tab.h"
#include "../src/bw_idna.h"
#include "../src/bw_psl.h"
#include "psl_vectors.h"
#include "../src/bw_store.h"
#include "../src/bw_ttf.h"
#include "../src/bw_vault.h"
#include "../src/bw_watch.h"
#include "../src/bw_x11.h"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fail++; \
    } \
} while (0)

static void test_json(void) {
    const char *sample =
        "{\"str\":\"hello\\n\\\"world\\\"\\u0041\\uD83D\\uDE00\","
        "\"num\":42.5,\"flag\":true,\"nil\":null,\"arr\":[1,2,{\"nested\":\"ok\"}]}";
    bw_json_val_t *v = bw_json_parse_cstr(sample);
    CHECK(v != NULL, "json parses valid object");
    if (!v) return;
    const char *s = bw_json_as_str(bw_json_obj_get(v, "str"));
    CHECK(s && strstr(s, "hello\n\"world\"A") != NULL, "json string escapes and \\u0041");
    CHECK(bw_json_as_double(bw_json_obj_get(v, "num"), 0.0) == 42.5, "json number");
    CHECK(bw_json_as_bool(bw_json_obj_get(v, "flag"), false) == true, "json bool");
    CHECK(bw_json_obj_get(v, "nil")->type == BW_JSON_NULL, "json null");
    const bw_json_val_t *arr = bw_json_obj_get(v, "arr");
    CHECK(bw_json_arr_len(arr) == 3, "json array len");
    const bw_json_val_t *obj2 = bw_json_arr_get(arr, 2);
    CHECK(strcmp(bw_json_as_str(bw_json_obj_get(obj2, "nested")), "ok") == 0, "json nested object");
    bw_json_free(v);

    bw_json_val_t *bad = bw_json_parse_cstr("{\"unterminated\": [1, 2");
    CHECK(bad == NULL, "json rejects truncated input");

    bw_strbuf_t sb;
    bw_sb_init(&sb);
    bw_sb_append_json_str(&sb, "a\"b\\c\nd");
    CHECK(strcmp(sb.buf, "\"a\\\"b\\\\c\\nd\"") == 0, "json string serializer");
    bw_sb_free(&sb);
}

static void test_base64_base32(void) {
    const char *raw = "Ladybird+Fil-C=Bitwarden!";
    char *b64 = bw_b64_encode((const uint8_t *)raw, strlen(raw));
    CHECK(b64 != NULL, "b64 encode");
    size_t dlen = 0;
    uint8_t *dec = bw_b64_decode(b64, &dlen);
    CHECK(dec && dlen == strlen(raw) && memcmp(dec, raw, dlen) == 0, "b64 round-trip");
    free(b64);
    free(dec);

    /* RFC 4648 Base32: "12345678901234567890" */
    size_t b32_len = 0;
    uint8_t *b32 = bw_b32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &b32_len);
    CHECK(b32 && b32_len == 20 && memcmp(b32, "12345678901234567890", 20) == 0, "b32 RFC 4648 decode");
    free(b32);
}

static void test_bitwarden_crypto(void) {
    bw_kdf_params_t pbkdf2 = { .kdf = BW_KDF_PBKDF2_SHA256, .iterations = 5000 };
    uint8_t mk1[BW_KEY_LEN], mk2[BW_KEY_LEN];
    CHECK(bw_derive_master_key("correct horse battery staple", "Alice@Example.com", &pbkdf2, mk1),
          "PBKDF2 master key derivation");
    CHECK(bw_derive_master_key("correct horse battery staple", "  alice@example.com ", &pbkdf2, mk2),
          "PBKDF2 email normalization");
    CHECK(memcmp(mk1, mk2, BW_KEY_LEN) == 0, "PBKDF2 email case/whitespace normalization matches");

    char *pwhash = bw_derive_master_password_hash(mk1, "correct horse battery staple");
    CHECK(pwhash && strlen(pwhash) == 44, "master password hash base64 length");
    bw_free_secret(pwhash);

    /* Argon2id KDF (Bitwarden KDF type 1) */
    bw_kdf_params_t argon2 = { .kdf = BW_KDF_ARGON2ID, .iterations = 2, .memory_mb = 16, .parallelism = 2 };
    uint8_t mk_arg1[BW_KEY_LEN], mk_arg2[BW_KEY_LEN];
    CHECK(bw_derive_master_key("argon2-secret-pass", "alice@example.com", &argon2, mk_arg1),
          "Argon2id master key derivation");
    CHECK(bw_derive_master_key("argon2-secret-pass", "ALICE@EXAMPLE.COM", &argon2, mk_arg2),
          "Argon2id email normalization");
    CHECK(memcmp(mk_arg1, mk_arg2, BW_KEY_LEN) == 0, "Argon2id deterministic output");
    CHECK(memcmp(mk_arg1, mk1, BW_KEY_LEN) != 0, "Argon2id differs from PBKDF2");

    /* HKDF-Expand-SHA256 stretch + user key wrap/unwrap + EncString type 2 */
    bw_symkey_t stretched, user_key, unwrapped;
    CHECK(bw_stretch_master_key(mk1, &stretched), "HKDF stretch master key");
    CHECK(memcmp(stretched.enc_key, stretched.mac_key, BW_KEY_LEN) != 0, "enc and mac keys distinct");

    CHECK(bw_generate_symkey(&user_key), "generate 64-byte user symkey");
    uint8_t raw_uk[64];
    memcpy(raw_uk, user_key.enc_key, 32);
    memcpy(raw_uk + 32, user_key.mac_key, 32);
    char *protected_uk = bw_encrypt_encstring_bytes(raw_uk, sizeof(raw_uk), &stretched);
    CHECK(protected_uk && strncmp(protected_uk, "2.", 2) == 0, "encrypt protected user key type 2");
    CHECK(bw_unwrap_user_key(protected_uk, &stretched, &unwrapped), "unwrap protected user key");
    CHECK(memcmp(unwrapped.enc_key, user_key.enc_key, 32) == 0 &&
          memcmp(unwrapped.mac_key, user_key.mac_key, 32) == 0, "unwrapped user key matches");

    /* Tamper check on EncString type 2 HMAC */
    char *enc = bw_encrypt_encstring_str("TopSecretVaultPassword!@#", &user_key);
    CHECK(enc != NULL, "encrypt cipher string");
    char *dec = bw_decrypt_encstring_str(enc, &user_key, NULL, 0);
    CHECK(dec && strcmp(dec, "TopSecretVaultPassword!@#") == 0, "decrypt cipher string round-trip");
    free(dec);

    char *tampered = bw_strdup(enc);
    size_t tlen = strlen(tampered);
    tampered[tlen - 6] = (tampered[tlen - 6] == 'A') ? 'B' : 'A';
    char *bad_dec = bw_decrypt_encstring_str(tampered, &user_key, NULL, 0);
    CHECK(bad_dec == NULL, "HMAC tamper detection rejects modified ciphertext/MAC");
    free(bad_dec);
    free(tampered);
    free(enc);
    free(protected_uk);

    /* RSA-2048-OAEP-SHA1 EncString type 4 (organization key unwrap) */
    EVP_PKEY *rsa = EVP_RSA_gen(2048);
    CHECK(rsa != NULL, "generate RSA-2048 test key");
    if (rsa) {
        int der_len = i2d_PrivateKey(rsa, NULL);
        uint8_t *der = malloc((size_t)der_len);
        unsigned char *dp = der;
        i2d_PrivateKey(rsa, &dp);

        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new(rsa, NULL);
        size_t ct_len = 0;
        uint8_t org_secret[64];
        memset(org_secret, 0x5A, sizeof(org_secret));
        EVP_PKEY_encrypt_init(ectx);
        EVP_PKEY_CTX_set_rsa_padding(ectx, RSA_PKCS1_OAEP_PADDING);
        EVP_PKEY_CTX_set_rsa_oaep_md(ectx, EVP_sha1());
        EVP_PKEY_CTX_set_rsa_mgf1_md(ectx, EVP_sha1());
        EVP_PKEY_encrypt(ectx, NULL, &ct_len, org_secret, sizeof(org_secret));
        uint8_t *ct = malloc(ct_len);
        EVP_PKEY_encrypt(ectx, ct, &ct_len, org_secret, sizeof(org_secret));
        EVP_PKEY_CTX_free(ectx);

        char *ct_b64 = bw_b64_encode(ct, ct_len);
        bw_strbuf_t es;
        bw_sb_init(&es);
        bw_sb_append(&es, "4.");
        bw_sb_append(&es, ct_b64);

        uint8_t *rsa_plain = NULL;
        size_t rsa_plain_len = 0;
        CHECK(bw_decrypt_encstring_bytes(es.buf, NULL, der, (size_t)der_len, &rsa_plain, &rsa_plain_len),
              "RSA-2048-OAEP-SHA1 EncString type 4 decrypt");
        CHECK(rsa_plain_len == 64 && memcmp(rsa_plain, org_secret, 64) == 0,
              "RSA-2048-OAEP-SHA1 decrypted bytes match");

        /* Type 6 (RSA+HMAC) without '|mac' MUST be rejected */
        bw_strbuf_t bad6;
        bw_sb_init(&bad6);
        bw_sb_append(&bad6, "6.");
        bw_sb_append(&bad6, ct_b64);
        uint8_t *bad6_plain = NULL;
        size_t bad6_len = 0;
        CHECK(!bw_decrypt_encstring_bytes(bad6.buf, &user_key, der, (size_t)der_len, &bad6_plain, &bad6_len),
              "RSA+HMAC type 6 rejects missing MAC separator");
        free(bad6_plain);
        bw_sb_free(&bad6);

        free(rsa_plain);
        bw_sb_free(&es);
        free(ct_b64);
        free(ct);
        free(der);
        EVP_PKEY_free(rsa);
    }
}

static void test_totp(void) {
    char code[16] = {0};
    int rem = 0, per = 0;
    /* RFC 6238 Appendix B: SHA-1 secret "12345678901234567890" at T=59 -> 94287082 (8 digits) */
    CHECK(bw_totp_generate("otpauth://totp/Test:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30",
                           59, code, sizeof(code), &rem, &per),
          "RFC 6238 8-digit TOTP");
    CHECK(strcmp(code, "94287082") == 0, "RFC 6238 T=59 SHA1 equals 94287082");
    CHECK(rem == 1 && per == 30, "RFC 6238 remaining=1 period=30");

    /* Raw 6-digit Base32 secret */
    CHECK(bw_totp_generate("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, code, sizeof(code), NULL, NULL),
          "raw base32 6-digit TOTP");
    CHECK(strcmp(code, "287082") == 0, "RFC 6238 T=59 6-digit equals 287082");

    /* Steam Guard 5-char TOTP */
    CHECK(bw_totp_generate("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, code, sizeof(code), NULL, NULL),
          "steam:// 5-char TOTP");
    CHECK(strlen(code) == 5, "steam:// TOTP code length == 5");

    /* RFC 6238 Appendix B: SHA-256 (32-byte key "1234567890..." at T=59 -> 46119246) */
    CHECK(bw_totp_generate("otpauth://totp/Test:sha256?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=8&period=30",
                           59, code, sizeof(code), NULL, NULL),
          "RFC 6238 SHA256 TOTP");
    CHECK(strcmp(code, "46119246") == 0, "RFC 6238 T=59 SHA256 equals 46119246");

    /* RFC 6238 Appendix B: SHA-512 (64-byte key "1234567890..." at T=59 -> 90693936) */
    CHECK(bw_totp_generate("otpauth://totp/Test:sha512?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&algorithm=SHA512&digits=8&period=30",
                           59, code, sizeof(code), NULL, NULL),
          "RFC 6238 SHA512 TOTP");
    CHECK(strcmp(code, "90693936") == 0, "RFC 6238 T=59 SHA512 equals 90693936");

    /* Passphrase generator */
    char *pp = bw_generate_passphrase(5, '-', true, true);
    CHECK(pp != NULL && strlen(pp) >= 15 && strchr(pp, '-') != NULL, "passphrase generator produces separated words");
    bw_free_secret(pp);
}

static void test_uri_matching(void) {
    CHECK(bw_uri_match_score("https://app.github.com/login", "https://github.com", BW_URI_MATCH_DEFAULT) > 0,
          "subdomain matches base domain");
    CHECK(bw_uri_match_score("https://evilgithub.com/login", "https://github.com", BW_URI_MATCH_DEFAULT) == 0,
          "evil suffix domain rejected");
    CHECK(bw_uri_match_score("https://login.bank.co.uk/auth", "https://bank.co.uk", BW_URI_MATCH_DOMAIN) > 0,
          "multi-part TLD .co.uk matches");
    CHECK(bw_uri_match_score("https://other.co.uk/auth", "https://bank.co.uk", BW_URI_MATCH_DOMAIN) == 0,
          "different .co.uk domain rejected");
    CHECK(bw_uri_match_score("https://app.example.com:8443/a", "https://app.example.com:8443/b", BW_URI_MATCH_HOST) > 0,
          "host match with same port");
    CHECK(bw_uri_match_score("https://app.example.com:8444/a", "https://app.example.com:8443/b", BW_URI_MATCH_HOST) == 0,
          "host match rejects different port");
    CHECK(bw_uri_match_score("https://a.com/admin/panel", "https://a.com/admin", BW_URI_MATCH_STARTS_WITH) > 0,
          "starts_with match");
    CHECK(bw_uri_match_score("https://a.com/login", "https://a.com/login", BW_URI_MATCH_EXACT) == 100,
          "exact match");
    CHECK(bw_uri_match_score("https://a.com/login", "https://a.com/login", BW_URI_MATCH_NEVER) == 0,
          "never match");
}

static void test_sqlite_store(void) {
    const char *path = "/tmp/ladybird_bw_test_vault.db";
    unlink(path);

    bw_stored_account_t in;
    memset(&in, 0, sizeof(in));
    in.server_url = bw_strdup("https://vault.example.test");
    in.email = bw_strdup("alice@example.test");
    in.device_id = bw_strdup("11111111-2222-4333-8444-555555555555");
    in.protected_sym_key = bw_strdup("2.abc|def|ghi");
    in.sync_json_enc = bw_strdup("2.sync|blob|mac");
    in.kdf.kdf = BW_KDF_ARGON2ID;
    in.kdf.iterations = 3;
    in.kdf.memory_mb = 64;
    in.kdf.parallelism = 4;
    in.settings.vault_timeout_min = 30;
    in.settings.clipboard_clear_sec = 15;

    char err[256] = {0};
    CHECK(bw_store_save(path, &in, err, sizeof(err)), "sqlite store save");
    bw_stored_account_free(&in);

    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600, "sqlite store chmod 0600");

    bw_stored_account_t out;
    CHECK(bw_store_load(path, &out, err, sizeof(err)), "sqlite store load");
    CHECK(out.email && strcmp(out.email, "alice@example.test") == 0, "sqlite email match");
    CHECK(out.kdf.kdf == BW_KDF_ARGON2ID && out.kdf.memory_mb == 64, "sqlite kdf params match");
    CHECK(out.settings.vault_timeout_min == 30 && out.settings.clipboard_clear_sec == 15, "sqlite settings round-trip");
    bw_stored_account_free(&out);

    CHECK(bw_store_clear(path, err, sizeof(err)), "sqlite store clear");
}

/* ---- Pure-C Mock Bitwarden + Login Page HTTP Server for Real Ladybird E2E ---- */
typedef struct {
    int listen_fd;
    int port;
    volatile int stop;
    char *protected_sym_key;
    char *sync_json;
    volatile int token_requests_with_device_type;
    char last_put_body[8192];
} mock_server_t;

static void send_http(int fd, const char *status, const char *ctype, const char *body) {
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        status, ctype, strlen(body));
    ssize_t w1 = send(fd, hdr, (size_t)hlen, 0);
    ssize_t w2 = send(fd, body, strlen(body), 0);
    (void)w1; (void)w2;
}

static void *mock_server_thread(void *arg) {
    mock_server_t *srv = (mock_server_t *)arg;
    while (!srv->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv->listen_fd, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
        if (select(srv->listen_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) continue;

        char req[8192];
        ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            if (strncmp(req, "POST /identity/accounts/prelogin ", 33) == 0) {
                send_http(cfd, "200 OK", "application/json",
                          "{\"kdf\":0,\"kdfIterations\":5000,\"kdfMemory\":null,\"kdfParallelism\":null}");
            } else if (strncmp(req, "POST /identity/connect/token ", 29) == 0) {
                if (strstr(req, "\r\nDevice-Type: 2\r\n")) srv->token_requests_with_device_type++;
                if (strstr(req, "grant_type=refresh_token") && strstr(req, "refresh_token=revoked-rt")) {
                    send_http(cfd, "400 Bad Request", "application/json", "{\"error\":\"invalid_grant\"}");
                } else if (strstr(req, "grant_type=refresh_token")) {
                    send_http(cfd, "200 OK", "application/json",
                              "{\"access_token\":\"refreshed-jwt-999\",\"refresh_token\":\"refreshed-rt-888\"}");
                } else if (strstr(req, "username=tfa%40test") && !strstr(req, "twoFactorToken=654321")) {
                    send_http(cfd, "400 Bad Request", "application/json",
                              "{\"TwoFactorProviders\":[\"0\",\"1\"],\"error\":\"invalid_grant\",\"error_description\":\"Two factor required.\"}");
                } else if (strstr(req, "username=otp%40test") && !strstr(req, "newDeviceOtp=987654")) {
                    send_http(cfd, "400 Bad Request", "application/json",
                              "{\"error\":\"invalid_grant\",\"error_description\":\"newDeviceOtp required\"}");
                } else {
                    bw_strbuf_t resp;
                    bw_sb_init(&resp);
                    bw_sb_append(&resp, "{\"access_token\":\"mock-jwt-token-123\",\"refresh_token\":\"mock-rt-456\",\"Key\":");
                    bw_sb_append_json_str(&resp, srv->protected_sym_key);
                    bw_sb_append(&resp, ",\"Kdf\":0,\"KdfIterations\":5000}");
                    send_http(cfd, "200 OK", "application/json", resp.buf);
                    bw_sb_free(&resp);
                }
            } else if (strncmp(req, "POST /api/two-factor/send-email-login ", 38) == 0) {
                send_http(cfd, "200 OK", "application/json", "{}");
            } else if (strncmp(req, "POST /api/ciphers ", 18) == 0) {
                send_http(cfd, "200 OK", "application/json", "{\"id\":\"created-1\"}");
            } else if (strncmp(req, "PUT /api/ciphers/", 17) == 0 && strstr(req, "/delete ")) {
                send_http(cfd, "200 OK", "application/json", "{}");
            } else if (strncmp(req, "PUT /api/ciphers/item-key-1 ", 28) == 0) {
                const char *b = strstr(req, "\r\n\r\n");
                snprintf(srv->last_put_body, sizeof(srv->last_put_body), "%s", b ? b + 4 : "");
                send_http(cfd, "200 OK", "application/json", "{\"id\":\"item-key-1\"}");
            } else if (strncmp(req, "PUT /api/ciphers/", 17) == 0) {
                bool preserved = strstr(req, "\"folderId\":\"fld-1\"") &&
                                 strstr(req, "\"reprompt\":1") &&
                                 strstr(req, "\"collectionIds\":[\"col-1\"]") &&
                                 strstr(req, "\"linkedId\":100");
                send_http(cfd, preserved ? "200 OK" : "400 Bad Request", "application/json",
                          preserved ? "{\"id\":\"c1\"}" : "{\"error\":\"missing preserved metadata\"}");
            } else if (strncmp(req, "GET /api/sync", 13) == 0 && strstr(req, "Bearer expired-jwt")) {
                send_http(cfd, "401 Unauthorized", "application/json", "{}");
            } else if (strncmp(req, "GET /api/sync", 13) == 0) {
                send_http(cfd, "200 OK", "application/json", srv->sync_json);
            } else if (strncmp(req, "GET /login ", 11) == 0) {
                const char *page =
                    "<!DOCTYPE html><html><head><title>Ladybird Login Test</title></head>"
                    "<body><form id=\"f\">"
                    "<input id=\"u\" name=\"username\" type=\"text\" autocomplete=\"username\">"
                    "<input id=\"p\" name=\"password\" type=\"password\" autocomplete=\"current-password\">"
                    "<input id=\"o\" name=\"otp\" type=\"text\" autocomplete=\"one-time-code\">"
                    "</form></body></html>";
                send_http(cfd, "200 OK", "text/html; charset=utf-8", page);
            } else {
                send_http(cfd, "404 Not Found", "text/plain", "not found");
            }
        }
        close(cfd);
    }
    return NULL;
}

static void test_e2e_real_ladybird_webdriver(void) {
    printf("Running LIVE E2E test: Mock Bitwarden API + REAL Ladybird WebDriver autofill...\n");

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lfd >= 0, "create mock server socket");
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind mock server");
    CHECK(listen(lfd, 16) == 0, "listen mock server");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    int mock_port = ntohs(addr.sin_port);

    /* Prepare real Bitwarden-encrypted vault payload */
    const char *email = "alice@ladybird.org";
    const char *master_pw = "FilC-MemorySafe-MasterPass!99";
    bw_kdf_params_t kdf = { .kdf = BW_KDF_PBKDF2_SHA256, .iterations = 5000 };
    uint8_t mk[BW_KEY_LEN];
    bw_symkey_t stretched, user_key;
    bw_derive_master_key(master_pw, email, &kdf, mk);
    bw_stretch_master_key(mk, &stretched);
    bw_generate_symkey(&user_key);

    uint8_t raw_uk[64];
    memcpy(raw_uk, user_key.enc_key, 32);
    memcpy(raw_uk + 32, user_key.mac_key, 32);
    char *protected_uk = bw_encrypt_encstring_bytes(raw_uk, sizeof(raw_uk), &stretched);

    char login_url[128];
    snprintf(login_url, sizeof(login_url), "http://127.0.0.1:%d/login", mock_port);
    char *enc_name = bw_encrypt_encstring_str("Ladybird Test Portal", &user_key);
    char *enc_user = bw_encrypt_encstring_str("alice@ladybird.org", &user_key);
    char *enc_pass = bw_encrypt_encstring_str("S3cur3!Ladybird#2026", &user_key);
    char *enc_totp = bw_encrypt_encstring_str("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &user_key);
    char *enc_uri = bw_encrypt_encstring_str(login_url, &user_key);
    char *enc_cname = bw_encrypt_encstring_str("Corporate Visa", &user_key);
    char *enc_holder = bw_encrypt_encstring_str("Alice Ladybird", &user_key);
    char *enc_brand = bw_encrypt_encstring_str("Visa", &user_key);
    char *enc_num = bw_encrypt_encstring_str("4111111111111111", &user_key);
    char *enc_iname = bw_encrypt_encstring_str("Alice Identity", &user_key);
    char *enc_first = bw_encrypt_encstring_str("Alice", &user_key);
    char *enc_idmail = bw_encrypt_encstring_str("alice@id.test", &user_key);

    bw_strbuf_t sync;
    bw_sb_init(&sync);
    bw_sb_append(&sync, "{\"profile\":{\"id\":\"u1\"},\"folders\":[],\"ciphers\":[{\"id\":\"c1\",\"type\":1,\"favorite\":true,\"name\":");
    bw_sb_append_json_str(&sync, enc_name);
    bw_sb_append(&sync, ",\"login\":{\"username\":");
    bw_sb_append_json_str(&sync, enc_user);
    bw_sb_append(&sync, ",\"password\":");
    bw_sb_append_json_str(&sync, enc_pass);
    bw_sb_append(&sync, ",\"totp\":");
    bw_sb_append_json_str(&sync, enc_totp);
    bw_sb_append(&sync, ",\"uris\":[{\"match\":1,\"uri\":");
    bw_sb_append_json_str(&sync, enc_uri);
    bw_sb_append(&sync, "}]}},{\"id\":\"c2\",\"type\":3,\"favorite\":false,\"name\":");
    bw_sb_append_json_str(&sync, enc_cname);
    bw_sb_append(&sync, ",\"card\":{\"cardholderName\":");
    bw_sb_append_json_str(&sync, enc_holder);
    bw_sb_append(&sync, ",\"brand\":");
    bw_sb_append_json_str(&sync, enc_brand);
    bw_sb_append(&sync, ",\"number\":");
    bw_sb_append_json_str(&sync, enc_num);
    bw_sb_append(&sync, "}},{\"id\":\"c3\",\"type\":4,\"favorite\":false,\"name\":");
    bw_sb_append_json_str(&sync, enc_iname);
    bw_sb_append(&sync, ",\"identity\":{\"firstName\":");
    bw_sb_append_json_str(&sync, enc_first);
    bw_sb_append(&sync, ",\"email\":");
    bw_sb_append_json_str(&sync, enc_idmail);
    bw_sb_append(&sync, "}}]}");

    free(enc_name); free(enc_user); free(enc_pass); free(enc_totp); free(enc_uri);
    free(enc_cname); free(enc_holder); free(enc_brand); free(enc_num);
    free(enc_iname); free(enc_first); free(enc_idmail);

    mock_server_t srv = {
        .listen_fd = lfd,
        .port = mock_port,
        .stop = 0,
        .protected_sym_key = protected_uk,
        .sync_json = sync.buf
    };
    pthread_t th;
    pthread_create(&th, NULL, mock_server_thread, &srv);

    /* Run full Bitwarden API flow: prelogin -> login -> sync -> decrypt */
    char server_url[128];
    snprintf(server_url, sizeof(server_url), "http://127.0.0.1:%d", mock_port);
    char err[256] = {0};
    bw_kdf_params_t fetched_kdf;
    CHECK(bw_api_prelogin(server_url, email, &fetched_kdf, err, sizeof(err)), "API prelogin");
    CHECK(fetched_kdf.iterations == 5000, "API prelogin iterations");

    char *pwhash = bw_derive_master_password_hash(mk, master_pw);
    bw_login_resp_t lresp;
    CHECK(bw_api_login_password(server_url, email, pwhash, "test-dev-1", -1, NULL, NULL, &lresp), "API login");
    bw_free_secret(pwhash);

    char *fetched_sync = NULL;
    CHECK(bw_api_sync(server_url, lresp.access_token, &fetched_sync, err, sizeof(err)) == BW_API_OK, "API sync");

    bw_vault_t vault;
    bw_vault_init(&vault);
    CHECK(bw_vault_unlock_with_password(&vault, master_pw, email, &fetched_kdf,
                                        lresp.protected_sym_key, lresp.protected_private_key,
                                        fetched_sync, err, sizeof(err)),
          "unlock & decrypt synced vault");
    CHECK(vault.cipher_count == 3, "decrypted login + card + identity ciphers");
    CHECK(vault.cipher_count == 3 && vault.ciphers[1].card_number &&
          strcmp(vault.ciphers[1].card_number, "4111111111111111") == 0, "card cipher decrypted");
    CHECK(vault.cipher_count == 3 && vault.ciphers[2].id_email &&
          strcmp(vault.ciphers[2].id_email, "alice@id.test") == 0, "identity cipher decrypted");

    /* Launch REAL Ladybird via ladybird-driver --headless */
    bw_lb_conn_t lb;
    bw_lb_init(&lb);
    int wd_port = 19555;
    bool launched = bw_lb_launch_webdriver(&lb, "/opt/ladybird/usr/bin/ladybird-driver",
                                           wd_port, true, NULL, NULL, login_url);
    CHECK(launched, "launch real ladybird-driver --headless");
    if (launched) {
        bw_browser_tab_t tab;
        CHECK(bw_lb_get_active_tab(&lb, &tab), "get active tab from real Ladybird");
        CHECK(tab.url && strcmp(tab.url, login_url) == 0, "active tab URL matches mock login page");

        bw_match_t *matches = NULL;
        size_t mcnt = bw_vault_match_url(&vault, tab.url, &matches);
        CHECK(mcnt == 1, "vault URL matcher found login for active Ladybird tab");

        if (mcnt > 0) {
            const bw_cipher_t *c = &vault.ciphers[matches[0].cipher_index];
            char totp_code[16] = {0};
            CHECK(bw_totp_generate(c->totp, time(NULL), totp_code, sizeof(totp_code), NULL, NULL),
                  "generate live TOTP code");

            int filled = 0;
            CHECK(bw_lb_autofill(&lb, c->username, c->password, totp_code, &filled),
                  "autofill real Ladybird login form (ZERO JavaScript!)");
            CHECK(filled == 3, "filled all 3 inputs (username, password, TOTP) in real Ladybird");

            /* Verify live DOM values directly via WebDriver /property/value */
            bw_form_fields_t verify;
            CHECK(bw_lb_detect_form_fields(&lb, true, &verify), "read back live DOM values from Ladybird");
            CHECK(verify.username_value && strcmp(verify.username_value, "alice@ladybird.org") == 0,
                  "real Ladybird DOM username input == alice@ladybird.org");
            CHECK(verify.password_value && strcmp(verify.password_value, "S3cur3!Ladybird#2026") == 0,
                  "real Ladybird DOM password input == S3cur3!Ladybird#2026");

            char *otp_val = NULL;
            CHECK(verify.totp_elem_id &&
                  bw_lb_get_element_property(&lb, verify.totp_elem_id, "value", &otp_val) &&
                  strcmp(otp_val, totp_code) == 0,
                  "real Ladybird DOM TOTP input == generated TOTP code");
            free(otp_val);
            bw_lb_free_form_fields(&verify);
        }
        free(matches);
        free(tab.id); free(tab.title); free(tab.url);
    }

    bw_lb_close(&lb);
    bw_vault_free(&vault);
    bw_login_resp_free(&lresp);
    free(fetched_sync);

    srv.stop = 1;
    pthread_join(th, NULL);
    close(lfd);
    bw_sb_free(&sync);
    free(protected_uk);
}

static void test_e2e_real_ladybird_devtools(void) {
    printf("Running LIVE E2E test: REAL Ladybird Firefox DevTools RDP tab inspection...\n");
    int dt_port = 19622;
    char dt_arg[32];
    snprintf(dt_arg, sizeof(dt_arg), "--devtools=%d", dt_port);

    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        execl("/opt/ladybird/usr/bin/ladybird", "ladybird",
              "--headless=manual", "--temporary-profile", dt_arg, "about:blank", (char *)NULL);
        _exit(127);
    }

    bw_lb_conn_t lb;
    bw_lb_init(&lb);
    bool connected = false;
    for (int i = 0; i < 40; i++) {
        if (bw_lb_connect_devtools(&lb, "127.0.0.1", dt_port)) {
            connected = true;
            break;
        }
        usleep(100000);
    }
    CHECK(connected, "connect to real Ladybird DevTools RDP");
    if (connected) {
        bw_browser_tab_t *tabs = NULL;
        size_t count = 0;
        CHECK(bw_lb_list_tabs(&lb, &tabs, &count) && count >= 1, "listTabs from real Ladybird DevTools");
        if (count >= 1) {
            CHECK(tabs[0].url && strcmp(tabs[0].url, "about:blank") == 0,
                  "DevTools tab[0] URL is about:blank");
        }
        bw_lb_free_tabs(tabs, count);
    }
    bw_lb_close(&lb);

    if (pid > 0) {
        kill(pid, SIGTERM);
        usleep(200000);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
}

/* Address-bar text to URL (Ladybird hides "https://"). */
static void test_atspi_bar_text(void) {
    char u[256];
    CHECK(bw_atspi_bar_text_to_url("example.com/some/path", u, sizeof(u)) &&
          strcmp(u, "https://example.com/some/path") == 0, "address bar: bare host gets https://");
    CHECK(bw_atspi_bar_text_to_url("http://intranet.test/", u, sizeof(u)) &&
          strcmp(u, "http://intranet.test/") == 0, "address bar: explicit http:// kept");
    CHECK(bw_atspi_bar_text_to_url("about:newtab", u, sizeof(u)) && strcmp(u, "about:newtab") == 0,
          "address bar: about: URL kept");
    CHECK(bw_atspi_bar_text_to_url("localhost:8080/login", u, sizeof(u)) &&
          strcmp(u, "https://localhost:8080/login") == 0, "address bar: host:port is not a scheme");
    CHECK(!bw_atspi_bar_text_to_url("   ", u, sizeof(u)), "address bar: empty text is no URL");
}

/* LIVE: the extension reads the shown tab's address over the accessibility bus, with no
   DevTools. An isolated Ladybird on a private Xvfb display, two tabs: the welcome tab is
   shown, example.com is in the background and must not be picked. */
static void test_e2e_real_ladybird_atspi(void) {
    if (!getenv("DISPLAY") || access("/usr/bin/Xvfb", X_OK) != 0) {
        printf("Skipping AT-SPI test (no DISPLAY or Xvfb).\n");
        return;
    }
    bw_x11_conn_t *x11 = bw_x11_connect(NULL, 0);
    char *bus = x11 ? bw_x11_get_root_string(x11, "AT_SPI_BUS") : NULL;
    if (x11) bw_x11_disconnect(x11);
    if (!bus) {
        printf("Skipping AT-SPI test (no accessibility bus on this desktop).\n");
        return;
    }
    printf("Running LIVE E2E test: REAL Ladybird address bar over AT-SPI (no DevTools)...\n");
    char rt[] = "/tmp/bw-atspi-XXXXXX";
    CHECK(mkdtemp(rt) != NULL, "private runtime dir for test Ladybird");

    pid_t xv = fork();
    if (xv == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); }
        execl("/usr/bin/Xvfb", "Xvfb", ":96", "-screen", "0", "1280x900x24", (char *)NULL);
        _exit(127);
    }
    usleep(800000);
    pid_t lb = fork();
    if (lb == 0) {
        setsid();
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); }
        setenv("DISPLAY", ":96", 1);
        setenv("XDG_RUNTIME_DIR", rt, 1);
        setenv("QT_LINUX_ACCESSIBILITY_ALWAYS_ON", "1", 1);
        execl("/opt/ladybird/usr/bin/ladybird", "ladybird", "--temporary-profile",
              "--window-width", "1000", "--window-height", "700",
              "https://example.com/some/path", (char *)NULL);
        _exit(127);
    }

    char err[256] = {0};
    bw_atspi_t *a = bw_atspi_connect(bus, err, sizeof(err));
    CHECK(a != NULL, "connect to the accessibility bus (plain C D-Bus client)");
    char url[1024] = "";
    bw_atspi_result_t r = BW_ATSPI_NOT_FOUND;
    for (int i = 0; a && i < 60 && r != BW_ATSPI_URL; i++) {
        usleep(250000);
        r = bw_atspi_ladybird_url(a, "Welcome - Ladybird", url, sizeof(url));
    }
    CHECK(r == BW_ATSPI_URL && strcmp(url, "about:welcome") == 0,
          "AT-SPI reads the shown tab's address (about:welcome), not the background tab");
    if (r != BW_ATSPI_URL || strcmp(url, "about:welcome") != 0)
        fprintf(stderr, "  got result %d url \"%s\"\n", (int)r, url);
    /* Second read comes from the cached field. */
    r = bw_atspi_ladybird_url(a, "Welcome - Ladybird", url, sizeof(url));
    CHECK(r == BW_ATSPI_URL && strcmp(url, "about:welcome") == 0, "cached address-bar read");
    CHECK(bw_atspi_ladybird_url(a, "No Such Window - Ladybird", url, sizeof(url)) == BW_ATSPI_NOT_FOUND,
          "unknown window title is not guessed");
    bw_atspi_close(a);

    kill(-lb, SIGTERM);
    usleep(300000);
    kill(-lb, SIGKILL);
    waitpid(lb, NULL, 0);
    kill(xv, SIGTERM);
    waitpid(xv, NULL, 0);
    rmdir(rt);
    free(bus);
}

static void test_live_x11_gui(void) {
    if (!getenv("DISPLAY")) {
        printf("Skipping X11 GUI smoke test (DISPLAY unset).\n");
        return;
    }
    printf("Running LIVE X11 Browser-Attached Extension smoke test on DISPLAY=%s...\n", getenv("DISPLAY"));
    char err[256] = {0};
    bw_x11_conn_t *x11 = bw_x11_connect(err, sizeof(err));
    CHECK(x11 != NULL, "connect to X11 display");
    if (x11) {
        CHECK(bw_x11_has_xtest(x11), "X11 XTEST extension available for auto-type autofill");
        uint32_t lb_xid = 0;
        int lb_w = 0, lb_h = 0;
        if (bw_x11_find_ladybird(x11, &lb_xid, &lb_w, &lb_h)) {
            int ch = bw_x11_detect_chrome_height(x11, lb_xid, lb_w);
            printf("  Found live Ladybird window 0x%x (%dx%d, chrome_h=%d)\n", lb_xid, lb_w, lb_h, ch);
            CHECK(ch >= 60 && ch <= 200, "detected Ladybird chrome height");
            char *title = bw_x11_get_window_title(x11, lb_xid);
            CHECK(title != NULL && title[0] != '\0', "read live Ladybird X11 window title");
            free(title);
        }
        bw_x11_disconnect(x11);
    }

    /* Verify pure-C23 TrueType anti-aliased font loading & rasterization */
    bw_ttf_font_t *ttf = bw_ttf_load("/usr/share/fonts/liberation/LiberationSans-Regular.ttf");
    CHECK(ttf != NULL, "load LiberationSans-Regular.ttf in pure C23");
    if (ttf) {
        int mw = bw_ttf_measure_width(ttf, 14, "Bitwarden");
        CHECK(mw > 30 && mw < 120, "TrueType proportional width measurement");
        uint32_t fb[128 * 32];
        memset(fb, 0, sizeof(fb));
        bw_ttf_draw_text(ttf, 14, fb, 128, 32, 4, 4, "Bitwarden", 0xFFFFFF, 120);
        int lit = 0;
        for (size_t i = 0; i < 128 * 32; i++) if (fb[i] != 0) lit++;
        CHECK(lit > 50, "TrueType anti-aliased scanline rasterizer produced pixels");
        bw_ttf_free(ttf);
    }

    bw_vault_t vault;
    bw_vault_init(&vault);
    bw_lb_conn_t lb;
    bw_lb_init(&lb);

    /* Smoke test 1: Attached Login screen + Toolbar Shield inside Ladybird */
    bw_gui_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.db_path = "/tmp/ladybird_bw_nonexistent_gui_smoke.db";
    opts.headless_smoke_frames = true;
    CHECK(bw_gui_run(&vault, &lb, &opts) == 0, "Attached X11 Extension (Shield + Login popup) renders and closes cleanly");

    /* Smoke test 2: Attached Unlocked Vault screen + Toolbar Shield inside Ladybird */
    vault.unlocked = true;
    vault.email = bw_strdup("alice@ladybird.org");
    vault.server_url = bw_strdup("https://vault.bitwarden.com");
    CHECK(bw_gui_run(&vault, &lb, &opts) == 0, "Attached X11 Extension (Shield + Vault popup) renders and closes cleanly");

    bw_lb_close(&lb);
    bw_vault_free(&vault);
}

static void test_api_crud_and_auth(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lfd >= 0, "create mock CRUD server socket");
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind mock CRUD server");
    CHECK(listen(lfd, 16) == 0, "listen mock CRUD server");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    int port = ntohs(addr.sin_port);

    bw_symkey_t key;
    bw_generate_symkey(&key);
    mock_server_t srv = {
        .listen_fd = lfd,
        .port = port,
        .stop = 0,
        .protected_sym_key = "2.dummy|dummy|dummy",
        .sync_json = "{}"
    };
    pthread_t th;
    pthread_create(&th, NULL, mock_server_thread, &srv);

    char url[128], err[256] = {0};
    snprintf(url, sizeof(url), "http://127.0.0.1:%d", port);

    /* 1. Create, Update (preserving folderId/reprompt/collectionIds/fields/linkedId/uris), Soft-Delete */
    bw_login_draft_t draft = {
        .name = "My Portal", .uri = "https://portal.example.com",
        .username = "alice", .password = "S3cr3t!", .totp = "JBSWY3DPEHPK3PXP",
        .notes = "note", .favorite = true
    };
    CHECK(bw_api_create_login_cipher(url, "mock-jwt", &key, &draft, err, sizeof(err)) == BW_API_OK,
          "API create login cipher");

    bw_login_uri_t uris[2] = {
        { .uri = "https://portal.example.com", .match_type = BW_URI_MATCH_HOST },
        { .uri = "https://alt.example.com", .match_type = BW_URI_MATCH_DOMAIN }
    };
    bw_custom_field_t flds[1] = {
        { .name = "PIN", .value = "1234", .type = BW_FIELD_HIDDEN, .has_linked_id = true, .linked_id = 100 }
    };
    char *colls[1] = { "col-1" };
    bw_cipher_t orig;
    memset(&orig, 0, sizeof(orig));
    orig.id = "c1";
    orig.folder_id = "fld-1";
    orig.reprompt = 1;
    orig.collection_ids = colls;
    orig.collection_id_count = 1;
    orig.uris = uris;
    orig.uri_count = 2;
    orig.fields = flds;
    orig.field_count = 1;
    CHECK(bw_api_update_login_cipher(url, "mock-jwt", &key, &orig, &draft, err, sizeof(err)) == BW_API_OK,
          "API update login cipher preserves folderId/reprompt/collectionIds/linkedId");
    CHECK(bw_api_soft_delete_cipher(url, "mock-jwt", "c1", err, sizeof(err)) == BW_API_OK,
          "API soft-delete cipher");

    /* 2. Token refresh */
    char *new_at = NULL, *new_rt = NULL;
    CHECK(bw_api_refresh_token(url, "old-rt", &new_at, &new_rt, err, sizeof(err)) == BW_REFRESH_OK,
          "API refresh token");
    CHECK(new_at && strcmp(new_at, "refreshed-jwt-999") == 0, "API refresh returned new access_token");
    CHECK(new_rt && strcmp(new_rt, "refreshed-rt-888") == 0, "API refresh returned new refresh_token");
    bw_free_secret(new_at); bw_free_secret(new_rt);

    /* 3. API Key login */
    bw_login_resp_t lresp;
    CHECK(bw_api_login_apikey(url, "user.123", "secret-xyz", "dev-1", &lresp), "API key login");
    CHECK(lresp.access_token && strcmp(lresp.access_token, "mock-jwt-token-123") == 0, "API key login token");
    bw_login_resp_free(&lresp);

    /* 4. 2FA required -> Email 2FA trigger -> retry */
    CHECK(!bw_api_login_password(url, "tfa@test", "hash", "dev-2", -1, NULL, NULL, &lresp) &&
          lresp.two_factor_required, "API 2FA required detected");
    bw_login_resp_free(&lresp);
    CHECK(bw_api_send_email_2fa(url, "tfa@test", "hash", err, sizeof(err)),
          "API send-email-login triggers Email 2FA");
    CHECK(bw_api_login_password(url, "tfa@test", "hash", "dev-2", 0, "654321", NULL, &lresp),
          "API 2FA retry succeeds");
    bw_login_resp_free(&lresp);

    /* 5. New Device OTP required -> retry */
    CHECK(!bw_api_login_password(url, "otp@test", "hash", "dev-3", -1, NULL, NULL, &lresp) &&
          lresp.new_device_otp_required, "API New Device OTP required detected");
    bw_login_resp_free(&lresp);
    CHECK(bw_api_login_password(url, "otp@test", "hash", "dev-3", -1, NULL, "987654", &lresp),
          "API New Device OTP retry succeeds");
    bw_login_resp_free(&lresp);

    /* 6. Org key isolation: missing org key MUST return NULL, never personal user_key */
    bw_vault_t v;
    bw_vault_init(&v);
    v.user_key = key;
    CHECK(bw_vault_cipher_key(&v, NULL) == &v.user_key, "personal cipher uses user_key");
    CHECK(bw_vault_cipher_key(&v, "missing-org-id") == NULL, "missing org key returns NULL (no user_key fallback)");
    bw_vault_free(&v);

    srv.stop = 1;
    pthread_join(th, NULL);
    close(lfd);
}

static void test_review_fixes(void) {
    /* Decoders reject bad input (and wipe the partial output on the way out). */
    size_t n = 0;
    CHECK(bw_b64_decode("QUJD*REVG", &n) == NULL, "base64 rejects invalid character");
    CHECK(bw_b32_decode("JBSW!Y3DP", &n) == NULL, "base32 rejects invalid character");

    /* 2FA providers: only code-entry methods, no duplicates, order kept. */
    int provs[8];
    size_t np = bw_2fa_parse_providers("7,1,0,2,1,3", provs, 8);
    CHECK(np == 3 && provs[0] == 1 && provs[1] == 0 && provs[2] == 3,
          "2FA parser keeps email/app/yubikey, drops Duo/WebAuthn and duplicates");
    CHECK(bw_2fa_parse_providers("7,2", provs, 8) == 0, "2FA parser: browser-only providers give none");
    CHECK(bw_2fa_parse_providers(NULL, provs, 8) == 0, "2FA parser: NULL list");
    CHECK(strcmp(bw_2fa_provider_name(0), "Authenticator app") == 0, "2FA provider name");

    /* Saving without a sync payload (settings change, token refresh) keeps the cached vault
       for the same account, and drops it when the account changes. */
    const char *path = "/tmp/ladybird_bw_test_session.db";
    unlink(path);
    bw_vault_t v;
    bw_vault_init(&v);
    for (int i = 0; i < BW_KEY_LEN; i++) { v.user_key.enc_key[i] = (uint8_t)i; v.user_key.mac_key[i] = (uint8_t)(255 - i); }
    v.user_key.has_mac_key = true;
    v.user_key.valid = true;
    v.server_url = bw_strdup("https://vault.example.test");
    v.email = bw_strdup("alice@example.test");
    v.device_id = bw_strdup("11111111-2222-4333-8444-555555555555");
    v.protected_sym_key = bw_strdup("2.abc|def|ghi");
    char err[256] = {0};
    CHECK(bw_session_persist(&v, "{\"ciphers\":[]}", path, err, sizeof(err)), "session persist with sync payload");
    CHECK(bw_session_persist(&v, NULL, path, err, sizeof(err)), "session persist without sync payload");
    bw_stored_account_t a;
    CHECK(bw_store_load(path, &a, err, sizeof(err)) && a.sync_json_enc != NULL,
          "session persist keeps the cached vault for the same account");
    bw_stored_account_free(&a);
    free(v.email);
    v.email = bw_strdup("bob@example.test");
    CHECK(bw_session_persist(&v, NULL, path, err, sizeof(err)), "session persist for another account");
    CHECK(bw_store_load(path, &a, err, sizeof(err)) && a.sync_json_enc == NULL,
          "session persist drops another account's cached vault");
    bw_stored_account_free(&a);
    bw_store_clear(path, NULL, 0);
    unlink(path);
    bw_vault_free(&v);
}

/* Regression: wrong logins shown as the user browses (window-title guessing and
   DevTools tab picking turned "unknown site" into a wrong site). */
static size_t title_matches(const bw_vault_t *v, const char *title, char *out, size_t cap) {
    bw_match_t *m = NULL;
    size_t n = bw_vault_match_title(v, title, &m);
    out[0] = '\0';
    for (size_t i = 0; i < n; i++) {
        strncat(out, v->ciphers[m[i].cipher_index].name, cap - strlen(out) - 1);
        strncat(out, ";", cap - strlen(out) - 1);
    }
    free(m);
    return n;
}

static void test_site_matching(void) {
    static const struct { const char *name, *uri; } fx[] = {
        { "GitHub", "https://github.com/login" }, { "GitLab", "https://gitlab.com" },
        { "Google", "https://accounts.google.com" }, { "Amazon", "https://www.amazon.com" },
        { "Reddit", "https://www.reddit.com" }, { "Hacker News", "https://news.ycombinator.com" },
        { "Work email", "https://mail.example-corp.com" },
    };
    size_t nfx = sizeof(fx) / sizeof(fx[0]);
    bw_vault_t v;
    bw_vault_init(&v);
    v.unlocked = true;
    v.cipher_count = nfx;
    v.ciphers = calloc(nfx, sizeof(bw_cipher_t));
    for (size_t i = 0; i < nfx; i++) {
        v.ciphers[i].type = BW_CIPHER_LOGIN;
        v.ciphers[i].name = bw_strdup(fx[i].name);
        v.ciphers[i].uri_count = 1;
        v.ciphers[i].uris = calloc(1, sizeof(bw_login_uri_t));
        v.ciphers[i].uris[0].uri = bw_strdup(fx[i].uri);
        v.ciphers[i].uris[0].match_type = BW_URI_MATCH_DEFAULT;
    }
    char got[256];

    /* The site's own pages still match from the title. */
    CHECK(title_matches(&v, "Sign in to GitHub · GitHub - Ladybird", got, sizeof(got)) == 1 &&
          strcmp(got, "GitHub;") == 0, "title: GitHub sign-in page shows GitHub");
    CHECK(title_matches(&v, "Sign in · GitLab - Ladybird", got, sizeof(got)) == 1 &&
          strcmp(got, "GitLab;") == 0, "title: GitLab sign-in page shows GitLab");
    CHECK(title_matches(&v, "Log In | Reddit - Ladybird", got, sizeof(got)) == 1 &&
          strcmp(got, "Reddit;") == 0, "title: Reddit login page shows Reddit");
    CHECK(title_matches(&v, "Login | Hacker News - Ladybird", got, sizeof(got)) == 1 &&
          strcmp(got, "Hacker News;") == 0, "title: Hacker News login shows Hacker News");

    /* Pages that only mention a site must not show that site's logins. */
    CHECK(title_matches(&v, "Search · gitlab · GitHub - Ladybird", got, sizeof(got)) == 1 &&
          strcmp(got, "GitHub;") == 0, "title: GitHub search for 'gitlab' shows only GitHub");
    CHECK(title_matches(&v, "amazon - Google Search - Ladybird", got, sizeof(got)) == 1 &&
          strcmp(got, "Google;") == 0, "title: a Google search for 'amazon' shows Google only, not Amazon");
    CHECK(title_matches(&v, "Reddit - Wikipedia - Ladybird", got, sizeof(got)) == 0,
          "title: Wikipedia article about Reddit shows no Reddit login");
    CHECK(title_matches(&v, "Gmail - Ladybird", got, sizeof(got)) == 0,
          "title: Gmail does not show the 'mail.' work login");
    CHECK(title_matches(&v, "github login at DuckDuckGo - Ladybird", got, sizeof(got)) == 0,
          "title: DuckDuckGo search for 'github login' shows no GitHub login");
    bw_vault_free(&v);

    /* DevTools has no selected-tab flag: an ambiguous window title must give "unknown",
       never another tab. */
    bw_browser_tab_t tabs[4] = {
        { .id = "t0", .title = "Welcome",    .url = "about:welcome" },
        { .id = "t1", .title = "Other page", .url = "https://other.example.test/" },
        { .id = "t2", .title = "Sign in",    .url = "https://b.example.test/login" },
        { .id = "t3", .title = "Sign in",    .url = "https://a.example.test/login" },
    };
    CHECK(bw_lb_pick_tab_for_title(tabs, 4, "Other page - Ladybird") == 1,
          "tab pick: unique title picks that tab");
    CHECK(bw_lb_pick_tab_for_title(tabs, 4, "Sign in - Ladybird") == -1,
          "tab pick: same title on two different sites is unknown");
    CHECK(bw_lb_pick_tab_for_title(tabs, 4, "Loading... - Ladybird") == -1,
          "tab pick: title matching no tab is unknown, not the last tab");
    CHECK(bw_lb_pick_tab_for_title(tabs, 4, "Ladybird") == -1,
          "tab pick: bare window title is unknown");
    bw_browser_tab_t same_site[2] = {
        { .id = "s0", .title = "Inbox", .url = "https://mail.example.test/a" },
        { .id = "s1", .title = "Inbox", .url = "https://mail.example.test/b" },
    };
    CHECK(bw_lb_pick_tab_for_title(same_site, 2, "Inbox - Ladybird") == 0,
          "tab pick: same title on the same site is fine");
    bw_browser_tab_t one[1] = { { .id = "o0", .title = "Example", .url = "https://one.example.test/" } };
    CHECK(bw_lb_pick_tab_for_title(one, 1, "Loading... - Ladybird") == 0,
          "tab pick: a single tab is the active one");
}

/* Base-domain matching as the official Bitwarden clients do it: full Public Suffix List
   (private section included), the script.google.com block, equivalent domains, and the
   default URI match from the user setting or an organization policy. */
static void test_official_domain_matching(void) {
    size_t nv = sizeof(PSL_VECTORS) / sizeof(PSL_VECTORS[0]);
    size_t bad = 0;
    for (size_t i = 0; i < nv; i++) {
        char got[256] = "", want[256] = "";
        bool ok = PSL_VECTORS[i][0] && bw_psl_registrable_domain(PSL_VECTORS[i][0], got, sizeof(got));
        bool want_ok = PSL_VECTORS[i][1] && bw_idna_host_to_ascii(PSL_VECTORS[i][1], want, sizeof(want));
        if (ok != want_ok || (ok && strcmp(got, want) != 0)) {
            bad++;
            fprintf(stderr, "  PSL vector %s -> %s (want %s)\n", PSL_VECTORS[i][0] ? PSL_VECTORS[i][0] : "NULL",
                    ok ? got : "NULL", want_ok ? want : "NULL");
        }
    }
    CHECK(bad == 0, "all official Public Suffix List test vectors pass");

    char out[256];
    CHECK(bw_idna_host_to_ascii("中国", out, sizeof(out)) && strcmp(out, "xn--fiqs8s") == 0, "punycode: 中国");
    CHECK(bw_idna_host_to_ascii("Bücher.Example", out, sizeof(out)) && strcmp(out, "xn--bcher-kva.example") == 0,
          "punycode: Bücher.example (RFC 3492)");

    /* Private-section suffixes are separate sites */
    CHECK(bw_uri_match_score("https://alice.github.io/login", "https://bob.github.io", BW_URI_MATCH_DEFAULT) == 0,
          "alice.github.io does not match a bob.github.io login");
    CHECK(bw_uri_match_score("https://alice.github.io/login", "https://alice.github.io/", BW_URI_MATCH_DEFAULT) > 0,
          "alice.github.io matches its own login");
    CHECK(bw_uri_match_score("https://x.blogspot.com/", "https://y.blogspot.com/", BW_URI_MATCH_DEFAULT) == 0,
          "two blogspot.com blogs are different sites");
    CHECK(bw_uri_match_score("https://mail.google.com/", "https://accounts.google.com/", BW_URI_MATCH_DEFAULT) > 0,
          "mail.google.com matches an accounts.google.com login");
    CHECK(bw_uri_match_score("https://script.google.com/macros/s/x", "https://accounts.google.com/", BW_URI_MATCH_DEFAULT) == 0,
          "script.google.com is blocked from google.com logins");
    CHECK(bw_uri_match_score("https://xn--0zwm56d.com/login", "https://测试.com", BW_URI_MATCH_DEFAULT) > 0,
          "punycode page matches a Unicode login URI");
    CHECK(bw_uri_match_score("http://router/admin", "http://router/", BW_URI_MATCH_DEFAULT) > 0,
          "single-label LAN host matches itself");

    /* Equivalent domains and URI-match policy from a sync payload */
    bw_vault_t v;
    bw_vault_init(&v);
    for (int i = 0; i < BW_KEY_LEN; i++) { v.user_key.enc_key[i] = (uint8_t)(i + 1); v.user_key.mac_key[i] = (uint8_t)(200 - i); }
    v.user_key.has_mac_key = true;
    v.user_key.valid = true;
    v.unlocked = true;
    const char *sync1 =
        "{\"ciphers\":[],\"folders\":[],"
        "\"domains\":{\"equivalentDomains\":[[\"example-shop.com\",\"example-shop.co.uk\"]],"
        "\"globalEquivalentDomains\":[{\"type\":0,\"domains\":[\"google.com\",\"youtube.com\"],\"excluded\":false},"
        "{\"type\":1,\"domains\":[\"apple.com\",\"icloud.com\"],\"excluded\":true}]},"
        "\"policies\":[]}";
    char err[256] = {0};
    CHECK(bw_vault_load_sync_json(&v, sync1, err, sizeof(err)), "sync with domains loads");
    CHECK(v.equiv_domain_count == 2, "equivalent domains: own + non-excluded global groups");
    CHECK(bw_vault_uri_match_score(&v, "https://www.youtube.com/", "https://accounts.google.com", BW_URI_MATCH_DEFAULT) > 0,
          "global equivalent: youtube.com matches a google.com login");
    CHECK(bw_vault_uri_match_score(&v, "https://script.google.com/", "https://www.youtube.com", BW_URI_MATCH_DEFAULT) == 0,
          "blacklist blocks script.google.com even for equivalent domain youtube.com");
    CHECK(v.settings.vault_timeout_min == 0,
          "default vault timeout is 0 (unlock once per desktop session)");
    char stripped[128];
    bw_strip_ladybird_title_suffix("GitHub - Ladybird", stripped, sizeof(stripped));
    CHECK(strcmp(stripped, "GitHub") == 0, "strip Ladybird suffix helper");
    CHECK(bw_vault_uri_match_score(&v, "https://shop.example-shop.co.uk/", "https://example-shop.com", BW_URI_MATCH_DEFAULT) > 0,
          "account equivalent domains match");
    CHECK(bw_vault_uri_match_score(&v, "https://www.icloud.com/", "https://apple.com", BW_URI_MATCH_DEFAULT) == 0,
          "excluded global equivalent group is ignored");
    CHECK(bw_uri_match_score("https://www.youtube.com/", "https://accounts.google.com", BW_URI_MATCH_DEFAULT) == 0,
          "without the vault's equivalents youtube.com is not google.com");

    /* User default rule: Host */
    v.settings.default_uri_match = BW_URI_MATCH_HOST;
    CHECK(bw_vault_uri_match_score(&v, "https://mail.google.com/", "https://accounts.google.com", BW_URI_MATCH_DEFAULT) == 0,
          "user default Host: other subdomain does not match");
    CHECK(bw_vault_uri_match_score(&v, "https://mail.google.com/", "https://accounts.google.com", BW_URI_MATCH_DOMAIN) > 0,
          "a URI's own rule beats the user default");

    /* Organization policy (type 16) overrides the user default */
    const char *sync2 =
        "{\"ciphers\":[],\"folders\":[],\"domains\":null,"
        "\"policies\":[{\"type\":16,\"enabled\":true,\"data\":{\"uriMatchDetection\":3}}]}";
    CHECK(bw_vault_load_sync_json(&v, sync2, err, sizeof(err)) && v.policy_uri_match == BW_URI_MATCH_EXACT,
          "URI match policy read from sync");
    CHECK(bw_vault_uri_match_score(&v, "https://a.example.test/login", "https://a.example.test/", BW_URI_MATCH_DEFAULT) == 0,
          "policy Exact applies to URIs without their own rule");
    const char *sync3 =
        "{\"ciphers\":[],\"folders\":[],"
        "\"policies\":[{\"type\":16,\"enabled\":false,\"data\":{\"uriMatchDetection\":3}}]}";
    CHECK(bw_vault_load_sync_json(&v, sync3, err, sizeof(err)) && v.policy_uri_match == BW_URI_MATCH_DEFAULT && v.equiv_domain_count == 0,
          "disabled policy ignored; resync replaces equivalent domains");
    bw_vault_free(&v);
}

/* Regression: logins missing on sites, Google included. The official clients give items
   their own key ("cipher key encryption"): the cipher's "key" is that item key, wrapped
   in the user or organization key, and every field is encrypted with it. Ignoring it left
   such items nameless and without URIs, so they matched no site. Saving must keep it. */
static void test_item_keys(void) {
    bw_vault_t v;
    bw_vault_init(&v);
    bw_generate_symkey(&v.user_key);
    v.unlocked = true;

    bw_symkey_t ik;
    bw_generate_symkey(&ik);
    uint8_t raw_ik[2 * BW_KEY_LEN];
    memcpy(raw_ik, ik.enc_key, BW_KEY_LEN);
    memcpy(raw_ik + BW_KEY_LEN, ik.mac_key, BW_KEY_LEN);
    char *wrapped = bw_encrypt_encstring_bytes(raw_ik, sizeof(raw_ik), &v.user_key);
    char *n1 = bw_encrypt_encstring_str("Google", &ik);
    char *u1 = bw_encrypt_encstring_str("someone@example.test", &ik);
    char *p1 = bw_encrypt_encstring_str("pw-item-key", &ik);
    char *r1 = bw_encrypt_encstring_str("https://accounts.google.com", &ik);
    char *n2 = bw_encrypt_encstring_str("Old Google", &v.user_key);
    char *r2 = bw_encrypt_encstring_str("google.com", &v.user_key);

    bw_strbuf_t sj;
    bw_sb_init(&sj);
    bw_sb_append(&sj, "{\"folders\":[],\"ciphers\":[{\"id\":\"item-key-1\",\"type\":1,\"key\":");
    bw_sb_append_json_str(&sj, wrapped);
    bw_sb_append(&sj, ",\"name\":"); bw_sb_append_json_str(&sj, n1);
    bw_sb_append(&sj, ",\"login\":{\"username\":"); bw_sb_append_json_str(&sj, u1);
    bw_sb_append(&sj, ",\"password\":"); bw_sb_append_json_str(&sj, p1);
    bw_sb_append(&sj, ",\"uris\":[{\"match\":null,\"uri\":"); bw_sb_append_json_str(&sj, r1);
    bw_sb_append(&sj, "}]}},{\"id\":\"plain-1\",\"type\":1,\"key\":null,\"name\":"); bw_sb_append_json_str(&sj, n2);
    bw_sb_append(&sj, ",\"login\":{\"uris\":[{\"match\":null,\"uri\":"); bw_sb_append_json_str(&sj, r2);
    bw_sb_append(&sj, "}]}}]}");
    char err[256] = {0};
    CHECK(bw_vault_load_sync_json(&v, sj.buf, err, sizeof(err)) && v.cipher_count == 2,
          "sync with an item-key cipher loads");
    const bw_cipher_t *c = &v.ciphers[0];
    CHECK(c->name && strcmp(c->name, "Google") == 0, "item-key cipher: name decrypts with its own key");
    CHECK(c->username && strcmp(c->username, "someone@example.test") == 0 &&
          c->password && strcmp(c->password, "pw-item-key") == 0, "item-key cipher: login fields decrypt");
    bw_match_t *m = NULL;
    size_t mc = bw_vault_match_url(&v, "https://mail.google.com/mail/u/0/#inbox", &m);
    CHECK(mc == 2, "Gmail shows both Google logins (item-key and plain)");
    free(m);

    /* Edit keeps the item key: fields re-encrypted with it, and "key" sent back unchanged. */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(lfd, (struct sockaddr *)&addr, sizeof(addr));
    listen(lfd, 4);
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    static mock_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    srv.port = ntohs(addr.sin_port);
    srv.protected_sym_key = "2.dummy|dummy|dummy";
    srv.sync_json = "{}";
    pthread_t th;
    pthread_create(&th, NULL, mock_server_thread, &srv);
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d", srv.port);
    bw_login_draft_t draft = { .name = "Google (edited)", .uri = "https://accounts.google.com",
                               .username = c->username, .password = c->password };
    CHECK(bw_api_update_login_cipher(url, "mock-jwt", &v.user_key, c, &draft, err, sizeof(err)) == BW_API_OK,
          "edit of an item-key cipher is sent");
    srv.stop = 1;
    pthread_join(th, NULL);
    close(lfd);

    bw_json_val_t *body = bw_json_parse_cstr(srv.last_put_body);
    const char *sent_key = bw_json_as_str(bw_json_obj_get_ci(body, "key"));
    CHECK(sent_key && strcmp(sent_key, wrapped) == 0, "edit sends the item key back unchanged");
    const char *sent_name = bw_json_as_str(bw_json_obj_get_ci(body, "name"));
    char *dn = sent_name ? bw_decrypt_encstring_str(sent_name, &ik, NULL, 0) : NULL;
    CHECK(dn && strcmp(dn, "Google (edited)") == 0, "edited fields are encrypted with the item key");
    free(dn);
    bw_json_free(body);

    bw_sb_free(&sj);
    free(wrapped); free(n1); free(u1); free(p1); free(r1); free(n2); free(r2);
    bw_vault_free(&v);
}

/* Unlock once per desktop session: the watch daemon hands the vault key to the next
   extension instance over a socketpair, and a key-only unlock opens the saved vault, but
   only with this account's key. */
static void test_key_handoff(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0, "key handoff socketpair");
    bw_keyhold_rec_t out = { .has_key = true, .timeout_min = 15 };
    bw_generate_symkey(&out.key);
    CHECK(bw_keyhold_send(sv[0], &out), "send key record");
    bw_keyhold_rec_t in;
    CHECK(bw_keyhold_recv(sv[1], &in, 1000) == BW_KH_RECV_OK && in.has_key && in.timeout_min == 15 &&
          memcmp(in.key.enc_key, out.key.enc_key, BW_KEY_LEN) == 0 &&
          memcmp(in.key.mac_key, out.key.mac_key, BW_KEY_LEN) == 0, "key record round-trips");
    bw_keyhold_rec_t none = { .has_key = false, .timeout_min = 0 };
    CHECK(bw_keyhold_send(sv[0], &none) && bw_keyhold_recv(sv[1], &in, 1000) == BW_KH_RECV_OK && !in.has_key &&
          !in.key.valid, "lock record carries no key");
    CHECK(bw_keyhold_recv(sv[1], &in, 50) == BW_KH_RECV_TIMEOUT, "no record pending");
    CHECK(send(sv[0], "junk", 4, 0) == 4 && bw_keyhold_recv(sv[1], &in, 1000) == BW_KH_RECV_ERR, "malformed record rejected");
    close(sv[0]);
    CHECK(bw_keyhold_recv(sv[1], &in, 1000) == BW_KH_RECV_ERR, "closed peer reported");
    close(sv[1]);

    /* Key-only unlock of a saved vault */
    const char *db = "/tmp/ladybird_bw_test_handoff.db";
    unlink(db);
    bw_vault_t v;
    bw_vault_init(&v);
    bw_generate_symkey(&v.user_key);
    v.unlocked = true;
    v.email = bw_strdup("alice@example.test");
    v.device_id = bw_strdup("11111111-2222-4333-8444-555555555555");
    v.protected_sym_key = bw_strdup("2.abc|def|ghi");
    v.refresh_token = bw_strdup("rt-123");
    char *n = bw_encrypt_encstring_str("Handoff Login", &v.user_key);
    bw_strbuf_t sj;
    bw_sb_init(&sj);
    bw_sb_append(&sj, "{\"folders\":[],\"ciphers\":[{\"id\":\"h1\",\"type\":1,\"name\":");
    bw_sb_append_json_str(&sj, n);
    bw_sb_append(&sj, ",\"login\":{}}]}");
    char err[256] = {0};
    CHECK(bw_session_persist(&v, sj.buf, db, err, sizeof(err)), "handoff: vault saved");
    bw_symkey_t right = v.user_key;
    bw_vault_free(&v);

    bw_vault_t w;
    bw_vault_init(&w);
    CHECK(bw_session_unlock_with_key(&w, db, &right, err, sizeof(err)) && w.unlocked &&
          w.cipher_count == 1 && w.ciphers[0].name && strcmp(w.ciphers[0].name, "Handoff Login") == 0 &&
          w.refresh_token && strcmp(w.refresh_token, "rt-123") == 0,
          "handoff: key-only unlock opens the saved vault and session");
    bw_vault_free(&w);

    bw_symkey_t wrong;
    bw_generate_symkey(&wrong);
    bw_vault_init(&w);
    CHECK(!bw_session_unlock_with_key(&w, db, &wrong, err, sizeof(err)) && !w.unlocked,
          "handoff: another key is refused");
    bw_vault_free(&w);
    bw_memzero(&right, sizeof(right));
    bw_sb_free(&sj);
    free(n);
    unlink(db);
}

/* Regression: "Sync failed: session expired (refresh HTTP 400: invalid_grant)" left the
   dead session in place forever. Like the official clients, an invalid_grant on refresh
   ends the online session (tokens dropped and saved) and asks the user to log in again;
   and token requests carry the Device-Type header the official clients send. */
static void test_session_expired(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 16) == 0, "expiry mock server");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    mock_server_t srv = { .listen_fd = lfd, .port = ntohs(addr.sin_port), .protected_sym_key = "2.x|y|z",
                          .sync_json = "{\"ciphers\":[],\"folders\":[]}" };
    pthread_t th;
    pthread_create(&th, NULL, mock_server_thread, &srv);
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d", srv.port);

    const char *db = "/tmp/ladybird_bw_test_expiry.db";
    unlink(db);
    bw_vault_t v;
    bw_vault_init(&v);
    bw_generate_symkey(&v.user_key);
    v.unlocked = true;
    v.server_url = bw_strdup(url);
    v.email = bw_strdup("alice@example.test");
    v.device_id = bw_strdup("11111111-2222-4333-8444-555555555555");
    v.protected_sym_key = bw_strdup("2.abc|def|ghi");
    v.access_token = bw_strdup("expired-jwt");
    v.refresh_token = bw_strdup("revoked-rt");
    char err[256] = {0}, msg[256] = {0};
    CHECK(bw_session_persist(&v, "{\"ciphers\":[]}", db, err, sizeof(err)), "expiry: initial save");

    CHECK(!bw_session_sync(&v, db, msg, sizeof(msg)), "expiry: sync fails");
    CHECK(strstr(msg, "Log in again") != NULL, "expiry: message tells the user to log in again");
    CHECK(v.access_token == NULL && v.refresh_token == NULL, "expiry: dead tokens dropped from memory");
    CHECK(!bw_session_online(&v), "expiry: session reported offline");
    bw_stored_account_t a;
    CHECK(bw_store_load(db, &a, err, sizeof(err)) && a.refresh_token_enc == NULL && a.access_token_enc == NULL,
          "expiry: dead tokens removed from the saved vault");
    CHECK(a.sync_json_enc != NULL, "expiry: offline vault cache kept");
    bw_stored_account_free(&a);
    CHECK(srv.token_requests_with_device_type > 0, "token requests send Device-Type header");

    /* A transient failure (not invalid_grant) must not end the session. */
    v.access_token = bw_strdup("expired-jwt");
    v.refresh_token = bw_strdup("good-rt");
    CHECK(bw_session_sync(&v, db, msg, sizeof(msg)), "expiry: expired access token is refreshed and sync succeeds");
    CHECK(bw_session_online(&v), "expiry: refreshed session stays online");

    srv.stop = 1;
    pthread_join(th, NULL);
    close(lfd);
    bw_store_clear(db, NULL, 0);
    unlink(db);
    bw_vault_free(&v);
}

typedef struct {
    const char *title;
    bw_atspi_result_t atspi_res;
    const char *atspi_url;
    bool atspi_connected;
    bool fb_ok;
    const char *fb_url;
    time_t now;
    int atspi_calls;
} mock_tab_ctx_t;

static char *mock_get_title(void *c) {
    mock_tab_ctx_t *m = (mock_tab_ctx_t *)c;
    return m->title ? bw_strdup(m->title) : NULL;
}
static bw_atspi_result_t mock_poll_atspi(void *c, const char *wt, char *out, size_t cap, bool *conn) {
    (void)wt;
    mock_tab_ctx_t *m = (mock_tab_ctx_t *)c;
    m->atspi_calls++;
    *conn = m->atspi_connected;
    if (m->atspi_connected && m->atspi_res == BW_ATSPI_URL && m->atspi_url)
        snprintf(out, cap, "%s", m->atspi_url);
    return m->atspi_res;
}
static bool mock_fallback(void *c, const char *wt, bw_browser_tab_t *out) {
    (void)wt;
    mock_tab_ctx_t *m = (mock_tab_ctx_t *)c;
    if (!m->fb_ok) return false;
    out->url = bw_strdup(m->fb_url);
    out->title = bw_strdup(m->title ? m->title : "");
    return true;
}
static time_t mock_now(void *c) { return ((mock_tab_ctx_t *)c)->now; }

static void test_deepened_modules(void) {
    /* 1. Deep bw_tab_tracker with in-memory adapter */
    mock_tab_ctx_t mc = {
        .title = "GitHub - Ladybird", .atspi_res = BW_ATSPI_URL,
        .atspi_url = "https://github.com/login", .atspi_connected = true,
        .fb_ok = false, .now = 1000
    };
    bw_tab_source_t src = {
        .ctx = &mc, .get_window_title = mock_get_title, .poll_atspi = mock_poll_atspi,
        .find_fallback_tab = mock_fallback, .has_fallback = false, .now_sec = mock_now
    };
    bw_tab_tracker_t tt;
    bw_tab_tracker_init(&tt);
    CHECK(bw_tab_tracker_refresh(&tt, &src) && tt.active_tab.url &&
          strcmp(tt.active_tab.url, "https://github.com/login") == 0,
          "tab_tracker: AT-SPI sets active URL");
    /* Editing hold preserves current URL */
    mc.atspi_res = BW_ATSPI_EDITING;
    CHECK(!bw_tab_tracker_refresh(&tt, &src) && tt.active_tab.url &&
          strcmp(tt.active_tab.url, "https://github.com/login") == 0,
          "tab_tracker: EDITING keeps current URL");
    /* AT-SPI error with DevTools disabled clears stale URL and sets 2s backoff */
    mc.atspi_res = BW_ATSPI_ERROR;
    CHECK(bw_tab_tracker_refresh(&tt, &src) && tt.active_tab.url == NULL && tt.atspi_retry_at == 1002,
          "tab_tracker: AT-SPI error clears stale URL and backs off 2s");
    int calls_before = mc.atspi_calls;
    mc.now = 1001;
    bw_tab_tracker_refresh(&tt, &src);
    CHECK(mc.atspi_calls == calls_before, "tab_tracker: respects AT-SPI retry backoff");
    /* Fallback activates when DevTools/WebDriver is enabled */
    src.has_fallback = true;
    mc.fb_ok = true;
    mc.fb_url = "https://accounts.google.com";
    CHECK(bw_tab_tracker_refresh(&tt, &src) && tt.active_tab.url &&
          strcmp(tt.active_tab.url, "https://accounts.google.com") == 0,
          "tab_tracker: fallback resolves URL when AT-SPI is in backoff");
    bw_tab_tracker_free(&tt);

    /* 2. Deep bw_keyhold holder + reporter over real AF_UNIX socketpair */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "keyhold lifecycle: socketpair");
    bw_keyhold_holder_t holder;
    bw_keyhold_holder_init(&holder, 5000);
    bw_keyhold_holder_attach_child(&holder, sv[0]);
    bw_vault_t kv;
    bw_vault_init(&kv);
    CHECK(!bw_keyhold_adopt(sv[1], &kv, NULL), "keyhold lifecycle: empty initial handoff stays locked");
    bw_keyhold_reporter_t rep;
    bw_keyhold_reporter_init(&rep, true, sv[1], &kv);
    bw_generate_symkey(&kv.user_key);
    kv.unlocked = true;
    kv.settings.vault_timeout_min = 5;
    bw_keyhold_reporter_sync(&rep, &kv);
    bw_keyhold_holder_drain(&holder);
    CHECK(holder.held.has_key && holder.held.timeout_min == 5 &&
          memcmp(holder.held.key.enc_key, kv.user_key.enc_key, BW_KEY_LEN) == 0,
          "keyhold lifecycle: holder drains unlocked key and timeout from reporter");
    bw_keyhold_holder_on_child_exit(&holder, 5000);
    bw_keyhold_holder_tick_expiry(&holder, false, 5200);
    CHECK(holder.held.has_key, "keyhold lifecycle: key retained before timeout");
    bw_keyhold_holder_tick_expiry(&holder, false, 5300);
    CHECK(!holder.held.has_key, "keyhold lifecycle: key wiped on idle timeout expiry");
    bw_keyhold_reporter_clear(&rep);
    close(sv[1]);
    bw_keyhold_holder_free(&holder);
    bw_vault_free(&kv);

    /* 3. Deep bw_instance in temp dir */
    char idir[128];
    snprintf(idir, sizeof(idir), "/tmp/bw_inst_test_%ld", (long)getpid());
    bw_instance_take_over(idir);
    CHECK(bw_instance_live_owner(idir, 0) == 0, "instance: own pid is not reported as other owner");
    bw_instance_mark_detached(idir, 0x123456);
    CHECK(bw_instance_read_detached(idir) == 0x123456, "instance: detach marker round-trips");
    bw_instance_clear_detached(idir);
    CHECK(bw_instance_read_detached(idir) == 0, "instance: detach marker clears");
    bw_instance_release(idir);
    rmdir(idir);

    /* 4. Headless bw_gui_state: UTF-8 editing, truncation guard, timers */
    char tbuf[32] = "ab";
    size_t cur = 2;
    bool sel_all = false;
    bw_gui_text_insert_char(tbuf, sizeof(tbuf), &cur, &sel_all, 'c');
    CHECK(strcmp(tbuf, "abc") == 0 && cur == 3, "gui_state: insert char");
    bw_gui_text_backspace(tbuf, sizeof(tbuf), &cur, &sel_all);
    CHECK(strcmp(tbuf, "ab") == 0 && cur == 2, "gui_state: backspace");
    sel_all = true;
    bw_gui_text_paste(tbuf, sizeof(tbuf), &cur, &sel_all, "hello\nworld");
    CHECK(strcmp(tbuf, "helloworld") == 0 && !sel_all, "gui_state: select-all paste strips control chars");
    const char *orig_long = "https://example.com/very-long-original-url";
    const char *trunc_ed  = "https://example.com/very-long-o";
    CHECK(bw_gui_resolve_truncated(orig_long, trunc_ed, 32, true) == orig_long,
          "gui_state: unmodified truncated field preserves original");
    CHECK(bw_gui_resolve_truncated(orig_long, "https://changed.test", 32, true) != orig_long,
          "gui_state: edited truncated field uses new value");
    time_t clip_exp = 200;
    unsigned tf = bw_gui_timers_tick(200, 100, true, 1, &clip_exp);
    CHECK((tf & BW_TIMER_CLEAR_CLIP) && (tf & BW_TIMER_AUTO_LOCK) && clip_exp == 0,
          "gui_state: timers tick reports clipboard clear and auto-lock");

    /* 5. Universal Linux portability: executable discovery, AT-SPI bus discovery, Wayland NULL-title tab */
    char bin_found[256] = {0};
    const char *fb[] = { "/bin/sh", NULL };
    CHECK(bw_find_executable("BW_NONEXISTENT_OVERRIDE", "sh", fb, bin_found, sizeof(bin_found)) &&
          bin_found[0] == '/',
          "portability: bw_find_executable finds sh via PATH or fallback");
    setenv("AT_SPI_BUS_ADDRESS", "unix:path=/tmp/test-atspi-bus", 1);
    char bus_addr[256] = {0};
    CHECK(bw_atspi_discover_bus_address(bus_addr, sizeof(bus_addr)) &&
          strcmp(bus_addr, "unix:path=/tmp/test-atspi-bus") == 0,
          "portability: bw_atspi_discover_bus_address honors AT_SPI_BUS_ADDRESS");
    unsetenv("AT_SPI_BUS_ADDRESS");
    mock_tab_ctx_t wl_mc = {
        .title = NULL, .atspi_res = BW_ATSPI_URL,
        .atspi_url = "https://gitlab.com/users/sign_in", .atspi_connected = true,
        .fb_ok = false, .now = 2000
    };
    bw_tab_source_t wl_src = {
        .ctx = &wl_mc, .get_window_title = NULL, .poll_atspi = mock_poll_atspi,
        .find_fallback_tab = NULL, .has_fallback = false, .now_sec = mock_now
    };
    bw_tab_tracker_t wl_tt;
    bw_tab_tracker_init(&wl_tt);
    CHECK(bw_tab_tracker_refresh(&wl_tt, &wl_src) && wl_tt.active_tab.url &&
          strcmp(wl_tt.active_tab.url, "https://gitlab.com/users/sign_in") == 0,
          "portability: tab_tracker polls AT-SPI on pure Wayland without X11 window title");
    bw_tab_tracker_free(&wl_tt);
}

typedef struct {
    int filled_calls;
    bool saw_totp;
} fake_wd_ctx_t;

static bool fake_wd_transport(void *ctx, const char *method, const char *path,
                              const char *json_body, long *out_status, char **out_body) {
    fake_wd_ctx_t *f = (fake_wd_ctx_t *)ctx;
    *out_status = 200;
    if (strcmp(method, "POST") == 0 && strstr(path, "/elements")) {
        *out_body = bw_strdup("{\"value\":["
            "{\"element-6066-11e4-a52e-4f735466cecf\":\"u1\"},"
            "{\"element-6066-11e4-a52e-4f735466cecf\":\"p1\"},"
            "{\"element-6066-11e4-a52e-4f735466cecf\":\"t1\"}]}");
        return true;
    }
    if (strcmp(method, "GET") == 0 && strstr(path, "/enabled")) {
        *out_body = bw_strdup("{\"value\":true}"); return true;
    }
    if (strcmp(method, "GET") == 0 && strstr(path, "/element/u1/attribute/type")) {
        *out_body = bw_strdup("{\"value\":\"email\"}"); return true;
    }
    if (strcmp(method, "GET") == 0 && strstr(path, "/element/p1/attribute/type")) {
        *out_body = bw_strdup("{\"value\":\"password\"}"); return true;
    }
    if (strcmp(method, "GET") == 0 && strstr(path, "/element/t1/attribute/type")) {
        *out_body = bw_strdup("{\"value\":\"text\"}"); return true;
    }
    if (strcmp(method, "GET") == 0 && strstr(path, "/element/t1/attribute/name")) {
        *out_body = bw_strdup("{\"value\":\"otp\"}"); return true;
    }
    if (strcmp(method, "GET") == 0 && strstr(path, "/attribute/")) {
        *out_body = bw_strdup("{\"value\":\"\"}"); return true;
    }
    if (strcmp(method, "POST") == 0 && strstr(path, "/value")) {
        f->filled_calls++;
        if (strstr(path, "/element/t1/value") && json_body && strlen(json_body) > 10) f->saw_totp = true;
        *out_body = bw_strdup("{\"value\":null}");
        return true;
    }
    *out_body = bw_strdup("{\"value\":null}");
    return true;
}

typedef struct {
    bool display_ready;
    bool found;
    uint32_t xid;
    uint32_t detached_file;
    bool other_owner;
    pid_t next_pid;
    bw_watch_child_state_t child_state;
    int spawns;
    int stops;
    time_t now;
} fake_watch_host_t;

static bool fw_probe(void *c, uint32_t *ox, bool *or_) {
    fake_watch_host_t *h = (fake_watch_host_t *)c;
    *or_ = h->display_ready; *ox = h->found ? h->xid : 0; return h->found;
}
static uint32_t fw_rdet(void *c) { return ((fake_watch_host_t *)c)->detached_file; }
static void fw_cdet(void *c) { ((fake_watch_host_t *)c)->detached_file = 0; }
static bool fw_other(void *c, pid_t ch) { (void)ch; return ((fake_watch_host_t *)c)->other_owner; }
static pid_t fw_spawn(void *c, int *kfd) {
    fake_watch_host_t *h = (fake_watch_host_t *)c;
    *kfd = -1; h->spawns++; return h->next_pid++;
}
static bw_watch_child_state_t fw_poll(void *c, pid_t ch) { (void)ch; return ((fake_watch_host_t *)c)->child_state; }
static void fw_stop(void *c, pid_t ch) { (void)ch; ((fake_watch_host_t *)c)->stops++; }
static time_t fw_now(void *c) { return ((fake_watch_host_t *)c)->now; }

static void test_round2_deepenings(void) {
    /* 1. bw_ladybird transport seam + bw_lb_autofill_cipher */
    fake_wd_ctx_t wd = {0};
    bw_lb_conn_t lb;
    bw_lb_init(&lb);
    lb.mode = BW_LB_WEBDRIVER;
    lb.session_id = bw_strdup("sess-1");
    lb.wd_transport = fake_wd_transport;
    lb.wd_transport_ctx = &wd;
    bw_cipher_t lc;
    memset(&lc, 0, sizeof(lc));
    lc.type = BW_CIPHER_LOGIN;
    lc.name = "Example";
    lc.username = "alice@example.com";
    lc.password = "s3cr3t";
    lc.totp = "JBSWY3DPEHPK3PXP";
    char amsg[160] = {0};
    CHECK(bw_lb_autofill_cipher(&lb, &lc, amsg, sizeof(amsg)) && wd.filled_calls == 3 && wd.saw_totp,
          "ladybird: transport seam + bw_lb_autofill_cipher fills user/pass/totp");
    free(lb.session_id);
    lb.session_id = NULL;
    lb.mode = BW_LB_NONE;

    /* 2. bw_watch supervisor state machine */
    fake_watch_host_t fh = { .display_ready = true, .found = true, .xid = 0x100,
                             .next_pid = 42, .child_state = BW_CHILD_RUNNING, .now = 100 };
    bw_watch_host_t wh = {
        .ctx = &fh, .probe_ladybird = fw_probe, .read_detached = fw_rdet,
        .clear_detached = fw_cdet, .has_other_owner = fw_other,
        .spawn_child = fw_spawn, .poll_child = fw_poll, .stop_child = fw_stop, .now_sec = fw_now
    };
    bw_watch_t w;
    bw_watch_init(&w, 100);
    bw_watch_step(&w, &wh);
    CHECK(w.child == 42 && w.attached_xid == 0x100 && fh.spawns == 1, "watch: attaches to Ladybird");
    fh.child_state = BW_CHILD_USER_DETACHED;
    bw_watch_step(&w, &wh);
    CHECK(w.child == -1 && w.detached_xid == 0x100 && fh.spawns == 1,
          "watch: user detach suppresses respawn on same window");
    fh.found = false;
    bw_watch_step(&w, &wh);
    CHECK(w.detached_xid == 0, "watch: closing Ladybird clears detach memory");
    fh.found = true; fh.xid = 0x200; fh.child_state = BW_CHILD_RUNNING;
    bw_watch_step(&w, &wh);
    CHECK(w.child == 43 && w.attached_xid == 0x200, "watch: attaches to new Ladybird window");
    fh.xid = 0x300;
    bw_watch_step(&w, &wh);
    CHECK(w.child == -1 && fh.stops == 1, "watch: stops old child on XID switch");
    fh.other_owner = true;
    bw_watch_step(&w, &wh);
    CHECK(w.child == -1 && fh.spawns == 2, "watch: yields when another instance owns pidfile");
    bw_watch_shutdown(&w, &wh);

    /* 3. Deepened bw_gui_state: detail projection, geometry, delete confirm */
    bw_custom_field_t cf[3] = {
        { .name = "PIN", .value = "9999", .type = BW_FIELD_HIDDEN },
        { .name = "Link", .value = "ignored", .type = BW_FIELD_LINKED },
        { .name = "Dept", .value = "Eng", .type = BW_FIELD_TEXT }
    };
    bw_cipher_t ic;
    memset(&ic, 0, sizeof(ic));
    ic.id_first = "Alice"; ic.id_ssn = "000-00-0000"; ic.notes = "hello";
    ic.fields = cf; ic.field_count = 3;
    detail_kv_t id_kvs[18], ex_kvs[8];
    size_t nid = bw_gui_collect_identity_fields(&ic, id_kvs);
    size_t nex = bw_gui_collect_extra_fields(&ic, ex_kvs, 8);
    CHECK(nid == 2 && !id_kvs[0].secret && id_kvs[1].secret,
          "gui_state: identity projection marks SSN secret");
    CHECK(nex == 3 && ex_kvs[0].secret && strcmp(ex_kvs[1].label, "Dept") == 0 &&
          strcmp(ex_kvs[2].label, "Notes") == 0,
          "gui_state: extra fields skip linked, mark hidden secret, append notes");
    bw_gui_embedded_geom_t gm = bw_gui_compute_embedded_geometry(1280, 800, 117, 28, 380, 520);
    CHECK(gm.shield_x == 1280 - 28 - 10 && gm.popup_y == 118 && gm.popup_h == 520,
          "gui_state: embedded geometry places shield and popup");
    bool cdel = false; size_t cidx = 0;
    CHECK(!bw_gui_confirm_delete_click(&cdel, &cidx, 5) && cdel && cidx == 5, "gui_state: 1st click arms delete");
    CHECK(!bw_gui_confirm_delete_click(&cdel, &cidx, 6) && cdel && cidx == 6, "gui_state: different item re-arms");
    CHECK(bw_gui_confirm_delete_click(&cdel, &cidx, 6) && !cdel, "gui_state: 2nd click confirms delete");

    /* 4. Internal connected-fd seams reject invalid fds cleanly */
    CHECK(bw_atspi_connect_fd(-1, NULL, 0) == NULL, "atspi: connect_fd(-1) returns NULL");
    CHECK(bw_x11_connect_fd(-1, 0, false, NULL, 0) == NULL, "x11: connect_fd(-1) returns NULL");
}

static bool fake_api_http(void *ctx, const char *method, const char *url,
                          const char *ct, const char *bearer, const char *extra,
                          const char *body, long *out_status, char **out_body,
                          size_t *out_len, char *err, size_t err_cap) {
    (void)ct; (void)bearer; (void)extra; (void)err; (void)err_cap;
    int *calls = (int *)ctx;
    (*calls)++;
    if (strcmp(method, "POST") == 0 && strstr(url, "/accounts/prelogin")) {
        *out_status = 200;
        *out_body = bw_strdup("{\"kdf\":0,\"kdfIterations\":600000}");
    } else if (strcmp(method, "POST") == 0 && strstr(url, "/connect/token") &&
               body && strstr(body, "refresh_token=bad%2Brt")) {
        *out_status = 400;
        *out_body = bw_strdup("{\"error\":\"invalid_grant\"}");
    } else {
        *out_status = 404;
        *out_body = bw_strdup("{}");
    }
    *out_len = strlen(*out_body);
    return true;
}

static void *fake_devtools_peer(void *arg) {
    int fd = *(int *)arg;
    const char *hello_json = "{\"from\":\"root\",\"applicationType\":\"browser\"}";
    char pkt[256];
    int n1 = snprintf(pkt, sizeof(pkt), "%zu:%s", strlen(hello_json), hello_json);
    if (n1 > 0) (void)!write(fd, pkt, (size_t)n1);
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n > 0) {
        const char *tabs_json =
            "{\"from\":\"root\",\"tabs\":["
            "{\"actor\":\"t1\",\"title\":\"GitHub\",\"url\":\"https://github.com/login\"}]}";
        int n2 = snprintf(pkt, sizeof(pkt), "%zu:%s", strlen(tabs_json), tabs_json);
        if (n2 > 0) (void)!write(fd, pkt, (size_t)n2);
    }
    close(fd);
    return NULL;
}

static void test_round3_deepenings(void) {
    /* 1. bw_api HTTP transport seam + pure C23 percent-encoding (no sockets/threads) */
    int api_calls = 0;
    bw_api_set_http_transport(fake_api_http, &api_calls);
    bw_kdf_params_t kdf;
    char err[128] = {0};
    CHECK(bw_api_prelogin("https://vault.bitwarden.com", "alice@example.com", &kdf, err, sizeof(err)) &&
          kdf.kdf == BW_KDF_PBKDF2_SHA256 && kdf.iterations == 600000,
          "bw_api: in-memory HTTP transport seam handles prelogin");
    char *nat = NULL, *nrt = NULL;
    CHECK(bw_api_refresh_token("https://vault.bitwarden.com", "bad+rt", &nat, &nrt, err, sizeof(err)) == BW_REFRESH_INVALID_GRANT,
          "bw_api: pure C23 percent-encoder encodes '+' and maps invalid_grant");
    bw_api_set_http_transport(NULL, NULL);

    /* 2. bw_ladybird DevTools RDP connected-fd seam over local socketpair */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "devtools_fd: socketpair");
    pthread_t dt_th;
    pthread_create(&dt_th, NULL, fake_devtools_peer, &sv[1]);
    bw_lb_conn_t dl;
    bw_lb_init(&dl);
    CHECK(bw_lb_connect_devtools_fd(&dl, sv[0]) && dl.mode == BW_LB_DEVTOOLS,
          "devtools_fd: handshake succeeds over local socketpair");
    bw_browser_tab_t *tabs = NULL;
    size_t tcnt = 0;
    CHECK(bw_lb_list_tabs(&dl, &tabs, &tcnt) && tcnt == 1 &&
          strcmp(tabs[0].url, "https://github.com/login") == 0,
          "devtools_fd: listTabs decodes RDP framing without live Ladybird");
    bw_lb_free_tabs(tabs, tcnt);
    bw_lb_close(&dl);
    pthread_join(dt_th, NULL);

    /* 3. Deepened bw_gui_state: XTEST guard, 2FA challenge selection, generator history */
    CHECK(!bw_gui_xtest_safe_for_tab("New Tab - Ladybird", NULL), "gui_state: XTEST refuses New Tab");
    CHECK(!bw_gui_xtest_safe_for_tab("About", "about:blank"), "gui_state: XTEST refuses about:blank");
    CHECK(bw_gui_xtest_safe_for_tab("GitHub - Ladybird", "https://github.com/login"),
          "gui_state: XTEST allows real login page");

    int offered[2] = { 1, 0 };
    int provs[4] = {0};
    size_t pcnt = 0;
    int chosen = 0;
    bool send_email = false;
    bw_gui_2fa_apply_challenge(false, offered, 2, provs, &pcnt, &chosen, &send_email);
    CHECK(pcnt == 2 && chosen == 1 && send_email, "gui_state: 2FA entry picks first provider and triggers Email 2FA");
    chosen = 0;
    bw_gui_2fa_apply_challenge(true, offered, 2, provs, &pcnt, &chosen, &send_email);
    CHECK(chosen == 0 && !send_email, "gui_state: 2FA retry preserves user choice and does not resend email");

    char gcur[GEN_HIST_BUF] = "first-pw";
    char ghist[GEN_HIST_MAX][GEN_HIST_BUF] = {{0}};
    size_t ghcnt = 0;
    bw_gui_gen_push_history(gcur, ghist, &ghcnt, "second-pw");
    CHECK(ghcnt == 1 && strcmp(gcur, "second-pw") == 0 && strcmp(ghist[0], "first-pw") == 0,
          "gui_state: generator history shifts previous password");

    /* 4. Secret zeroing on backspace/delete + TUI score-ordered row projection */
    char sbuf[16] = "secret";
    size_t scur = 6;
    bool ssel = false;
    bw_gui_text_backspace(sbuf, sizeof(sbuf), &scur, &ssel);
    CHECK(strcmp(sbuf, "secre") == 0 && sbuf[6] == '\0',
          "gui_state: backspace zeroes vacated trailing secret byte");
    scur = 0;
    bw_gui_text_delete(sbuf, sizeof(sbuf), &scur, &ssel);
    CHECK(strcmp(sbuf, "ecre") == 0 && sbuf[5] == '\0',
          "gui_state: delete zeroes vacated trailing secret byte");

    bw_vault_t tv;
    bw_vault_init(&tv);
    tv.unlocked = true;
    bw_login_uri_t u_dom[1] = { { .uri = "https://github.com/other", .match_type = BW_URI_MATCH_DOMAIN } };
    bw_login_uri_t u_ex[1]  = { { .uri = "https://github.com/login", .match_type = BW_URI_MATCH_EXACT } };
    bw_cipher_t tc[2];
    memset(tc, 0, sizeof(tc));
    tc[0].type = BW_CIPHER_LOGIN; tc[0].name = "BaseDomain"; tc[0].uris = u_dom; tc[0].uri_count = 1;
    tc[1].type = BW_CIPHER_LOGIN; tc[1].name = "ExactMatch"; tc[1].uris = u_ex;  tc[1].uri_count = 1;
    tv.ciphers = tc; tv.cipher_count = 2;
    gui_row_t *trows = NULL;
    size_t trows_n = 0;
    bw_gui_build_tui_rows(&tv, "https://github.com/login", NULL, "", &trows, &trows_n);
    CHECK(trows_n == 2 && trows[0].cipher_idx == 1 && trows[0].score > trows[1].score,
          "gui_state: TUI row projection ranks exact match above base domain");
    CHECK(bw_uri_match_score("https://example.com/", "androidapp://example.com", BW_URI_MATCH_DOMAIN) == 0,
          "non-web androidapp:// scheme does not match https://");
    CHECK(bw_uri_match_score("https://example.com/", "iosapp://example.com", BW_URI_MATCH_DOMAIN) == 0,
          "non-web iosapp:// scheme does not match https://");
    free(trows);
    tv.ciphers = NULL; tv.cipher_count = 0;
    bw_vault_free(&tv);
}

int main(void) {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    test_json();
    test_base64_base32();
    test_bitwarden_crypto();
    test_totp();
    test_uri_matching();
    test_sqlite_store();
    test_review_fixes();
    test_site_matching();
    test_official_domain_matching();
    test_session_expired();
    test_item_keys();
    test_key_handoff();
    test_deepened_modules();
    test_round2_deepenings();
    test_round3_deepenings();
    test_api_crud_and_auth();
    test_e2e_real_ladybird_webdriver();
    test_e2e_real_ladybird_devtools();
    test_atspi_bar_text();
    test_e2e_real_ladybird_atspi();
    test_live_x11_gui();
    curl_global_cleanup();

    printf("\n=== Fil-C Test Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
