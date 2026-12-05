#include "bw_store.h"
#include "bw_json.h"

#include <errno.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void bw_stored_account_free(bw_stored_account_t *acct) {
    if (!acct) return;
    free(acct->server_url);
    free(acct->email);
    free(acct->device_id);
    free(acct->access_token_enc);
    free(acct->refresh_token_enc);
    free(acct->protected_sym_key);
    free(acct->protected_private_key);
    free(acct->sync_json_enc);
    memset(acct, 0, sizeof(*acct));
}

static bool ensure_parent_dir(const char *path) {
    char *copy = bw_strdup(path);
    if (!copy) return false;
    char *slash = strrchr(copy, '/');
    if (!slash) {
        free(copy);
        return true;
    }
    *slash = '\0';
    for (char *p = copy + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(copy, 0700);
            *p = '/';
        }
    }
    bool ok = (mkdir(copy, 0700) == 0 || errno == EEXIST);
    free(copy);
    return ok;
}

char *bw_store_default_path(void) {
    const char *xdg = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");
    bw_strbuf_t sb;
    bw_sb_init(&sb);
    if (xdg && xdg[0]) {
        bw_sb_appendf(&sb, "%s/ladybird-bitwarden/vault.db", xdg);
    } else if (home && home[0]) {
        bw_sb_appendf(&sb, "%s/.local/share/ladybird-bitwarden/vault.db", home);
    } else {
        bw_sb_append(&sb, "./ladybird-bitwarden.db");
    }
    return sb.buf;
}

static bool init_schema(sqlite3 *db, char *err_buf, size_t err_cap) {
    const char *sql =
        "CREATE TABLE IF NOT EXISTS kv ("
        "  k TEXT PRIMARY KEY,"
        "  v TEXT NOT NULL"
        ");";
    char *errmsg = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &errmsg) != SQLITE_OK) {
        if (err_buf) snprintf(err_buf, err_cap, "sqlite schema error: %s", errmsg ? errmsg : "unknown");
        sqlite3_free(errmsg);
        return false;
    }
    return true;
}

static bool kv_put(sqlite3 *db, const char *k, const char *v) {
    const char *sql = "INSERT OR REPLACE INTO kv(k, v) VALUES(?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, k, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, v ? v : "", -1, SQLITE_STATIC);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

static char *kv_get(sqlite3 *db, const char *k) {
    const char *sql = "SELECT v FROM kv WHERE k = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_text(stmt, 1, k, -1, SQLITE_STATIC);
    char *out = NULL;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *txt = sqlite3_column_text(stmt, 0);
        if (txt && txt[0]) out = bw_strdup((const char *)txt);
    }
    sqlite3_finalize(stmt);
    return out;
}

bool bw_store_save(const char *db_path,
                   const bw_stored_account_t *acct,
                   char *err_buf, size_t err_cap) {
    if (!db_path || !acct) return false;
    if (!ensure_parent_dir(db_path)) {
        if (err_buf) snprintf(err_buf, err_cap, "failed to create parent directory for %s", db_path);
        return false;
    }
    /* Pre-create with 0600 atomically before sqlite3_open so vault.db is never world-readable */
    int pre_fd = open(db_path, O_CREAT | O_RDWR, 0600);
    if (pre_fd >= 0) close(pre_fd);
    chmod(db_path, 0600);

    sqlite3 *db = NULL;
    if (sqlite3_open(db_path, &db) != SQLITE_OK) {
        if (err_buf) snprintf(err_buf, err_cap, "sqlite3_open failed: %s", sqlite3_errmsg(db));
        if (db) sqlite3_close(db);
        return false;
    }
    if (!init_schema(db, err_buf, err_cap)) {
        sqlite3_close(db);
        return false;
    }

    char num_buf[32];
    bool ok = sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK;
    ok = ok && kv_put(db, "server_url", acct->server_url);
    ok = ok && kv_put(db, "email", acct->email);
    ok = ok && kv_put(db, "device_id", acct->device_id);
    ok = ok && kv_put(db, "access_token_enc", acct->access_token_enc);
    ok = ok && kv_put(db, "refresh_token_enc", acct->refresh_token_enc);
    ok = ok && kv_put(db, "protected_sym_key", acct->protected_sym_key);
    ok = ok && kv_put(db, "protected_private_key", acct->protected_private_key);
    ok = ok && kv_put(db, "sync_json_enc", acct->sync_json_enc);
    snprintf(num_buf, sizeof(num_buf), "%d", (int)acct->kdf.kdf);
    ok = ok && kv_put(db, "kdf", num_buf);
    snprintf(num_buf, sizeof(num_buf), "%d", acct->kdf.iterations);
    ok = ok && kv_put(db, "kdf_iterations", num_buf);
    snprintf(num_buf, sizeof(num_buf), "%d", acct->kdf.memory_mb);
    ok = ok && kv_put(db, "kdf_memory", num_buf);
    snprintf(num_buf, sizeof(num_buf), "%d", acct->kdf.parallelism);
    ok = ok && kv_put(db, "kdf_parallelism", num_buf);
    snprintf(num_buf, sizeof(num_buf), "%d", acct->settings.vault_timeout_min);
    ok = ok && kv_put(db, "vault_timeout_min", num_buf);
    snprintf(num_buf, sizeof(num_buf), "%d", acct->settings.clipboard_clear_sec);
    ok = ok && kv_put(db, "clipboard_clear_sec", num_buf);
    snprintf(num_buf, sizeof(num_buf), "%d", acct->settings.default_uri_match);
    ok = ok && kv_put(db, "default_uri_match", num_buf);

    if (ok) {
        ok = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK;
    } else {
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        if (err_buf) snprintf(err_buf, err_cap, "sqlite save failed: %s", sqlite3_errmsg(db));
    }
    sqlite3_close(db);
    return ok;
}

bool bw_store_load(const char *db_path,
                   bw_stored_account_t *out_acct,
                   char *err_buf, size_t err_cap) {
    memset(out_acct, 0, sizeof(*out_acct));
    if (!db_path) return false;
    struct stat st;
    if (stat(db_path, &st) != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "no vault store at %s", db_path);
        return false;
    }
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (err_buf) snprintf(err_buf, err_cap, "sqlite3_open failed: %s", sqlite3_errmsg(db));
        if (db) sqlite3_close(db);
        return false;
    }

    out_acct->server_url = kv_get(db, "server_url");
    out_acct->email = kv_get(db, "email");
    out_acct->device_id = kv_get(db, "device_id");
    out_acct->access_token_enc = kv_get(db, "access_token_enc");
    out_acct->refresh_token_enc = kv_get(db, "refresh_token_enc");
    out_acct->protected_sym_key = kv_get(db, "protected_sym_key");
    out_acct->protected_private_key = kv_get(db, "protected_private_key");
    out_acct->sync_json_enc = kv_get(db, "sync_json_enc");

    char *s = kv_get(db, "kdf");
    out_acct->kdf.kdf = s ? (bw_kdf_type_t)atoi(s) : BW_KDF_PBKDF2_SHA256;
    free(s);
    s = kv_get(db, "kdf_iterations");
    out_acct->kdf.iterations = s ? atoi(s) : 600000;
    free(s);
    s = kv_get(db, "kdf_memory");
    out_acct->kdf.memory_mb = s ? atoi(s) : 64;
    free(s);
    s = kv_get(db, "kdf_parallelism");
    out_acct->kdf.parallelism = s ? atoi(s) : 4;
    free(s);
    s = kv_get(db, "vault_timeout_min");
    out_acct->settings.vault_timeout_min = s ? atoi(s) : 15;
    free(s);
    s = kv_get(db, "clipboard_clear_sec");
    out_acct->settings.clipboard_clear_sec = s ? atoi(s) : 30;
    free(s);
    s = kv_get(db, "default_uri_match");
    out_acct->settings.default_uri_match = s ? atoi(s) : BW_URI_MATCH_DOMAIN;
    if (out_acct->settings.default_uri_match < BW_URI_MATCH_DOMAIN ||
        out_acct->settings.default_uri_match > BW_URI_MATCH_NEVER)
        out_acct->settings.default_uri_match = BW_URI_MATCH_DOMAIN;
    free(s);

    sqlite3_close(db);
    if (!out_acct->email || !out_acct->protected_sym_key) {
        bw_stored_account_free(out_acct);
        if (err_buf) snprintf(err_buf, err_cap, "vault store is incomplete (login required)");
        return false;
    }
    return true;
}

bool bw_store_clear(const char *db_path, char *err_buf, size_t err_cap) {
    if (!db_path) return false;
    if (remove(db_path) != 0 && errno != ENOENT) {
        if (err_buf) snprintf(err_buf, err_cap, "failed to remove %s: %s", db_path, strerror(errno));
        return false;
    }
    return true;
}
