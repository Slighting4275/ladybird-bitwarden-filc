#include "bw_vault.h"
#include "bw_crypto.h"
#include "bw_json.h"
#include "bw_idna.h"
#include "bw_psl.h"

#include <ctype.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void bw_vault_init(bw_vault_t *v) {
    memset(v, 0, sizeof(*v));
    v->settings.vault_timeout_min = 0;
    v->settings.clipboard_clear_sec = 30;
    v->settings.default_uri_match = BW_URI_MATCH_DOMAIN;
    v->policy_uri_match = BW_URI_MATCH_DEFAULT;
}

static void free_cipher(bw_cipher_t *c) {
    free(c->id);
    free(c->org_id);
    free(c->folder_id);
    for (size_t i = 0; i < c->collection_id_count; i++) free(c->collection_ids[i]);
    free(c->collection_ids);
    bw_free_secret(c->name);
    bw_free_secret(c->notes);
    bw_free_secret(c->username);
    bw_free_secret(c->password);
    bw_free_secret(c->totp);
    for (size_t i = 0; i < c->uri_count; i++) bw_free_secret(c->uris[i].uri);
    free(c->uris);

    bw_free_secret(c->card_holder);
    bw_free_secret(c->card_brand);
    bw_free_secret(c->card_number);
    bw_free_secret(c->card_exp_month);
    bw_free_secret(c->card_exp_year);
    bw_free_secret(c->card_code);

    bw_free_secret(c->id_title);
    bw_free_secret(c->id_first);
    bw_free_secret(c->id_middle);
    bw_free_secret(c->id_last);
    bw_free_secret(c->id_company);
    bw_free_secret(c->id_email);
    bw_free_secret(c->id_phone);
    bw_free_secret(c->id_address1);
    bw_free_secret(c->id_address2);
    bw_free_secret(c->id_address3);
    bw_free_secret(c->id_city);
    bw_free_secret(c->id_state);
    bw_free_secret(c->id_postal);
    bw_free_secret(c->id_country);
    bw_free_secret(c->id_username);
    bw_free_secret(c->id_ssn);
    bw_free_secret(c->id_passport);
    bw_free_secret(c->id_license);

    for (size_t i = 0; i < c->field_count; i++) {
        bw_free_secret(c->fields[i].name);
        bw_free_secret(c->fields[i].value);
    }
    free(c->fields);
    free(c->key_enc);
    bw_memzero(&c->item_key, sizeof(c->item_key));
    memset(c, 0, sizeof(*c));
}

static void free_vault_collections(bw_vault_t *v) {
    for (size_t i = 0; i < v->org_key_count; i++) {
        free(v->org_keys[i].org_id);
        bw_memzero(&v->org_keys[i].key, sizeof(v->org_keys[i].key));
    }
    free(v->org_keys);
    v->org_keys = NULL;
    v->org_key_count = 0;

    for (size_t i = 0; i < v->folder_count; i++) {
        free(v->folders[i].id);
        bw_free_secret(v->folders[i].name);
    }
    free(v->folders);
    v->folders = NULL;
    v->folder_count = 0;

    for (size_t i = 0; i < v->cipher_count; i++) {
        free_cipher(&v->ciphers[i]);
    }
    free(v->ciphers);
    v->ciphers = NULL;
    v->cipher_count = 0;

    for (size_t i = 0; i < v->equiv_domain_count; i++) {
        for (size_t j = 0; j < v->equiv_domains[i].count; j++) free(v->equiv_domains[i].domains[j]);
        free(v->equiv_domains[i].domains);
    }
    free(v->equiv_domains);
    v->equiv_domains = NULL;
    v->equiv_domain_count = 0;
    v->policy_uri_match = BW_URI_MATCH_DEFAULT;
}

/* One equivalent-domains group from a JSON array of domain strings. */
static void add_domain_group(bw_vault_t *v, const bw_json_val_t *arr) {
    size_t n = bw_json_arr_len(arr);
    if (n < 2) return; /* a group of one changes nothing */
    char **doms = calloc(n, sizeof(*doms));
    if (!doms) return;
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        const char *d = bw_json_as_str(bw_json_arr_get(arr, i));
        char ascii[256];
        if (d && d[0] && bw_idna_host_to_ascii(d, ascii, sizeof(ascii))) doms[k++] = bw_strdup(ascii);
    }
    bw_domain_group_t *ng = realloc(v->equiv_domains, (v->equiv_domain_count + 1) * sizeof(*ng));
    if (!ng || k < 2) {
        for (size_t i = 0; i < k; i++) free(doms[i]);
        free(doms);
        if (ng) v->equiv_domains = ng;
        return;
    }
    v->equiv_domains = ng;
    v->equiv_domains[v->equiv_domain_count].domains = doms;
    v->equiv_domains[v->equiv_domain_count].count = k;
    v->equiv_domain_count++;
}

/* Sync "domains" (equivalent domains) and "policies" (default URI match policy, type 16),
   as the official clients read them. */
static void load_domain_settings(bw_vault_t *v, const bw_json_val_t *root) {
    const bw_json_val_t *domains = bw_json_obj_get_ci(root, "domains");
    if (domains && domains->type == BW_JSON_OBJECT) {
        const bw_json_val_t *eq = bw_json_obj_get_ci(domains, "equivalentDomains");
        for (size_t i = 0; i < bw_json_arr_len(eq); i++) add_domain_group(v, bw_json_arr_get(eq, i));
        const bw_json_val_t *glob = bw_json_obj_get_ci(domains, "globalEquivalentDomains");
        for (size_t i = 0; i < bw_json_arr_len(glob); i++) {
            const bw_json_val_t *g = bw_json_arr_get(glob, i);
            if (bw_json_as_bool(bw_json_obj_get_ci(g, "excluded"), false)) continue;
            add_domain_group(v, bw_json_obj_get_ci(g, "domains"));
        }
    }
    const bw_json_val_t *policies = bw_json_obj_get_ci(root, "policies");
    for (size_t i = 0; i < bw_json_arr_len(policies); i++) {
        const bw_json_val_t *pol = bw_json_arr_get(policies, i);
        if (bw_json_as_i64(bw_json_obj_get_ci(pol, "type"), -1) != BW_POLICY_URI_MATCH_DEFAULTS) continue;
        if (!bw_json_as_bool(bw_json_obj_get_ci(pol, "enabled"), false)) continue;
        const bw_json_val_t *data = bw_json_obj_get_ci(pol, "data");
        int64_t m = bw_json_as_i64(bw_json_obj_get_ci(data, "uriMatchDetection"), -1);
        if (m >= BW_URI_MATCH_DOMAIN && m <= BW_URI_MATCH_NEVER) v->policy_uri_match = (bw_uri_match_t)m;
    }
}

void bw_vault_lock(bw_vault_t *v) {
    if (!v) return;
    bw_memzero(&v->user_key, sizeof(v->user_key));
    if (v->private_key_der) {
        bw_memzero(v->private_key_der, v->private_key_der_len);
        free(v->private_key_der);
        v->private_key_der = NULL;
        v->private_key_der_len = 0;
    }
    free_vault_collections(v);

    bw_free_secret(v->access_token);
    v->access_token = NULL;
    bw_free_secret(v->refresh_token);
    v->refresh_token = NULL;
    v->unlocked = false;
}

void bw_vault_free(bw_vault_t *v) {
    if (!v) return;
    bw_vault_lock(v);
    free(v->server_url);
    free(v->email);
    free(v->device_id);
    free(v->protected_sym_key);
    free(v->protected_private_key);
    memset(v, 0, sizeof(*v));
}

const bw_symkey_t *bw_vault_cipher_key(const bw_vault_t *v, const char *org_id) {
    if (!v) return NULL;
    if (!org_id || !org_id[0]) return &v->user_key;
    for (size_t i = 0; i < v->org_key_count; i++) {
        if (v->org_keys[i].org_id && strcmp(v->org_keys[i].org_id, org_id) == 0) {
            return &v->org_keys[i].key;
        }
    }
    return NULL;
}

static char *dec_opt(const bw_json_val_t *obj, const char *field, const bw_symkey_t *key) {
    if (!key || !key->valid) return NULL;
    const char *enc = bw_json_as_str(bw_json_obj_get_ci(obj, field));
    if (!enc || !enc[0]) return NULL;
    return bw_decrypt_encstring_str(enc, key, NULL, 0);
}

bool bw_vault_load_sync_json(bw_vault_t *v,
                             const char *sync_json,
                             char *err_buf, size_t err_cap) {
    if (!v || !v->user_key.valid || !sync_json) return false;
    bw_json_val_t *root = bw_json_parse_cstr(sync_json);
    if (!root || root->type != BW_JSON_OBJECT) {
        bw_json_free(root);
        if (err_buf) snprintf(err_buf, err_cap, "invalid sync JSON");
        return false;
    }

    /* Clear old decrypted items, keeping user_key and private_key_der */
    free_vault_collections(v);

    load_domain_settings(v, root);

    /* Profile: private key & organization keys */
    const bw_json_val_t *profile = bw_json_obj_get_ci(root, "profile");
    if (profile && profile->type == BW_JSON_OBJECT) {
        if (!v->private_key_der) {
            const char *enc_priv = bw_json_as_str(bw_json_obj_get_ci(profile, "privateKey"));
            if (enc_priv && enc_priv[0]) {
                bw_decrypt_encstring_bytes(enc_priv, &v->user_key, NULL, 0,
                                           &v->private_key_der, &v->private_key_der_len);
            }
        }
        const bw_json_val_t *orgs = bw_json_obj_get_ci(profile, "organizations");
        size_t ocount = bw_json_arr_len(orgs);
        if (ocount > 0 && v->private_key_der) {
            v->org_keys = calloc(ocount, sizeof(*v->org_keys));
            if (v->org_keys) {
                for (size_t i = 0; i < ocount; i++) {
                    const bw_json_val_t *o = bw_json_arr_get(orgs, i);
                    const char *oid = bw_json_as_str(bw_json_obj_get_ci(o, "id"));
                    const char *okey = bw_json_as_str(bw_json_obj_get_ci(o, "key"));
                    if (!oid || !okey) continue;
                    uint8_t *raw = NULL;
                    size_t raw_len = 0;
                    if (bw_decrypt_encstring_bytes(okey, &v->user_key,
                                                   v->private_key_der, v->private_key_der_len,
                                                   &raw, &raw_len)) {
                        if (raw_len == BW_STRETCHED_KEY_LEN || raw_len == BW_KEY_LEN) {
                            bw_org_key_t *dst = &v->org_keys[v->org_key_count++];
                            dst->org_id = bw_strdup(oid);
                            memcpy(dst->key.enc_key, raw, BW_KEY_LEN);
                            if (raw_len == BW_STRETCHED_KEY_LEN) {
                                memcpy(dst->key.mac_key, raw + BW_KEY_LEN, BW_KEY_LEN);
                                dst->key.has_mac_key = true;
                            }
                            dst->key.valid = true;
                        }
                        bw_memzero(raw, raw_len);
                        free(raw);
                    }
                }
            }
        }
    }

    /* Folders */
    const bw_json_val_t *folders = bw_json_obj_get_ci(root, "folders");
    size_t fcount = bw_json_arr_len(folders);
    if (fcount > 0) {
        v->folders = calloc(fcount, sizeof(*v->folders));
        if (v->folders) {
            for (size_t i = 0; i < fcount; i++) {
                const bw_json_val_t *f = bw_json_arr_get(folders, i);
                const char *fid = bw_json_as_str(bw_json_obj_get_ci(f, "id"));
                char *fname = dec_opt(f, "name", &v->user_key);
                if (fid && fname) {
                    v->folders[v->folder_count].id = bw_strdup(fid);
                    v->folders[v->folder_count].name = fname;
                    v->folder_count++;
                } else {
                    bw_free_secret(fname);
                }
            }
        }
    }

    /* Ciphers */
    const bw_json_val_t *ciphers = bw_json_obj_get_ci(root, "ciphers");
    size_t ccount = bw_json_arr_len(ciphers);
    if (ccount > 0) {
        v->ciphers = calloc(ccount, sizeof(*v->ciphers));
        if (v->ciphers) {
            for (size_t i = 0; i < ccount; i++) {
                const bw_json_val_t *cj = bw_json_arr_get(ciphers, i);
                if (!cj || cj->type != BW_JSON_OBJECT) continue;
                /* Skip deleted items in trash */
                const bw_json_val_t *del = bw_json_obj_get_ci(cj, "deletedDate");
                if (del && del->type == BW_JSON_STRING && del->u.str[0]) continue;

                const char *org_id = bw_json_as_str(bw_json_obj_get_ci(cj, "organizationId"));
                const bw_symkey_t *ckey = bw_vault_cipher_key(v, org_id);
                bw_cipher_t *c = &v->ciphers[v->cipher_count];

                /* An item with its own key: unwrap it with the user/org key, then decrypt
                   every field with it. If it cannot be unwrapped the item stays locked
                   rather than being read with the wrong key. */
                const char *ikey = bw_json_as_str(bw_json_obj_get_ci(cj, "key"));
                if (ikey && ikey[0]) {
                    c->key_enc = bw_strdup(ikey);
                    uint8_t *raw = NULL;
                    size_t raw_len = 0;
                    if (ckey && ckey->valid &&
                        bw_decrypt_encstring_bytes(ikey, ckey, NULL, 0, &raw, &raw_len) &&
                        raw_len == 2 * BW_KEY_LEN) {
                        memcpy(c->item_key.enc_key, raw, BW_KEY_LEN);
                        memcpy(c->item_key.mac_key, raw + BW_KEY_LEN, BW_KEY_LEN);
                        c->item_key.has_mac_key = true;
                        c->item_key.valid = true;
                    }
                    if (raw) { bw_memzero(raw, raw_len); free(raw); }
                    ckey = c->item_key.valid ? &c->item_key : NULL;
                }

                const char *cid = bw_json_as_str(bw_json_obj_get_ci(cj, "id"));
                const char *fid = bw_json_as_str(bw_json_obj_get_ci(cj, "folderId"));
                c->id = bw_strdup(cid ? cid : "");
                c->org_id = org_id ? bw_strdup(org_id) : NULL;
                c->folder_id = fid ? bw_strdup(fid) : NULL;
                c->type = (int)bw_json_as_i64(bw_json_obj_get_ci(cj, "type"), BW_CIPHER_LOGIN);
                c->favorite = bw_json_as_bool(bw_json_obj_get_ci(cj, "favorite"), false);
                c->reprompt = (int)bw_json_as_i64(bw_json_obj_get_ci(cj, "reprompt"), 0);
                const bw_json_val_t *colls = bw_json_obj_get_ci(cj, "collectionIds");
                size_t col_len = bw_json_arr_len(colls);
                if (col_len > 0) {
                    c->collection_ids = calloc(col_len, sizeof(*c->collection_ids));
                    if (c->collection_ids) {
                        for (size_t ci = 0; ci < col_len; ci++) {
                            const char *cs = bw_json_as_str(bw_json_arr_get(colls, ci));
                            if (cs && cs[0]) c->collection_ids[c->collection_id_count++] = bw_strdup(cs);
                        }
                    }
                }
                c->name = dec_opt(cj, "name", ckey);
                if (!c->name) c->name = bw_strdup(ckey ? "(unnamed)" : "(locked org item)");
                c->notes = dec_opt(cj, "notes", ckey);

                const bw_json_val_t *login = bw_json_obj_get_ci(cj, "login");
                if (login && login->type == BW_JSON_OBJECT) {
                    c->username = dec_opt(login, "username", ckey);
                    c->password = dec_opt(login, "password", ckey);
                    c->totp = dec_opt(login, "totp", ckey);
                    const bw_json_val_t *uris = bw_json_obj_get_ci(login, "uris");
                    size_t ucount = bw_json_arr_len(uris);
                    if (ucount > 0) {
                        c->uris = calloc(ucount, sizeof(*c->uris));
                        if (c->uris) {
                            for (size_t u = 0; u < ucount; u++) {
                                const bw_json_val_t *uj = bw_json_arr_get(uris, u);
                                char *du = dec_opt(uj, "uri", ckey);
                                if (du) {
                                    const bw_json_val_t *mt = bw_json_obj_get_ci(uj, "match");
                                    c->uris[c->uri_count].uri = du;
                                    c->uris[c->uri_count].match_type =
                                        (mt && mt->type == BW_JSON_NUMBER)
                                            ? (int)bw_json_as_i64(mt, BW_URI_MATCH_DEFAULT)
                                            : BW_URI_MATCH_DEFAULT;
                                    c->uri_count++;
                                }
                            }
                        }
                    }
                }

                const bw_json_val_t *card = bw_json_obj_get_ci(cj, "card");
                if (card && card->type == BW_JSON_OBJECT) {
                    c->card_holder = dec_opt(card, "cardholderName", ckey);
                    c->card_brand = dec_opt(card, "brand", ckey);
                    c->card_number = dec_opt(card, "number", ckey);
                    c->card_exp_month = dec_opt(card, "expMonth", ckey);
                    c->card_exp_year = dec_opt(card, "expYear", ckey);
                    c->card_code = dec_opt(card, "code", ckey);
                }

                const bw_json_val_t *ident = bw_json_obj_get_ci(cj, "identity");
                if (ident && ident->type == BW_JSON_OBJECT) {
                    c->id_title = dec_opt(ident, "title", ckey);
                    c->id_first = dec_opt(ident, "firstName", ckey);
                    c->id_middle = dec_opt(ident, "middleName", ckey);
                    c->id_last = dec_opt(ident, "lastName", ckey);
                    c->id_company = dec_opt(ident, "company", ckey);
                    c->id_email = dec_opt(ident, "email", ckey);
                    c->id_phone = dec_opt(ident, "phone", ckey);
                    c->id_address1 = dec_opt(ident, "address1", ckey);
                    c->id_address2 = dec_opt(ident, "address2", ckey);
                    c->id_address3 = dec_opt(ident, "address3", ckey);
                    c->id_city = dec_opt(ident, "city", ckey);
                    c->id_state = dec_opt(ident, "state", ckey);
                    c->id_postal = dec_opt(ident, "postalCode", ckey);
                    c->id_country = dec_opt(ident, "country", ckey);
                    c->id_username = dec_opt(ident, "username", ckey);
                    c->id_ssn = dec_opt(ident, "ssn", ckey);
                    c->id_passport = dec_opt(ident, "passportNumber", ckey);
                    c->id_license = dec_opt(ident, "licenseNumber", ckey);
                }

                const bw_json_val_t *fields = bw_json_obj_get_ci(cj, "fields");
                size_t flen = bw_json_arr_len(fields);
                if (flen > 0) {
                    c->fields = calloc(flen, sizeof(*c->fields));
                    if (c->fields) {
                        for (size_t fi = 0; fi < flen; fi++) {
                            const bw_json_val_t *fj = bw_json_arr_get(fields, fi);
                            char *fn = dec_opt(fj, "name", ckey);
                            char *fv = dec_opt(fj, "value", ckey);
                            if (fn || fv) {
                                c->fields[c->field_count].name = fn ? fn : bw_strdup("");
                                c->fields[c->field_count].value = fv ? fv : bw_strdup("");
                                c->fields[c->field_count].type =
                                    (int)bw_json_as_i64(bw_json_obj_get_ci(fj, "type"), 0);
                                const bw_json_val_t *lid = bw_json_obj_get_ci(fj, "linkedId");
                                if (lid && lid->type == BW_JSON_NUMBER) {
                                    c->fields[c->field_count].has_linked_id = true;
                                    c->fields[c->field_count].linked_id = (int)bw_json_as_i64(lid, 0);
                                }
                                c->field_count++;
                            }
                        }
                    }
                }

                v->cipher_count++;
            }
        }
    }

    bw_json_free(root);
    v->unlocked = true;
    return true;
}

bool bw_vault_unlock_with_password(bw_vault_t *v,
                                   const char *password,
                                   const char *email,
                                   const bw_kdf_params_t *kdf,
                                   const char *protected_sym_key,
                                   const char *protected_private_key,
                                   const char *sync_json,
                                   char *err_buf, size_t err_cap) {
    if (!v || !password || !email || !kdf || !protected_sym_key) return false;
    uint8_t master_key[BW_KEY_LEN];
    bw_symkey_t stretched;
    bw_symkey_t user_key;

    if (!bw_derive_master_key(password, email, kdf, master_key)) {
        if (err_buf) snprintf(err_buf, err_cap, "master key derivation failed");
        return false;
    }
    if (!bw_stretch_master_key(master_key, &stretched)) {
        bw_memzero(master_key, sizeof(master_key));
        if (err_buf) snprintf(err_buf, err_cap, "key stretching failed");
        return false;
    }
    bw_memzero(master_key, sizeof(master_key));

    bool ok = bw_unwrap_user_key(protected_sym_key, &stretched, &user_key);
    bw_memzero(&stretched, sizeof(stretched));
    if (!ok) {
        if (err_buf) snprintf(err_buf, err_cap, "invalid master password (could not decrypt vault key)");
        return false;
    }

    ok = bw_vault_unlock_with_key(v, &user_key, protected_private_key, sync_json, err_buf, err_cap);
    bw_memzero(&user_key, sizeof(user_key));
    return ok;
}

bool bw_vault_unlock_with_key(bw_vault_t *v, const bw_symkey_t *user_key,
                              const char *protected_private_key, const char *sync_json,
                              char *err_buf, size_t err_cap) {
    if (!v || !user_key || !user_key->valid) return false;
    bw_vault_lock(v);
    v->user_key = *user_key;

    if (protected_private_key && protected_private_key[0]) {
        bw_decrypt_encstring_bytes(protected_private_key, &v->user_key, NULL, 0,
                                   &v->private_key_der, &v->private_key_der_len);
    }

    if (sync_json && sync_json[0]) {
        if (!bw_vault_load_sync_json(v, sync_json, err_buf, err_cap)) {
            bw_vault_lock(v);
            return false;
        }
    } else {
        v->unlocked = true;
    }
    return true;
}

typedef struct {
    char scheme[32];
    char host[256];
    char port[16];
    char path[512];
} parsed_url_t;

static bool parse_url(const char *raw, parsed_url_t *out) {
    memset(out, 0, sizeof(*out));
    if (!raw || !raw[0]) return false;
    const char *p = raw;
    const char *scheme_end = strstr(p, "://");
    if (scheme_end && (size_t)(scheme_end - p) < sizeof(out->scheme)) {
        size_t slen = (size_t)(scheme_end - p);
        for (size_t i = 0; i < slen; i++) {
            out->scheme[i] = (char)tolower((unsigned char)p[i]);
        }
        p = scheme_end + 3;
    } else {
        snprintf(out->scheme, sizeof(out->scheme), "https");
    }

    /* Strip userinfo@ if present */
    const char *slash = strchr(p, '/');
    const char *at = strchr(p, '@');
    if (at && (!slash || at < slash)) p = at + 1;

    const char *host_end = p;
    while (*host_end && *host_end != '/' && *host_end != '?' && *host_end != '#') host_end++;

    const char *colon = NULL;
    if (*p == '[') {
        const char *rb = strchr(p, ']');
        if (rb && rb < host_end && rb[1] == ':') colon = rb + 1;
    } else {
        for (const char *q = p; q < host_end; q++) {
            if (*q == ':') { colon = q; break; }
        }
    }

    size_t hlen = colon ? (size_t)(colon - p) : (size_t)(host_end - p);
    if (hlen == 0 || hlen >= sizeof(out->host)) return false;
    for (size_t i = 0; i < hlen; i++) {
        out->host[i] = (char)tolower((unsigned char)p[i]);
    }
    if (colon) {
        size_t plen = (size_t)(host_end - (colon + 1));
        if (plen < sizeof(out->port)) {
            memcpy(out->port, colon + 1, plen);
        }
    }
    if (*host_end) {
        snprintf(out->path, sizeof(out->path), "%s", host_end);
    }
    return true;
}



static void effective_port(const parsed_url_t *u, char out[16]) {
    if (u->port[0]) {
        snprintf(out, 16, "%s", u->port);
    } else if (strcmp(u->scheme, "https") == 0) {
        snprintf(out, 16, "443");
    } else if (strcmp(u->scheme, "http") == 0) {
        snprintf(out, 16, "80");
    } else {
        out[0] = '\0';
    }
}

/* Hosts that share a registrable domain with a well-known site but serve other people's
   content, so a login for the domain must not match them (official DomainMatchBlacklist). */
static bool domain_match_blocked(const char *cipher_domain, const char *page_host) {
    static const struct { const char *domain, *host; } BLOCKED[] = {
        { "google.com", "script.google.com" },
    };
    for (size_t i = 0; i < sizeof(BLOCKED) / sizeof(BLOCKED[0]); i++) {
        if (strcmp(cipher_domain, BLOCKED[i].domain) == 0 && strcmp(page_host, BLOCKED[i].host) == 0)
            return true;
    }
    return false;
}

/* True when the vault lists a and b as equivalent domains. */
static bool domains_equivalent(const bw_vault_t *v, const char *a, const char *b) {
    if (!v) return false;
    for (size_t g = 0; g < v->equiv_domain_count; g++) {
        bool has_a = false, has_b = false;
        for (size_t i = 0; i < v->equiv_domains[g].count; i++) {
            const char *d = v->equiv_domains[g].domains[i];
            if (strcmp(d, a) == 0) has_a = true;
            if (strcmp(d, b) == 0) has_b = true;
        }
        if (has_a && has_b) return true;
    }
    return false;
}

/* The rule a URI uses: its own, else the organization policy, else the user's default. */
static int effective_match_type(const bw_vault_t *v, int match_type) {
    if (match_type != BW_URI_MATCH_DEFAULT) return match_type;
    if (v && v->policy_uri_match >= BW_URI_MATCH_DOMAIN) return v->policy_uri_match;
    if (v && v->settings.default_uri_match >= BW_URI_MATCH_DOMAIN &&
        v->settings.default_uri_match <= BW_URI_MATCH_NEVER)
        return v->settings.default_uri_match;
    return BW_URI_MATCH_DOMAIN;
}

/* Hosts in comparable form: ASCII ("xn--"), lowercase, no trailing dot. */
static void normalize_host(char host[256]) {
    size_t n = strlen(host);
    while (n > 0 && host[n - 1] == '.') host[--n] = '\0';
    char ascii[256];
    if (bw_idna_host_to_ascii(host, ascii, sizeof(ascii))) memcpy(host, ascii, strlen(ascii) + 1);
}

static int uri_match_score_in(const bw_vault_t *v, const char *page_url, const char *cipher_uri,
                              int match_type) {
    if (!page_url || !page_url[0] || !cipher_uri || !cipher_uri[0]) return 0;
    match_type = effective_match_type(v, match_type);
    if (match_type == BW_URI_MATCH_NEVER) return 0;

    if (match_type == BW_URI_MATCH_EXACT) {
        return strcmp(page_url, cipher_uri) == 0 ? 100 : 0;
    }
    if (match_type == BW_URI_MATCH_STARTS_WITH) {
        size_t n = strlen(cipher_uri);
        return strncmp(page_url, cipher_uri, n) == 0 ? 90 : 0;
    }
    if (match_type == BW_URI_MATCH_REGEX) {
        regex_t re;
        if (regcomp(&re, cipher_uri, REG_EXTENDED | REG_ICASE | REG_NOSUB) != 0) return 0;
        int matched = (regexec(&re, page_url, 0, NULL, 0) == 0);
        regfree(&re);
        return matched ? 85 : 0;
    }

    parsed_url_t pu, cu;
    if (!parse_url(page_url, &pu) || !parse_url(cipher_uri, &cu)) return 0;
    /* Mobile app URI schemes (androidapp://, iosapp://) never match web pages. */
    if ((strcasecmp(cu.scheme, "androidapp") == 0 || strcasecmp(cu.scheme, "iosapp") == 0) &&
        strcasecmp(pu.scheme, cu.scheme) != 0) {
        return 0;
    }
    normalize_host(pu.host);
    normalize_host(cu.host);

    if (match_type == BW_URI_MATCH_HOST) {
        char pp[16], cp[16];
        effective_port(&pu, pp);
        effective_port(&cu, cp);
        if (strcmp(pu.host, cu.host) == 0 && strcmp(pp, cp) == 0) {
            return strcmp(page_url, cipher_uri) == 0 ? 100 : 80;
        }
        return 0;
    }

    /* Base domain. The very same host is always the same site (this also covers hosts
       with no registrable domain, like "router" on a LAN). */
    if (strcmp(pu.host, cu.host) == 0) {
        char pp[16], cp[16];
        effective_port(&pu, pp);
        effective_port(&cu, cp);
        if (strcmp(page_url, cipher_uri) == 0) return 100;
        if (strcmp(pp, cp) == 0) return 85;
        return 75;
    }
    /* Otherwise compare registrable domains from the Public Suffix List, so
       "alice.github.io" and "bob.github.io" are different sites. */
    char pd[256], cd[256];
    if (!bw_psl_registrable_domain(cu.host, cd, sizeof(cd))) return 0;
    if (!bw_psl_registrable_domain(pu.host, pd, sizeof(pd))) return 0;
    if (domain_match_blocked(pd, pu.host) || domain_match_blocked(cd, pu.host)) return 0;
    if (strcmp(pd, cd) == 0) return 60;
    if (domains_equivalent(v, pd, cd)) return 55;
    return 0;
}

int bw_uri_match_score(const char *page_url, const char *cipher_uri, int match_type) {
    return uri_match_score_in(NULL, page_url, cipher_uri, match_type);
}

int bw_vault_uri_match_score(const bw_vault_t *v, const char *page_url, const char *cipher_uri,
                             int match_type) {
    return uri_match_score_in(v, page_url, cipher_uri, match_type);
}

static int cmp_matches(const void *a, const void *b) {
    const bw_match_t *ma = (const bw_match_t *)a;
    const bw_match_t *mb = (const bw_match_t *)b;
    if (mb->score != ma->score) return mb->score - ma->score;
    return (ma->cipher_index < mb->cipher_index) ? -1 : 1;
}

size_t bw_vault_match_url(const bw_vault_t *v,
                          const char *page_url,
                          bw_match_t **out_matches) {
    *out_matches = NULL;
    if (!v || !v->unlocked || !page_url || !page_url[0] || v->cipher_count == 0) return 0;
    bw_match_t *list = calloc(v->cipher_count, sizeof(*list));
    if (!list) return 0;
    size_t n = 0;

    for (size_t i = 0; i < v->cipher_count; i++) {
        const bw_cipher_t *c = &v->ciphers[i];
        if (c->type != BW_CIPHER_LOGIN) continue;
        int best = 0;
        for (size_t u = 0; u < c->uri_count; u++) {
            int s = uri_match_score_in(v, page_url, c->uris[u].uri, c->uris[u].match_type);
            if (s > best) best = s;
        }
        if (best > 0) {
            if (c->favorite) best += 5;
            list[n].cipher_index = i;
            list[n].score = best;
            n++;
        }
    }

    if (n > 1) {
        qsort(list, n, sizeof(*list), cmp_matches);
    }
    if (n == 0) {
        free(list);
        return 0;
    }
    *out_matches = list;
    return n;
}

size_t bw_vault_search(const bw_vault_t *v,
                       const char *query,
                       size_t **out_indices) {
    *out_indices = NULL;
    if (!v || !v->unlocked || v->cipher_count == 0) return 0;
    size_t *idx = calloc(v->cipher_count, sizeof(*idx));
    if (!idx) return 0;
    size_t n = 0;

    for (size_t i = 0; i < v->cipher_count; i++) {
        const bw_cipher_t *c = &v->ciphers[i];
        bool hit = (!query || !query[0]) ||
                   bw_str_contains_ci(c->name, query) ||
                   bw_str_contains_ci(c->username, query) ||
                   bw_str_contains_ci(c->notes, query) ||
                   bw_str_contains_ci(c->card_brand, query) ||
                   bw_str_contains_ci(c->card_holder, query) ||
                   bw_str_contains_ci(c->id_first, query) ||
                   bw_str_contains_ci(c->id_last, query) ||
                   bw_str_contains_ci(c->id_email, query) ||
                   bw_str_contains_ci(c->id_company, query) ||
                   bw_str_contains_ci(bw_vault_folder_name(v, c->folder_id), query);
        if (!hit) {
            for (size_t u = 0; u < c->uri_count; u++) {
                if (bw_str_contains_ci(c->uris[u].uri, query)) {
                    hit = true;
                    break;
                }
            }
        }
        if (hit) idx[n++] = i;
    }

    if (n == 0) {
        free(idx);
        return 0;
    }
    *out_indices = idx;
    return n;
}

const char *bw_vault_folder_name(const bw_vault_t *v, const char *folder_id) {
    if (!v || !folder_id) return NULL;
    for (size_t i = 0; i < v->folder_count; i++) {
        if (v->folders[i].id && strcmp(v->folders[i].id, folder_id) == 0) {
            return v->folders[i].name;
        }
    }
    return NULL;
}

/* A page title usually ends with the site's own name after a separator ("Sign in to
   GitHub · GitHub", "Log In | Reddit", "Sign in - Google Accounts"); the rest of the title
   is page content and may name any other site ("Reddit - Wikipedia"). So only that last
   segment is compared, and only by whole words. Titles without a separator are matched
   only when they are the site name alone or the site name plus a sign-in phrase. */
void bw_strip_ladybird_title_suffix(const char *window_title, char *out, size_t cap) {
    if (!out || cap == 0) return;
    snprintf(out, cap, "%s", window_title ? window_title : "");
    size_t len = strlen(out);
    const char *suf = " - Ladybird";
    size_t slen = strlen(suf);
    if (len > slen && strcmp(out + len - slen, suf) == 0) out[len - slen] = '\0';
}

static void title_site_segment(const char *window_title, char *seg, size_t cap, bool *had_sep) {
    char clean[512];
    bw_strip_ladybird_title_suffix(window_title, clean, sizeof(clean));
    static const char *SEPS[] = { " \xC2\xB7 ", " | ", " - ", " \xE2\x80\x94 ", " \xE2\x80\x93 ", " :: ", NULL };
    const char *start = clean; /* just past the rightmost separator, if any */
    for (size_t i = 0; SEPS[i]; i++) {
        for (const char *p = strstr(clean, SEPS[i]); p; p = strstr(p + 1, SEPS[i])) {
            const char *after = p + strlen(SEPS[i]);
            if (after > start) start = after;
        }
    }
    *had_sep = (start != clean);
    while (*start == ' ') start++;
    snprintf(seg, cap, "%s", start);
    size_t sl = strlen(seg);
    while (sl > 0 && seg[sl - 1] == ' ') seg[--sl] = '\0';
}

/* seg is word, or (when allow_suffix) word followed by a space and anything. */
static bool seg_names(const char *seg, const char *word, bool allow_suffix) {
    size_t wl = strlen(word);
    if (wl < 3 || strncasecmp(seg, word, wl) != 0) return false;
    if (seg[wl] == '\0') return true;
    return allow_suffix && seg[wl] == ' ';
}

static bool is_sign_in_phrase(const char *s) {
    static const char *PHRASES[] = { "sign in", "sign-in", "signin", "log in", "log-in", "login",
                                     "sign up", "account", "accounts", NULL };
    for (size_t i = 0; PHRASES[i]; i++) if (strcasecmp(s, PHRASES[i]) == 0) return true;
    return false;
}

static bool seg_names_site(const char *seg, bool had_sep, const char *word) {
    if (had_sep) return seg_names(seg, word, true);
    if (seg_names(seg, word, false)) return true;
    size_t wl = strlen(word);
    return seg_names(seg, word, true) && is_sign_in_phrase(seg + wl + 1);
}

static int title_match_score(const char *title, const bw_cipher_t *c) {
    if (!title || !title[0] || !c || c->type != BW_CIPHER_LOGIN) return 0;
    char seg[256];
    bool had_sep = false;
    title_site_segment(title, seg, sizeof(seg), &had_sep);
    if (!seg[0]) return 0;
    if (c->name && seg_names_site(seg, had_sep, c->name)) return 75;
    for (size_t u = 0; u < c->uri_count; u++) {
        parsed_url_t pu;
        if (!c->uris[u].uri || !parse_url(c->uris[u].uri, &pu)) continue;
        if (c->uris[u].match_type == BW_URI_MATCH_NEVER) continue;
        /* Site label = first label of the registrable domain: accounts.google.com -> google */
        char label[256];
        if (!bw_psl_registrable_domain(pu.host, label, sizeof(label)))
            snprintf(label, sizeof(label), "%s", pu.host);
        char *dot = strchr(label, '.');
        if (dot) *dot = '\0';
        if (seg_names_site(seg, had_sep, label)) return 65;
    }
    return 0;
}

size_t bw_vault_match_title(const bw_vault_t *v, const char *window_title, bw_match_t **out_matches) {
    *out_matches = NULL;
    if (!v || !v->unlocked || !window_title || !window_title[0] || v->cipher_count == 0) return 0;
    bw_match_t *list = calloc(v->cipher_count, sizeof(*list));
    if (!list) return 0;
    size_t n = 0;
    for (size_t i = 0; i < v->cipher_count; i++) {
        int s = title_match_score(window_title, &v->ciphers[i]);
        if (s > 0) {
            list[n].cipher_index = i;
            list[n].score = s;
            n++;
        }
    }
    if (n == 0) { free(list); return 0; }
    if (n > 1) qsort(list, n, sizeof(*list), cmp_matches);
    *out_matches = list;
    return n;
}
