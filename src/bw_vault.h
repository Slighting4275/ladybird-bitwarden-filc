#ifndef BW_VAULT_H
#define BW_VAULT_H

#include "bw_types.h"

/* Bitwarden PolicyType.UriMatchDefaults: an organization sets the default URI match. */
#define BW_POLICY_URI_MATCH_DEFAULTS 16

#include <stdbool.h>
#include <stddef.h>

void bw_vault_init(bw_vault_t *v);
void bw_vault_lock(bw_vault_t *v);
void bw_vault_free(bw_vault_t *v);

bool bw_vault_unlock_with_password(bw_vault_t *v,
                                   const char *password,
                                   const char *email,
                                   const bw_kdf_params_t *kdf,
                                   const char *protected_sym_key,
                                   const char *protected_private_key,
                                   const char *sync_json,
                                   char *err_buf, size_t err_cap);

/* Unlock with an already-derived user key (handed over by the running watch daemon). */
bool bw_vault_unlock_with_key(bw_vault_t *v, const bw_symkey_t *user_key,
                              const char *protected_private_key, const char *sync_json,
                              char *err_buf, size_t err_cap);

bool bw_vault_load_sync_json(bw_vault_t *v,
                             const char *sync_json,
                             char *err_buf, size_t err_cap);

/* Score (0 = no match) of a login URI for a page, following Bitwarden's URI match rules.
   bw_uri_match_score treats "default" as Base domain; the vault form also applies the
   organization policy, the user's default rule and the account's equivalent domains. */
int bw_uri_match_score(const char *page_url, const char *cipher_uri, int match_type);
int bw_vault_uri_match_score(const bw_vault_t *v, const char *page_url, const char *cipher_uri,
                             int match_type);

size_t bw_vault_match_url(const bw_vault_t *v,
                          const char *page_url,
                          bw_match_t **out_matches);

/* Strip a trailing " - Ladybird" browser suffix from a window title into out. */
void bw_strip_ladybird_title_suffix(const char *window_title, char *out, size_t cap);

/* Logins for the page shown in a Ladybird window, judged from the window title alone
   (used only when the tab URL is unknown). */
size_t bw_vault_match_title(const bw_vault_t *v,
                            const char *window_title,
                            bw_match_t **out_matches);

size_t bw_vault_search(const bw_vault_t *v,
                       const char *query,
                       size_t **out_indices);

const char *bw_vault_folder_name(const bw_vault_t *v, const char *folder_id);
const bw_symkey_t *bw_vault_cipher_key(const bw_vault_t *v, const char *org_id);

#endif
