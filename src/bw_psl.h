#ifndef BW_PSL_H
#define BW_PSL_H

/* Registrable domains from the Public Suffix List ("eTLD+1"), the site identity used by
   Bitwarden's default "Base domain" URI match. Rules come from src/bw_psl_data.c, which
   tools/gen_psl.c generates. */

#include <stdbool.h>
#include <stddef.h>

extern const char *const bw_psl_rules[];   /* sorted, ASCII, "*."/"!" prefixes kept */
extern const size_t bw_psl_rule_count;

/* Writes the registrable domain of host into out: "login.bank.co.uk" -> "bank.co.uk",
   "alice.github.io" -> "alice.github.io". An IP address or "localhost" is its own
   domain. False (out = "") when host is itself a public suffix ("github.io", "com"),
   is empty, or does not fit. host may be Unicode or ASCII, any case. */
bool bw_psl_registrable_domain(const char *host, char *out, size_t cap);

#endif
