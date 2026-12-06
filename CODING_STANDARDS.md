# Coding Standards (`ladybird-bitwarden-filc`)

Judgement-call standards for code review. Mechanical rules (pure Fil-C C23 file types, `-Wall -Wextra -Werror`, test suite) are enforced by `.git/hooks/pre-commit`.

## Security & Secrets
- **Undumpable processes:** Keep `bw_keyhold_harden_process()` active for every command path that can hold vault keys in memory.
- **Zero on every exit:** Wipe key material, master passwords, decrypted secrets, and IPC key buffers with `bw_memzero()` / `bw_free_secret()` on both success and error paths, and zero vacated trailing bytes after shifting secret buffers in place.
- **Memory-only session keys:** Hold the unlocked vault key in RAM only (`bw_keyhold.c`); persist only encrypted blobs to the `0600` SQLite store.

## Browser & Tab State
- **Clear stale URLs:** Whenever a tab URL source (AT-SPI, DevTools, WebDriver) fails, misses a frame, or becomes ambiguous, clear `active_tab.url` so logins from a previous site are never shown on a new site.
- **No unwanted browser banners:** Read the active tab URL over AT-SPI by default; keep DevTools as an opt-in fallback only.

## Bitwarden Protocol Parity
- **Official client semantics:** Match `bitwarden/clients` for URI matching (PSL base domain, IDNA punycode, equivalent domains, domain blacklists checked against the page domain `pd`, per-URI/user/org-policy precedence), per-item cipher keys, and permanent OAuth session expiry.

## Module Boundaries & C23 Style
- **Typed statuses over string scraping:** Return typed enums (e.g. `bw_refresh_status_t`, `bw_uri_match_t`, `bw_atspi_result_t`) across module boundaries instead of substring-matching formatted error strings or using raw sentinel `int` values.
- **Zero external UI/IPC libraries:** Keep X11 (`bw_x11.c`) and AT-SPI/D-Bus (`bw_atspi.c`) pure C23 wire-protocol clients with no libX11/GTK/Qt/libdbus dependencies.
- **Single-purpose helpers:** Extract repeated protocol framing, title parsing, or state-sync clumps into small focused helpers rather than duplicating blocks inline.
