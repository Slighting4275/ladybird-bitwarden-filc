# Changelog

All notable changes to **ladybird-bitwarden-filc** are documented in this file.

## [2.0.0] - 2026-12-05

### Architecture & Refactoring
- **Deep `bw_session` module (`src/bw_session.c`, `src/bw_api.c`):** Consolidated password/API-key login, Email 2FA, unlock, sync, and authenticated cipher create/update/soft-delete behind `bw_session`. Replaced `strstr(..., "HTTP 401")` scraping with typed `bw_api_status_t` (`BW_API_UNAUTHORIZED`) and unified one-shot refresh-retry and expired-session lockout across GUI, TUI, and CLI.
- **Unified active browser tab tracker (`src/bw_tab.c`):** Extracted `bw_tab_tracker_t` behind an injectable `bw_tab_source_t` adapter seam owning X11 window-title polling, AT-SPI connect/error backoff and address-bar editing hold, DevTools/WebDriver fallback, and the single stale-URL clearing invariant across GUI and TUI.
- **Deep `bw_keyhold` lifecycle (`src/bw_keyhold.c`):** Absorbed watcher-side retention, draining, and idle-timeout expiry (`bw_keyhold_holder_t`) alongside child-side startup key adoption, stale-key rejection, and live change reporting (`bw_keyhold_adopt`, `bw_keyhold_reporter_t`) over `AF_UNIX` `SOCK_SEQPACKET` socketpairs.
- **Single-instance process coordination (`src/bw_instance.c`):** Extracted XDG state-directory resolution (shared with `bw_store.c`), atomic pidfile takeover/release, user-detach window markers, and bounded child termination out of `src/main.c`, parameterized by `state_dir`.
- **Headless GUI state module (`src/bw_gui_state.c`):** Split X11-free UTF-8 text editing, vault row building/filtering, detail-pane field projection, embedded geometry layout, two-click delete confirmation, editor truncation preservation, and clipboard/auto-lock timer expiry out of `src/bw_gui.c`.
- **Deep `bw_ladybird` transport seam & `bw_clipboard` (`src/bw_ladybird.c`, `src/bw_clipboard.c`):** Added an injectable WebDriver HTTP transport seam for in-memory DOM/autofill tests, absorbed TOTP-aware `bw_lb_autofill_cipher()` across GUI/TUI/CLI, and relocated `bw_clipboard_copy()` into `src/bw_clipboard.c`.
- **Deep `bw_watch` supervisor (`src/bw_watch.c`):** Extracted the watcher attach/detach/takeover/window-switch state machine from `src/main.c` behind an injectable `bw_watch_host_t` seam.
- **Internal connected-fd & transport seams (`src/bw_atspi.c`, `src/bw_x11.c`, `src/bw_ladybird.c`, `src/bw_api.c`):** Added `bw_atspi_connect_fd()`, `bw_x11_connect_fd()`, `bw_lb_connect_devtools_fd()`, and `bw_api_set_http_transport()` (with pure-C23 percent-encoding) so D-Bus, X11, DevTools RDP, and Bitwarden HTTP flows are deterministically testable in-process.
- **TUI unification (`src/bw_tui.c`, `src/bw_tui.h`):** Unified TUI row projection onto `bw_gui_state` (restoring window-title fallback matching) and deleted the single-adapter `on_sync` callback in favor of calling `bw_session_sync()` directly.
- **Headless GUI controller workflows (`src/bw_gui_state.c`):** Extracted the XTEST blank/`about:` safety guard, 2FA provider challenge selection, and password generator history ring out of `src/bw_gui.c`.
- **Repository tooling & docs:** Added `AGENTS.md`, `CODING_STANDARDS.md`, `.gitignore`, and `.gitattributes` (marking generated `src/bw_psl_data.c` as `linguist-generated=true -diff`).

### Added
- **Universal Linux support (X11, Wayland/XWayland, pure Wayland, non-systemd):**
  - Dynamic `ladybird` / `ladybird-driver` binary discovery (`LADYBIRD_BIN`/`LADYBIRD_DRIVER_BIN` → `$PATH` skipping self → `/opt/ladybird/usr/bin`, `/usr/local/bin`, `/usr/bin`, `/app/bin`) in `src/ladybird_launcher.c` and `src/bw_instance.c`.
  - Automatic XWayland bridge (`QT_QPA_PLATFORM=xcb` when `WAYLAND_DISPLAY` and `DISPLAY` are both set, overridable via `LADYBIRD_BW_NATIVE_WAYLAND=1`) so the embedded toolbar shield and popup work on Wayland desktops.
  - X11-independent AT-SPI bus discovery (`bw_atspi_discover_bus_address`: `AT_SPI_BUS_ADDRESS` → session D-Bus `org.a11y.Bus.GetAddress` → `$XDG_RUNTIME_DIR/at-spi/bus_0`) and single-window NULL-title matching so pure Wayland TUI sessions read Ladybird's active tab URL without DevTools.
  - Non-systemd XDG Autostart fallback (`~/.config/autostart/ladybird-bw.desktop`) in `./ladybird-bw install`, Wayland/D-Bus env propagation in `ladybird-bw.service`, and expanded cross-distro TTF font search paths.
- **Exact tab URL over AT-SPI without DevTools (`src/bw_atspi.c`):** Plain-C23 D-Bus client reading Ladybird's Qt accessibility tree over `AT_SPI_BUS`, removing `--devtools=6000` from `ladybird-launcher` so Ladybird no longer shows the "DevTools is enabled on port 6000" banner or opens a local debug port.
- **Unlock once per desktop session (`src/bw_keyhold.c`):** `ladybird-bw watch` holds the vault key in RAM only (never on disk) between Ladybird windows and hands it to the next extension instance over a private socketpair; default `vault_timeout_min` set to `0` (session-scoped unless configured otherwise in Settings).
- **Per-item cipher key encryption (`src/bw_vault.c`, `src/bw_api.c`):** Unwraps per-cipher `key` fields on sync, decrypts fields with the item key, preserves wrapped keys on edit, and refuses editing items whose key could not be unwrapped.
- **Official Bitwarden URI matching (`src/bw_psl.c`, `src/bw_psl_data.c`, `src/bw_idna.c`, `tools/gen_psl.c`):** Full Mozilla Public Suffix List (including private domains), RFC 3492 IDNA/punycode normalization, `DomainMatchBlacklist` (`script.google.com`), account and global equivalent domains from sync, Settings UI for Default URI Match Detection, and Organization Policy type 16 (`UriMatchDefaults`).
- **Comprehensive Fil-C C23 test suite (`tests/test_all.c`):** Expanded to 220 passing assertions covering crypto, TOTP, SQLite store, PSL vectors, official domain matching, cipher keys, session expiry, in-memory tab tracker adapters, `AF_UNIX` key-handoff lifecycle, temp-dir instance coordination, headless GUI state, and live E2E Ladybird WebDriver, DevTools, AT-SPI, and X11 GUI smoke tests.

### Fixed
- **Undumpable process hardening:** Applied `bw_keyhold_harden_process()` (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`) unconditionally at startup for every `ladybird-bw` command, not just `--key-fd` and `watch`.
- **Stale tab URLs:** Cleared `active_tab.url` whenever AT-SPI misses/errors with DevTools disabled or when the shown tab is ambiguous, preventing previous-site logins from persisting across navigations.
- **Equivalent-domain blacklist bypass:** Checked `domain_match_blocked` against the page base domain (`pd`) as well as the cipher domain (`cd`), blocking `script.google.com` even for equivalent-domain logins such as `youtube.com`.
- **Window-title fallback false positives:** Restricted title-only fallback matching to the rightmost site-name segment by whole words.
- **Expired Bitwarden sessions:** Detected OAuth `invalid_grant` via typed `bw_refresh_status_t` (parsed from JSON `"error"`), dropped dead tokens from memory and SQLite while keeping the offline vault cache, and sent the `Device-Type` header on token requests.
- **Code-review fixes:** Secret wiping on lock/exit, daemon/watcher ownership race resolution, 2FA provider selection and Email 2FA retry flow, card/identity detail pagination, and TUI status reporting.
