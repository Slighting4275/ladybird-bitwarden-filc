# Bitwarden Extension for Ladybird Browser (100% Fil-C / `filcc` C23)

A memory-safe Bitwarden browser extension companion for the [Ladybird](https://ladybird.org) browser, written **100% in C23** and compiled exclusively with **Fil-C (`filcc -std=c23`)** — zero JavaScript, zero HTML, zero CSS, zero C++, zero Python, zero shell scripts, and zero build-system scripting languages. Includes a **native graphical desktop GUI** built directly on the X11 wire protocol in pure C (zero external X11/GTK/Qt library dependencies).

## Architectural Note on Ladybird 0.1.0

Ladybird 0.1.0 does not yet expose a built-in WebExtensions / native plugin API (and WebExtensions require JavaScript/HTML/CSS anyway). To attach directly to Ladybird in **100% pure Fil-C C23**:

1. **Native X11 Browser-Window Embedding (Toolbar Shield + Anchored Dropdown Popup):**
   - Automatically finds your live Ladybird X11 browser window (`WM_CLASS == "ladybird"`).
   - Embeds a **Bitwarden Shield toolbar button** directly inside Ladybird's top-right toolbar as a native X11 child window (`CreateWindow(parent = ladybird_xid)`), moving, resizing, minimizing, and closing with Ladybird automatically, with a live green match-count badge.
   - Left-clicking the Shield toggles the **Bitwarden Extension Dropdown Popup** anchored directly below the Shield inside Ladybird (`Esc` or `X` hides it; right-clicking the Shield detaches/exits).
   - Reads Ladybird's live tab title (`_NET_WM_NAME`) and supports pure-C23 X11 **`XTEST` auto-type autofill** directly into focused Ladybird login fields even on an already-running Ladybird window.
2. **W3C WebDriver (`ladybird-driver`) — Full DOM Autofill & Save (Zero JavaScript):**
   - When launched with `./ladybird-bw launch`, detects `<input>` username/password/TOTP fields via W3C WebDriver `tag name` queries and autofills directly without injecting JavaScript.
3. **Exact Tab URL over the Accessibility Bus (AT-SPI), No DevTools:**
   - Reads the address bar of the tab you are looking at from Ladybird's Qt accessibility tree over the desktop accessibility bus (`src/bw_atspi.c`, a plain-C D-Bus client: no libdbus). `ladybird-launcher` starts Ladybird with `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1` and **without** DevTools, so there is no "DevTools is enabled" banner and no open local debug port.
   - Firefox DevTools (`ladybird --devtools=6000`) is still used as a fallback if you start Ladybird with it yourself.
4. **Unlock once per desktop session:**
   - The `watch` daemon keeps the vault key in memory only (never on disk) while Ladybird is closed and hands it to the next extension instance over a private socketpair (`src/bw_keyhold.c`), so a new Ladybird window does not ask for the master password again. Locking (button, auto-lock, expired session, logout) makes it forget the key; with a vault timeout set, it also forgets it once Ladybird has been closed that long. Logging out of the desktop or rebooting clears it. Processes holding the key are undumpable (no core dumps, no same-user ptrace).

## Bitwarden Protocol & Cryptography

All cryptographic operations run under Fil-C's memory-safe InvisiCaps + concurrent GC runtime using Fil-C's OpenSSL 4 (`libcrypto`), `libcurl`, `libsqlite3`, and `libncurses`:

- **Servers:** Official Bitwarden Cloud (`https://vault.bitwarden.com`, `https://vault.bitwarden.eu`) and self-hosted Bitwarden / Vaultwarden instances.
- **Key Derivation:** PBKDF2-HMAC-SHA256 (KDF type `0`) and **Argon2id** (KDF type `1`, SHA-256 normalized email salt).
- **Key Stretching & Unwrapping:** Bitwarden HKDF-Expand-SHA256 (`"enc"` / `"mac"`), AES-256-CBC + constant-time HMAC-SHA256 (`EncString` types `0` and `2`), and RSA-2048-OAEP (`EncString` types `3`/`4`/`5`/`6`) for organization keys.
- **Vault Features:** Login/URI matching (Base Domain, Host, Starts With, Exact, Regex, Never), encrypted local SQLite cache (`0600`), 2FA login & refresh token support, RFC 6238 TOTP generator (`SHA1`/`SHA256`/`SHA512`) with live countdown, CSPRNG password generator, and `OPENSSL_cleanse` memory zeroing on lock/exit.

## Build (Pure `filcc` C23, No Build Scripts)

```sh
filcc -std=c23 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -O2 -Wall -Wextra -Werror \
  src/bw_json.c src/bw_crypto.c src/bw_api.c src/bw_store.c \
  src/bw_vault.c src/bw_idna.c src/bw_psl.c src/bw_psl_data.c src/bw_session.c src/bw_keyhold.c src/bw_instance.c src/bw_watch.c src/bw_clipboard.c src/bw_ladybird.c src/bw_atspi.c src/bw_tab.c src/bw_x11.c src/bw_ttf.c src/bw_gui_state.c src/bw_gui.c src/bw_tui.c src/main.c \
  -o ladybird-bw -lcurl -lcrypto -lssl -lsqlite3 -lncurses -lm -lpthread

filcc -std=c23 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -O2 -Wall -Wextra -Werror \
  src/ladybird_launcher.c -o ladybird-launcher
```

## Site Matching (Same Rules as the Official Bitwarden Clients)

Logins are matched to the page with Bitwarden's URI match rules (Base domain, Host, Starts With, Exact, Regex, Never), following `bitwarden/clients`:

- **Base domain** uses the full Mozilla Public Suffix List, private section included, so `alice.github.io` and `bob.github.io` are different sites (`src/bw_psl.c`).
- `script.google.com` never matches `google.com` logins, and mobile app URI schemes (`androidapp://`, `iosapp://`) never match web pages.
- Hostnames are compared in ASCII ("punycode") form (`src/bw_idna.c`), so `测试.com` matches `xn--0zwm56d.com`.
- **Equivalent domains** (yours and Bitwarden's global list, e.g. google.com = youtube.com) come from the vault sync.
- **Default URI match** for URIs with no rule of their own: Settings → *Default URI Match Detection*, unless your organization's policy sets it.

Exact page URLs come from the address bar over the accessibility bus (start Ladybird through `ladybird-launcher`). Without it, matching falls back to the window title and lists only logins whose site name is the title's site-name part.

### Updating the Public Suffix List (pure `filcc` C23)

```sh
curl -sSfL -o public_suffix_list.dat https://publicsuffix.org/list/public_suffix_list.dat
filcc -std=c23 -O2 -Wall -Wextra -Werror tools/gen_psl.c src/bw_idna.c -o gen_psl
./gen_psl public_suffix_list.dat > src/bw_psl_data.c
```

## Linux Compatibility (X11, Wayland, Any Distro)

- **X11 desktops (GNOME, KDE, XFCE, i3, Openbox, etc.):** Full native toolbar shield, anchored dropdown popup, AT-SPI tab URL reading, and `XTEST` autofill.
- **Wayland desktops with XWayland (GNOME Wayland, KDE Plasma Wayland, Hyprland, Sway, etc.):** `ladybird-launcher` automatically runs Ladybird via XWayland (`QT_QPA_PLATFORM=xcb`) when `DISPLAY` is available, giving the exact same embedded toolbar shield, popup, and autofill. Set `LADYBIRD_BW_NATIVE_WAYLAND=1` (or `QT_QPA_PLATFORM=wayland`) to force native Wayland.
- **Pure Wayland (no XWayland) / headless terminals:** Automatically falls back to the ncurses TUI (`./ladybird-bw`), reading Ladybird's active tab URL over AT-SPI via D-Bus (`org.a11y.Bus.GetAddress` / `$XDG_RUNTIME_DIR/at-spi/bus_0`) and copying via `wl-copy`.
- **Any Linux distro & init system:** `ladybird-launcher` and `ladybird-bw` auto-discover `ladybird` and `ladybird-driver` via `LADYBIRD_BIN`/`LADYBIRD_DRIVER_BIN`, `$PATH`, and standard install paths (`/opt/ladybird/usr/bin`, `/usr/local/bin`, `/usr/bin`, `/app/bin`). `./ladybird-bw install` enables `systemd --user` when available and falls back to XDG Autostart (`~/.config/autostart/ladybird-bw.desktop`) on non-systemd distros (Alpine, Void, Gentoo OpenRC, Artix, Devuan).
- **Runtime prerequisites:** `at-spi2-core` (for DevTools-free AT-SPI address-bar reading), `XWayland` (for embedded toolbar GUI on Wayland desktops), `wl-copy` (for clipboard on pure Wayland without XWayland), and `systemd --user` or an XDG Autostart session for the background watcher.

## Auto-Start With Ladybird & Auto-Stop On Exit

```sh
./ladybird-bw install     # Enables systemd --user watcher (or XDG Autostart fallback) + pure-C23 Ladybird launcher
./ladybird-bw uninstall   # Removes watcher service/autostart and wrapper launcher
```

## Test Suite (254 Pure `filcc` C23 Assertions: Unit + In-Process Seams + Live E2E)

```sh
filcc -std=c23 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -O2 -Wall -Wextra -Werror \
  src/bw_json.c src/bw_crypto.c src/bw_api.c src/bw_store.c \
  src/bw_vault.c src/bw_idna.c src/bw_psl.c src/bw_psl_data.c src/bw_session.c src/bw_keyhold.c src/bw_instance.c src/bw_watch.c src/bw_clipboard.c src/bw_ladybird.c src/bw_atspi.c src/bw_tab.c src/bw_x11.c src/bw_ttf.c src/bw_gui_state.c src/bw_gui.c tests/test_all.c \
  -o test_all -lcurl -lcrypto -lssl -lsqlite3 -lm -lpthread && ./test_all
```

## Module Architecture

| Module | Responsibility |
| --- | --- |
| `src/bw_session.c` | Deep session lifecycle: login, Email 2FA, unlock, typed 401 refresh-retry, sync, and cipher create/update/delete |
| `src/bw_tab.c` | Deep active-tab tracker: X11 title → AT-SPI backoff/editing-hold → DevTools/WebDriver fallback + single stale-URL clear invariant |
| `src/bw_keyhold.c` | Memory-only session key handoff over `AF_UNIX` `SOCK_SEQPACKET` (watcher holder + child adoption/reporting + undumpable hardening) |
| `src/bw_instance.c` | Single-instance coordination: XDG state directory, atomic pidfile takeover/release, detach markers, bounded child stop, executable discovery |
| `src/bw_watch.c` | Deep watcher supervisor: attach, detach, takeover, window-switch, and keyhold expiry behind an injectable host seam |
| `src/bw_gui_state.c` | Headless GUI/TUI state & workflows: UTF-8 editing (with secret-tail zeroing), score-ranked row filtering, detail projection, embedded geometry, delete confirm, XTEST blank-tab guard, 2FA selection, generator history, timers |
| `src/bw_clipboard.c` | Cross-display CLI/TUI clipboard helper (`wl-copy`, `xclip`, `xsel`, OSC 52) |
| `src/bw_gui.c` / `src/bw_x11.c` / `src/bw_ttf.c` | Pure-C23 X11 wire-protocol toolbar shield, dropdown popup, software renderer, and TTF text |
| `src/bw_atspi.c` / `src/bw_ladybird.c` | Pure-C23 D-Bus AT-SPI address-bar client + optional WebDriver/DevTools fallback |
| `src/bw_vault.c` / `src/bw_psl.c` / `src/bw_idna.c` | Vault decryption (including per-item cipher keys) and official Bitwarden URI matching |
| `src/bw_crypto.c` / `src/bw_store.c` / `src/bw_api.c` / `src/bw_json.c` | PBKDF2/Argon2id/AES-CBC-HMAC/RSA-OAEP crypto, `0600` SQLite store, Bitwarden HTTPS client (with pure-C23 percent-encoding & HTTP transport seam), JSON parser |

See [CHANGELOG.md](CHANGELOG.md) for the full release history.

## Usage

```sh
# Open the native Bitwarden GUI (graphical Login / Unlock / Vault / Launch Ladybird / Autofill)
./ladybird-bw

# Or launch Ladybird + Bitwarden GUI together (full WebDriver autofill)
./ladybird-bw launch --url https://github.com/login

# Or attach the Bitwarden GUI to a running Ladybird started with `ladybird --devtools=6000`
./ladybird-bw attach --devtools-port 6000

# Optional CLI / terminal commands
./ladybird-bw login --server https://vault.bitwarden.com --email you@example.com
./ladybird-bw sync
./ladybird-bw list [query]
./ladybird-bw match https://github.com/login
./ladybird-bw totp github
./ladybird-bw generate 24
./ladybird-bw autofill --webdriver-port 9515
./ladybird-bw logout
```

### TUI Shortcuts

- `Enter` / `a`: Autofill selected login (+ TOTP) into active Ladybird tab
- `u` / `p` / `t`: Copy username / password / live TOTP code to clipboard
- `v`: Toggle password visibility
- `/`: Search vault (`Esc` clears)
- `g`: Generate and copy 24-character password
- `n`: Capture current page form fields and save new login to Bitwarden
- `s`: Sync vault from Bitwarden server
- `r`: Refresh active Ladybird tab and re-match
- `l`: Lock vault and wipe keys from memory
- `q`: Quit
