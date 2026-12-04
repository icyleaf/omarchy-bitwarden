# omarchy-bitwarden

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![QML](https://img.shields.io/badge/QML-Qt%206-41cd52.svg)](https://www.qt.io/)
[![Omarchy](https://img.shields.io/badge/Omarchy-Plugin-8b5cf6.svg)](https://github.com/omarchy)
[![Language: 中文](https://img.shields.io/badge/Language-简体中文-green.svg)](README.zh-CN.md)

> A blazing fast, zero-bloat, and security-first Bitwarden / Vaultwarden overlay for **Omarchy Shell** on Hyprland.

Powered by a dedicated pure Rust engine (`omawarden`), `omarchy-bitwarden` delivers sub-millisecond credential lookups, minimal memory overhead, and rigorous process isolation—designed from the ground up to replace heavy Electron apps and sluggish Node CLI tooling with a native, Spotlight-style keyboard workflow.

![Preview](preview.png)

> [!IMPORTANT]
> The `omawarden` Rust engine and CLI have been migrated out of this repository into [`omawarden/omawarden`](https://github.com/omawarden/omawarden) as part of the split into a multi-repository ecosystem under [`github.com/omawarden`](https://github.com/omawarden). This repository now focuses solely on the Omarchy Shell QML overlay plugin. See [#393](https://github.com/omawarden/omarchy-bitwarden-plugin/issues/393) for full migration details.

---

## Why omarchy-bitwarden?

| Dimension                      | omarchy-bitwarden (`omawarden`)                                      | Official Desktop App (Electron)    | Official CLI (`bw`)                                                          |
| :----------------------------- | :------------------------------------------------------------------- | :--------------------------------- | :--------------------------------------------------------------------------- |
| **Response Latency**           | **Sub-millisecond** (resident in-memory IPC socket)                  | Slow UI render (1.5s - 3s)         | Heavy Node.js startup delay                                                  |
| **Memory Footprint**           | **Lightweight resident daemon (~5–15MB idle / ~64MB transient Argon2id peak)** | 500MB - 1GB+ Chromium bloat across multiple child processes | Transient, high peak memory (~80MB-120MB) |
| **Process Security**           | **Zero-leakage** (protected stdin & 0600 socket)                     | Broad webview memory exposure      | Secrets prone to `argv`/`ps` snooping                                        |
| **Token & Secret Storage**     | **System Keyring Isolation** (0 plaintext tokens in local cache)     | Desktop Keychain / Electron store  | Stored in plaintext cache file or relies on insecure, leak-prone `BW_SESSION` env export |
| **Local Data Caching**         | **Zero-Knowledge Ciphertext Cache** (fast offline search, no tokens) | Local cache file mixed with session tokens                         | Local cache file mixed with session tokens                                   |
| **Token Expiry Handling**      | **Master Password Unlock Only** (Keyring renews tokens silently; never forces API Key re-login)      | Desktop app preserves login; prompts for master password          | Hard 2-hr expiry (`Session expired`); forces manual CLI re-login            |
| **Lock-Screen Sync**           | **Native daemon auto-detection (Omarchy lock, Hyprlock, D-Bus/logind, sleep)** | App idle timeout only              | None (manual lock required)                                                  |
| **SSH Agent**                  | **Native OpenSSH Agent (`SSH_AUTH_SOCK`) with app-scoped approval cards** | Built into desktop app (eats ~1GB RAM) | None |
| **System Quick Unlock**         | **Native Polkit / Biometrics integration** (unlock via fingerprint or system password after soft-lock; user key retained in `mlock` memory; wiped on hard lock/suspend) | Desktop biometrics (requires heavy Electron app resident) | None (always prompts for master password) |
| **Desktop Theming & Palette**   | **Dynamic Adaptive Theming (`Commons.Color` + `StatusPalette`)** (zero hardcoded colors; seamless dark/light switching; WCAG contrast compliant) | Standard Dark/Light toggle         | None (terminal only)                                                         |
| **Mutual TLS (mTLS)**          | **Native client cert authentication (PKCS#12 / PEM)**                | Requires system proxy configuration | None |
| **Runtime Dependencies**       | **Single Rust binary** (no Node.js / Python / `bw` CLI; system `libsecret` + `wl-clipboard`) | Full Chromium/Node runtime         | Node.js environment required                                                 |

### Performance & Resource Benchmarks

| Tool / Component | Resident Memory (RSS) | Process Count | Search / Query Latency | Cold Start Latency | UI / Integration Type |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`omawarden` daemon + overlay** | **~5 – 15 MB** (idle base; ~64MB transient during Argon2id derivation) | **1 daemon** (+ ephemeral overlay) | **< 1 ms** (IPC socket) | **< 5 ms** | Hardware-accelerated Wayland QML |
| **`rbw` (Unofficial Rust CLI)** | ~5 – 10 MB | 1 daemon | < 5 ms (Unix socket) | < 5 ms | None (CLI terminal output only) |
| **Official Bitwarden Desktop** | ~500 MB – 1 GB+ | 8 – 12 processes (GPU, Webview, Utility, Crashpad) | 1.5s – 3s | 2s – 4s | Heavy Electron / Chromium Window |
| **Official CLI (`bw`)** | ~80 MB – 120 MB | 1 process per call | 300 ms – 800 ms | 300 ms – 800 ms | None (Node.js runtime boot per invocation) |

> [!NOTE]
> Why this matters: In tiling window managers like Hyprland, background utilities should not occupy hundreds of megabytes or gigabytes of memory just to serve SSH agent keys or look up credentials. `omawarden` stays dormant at **~5–15MB** RSS, responds to IPC queries under 1ms, and strictly zeroizes sensitive decrypted buffers upon completion or lock.

### Why omawarden instead of rbw?

`rbw` is an outstanding unofficial Rust CLI client in the Linux ecosystem that pioneered a zero-knowledge resident daemon architecture, serving as a major inspiration for `omawarden`. Both tools uphold high standards for cryptographic memory safety, featuring physical memory locking (`mlock`) and immediate memory zeroization (`zeroize`).

The difference between them is not "CLI vs Desktop", but rather **the distinct design trade-offs made across feature completeness, system dependencies, and workflows**:

#### Core Feature Comparison

| Dimension | `omawarden` (Native Engine & Standalone CLI) | `rbw` (Unofficial Rust CLI) |
| :--- | :--- | :--- |
| **Item Type Support Depth** | **First-Class 5 Types**: Dedicated extraction flags and structured UI inspection for Logins, Cards (CVV/number), Identities, Notes, and SSH Keys | Primarily targets password and TOTP; viewing cards/identities requires dumping unformatted raw JSON (`--raw`) |
| **OpenSSH Agent Capabilities** | **Vault-Backed Agent (`SSH_AUTH_SOCK`) + Key Generation**: Keys parsed only for single signature and zeroized; on-demand overlay unlock; per-app approval scoping (`first-use`), and interactive confirmation card with 600ms anti-misclick protection | **Agent Proxy**: Implements `SSH_AUTH_SOCK` to sign in-memory; lacks keypair generation, approval confirmation prompts, and per-app authorization scoping |
| **Mutual TLS (mTLS) Reverse Proxy** | **Native Support**: Authenticates to Vaultwarden/Bitwarden behind mTLS reverse proxies (PKCS#12 `.p12`/`.pfx` and PEM `.crt`/`.key`) with keyring-isolated passphrases | **Not supported** |
| **System Quick Unlock** | **Polkit & Biometrics Integration**: Soft locks retain the user key in `mlock` memory; unlocks with fingerprint or system login password. Hard locks (suspend, session ceiling, logout, 3 failed attempts) wipe the key | **Not supported** (requires master password on every unlock) |
| **Adaptive UI Theming** | **Native StatusPalette & Token System**: Seamless dark/light Omarchy theme adaptation with zero hardcoded colors and strict WCAG contrast compliance | **Not applicable** (pure CLI tool without GUI) |
| **Password & Passphrase Generator** | **Dual Engine (GUI & CLI)**: Interactive `PasswordGeneratorModal.qml` with length/charset/entropy controls + Diceware word count/separators + `omawarden generate` with Wayland clipboard auto-clear guard | `rbw gen` CLI only (no GUI modal or Diceware passphrase support) |
| **Attachment Decryption** | **Native**: Downloads encrypted blobs and decrypts binary payloads via `AES-256-CBC` for preview/export | **Not supported** (see open feature request [doy/rbw#130](https://github.com/doy/rbw/issues/130)) |
| **Password Revision History** | **Native**: Decrypts and displays item password revision history | **Not supported** |
| **Organizations & Collections** | **Full Support**: `RSA-OAEP-SHA1` Org key unwrapping, Multi-Org & Collection filtering | **Basic Support**: Focused on personal vault; limited organization & collection support ([doy/rbw#351](https://github.com/doy/rbw/issues/351)) |
| **Lock Screen Security Integration** | **Active Zeroize on Lock**: Listens to Hyprlock, Omarchy lock, D-Bus `logind` sleep/lock signals | **Passive Idle Timeout**: Secrets remain in memory during sleep/lock if idle timer hasn't expired |
| **Authentication & Secret Storage** | **System Keyring (Secret Service) Integration**: Silent background token renewal without interrupting workflow | **GnuPG / pinentry Interaction**: Standard pinentry (supports TTY `pinentry-curses`); independent of desktop keyring |
| **GUI IPC Integration** | **Dedicated Structured JSON IPC Socket**: Designed for high-throughput, instant desktop overlay rendering (<1ms) | Plain text stdout/stderr intended for terminal pipelines |

#### Current Limitations of omawarden compared to rbw

In the following scenarios, `rbw` holds clear advantages, allowing users to choose the best fit for their workflow:
1. **Distribution Packaging & Maturity**: `rbw` is packaged in official repositories across Arch, Debian, Fedora, Alpine, NixOS, and macOS Homebrew for one-command installation. `omawarden` is primarily distributed via AUR and GitHub Releases, and is not yet in other official distribution repositories.
2. **Headless & Server Compatibility**: `rbw` paired with `pinentry-curses` works seamlessly in pure TTYs, servers, or minimal Docker containers without Secret Service daemons. `omawarden` relies on system Secret Service keyrings for secure token persistence.

---

## Keyboard Shortcuts

With **Remember Last Search State** off, the overlay opens with an empty search box. Reopen it within 30 seconds to select the same item by ID and copy another field. This shortcut requires an engine that reports the vault’s lock generation. With the setting on, the overlay keeps the full search and selection while the vault is unlocked. Locking, signing out, or changing servers clears the remembered state.

| Shortcut                               | Description                                                               |
| :------------------------------------- | :------------------------------------------------------------------------ |
| <kbd>Enter</kbd>                       | Copy primary credential (Password / Card Number / Public Key)             |
| <kbd>Ctrl</kbd> + <kbd>Enter</kbd>     | Copy live TOTP code                                                       |
| <kbd>Ctrl</kbd> + <kbd>U</kbd>         | Copy username                                                             |
| <kbd>Ctrl</kbd> + <kbd>T</kbd>         | Toggle field / secret visibility (passwords, keys, card codes, etc.)      |
| <kbd>Ctrl</kbd> + <kbd>H</kbd>         | Open password history modal for the selected login item                   |
| <kbd>Ctrl</kbd> + <kbd>N</kbd>         | Open Type Picker to create a new Login or Secure Note item                |
| <kbd>Ctrl</kbd> + <kbd>E</kbd>         | Edit the selected item in the Inspector form                              |
| <kbd>Ctrl</kbd> + <kbd>B</kbd>         | Toggle favorite status for the selected item                              |
| <kbd>Ctrl</kbd> + <kbd>D</kbd>         | Delete the selected item (defaults to Trash / soft-delete)                 |
| <kbd>Ctrl</kbd> + <kbd>O</kbd>         | Open primary website URL in default browser                               |
| <kbd>Ctrl</kbd> + <kbd>K</kbd>         | Open Action Palette (Copy username, TOTP, PIN, Org Name, History, etc.)    |
| <kbd>Ctrl</kbd> + <kbd>G</kbd>         | Open built-in Password & Passphrase Generator                             |
| <kbd>Ctrl</kbd> + <kbd>,</kbd>         | Open / Toggle Settings configuration view                                 |
| <kbd>Ctrl</kbd> + <kbd>L</kbd>         | Manually lock the vault immediately                                       |
| <kbd>Ctrl</kbd> + <kbd>R</kbd>         | Trigger manual vault sync with Bitwarden server                           |
| <kbd>↓</kbd> / <kbd>↑</kbd>            | Navigate item list or action options (stops at boundaries)                |
| <kbd>Tab</kbd>                         | Switch category filters (All, Logins, Cards, Identities, Secure Note, SSH Keys) |
| <kbd>Alt</kbd> + <kbd>V</kbd>          | Switch or cycle Vault / Organization scope filter (All, Personal, Organizations) |
| <kbd>Alt</kbd> + <kbd>F</kbd>          | Switch or cycle Folder scope filter (All Folders, specific folder)         |
| <kbd>Esc</kbd>                         | Dismiss Action Palette, History modal, Settings, or hide overlay          |

---

## Prerequisites

Ensure the following tools are available on your system:

- **omawarden Engine**: High-performance Rust backend for Bitwarden (distributed via AUR or GitHub Releases)
- **Keyring / Secret Service**: `secret-tool` (`libsecret` package on Arch/Debian/Fedora)
- **Wayland Clipboard**: `wl-clipboard` (`wl-copy` / `wl-paste`)
- **Polkit (Optional for Quick Unlock)**: `polkit` / system authentication daemon for fingerprint or system password quick unlock (`org.omarchy.plugin.icyleaf.omarchy-bitwarden.policy`)

> [!TIP]
> **One-Click Setup**: When opening Omarchy Bitwarden for the first time without prerequisites, an interactive **Dependency Check** view automatically appears, allowing you to install `omawarden-bin`, `libsecret`, and `wl-clipboard` with a single click via an Omarchy floating terminal popup.

---

## Installation & Setup

### 1. Install omawarden Engine (Arch Linux / AUR)

The native engine is officially distributed on AUR in two flavors:

- **`omawarden-bin`** (Recommended): Official pre-compiled release binary package.
- **`omawarden-git`**: Development VCS package built from the bleeding-edge `develop` branch.

```bash
# Install stable pre-compiled release (recommended)
paru -S omawarden-bin
# or
yay -S omawarden-bin

# Or install bleeding-edge development VCS package
paru -S omawarden-git
```

*(Non-Arch distributions can download pre-built binaries directly from [Omawarden Engine releases](https://github.com/omawarden/omawarden/releases) and place them in your `$PATH`).*

### 2. Install Plugin via Omarchy CLI

```bash
omarchy plugin add https://github.com/omawarden/omarchy-bitwarden-plugin.git --enable
```

### 3. Bind Global Hotkey & Window Rule (in `~/.config/hypr/bindings.lua`)

```lua
-- ~/.config/hypr/bindings.lua

-- Option 1: Dedicated hotkey (e.g. SUPER + B)
o.bind("SUPER + B", "Omarchy Bitwarden", "omarchy-shell shell toggle icyleaf.bitwarden")

-- Option 2: Replace Omarchy default password shortcut (1Password)
-- hl.unbind("SUPER + SHIFT + SLASH")
-- o.bind("SUPER + SHIFT + SLASH", "Omarchy Bitwarden", "omarchy-shell shell toggle icyleaf.bitwarden")

o.window({ class = "org.quickshell", title = "^Bitwarden$" }, {
  float = true,
  center = true,
  size = { 1152, 768 }
})
```

## Engine Source Badges & Updates

Omarchy Bitwarden seamlessly identifies and manages the active engine source in the **Settings** modal:

- **`[ AUR: omawarden-bin ]` / `[ AUR: omawarden-git ]`**: Active when installed via pacman/AUR. Offers channel-aware one-click update actions (`Update (AUR)`) that launch your terminal AUR helper (`paru` or `yay`).
- **`[ System ]`**: Active on non-Arch distributions when running a standalone pre-compiled binary located in your system `$PATH` (e.g. `/usr/local/bin/omawarden`).
- **Development Suppression**: Development builds (e.g. `0.8.0-dev` or VCS revisions from `omawarden-git`) automatically suppress standard release update notifications to prevent downgrade prompts.

## Repository Boundaries

- **This repository**: the Omarchy Shell Overlay, its manifest, QML tests and plugin release tooling.
- **[`omawarden/omawarden`](https://github.com/omawarden/omawarden)**: the pure-Rust engine and CLI, their releases and AUR packaging.
- **[`omawarden/omawarden-app`](https://github.com/omawarden/omawarden-app)**: the standalone desktop client.
- **[`omawarden/home`](https://github.com/omawarden/home)**: architecture decisions, glossary, agent conventions and contribution guidance.

The plugin ID `icyleaf.bitwarden`, the plugin path, XDG paths, Keyring entries and the daemon protocol are stable contracts.

## Update & Uninstall

- **Update Plugin**:

```bash
omarchy plugin update icyleaf.bitwarden
```

- **Uninstall Plugin**:

```bash
killall omawarden
omarchy plugin remove icyleaf.bitwarden
```

---

## Authentication Methods

`omarchy-bitwarden` supports two authentication methods for connecting to Bitwarden or self-hosted Vaultwarden instances:

### 1. Master Password Login (+ Comprehensive 2FA Support)

- **Default & Direct**: Enter your account email and Master Password directly in the overlay login form.
- **Comprehensive Two-Factor Authentication (2FA)**:
  - **Authenticator App (TOTP)** (*Provider 0*): Enter your 6-digit verification code from your authenticator app.
  - **Email Verification Code** (*Provider 1*): Automatically dispatches an email challenge code with resend capabilities.
  - **Hardware Security Key / WebAuthn / FIDO2** (*Provider 7*): Native hardware security key support (YubiKey, SoloKey, Nitrokey, passkeys). Visual prompt instructs you to touch the physical security key, with support for user presence, user verification, and optional PIN entry.
  - **Multi-Provider Switcher**: When multiple 2FA methods are active on your account (e.g. Security Key + Authenticator + Email), an interactive provider selector allows switching between methods on the fly, with smart default selection favoring hardware security keys.
- **New Device Verification**: Seamlessly detects and prompts for email OTP verification challenges when logging in from a newly recognized device.
- **Remember Email**: Optionally toggle "Remember Email" to prefill your login email address across sessions.

### 2. API Key Login (Personal API Key)

- **Official Bitwarden CLI Standard**: Recommended for headless environments or accounts with hardware key / Duo 2FA.
- **How to obtain**:
  1. Open the [Bitwarden Web Vault](https://vault.bitwarden.com) (or your self-hosted Vaultwarden instance).
  2. Navigate to **Settings** → **Security** → **Keys** tab.
  3. Click **View API Key** and enter your master password.
  4. Copy your `client_id` (e.g. `user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) and `client_secret`.
- **In Omarchy Overlay**: Switch the login tab to **API Key**, paste your `client_id` and `client_secret`, and log in. Once authenticated, subsequent unlocks are completed via your Master Password.
- **Keyring Persistence & Silent Renewal**: Your `client_secret` is securely preserved in the system Keyring (never written to disk). When 2-hour access tokens expire, `omawarden` automatically and silently re-authenticates in the background without interrupting sync or kicking you back to re-login.

### 3. Mutual TLS (mTLS) Client Certificate Authentication

For self-hosted Vaultwarden or Bitwarden deployments protected behind reverse proxies with client certificate verification (mTLS, e.g., Cloudflare Access, NGINX, or Traefik):

- **Supported Formats**:
  - PKCS#12 bundle (`.p12` / `.pfx`)
  - PEM encoded client certificate (`.crt` / `.pem`) with separate private key (`.key`)
- **Keyring Passphrase Protection**: Passphrases for encrypted certificate files are stored in the system Keyring rather than in plaintext config.
- **CLI Configuration**:
  ```bash
  # Configure PKCS#12 bundle with passphrase from stdin
  echo "cert_passphrase" | omawarden config set \
    --client-cert ~/.config/certs/client.p12 \
    --client-cert-password-stdin

  # Configure PEM certificate with separate private key
  omawarden config set \
    --client-cert ~/.config/certs/client.crt \
    --client-key ~/.config/certs/client.key
  ```

---

## Security Architecture & Privacy Safeguards

`omarchy-bitwarden` is engineered with a strict **zero-trust, descriptor-isolated security model** to protect your credentials from process snooping, memory dumps, and environment leakage on Linux:

```mermaid
flowchart TD
    subgraph Frontend["QML Overlay (Omarchy Shell)"]
        UI_Pwd["Master Password"]
        UI_2FA["2FA Code"]
        UI_API["API Client Secret"]
        UI_TOTP["TOTP Seed"]
        UI_Clip["Clipboard Text"]
    end

    subgraph Seam["Protected Input Seam"]
        P_Stdin["Protected Stdin Pipe (/proc/self/fd/0)\nZero-Argv • Immediate Memory Flush"]
        P_Sock["0600 Unix Domain Socket (/run/user/UID/omawarden.sock)\nPeer UID Verification"]
    end

    subgraph Engine["Pure Rust Engine (omawarden)"]
        direction TB
        Daemon["Resident In-Memory Daemon\nZeroized Memory on Drop (zeroize)"]
        Crypto["Native Cryptography Engine\nPBKDF2 • Argon2id • AES-256-CBC • RSA-OAEP-SHA1"]
        REST["Direct Bitwarden REST/OAuth2 Client\nSilent Background Re-authentication"]
        Clipboard["Ephemeral Wayland Clipboard (wl-copy)"]
    end

    subgraph SecurityStore["Protected System & Disk Stores"]
        Keyring["System Keyring (Secret Service)\nAccess/Refresh Tokens • API Secrets • Session\nZero Plaintext on Disk"]
        Disk["Local Cache File (0600)\nZero-Knowledge Ciphertext Only\nCiphers • Folders • No Bearer Tokens"]
    end

    UI_Pwd -->|Protected Stdin| P_Stdin
    UI_2FA -->|Protected Stdin| P_Stdin
    UI_API -->|Protected Stdin| P_Stdin
    UI_TOTP -->|Protected Stdin| P_Stdin
    UI_Clip -->|Protected Stdin| P_Stdin

    P_Stdin --> Engine
    P_Sock <-->|IPC Queries| Daemon

    Daemon <--> Crypto
    Daemon <--> REST
    Daemon --> Clipboard

    REST <-->|Silent Re-auth / Fetch Tokens| Keyring
    Daemon <-->|Read / Write E2E Ciphertext| Disk
    Daemon <-->|Session & Credentials| Keyring
```

### Key Security Guarantees:

1. **Zero Command-Line (`argv`) Credential Leakage**: Master passwords, client secrets, 2FA codes, TOTP seeds, and clipboard text are **never passed as command-line arguments**. By delivering all sensitive data exclusively through protected `stdin` streams or `0600` Unix domain sockets, command line inspection reveals zero sensitive credentials.
2. **Zero Process Environment (`env`) Secret Spillage**: API client secrets, passwords, and live session tokens are never exported to process environment variables (`/proc/<pid>/environ`).
3. **Strict Owner-Only File & Socket Permissions (`0600`) & Peer UID Verification**: The local vault cache file, downloaded attachments, and daemon Unix socket (`/run/user/<UID>/omawarden.sock`) enforce strict `0600` permissions and kernel-level peer UID verification (`SO_PEERCRED`), isolating endpoints across user accounts. Note: processes running under the same OS user account share UID privileges; process-level sandboxing (e.g. Bubblewrap/Flatpak) is recommended for isolating local untrusted applications.
4. **Deterministic Master Key Zeroization (`zeroize`)**: All cryptographic keys (`SymmetricCryptoKey`), derived master keys, and intermediate crypto buffers implement `zeroize::ZeroizeOnDrop` to overwrite key memory with zeros upon drop. When the vault is locked, all decrypted vault records in daemon memory are immediately cleared and dropped.
5. **Native FreeDesktop Secret Service Keyring Lifecycle**: Bearer tokens (`access_token`, `refresh_token`), API key secrets (`client_secret`), and active session tokens are stored securely inside the system Keyring (GNOME Keyring / KWallet / KeePassXC) via D-Bus Secret Service protocols. **The local cache file is a pure zero-knowledge ciphertext store with zero plaintext bearer tokens or master passwords on disk**. Immediate session destruction occurs on lock (<kbd>Ctrl</kbd>+<kbd>L</kbd>), screen-lock events (`hyprlock`/`swaylock`), or idle timeout.
6. **Ephemeral Clipboard Auto-Clearing (30s TTL)**: When copying passwords, TOTP codes, card CVVs, or SSH private keys, sensitive values are piped directly to `wl-copy` without entering shell logs. A dedicated timer daemon automatically clears the Wayland clipboard after 30 seconds (configurable in Settings).
7. **No Node.js, Python or `bw` CLI at Runtime**: the engine and overlay ship as a single Rust binary. The packaged build still uses the system `libsecret` (Secret Service keyring) and `wl-clipboard` (`wl-copy`), plus optional `libfido2` for WebAuthn; there is no Electron, Node.js, Python or official `bw` CLI runtime.

---

## Vault-Backed OpenSSH Agent

`omawarden` includes a native OpenSSH agent implementation that serves SSH keys directly from your encrypted vault over the standard OpenSSH agent protocol.

### Key Capabilities:
- **Zero Disk Keys**: Private keys stay encrypted in the vault and are parsed in memory strictly for the duration of a single signature, zeroized immediately afterwards.
- **Unlock on Demand**: When an SSH or Git client requests a key while the vault is locked, the daemon automatically summons the Omarchy overlay to prompt for your master password (waiting up to 60s).
- **Interactive Approval Prompts**:
  - `first-use` (default): Asks once per key, client binary, and launching application (e.g. your terminal or editor); remembered until logout.
  - `always`: Confirms every individual signature request.
  - `never`: Signs silently as long as the vault is unlocked.
- **Agent Forwarding Defense**: Forwarded requests (`session-bind@openssh.com`) are cryptographically verified and **always prompt for approval**, preventing compromised remote servers from silently using your keys.
- **Anti-Misclick Guard**: The approval card in Omarchy Shell ignores Enter and Allow for its first 600ms, preventing accidental approvals from stray keystrokes while typing in other windows.
- **Fallback Notifications**: When the shell overlay is unavailable, falls back to desktop notifications with Approve/Deny buttons.
- **No Idle Keep-Alive Leakage**: Listing keys (`ssh-add -l`) never refreshes the vault idle timer.

### Usage:
1. **Enable in Settings**:
   - Toggle **SSH Agent** in Settings (<kbd>Ctrl</kbd>+<kbd>,</kbd>), or run:
     ```bash
     omawarden config set --ssh-agent true --ssh-agent-confirm first-use
     ```
2. **Export Environment Variable**:
   Point `SSH_AUTH_SOCK` to the daemon's agent socket in `~/.bashrc`, `~/.zshrc`, or `~/.config/uwsm/env`:
   ```bash
   export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/omawarden-ssh-agent.sock"
   ```
   Or specify it in `~/.ssh/config`:
   ```ssh-config
   Host *
       IdentityAgent ~/.config/omawarden/ssh-agent.sock  # or $XDG_RUNTIME_DIR/omawarden-ssh-agent.sock
   ```
3. **Inspect & Manage via CLI**:
   ```bash
   # Check agent running status and socket location
   omawarden ssh-agent status

   # List pending signatures waiting for approval
   omawarden ssh-agent pending

   # Answer a prompt from the terminal
   omawarden ssh-agent reply <id> --allow
   omawarden ssh-agent reply <id> --deny
   ```

---

## Server Compatibility & Capability Discovery

`omawarden` interrogates the connected server's `GET /api/config` endpoint to detect its identity, versions, and active feature flags, then evaluates them against a declarative **Server Capability Matrix**. Results are cached locally (non-sensitive metadata only) and exposed through `omawarden server capabilities` and `omawarden doctor`.

```bash
# Inspect the connected server flavor, versions, and evaluated capability matrix
omawarden server capabilities

# Machine-readable output for scripts
omawarden server capabilities --json

# Force re-discovery from the network
omawarden server capabilities --refresh
```

### Supported server version tiers

`omawarden` supports **Official Bitwarden Cloud** (`vault.bitwarden.com` / `vault.bitwarden.eu`) and self-hosted **Bitwarden** / **Vaultwarden** servers. Vaultwarden support is tiered by release:

| Vaultwarden version | Support tier |
| --- | --- |
| `>= 1.37.4` | **Recommended**: native SSH Key (Cipher Type 5) support without experimental flags |
| `>= 1.33.0` | SSH Key support behind `EXPERIMENTAL_CLIENT_FEATURE_FLAGS=ssh-key-vault-item,ssh-agent` |
| `>= 1.32.0` | WebAuthn / OTP support |
| `>= 1.28.0` | **Minimum baseline**: Argon2id KDF and modern identity prelogin |
| `< 1.28.0` | Unsupported: `omawarden doctor` warns that the server is below the minimum baseline |

Both the nested server identity (`server.name`) and the Bitwarden compatibility version (`version`) are captured from `/api/config`. Because Vaultwarden stopped emitting its release version in the nested `server.version` after `1.32.1`, the Vaultwarden release is read from a flavor-gated `GET /api/version` probe (on official Bitwarden that endpoint carries a calendar-style version and is never recorded as a vendor version). When the upstream `featureStates` omits `ssh-key-vault-item`, the matrix is evaluated by flavor and version:

| Server | Tier | `ssh-key-vault-item` (flag absent) |
| --- | --- | --- |
| **Vaultwarden** | `>= 1.37.4` | `supported` (graduated to GA; experimental flag removed upstream) |
| **Vaultwarden** | `1.33.0 ..= 1.37.3` | `disabled` (enable via `EXPERIMENTAL_CLIENT_FEATURE_FLAGS=ssh-key-vault-item,ssh-agent`) |
| **Vaultwarden** | `< 1.33.0` | `unsupported` (upgrade to `>= 1.33.0`, recommended `>= 1.37.4`) |
| **Official Bitwarden** (Cloud or `server.name == "Bitwarden"`) | compatibility `>= 2024.12.0` | `supported` |
| **Official Bitwarden** | compatibility `< 2024.12.0` | `unsupported` |

An explicit boolean in `featureStates["ssh-key-vault-item"]` always takes precedence (`true` → `supported`, `false` → `disabled`) regardless of flavor or version.

> **Vaultwarden self-hosters on `>= 1.37.4`**: remove obsolete `ssh-key-vault-item` and `ssh-agent` entries from `EXPERIMENTAL_CLIENT_FEATURE_FLAGS`, as upstream 1.37.4+ rejects them and emits startup warnings. Only `ssh-agent-v2` (if desired) remains flag-gated.

---

## Password & Passphrase Generator

Generate cryptographically secure passwords or EFF Diceware passphrases directly in the overlay (<kbd>Ctrl</kbd>+<kbd>G</kbd>) or via the CLI.

### Features:
- **Character Passwords**: Configurable length (5–128), uppercase, lowercase, numbers, special symbols, minimum digit/symbol counts, and visual ambiguity filtering (`0`, `O`, `1`, `l`, `I`).
- **Diceware Passphrases**: Word-based passphrases with configurable word count (3–20), custom separators (e.g., `-`, `_`, `.`), and word capitalization.
- **Instant Entropy Rating**: Real-time visual entropy score in bits (Weak, Fair, Good, Strong) in the overlay modal.
- **Clipboard Guard**: Direct copy to Wayland clipboard with automatic 30s auto-clearing TTL.

### CLI Usage:
```bash
# Generate a 24-character password and copy to clipboard
omawarden generate -l 24 -c

# Generate password avoiding ambiguous characters (0, O, 1, l)
omawarden generate -l 18 --avoid-ambiguous

# Generate a 5-word Diceware passphrase separated by dots
omawarden generate --passphrase -w 5 -s . --capitalize -c
```

---

## Roadmap

### Phase 1: Completed (Fast Lookup & Core Security)

- [x] In-memory caching & sub-millisecond fuzzy search
- [x] Full Argon2id / PBKDF2 / AES-256-CBC / RSA-OAEP native decryption
- [x] Real-time live RFC 6238 TOTP token engine & visual countdown
- [x] Screen-lock auto-lock hook & FreeDesktop Secret Service Keyring integration
- [x] Multi-slot system Keyring credential persistence & silent background re-authentication
- [x] Ephemeral Wayland clipboard manager with 30s auto-clear TTL
- [x] Encrypted binary attachment downloads & inline previews (images & text)
- [x] SSH key management (Ed25519/RSA/ECDSA generation, file import & export)
- [x] Vault-backed OpenSSH agent with unlock-on-demand and approval prompts
- [x] Multi-dimensional vault (personal/organization) and folder scope filtering
- [x] Multi-organization & collection key unwrapping with badges
- [x] Action Palette (<kbd>Ctrl</kbd>+<kbd>K</kbd>) & password history viewer (<kbd>Ctrl</kbd>+<kbd>H</kbd>)
- [x] FIDO2 / WebAuthn passkey indicator & item creation/update history
- [x] Locked-state background sync (syncing encrypted ciphertext while vault is locked)
- [x] Self-hosted Vaultwarden & personal API key login support
- [x] Comprehensive 2FA support (Authenticator TOTP, Email verification, and native FIDO2 / WebAuthn hardware security keys)
- [x] Official Arch Linux AUR distribution (`omawarden-bin`, `omawarden-git`) with UI engine source badges
- [x] Channel-aware update management & floating terminal dependency installer
- [x] Persistent search state (remembers query, category, and selected item across window sessions)
- [x] Dual-channel structured logging & privacy-redacted diagnostics

### Phase 2: Completed (Secure Password & Passphrase Generator)

- [x] Cryptographically secure random password generation (length, charset options, ambiguity filters)
- [x] EFF Diceware passphrase generation with configurable word count and separators
- [x] Native `omawarden generate` CLI command with Clipboard Guard auto-clearing (`-c / --copy`)
- [x] Daemon IPC generation endpoint and structured response model
- [x] Overlay `PasswordGeneratorModal.qml` with interactive length/entropy controls and regeneration
- [x] Action Palette (<kbd>Ctrl</kbd>+<kbd>K</kbd>) global generator shortcuts

### Phase 3: Completed (Vault-Backed OpenSSH Agent Protocol Service)

- [x] Implement OpenSSH Agent protocol Unix domain socket (`SSH_AUTH_SOCK`)
- [x] In-memory private key signing without writing decrypted keys to disk
- [x] Unlock-on-demand and lock-state awareness (opens overlay or suspends when vault is locked)
- [x] Interactive approval card with 600ms anti-misclick guard & notify-send fallback
- [x] Scoped `first-use` authorization (key, binary, ancestor app) & agent forwarding defense
- [x] CLI commands (`omawarden ssh-agent status|pending|reply`)

### Phase 3.5: Completed (Quick Unlock with System Authentication)

- [x] Polkit-backed quick unlock (ADR 0025): after a soft lock, unlocking asks for the login password or fingerprint instead of the master password
- [x] User key retained in mlocked, non-dumpable daemon memory across soft locks; never written to disk or the keyring
- [x] Hard locks wipe the retained key: suspend, maximum session lifetime, explicit lock/logout, daemon exit, three denied prompts, server/account change
- [x] SSH agent: a locked key request triggers the system authentication prompt natively
- [x] Opt-in `quick_unlock` setting (`omawarden config set --quick-unlock true|false`) with an overlay toggle and honest trade-off disclosure
- [x] Packaged polkit policy (`/usr/share/polkit-1/actions/org.omarchy.plugin.icyleaf.omarchy-bitwarden.policy`); master password always remains as fallback. Manual/dev installs: copy that file to the same directory yourself, and remove the pre-rename `org.omarchy.bitwarden.policy` if it is still there (packaged upgrades do both via `packaging/omawarden-policy.install`); a daemon restart picks the new action id up.

### Phase 4: Completed (Vault Item Creation & In-Place Editing)

- [x] In-place Inspector cipher editor (`CipherEditor.qml`) & Type Picker modal (<kbd>Ctrl</kbd>+<kbd>N</kbd>) for all five personal cipher types (Login, Secure Note, Card, Identity, and SSH Key)
- [x] Client-side cipher payload encryption (AES-256-CBC / HMAC) using user master key
- [x] Bitwarden REST API POST `/ciphers` and PUT `/ciphers/{id}` integration with auto-session renewal
- [x] Local zero-knowledge ciphertext cache and memory index synchronization upon creation and mutation
- [x] Integration with Phase 2 password generator for inline credential creation & fill workflow
- [x] Zero-argv stdin edit contract (`omawarden vault edit <target> --stdin --json`) preventing secret leakage in process arguments
- [x] In-place item editing (credentials, notes, dynamic URI list, custom text/hidden/boolean fields, folder assignment)
- [x] Dynamic custom fields support (Text, Hidden, and Boolean types with strict fail-closed deserialization)
- [x] Full Card (6 fields) and Identity (18 fields including `address3`) creation & editing, plus SSH Key metadata editing (ADR 0036, Daemon Schema v3, Zero-Argv Rule 11)

### Phase 5: Completed (Vault Item Lifecycle, Trash & Deletion)

- [x] CLI Trash inspection and search (`omawarden vault list --trash`, `vault search --trash`)
- [x] Cipher restoration from Trash (`omawarden vault restore <target>`) with automatic cache/index reconciliation
- [x] Scoped permanent deletion (`omawarden vault delete <target> --trash`)
- [x] Overlay soft-delete and permanent delete confirmation modal (<kbd>Ctrl</kbd>+<kbd>D</kbd>) across all five personal cipher types
- [x] Quick favorite toggle (<kbd>Ctrl</kbd>+<kbd>B</kbd>, Inspector star icon, and Action Palette) across all five personal cipher types
- [x] Mixed-version daemon capability negotiation (Schema v2 / v3) and fail-closed deserialization guard against data loss

### Phase 6: In Progress (Bitwarden CLI Parity & Vault Management)

- [x] Folder management (`list`, `create`, `edit`, `delete`) in CLI and Overlay
- [x] Attachment upload & deletion (`omawarden attachment upload|delete`)
- [x] Script-friendly single-item getter (`omawarden vault get <target> [--field ...]`) outputting clean stdout/JSON
- [x] Login TOTP seed & URI match-rule editing in CLI (`vault edit`) and Overlay Inspector Form
- [x] Vault export & import (encrypted JSON, plaintext JSON, CSV) via `omawarden vault export|import`
- [x] Organization & Collection writes: create/edit/delete/restore shared ciphers, share and reassign Collections, permission-aware controls (ADR 0038)
- [ ] Bitwarden Send (`omawarden send`) for ephemeral encrypted text & file sharing

### Phase 7: Future (Desktop Automation & Biometrics)

- [ ] Wayland auto-type / auto-fill integration (e.g. via `ydotool` / `wtype`)
- [x] Quick biometric / PAM / Fingerprint system unlock (ADR 0025) — shipped in Phase 3.5 via polkit

---

## Contributing

We welcome contributions of all kinds! To ensure smooth collaboration and automated changelog generation, please follow our development workflow:

1. **Branch off `develop`**: The `main` branch is reserved for tagged releases. All active development (features, bug fixes, refactors) branches off `develop`:
   ```bash
   git checkout develop && git pull
   git checkout -b <type>/<short-description>
   # Types: feat/, fix/, chore/, refactor/, sec/
   ```
2. **Local Verification**: Ensure QML lints, static gates and the QML test suites pass before committing:
   ```bash
   ./scripts/test-all.sh
   ```
   *(Optional)* If you use [`mise`](https://mise.jdx.dev/), you can run `mise run test` or `mise run dev-deploy-plugin` for local testing and deployment.
3. **Conventional Commits**: Write clear commit messages following Conventional Commits (e.g., `feat(ui): ...`, `fix(overlay): ...`).
4. **Submit PR against `develop`**: Open your Pull Request targeting the `develop` branch.

Engine and CLI changes belong in [`omawarden/omawarden`](https://github.com/omawarden/omawarden). For complete development details, please see the canonical [CONTRIBUTING.md](https://github.com/omawarden/home/blob/main/CONTRIBUTING.md) in `omawarden/home`.

---

## Credits

`omarchy-bitwarden` is built upon the great foundation and inspirations of the open-source community:

- **[Bitwarden CLI (`bw`)](https://github.com/bitwarden/clients)**: Gratitude to the official Bitwarden team for their protocol specifications, API designs, and comprehensive reference client.
- **[rbw](https://github.com/doy/rbw)**: Tremendous appreciation to `rbw` for pioneering a lightning-fast, zero-knowledge resident Rust daemon architecture, which served as a major inspiration for `omawarden`.

---

## License

This project is open-sourced under the [MIT License](LICENSE).
