# Changelog

All notable changes to **NoraNAS** are documented in this file.

## [4.0.0] - 2026-12-18

### Built in Rust — Native Single-Binary Rewrite
- **NoraNAS is built in Rust**: a native, memory-safe Axum/Tokio application with embedded templates, static assets, and SQLite - one lightweight binary with no extra runtime or external database server required.
- **One-line installer**: `install.sh` downloads the latest release archive, installs only runtime packages (plus optional Samba), registers the `noranas` systemd service, and preserves existing databases and `/etc/samba/smb.conf` sections outside the managed block.
- **Fresh install Samba admin**: with Samba enabled, a fresh install creates the Samba account `admin` using the same password as the Web Portal admin, so SMB login works immediately.
- **In-app updater and tray**: Windows builds include system tray controls and GitHub Releases update checking. The Control Panel displays `V4.0.0` from the package version, self-updates download `NoraNAS.exe`/`SHA256SUMS.txt`, verify SHA-256 before swapping, log to `.noranas/update.log`, and restore the previous binary if the swap fails.

### Multi-Disk Storage & Safe Share Placement
- **Canonical target list**: Target Storage Disk shows only real mounted filesystems with free space — `NAS Root (/)` and data disks such as `HDD (/mnt/hdd)`. Bind-mount aliases and duplicates inside `/srv/nas` are hidden.
- **Safe new-share flow**: Share name equals folder name (one folder per name). Existing folders are rejected. For HDD targets, NoraNAS creates the folder, applies a bind mount, appends an fstab entry with `x-systemd.requires`/`x-systemd.after`, and rolls back on failure. Before applying, the UI shows the exact physical path, NAS path, and fstab line.
- **Legacy Samba shares untouched**: only the `# BEGIN/END NoraNAS MANAGED SHARES` block is rewritten; manual sections (for example shares used by Immich or Nextcloud) remain intact. New share names that collide with existing sections are rejected.

### Web Interface & UX
- **English UI throughout**: all remaining Indonesian interface strings were translated to English.
- **Portal storage card**: displays `NAS Root (/)` and `HDD (/mnt/hdd)` with deduplicated filesystem totals.
- **Click-to-copy share path**: share paths in Samba Share Manager and Shared Folders can be clicked to copy, with a clipboard fallback for plain HTTP LAN access.
- **Copy buttons on plain HTTP LAN**: Active Links Manager URL copy, share/upload link copy, active share link copy, network value copy, and migration/bind-mount command copy now use a selection-based clipboard fallback when the browser is not in a secure context (for example `http://192.168.x.x:5000`).
- **Deleted folders leave no stale share entries**: deleting a folder in File Station now removes its share records and refreshes Samba configuration, and Portal lists hide shares whose folder no longer exists. Deletion of a bind-mounted disk share folder is safely blocked with a clear message instead of partially wiping mounted data.
- **Accurate Top System Processes**: the portal process list on Linux no longer shows individual threads as separate processes (which duplicated the same RAM figure and inflated CPU entries); CPU percentages are sampled over a consistent interval and memory is reported per real process.
- **Cleaner installer output**: removed build-tool/Rust jargon from end-user installation messages.

### Samba, Users & Security
- **Security hardening**: baseline Content-Security-Policy header, server-side session expiry (24h idle / 7d absolute with automatic cleanup), password policy minimum 8 characters with common-password blocking for Web passwords, upload/edit PINs, public share/upload link passwords, and Windows SMB account sync (previously allowed 4 characters), legacy default `4321`/`1234`/`5678` removed, bootstrap credentials written to `.bootstrap_credentials` (`0600`) instead of only stderr, `.secret_key` permissions forced to `0600` on Unix, generic login failure messages, optional `Secure` cookie via `NORANAS_COOKIE_SECURE=1`, and reduced public `/healthz` output.
- **Samba manager**: sync users with `smbpasswd`, validate configuration with `testparm -s`, create timestamped backups, reload `smbd`, and display active SMB clients.
- **Strict department ACLs & root admin isolation**: Web File Station and Samba permissions derive from the same Access Matrix.
- **User sessions & security**: SQLite-backed web sessions with revoke/logout-other-devices, brute-force protection, audit logs with CSV/JSON export, public share links, guest upload links, and Telegram login OTP/alerts.
- **Interactive Telegram bot**: two-way long-polling bot with `/start`, `/menu`, `/help`, `/uploadlink`, `/sharelink` (`/share`), `/links`, `/resetlinks`, `/status`, `/cleanup`, and `/seturl`, including inline folder/file browsing, expiry picker, max-download limit picker for share links, locally generated QR PNG delivery, revoke buttons, expired-link cleanup, and temp-file cleanup.
- **Telegram `/status` overview**: reports every physical data disk (for example SSD `/` and HDD `/mnt/hdd`) with usage bars and low-space warnings, total storage, CPU temperature, live network throughput and IP addresses, Samba service/share state, NoraNAS version, uptime, and quick buttons for Refresh, Manage Links and Open Portal. Pressing any inline menu button or Refresh always posts the response at the bottom of the chat and removes the previous menu message, so bot menus and status stay below newer login alerts.
- **Stable share downloads**: public share download pages no longer poll and reload into the expired page while the browser is preparing the download popup, preventing max-download links from expiring before the downloader can save the file.

### Landing Page & Release Automation
- Updated GitHub Pages landing page (Indonesian and English) for the Rust release, new install flow, and release assets.
- Release workflow builds Linux x86_64 archive (`noranas-linux-x64.tar.gz`) and Windows `NoraNAS.exe` with SHA-256 checksums.
