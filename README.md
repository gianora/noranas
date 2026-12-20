# NoraNAS

### Built in Rust. One native binary. Self-hosted Web & Samba NAS.

[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20x86__64%20%7C%20Windows-blue.svg)]()
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg?logo=rust)](https://www.rust-lang.org/)

**NoraNAS is built in Rust** and ships as a **single native binary** with an embedded SQLite database — no extra runtime or external services required. Manage files in the browser, share folders over SMB from Windows/macOS, control department permissions, and place shares across SSD/HDD disks from one clean interface.

---

## Screenshots

<p align="center">
  <img src="web-dashboard/assets/01-portal.jpg" alt="NoraNAS Home Portal with live CPU, RAM, Network, and Storage cards" width="100%" />
  <em>Home Portal with live CPU, RAM, Network, and Multi-Disk status</em>
</p>

<p align="center">
  <img src="web-dashboard/assets/02-files.jpg" alt="NoraNAS File Station" width="49%" />
  <img src="web-dashboard/assets/03-samba.jpg" alt="NoraNAS Samba Share Manager" width="49%" />
  <em>File Station and Samba SMB Share Manager</em>
</p>

<p align="center">
  <img src="web-dashboard/assets/04-users.jpg" alt="NoraNAS Users and Access Matrix" width="49%" />
  <img src="web-dashboard/assets/05-storage.jpg" alt="NoraNAS Multi-Disk Storage and Quotas" width="49%" />
  <em>Users, Departments & Access Matrix and Multi-Disk Storage</em>
</p>

---

## Download & Install

### Windows (recommended: portable `.exe`)

Download **`NoraNAS.exe`** from the [latest release](https://github.com/gianora/noranas/releases/latest/download/NoraNAS.exe).

1. Run `NoraNAS.exe` **as Administrator** (required for native Windows SMB shares, user sync, and firewall rules).
2. On first launch, complete the setup wizard: NAS folder, port, admin password, and LAN access option.
3. NoraNAS runs in the **System Tray** — right-click the tray icon to open the portal, restart, or exit.

No installer or extra runtime is needed. If Windows SmartScreen warns because the binary is not commercially signed, choose **More info → Run anyway**.

### Linux (Ubuntu / Debian)

**One-line installer** (downloads the latest release archive and installs Samba/systemd automatically):

```bash
curl -fsSL https://raw.githubusercontent.com/gianora/noranas/main/install.sh | bash
```

**Or download manually** `noranas-linux-x64.tar.gz` from the [latest release](https://github.com/gianora/noranas/releases/latest):

```bash
tar -xzf noranas-linux-x64.tar.gz
cd noranas-linux-x64
bash install.sh
```

The installer asks for:

1. **NAS storage root folder** — default `/srv/nas`
2. **Web Portal port** — default `5000`
3. **Install Samba (SMB)** — default `Y`
4. **Admin password** — minimum 8 characters (fresh install only)

On a fresh install with Samba enabled, the installer creates the Samba account `admin` with the same password as the Web Portal admin. Existing databases and manual `/etc/samba/smb.conf` sections are preserved on update. If initial upload/edit PINs are generated automatically, their values (and a generated admin password if any) are saved in `.bootstrap_credentials` (mode `0600`) inside the data directory — change them in Settings after first login.

> Linux binary requirements: x86_64 with glibc 2.39+ (Ubuntu 24.04+). For older distros, build from source.

---

## First Login & SMB Access

Open `http://<SERVER-IP>:5000` and sign in as `admin`.

- **Samba users**: `admin` is ready on a fresh install. For other accounts use **Samba → Users → Sync to Samba**.
- **Windows**: open `\\<SERVER-IP>\<ShareName>` or map a network drive. A Windows PC can only connect to one server IP with one username at a time — before switching user, run `net use * /delete /y`.
- **macOS**: Finder → `Cmd + K` → `smb://<SERVER-IP>/<ShareName>`.
- **iPhone/iPad**: Files → Connect to Server → `smb://<SERVER-IP>`.

NoraNAS only rewrites its managed block in `/etc/samba/smb.conf` (`# BEGIN/END NoraNAS MANAGED SHARES`); manual shares outside that block are never modified.

---

## Multi-Disk Storage

Target Storage Disk shows real mounted filesystems with free space, for example:

```text
NAS Root (/) (192 GB free)
HDD (/mnt/hdd) (378 GB free)
```

- **NAS Root (`/`)** — creates `/srv/nas/<ShareName>` on the system filesystem (shared with the OS).
- **HDD / external disk** — creates `<mount>/<ShareName>`, bind-mounts it to `/srv/nas/<ShareName>`, and appends a persistent `/etc/fstab` entry.
- Share name = folder name, one folder per name. Existing folders are rejected (never reused or overwritten).
- A confirmation shows the physical path, NAS path, and exact fstab line before applying; failures roll back automatically.

---

## Features

- **File Station** — grid/list view, drag-and-drop upload, ZIP compress/extract, previews, copy/move, Recycle Bin.
- **Samba Manager** — managed `smb.conf` block, `testparm` validation, timestamped backups, active client list, click-to-copy share paths.
- **Users & ACLs** — departments, Access Matrix (Read / Read + Upload / Full), suspended-user session invalidation, root admin isolation.
- **Security** — CSP baseline headers, session expiry (24h idle / 7d absolute), minimum 8-character passwords, brute-force protection, audit logs, Telegram OTP/alerts.
- **Telegram Bot** - interactive two-way bot (long polling): `/start` & `/menu`, `/uploadlink`, `/sharelink`, `/links`, `/resetlinks`, `/status` (per-disk storage bars, network, Samba state, uptime), `/cleanup`, `/seturl` with inline folder/file browsing, revoke, expired-link cleanup and temp cleanup buttons.
- **Backup** — download a ZIP snapshot of `settings.db` and link registries (`/srv/nas` files are backed up separately).

---

## Update & Uninstall

- **Update**: re-run the installer (Linux) or download the newer `NoraNAS.exe` (Windows). Accounts, shares, and NAS files are preserved.
- **Uninstall Linux**:

```bash
sudo bash /opt/noranas/install.sh --uninstall
# also remove the database:
sudo bash /opt/noranas/install.sh --uninstall --purge-data
```

---

## Build From Source

Requires stable Rust and a C linker (Linux: `build-essential pkg-config`).

```bash
git clone https://github.com/gianora/noranas.git
cd noranas
cargo test --locked
cargo build --release --locked

# Linux: install from source tree or use a built binary
bash install.sh --from-source
bash install.sh --binary target/release/NoraNAS
```

Windows build:

```powershell
cargo build --release --locked
.\target\release\NoraNAS.exe
```

---

## Security & License

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Released under the [MIT License](LICENSE).
- Changelog: [CHANGELOG.md](CHANGELOG.md)
