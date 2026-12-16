# NoraNAS

**Turn any Ubuntu PC, mini server, or Windows machine into a personal Web & Samba NAS in 60 seconds.**

[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Ubuntu%20%7C%20Debian%20%7C%20Windows-blue.svg)]()
[![Python](https://img.shields.io/badge/python-3.9%2B-informational.svg)](https://www.python.org/)

NoraNAS is a lightweight, self-hosted file sharing portal and Samba manager. Unlike full-OS NAS systems that require wiping your server, NoraNAS installs directly on top of your existing Ubuntu or Windows system using minimal memory (~40 MB RAM idle on Ubuntu Linux).

Manage your files in the browser, share folders over Windows/macOS network drives (SMB), organize teams and permissions, and assign folders across multiple SSDs and HDDs from one clean interface.

---

## Screenshots

<p align="center">
  <img src="image/01-portal.jpg" alt="NoraNAS Home Portal" width="100%" />
  <em>Home Portal with live CPU, RAM, Network, and Multi-Disk status</em>
</p>

<p align="center">
  <img src="image/02-files.jpg" alt="File Station Grid View" width="49%" />
  <img src="image/03-samba.jpg" alt="Samba Share Manager" width="49%" />
  <em>File Station (Grid & List View) and Samba SMB Share Manager</em>
</p>

<p align="center">
  <img src="image/04-users.jpg" alt="Users and Access Matrix" width="49%" />
  <img src="image/05-storage.jpg" alt="Multi-Disk Storage and Quotas" width="49%" />
  <em>Department Permissions (ACL) and Multi-Disk Storage Management</em>
</p>

---

## Quick Install

No manual setup required. Run one command and follow the short prompts (NAS folder, port, and your new Admin password).

### Ubuntu / Debian Linux

```bash
curl -fsSL https://raw.githubusercontent.com/gianora/noranas/main/install.sh | bash
```

This automatically installs required packages, sets up an isolated environment, configures Samba & multi-disk permissions (optional), enables auto-start on boot, and starts NoraNAS immediately.

To uninstall later without touching your NAS files:

```bash
bash /opt/noranas/install.sh --uninstall
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/gianora/noranas/main/install.ps1 | iex
```

Supports custom installation folders, runs silently in the Windows System Tray (no CMD window), optional auto-start on login, and creates `Uninstall-NoraNAS.bat` (keeps your NAS files untouched).

### Updating NoraNAS (Keeps Data & Settings Safe)

Re-run the same 1-line installer command above on Ubuntu/Debian or Windows. Existing accounts, permissions (`settings.db`), and all NAS files are preserved automatically.

### Manual Run (Any OS)

If you already cloned the repository and have Python 3.9+ installed:

```bash
pip install -r requirements.txt
python app.py
```

Then open `http://localhost:5000` in your browser.

---

## First-Time Setup

Once installed, open `http://<SERVER-IP>:5000` in your browser and follow these 4 quick steps:

1. **Sign In**: Log in with username `admin` and the password you created during installation. *(Default Admin Upload PIN is `1234` and Edit PIN is `5678`, which you can change anytime in **Settings**.)*
2. **Create Departments & Shared Folders**: Open **User Management** to create departments (e.g. `Finance`, `HRD`, `Personal`) and add shared folders. If your server has a second drive (such as an HDD mounted at `/mnt/hdd`), NoraNAS detects it automatically so you can pick SSD or HDD directly when creating or editing a folder.
3. **Add Users & Set Access**: Add team or family accounts, assign them to a department, and choose **Read**, **Read + Upload**, or **Full Access** in the **Access Matrix**.
4. **Enable Network Drives (Optional)**: Open **Samba Share** to sync users and apply your SMB shares so folders can be opened natively from Windows Explorer, macOS Finder, or iPhone Files.

*(Optional)* Open **Settings** anytime to change the wallpaper, set folder storage quotas, enable Telegram 2FA/alerts, or download a 1-click backup.

---

## What You Can Do

- **Browse & Manage Files Anywhere**: Switch between List and Grid View with fast image thumbnails, right-click context menu, copy/cut/paste across folders (`Ctrl+C/X/V`), drag-and-drop uploads, breadcrumb move, ZIP compress/extract, and a built-in media/text viewer.
- **Samba (SMB) Manager**: Create and manage Windows (`\\IP\Share`) and macOS (`smb://IP/Share`) network shares directly from the web UI, synced automatically with your user permissions.
- **Multi-Disk Support (SSD + HDD)**: Place specific shared folders on fast SSDs or high-capacity HDDs, and safely migrate folders between disks with live progress tracking.
- **Users, Departments & Permissions**: Create accounts, group them by department (e.g., Finance, HRD, IT), and control Read, Read + Upload, or Full Access per folder.
- **Public Share & Upload Links**: Generate expiring, password-protected download links or guest upload links without giving away your login.
- **Recycle Bin & Quotas**: Deleted files go to a recoverable Recycle Bin first, and you can set storage quotas per shared folder.
- **Security Built In**: Brute-force protection on login and PINs, optional Telegram 2FA (OTP) login alerts, activity audit logs with CSV/JSON export, and 1-click configuration backup.

---

## Connecting from Your Devices

Once NoraNAS is running, open `http://<SERVER-IP>:5000` from any browser on your network.

To mount a shared folder as a network drive (after enabling Samba on a folder):
- **Windows**: Press `Win + R` and type `\\<SERVER-IP>\FolderName`
- **macOS**: In Finder, press `Cmd + K` and enter `smb://<SERVER-IP>/FolderName`
- **iPhone / iPad**: Open the built-in **Files** app -> `...` -> **Connect to Server** -> `smb://<SERVER-IP>`

---

## Updating

Re-run the installer command to pull the latest version. Your existing accounts, settings, and NAS files are preserved automatically.

---

## Security & License

- Found a security issue? Please see [SECURITY.md](SECURITY.md) for responsible disclosure.
- Released under the [MIT License](LICENSE).
