# Templates & Static Assets

NoraNAS embeds its HTML templates and local assets directly into the binary at compile time.

## Templates (`templates/`)

| File | Purpose |
| :--- | :--- |
| `base_portal.html` | Shared portal shell, navigation, theme, toast/confirm helpers, clipboard helper |
| `portal_home.html` | Home portal, live telemetry cards, storage/network/process modals |
| `file_station.html` | File browser, upload, preview, share/upload link modals |
| `modals.html` | Reusable dialogs (folder stats, create/rename/move, ZIP, search) |
| `users_manager.html` | Users, departments, shared folders, Access Matrix |
| `samba_manager.html` | SMB shares, Samba users, active clients, smb.conf preview |
| `settings_hub.html` | Settings dashboard, storage/quota inspector, sessions, backup |
| `settings_legacy.html` | Legacy settings form |
| `login.html` | Login page (password / Telegram / OTP) |
| `download.html` | Public share download page |
| `shared_folder.html` | Public shared folder view |
| `upload_request.html` | Guest upload request page |
| `link_password.html` | Password prompt for protected links |
| `share_link_expired.html` | Expired share link page |
| `upload_link_expired.html` | Expired upload link page |

Templates are rendered with MiniJinja and loaded from `templates/` first when running from a source tree, or from the embedded copies in release binaries.

## Static Assets (`static/`)

- `static/vendor/tailwind.min.css`
- `static/vendor/bootstrap-icons/bootstrap-icons.min.css`
- `static/vendor/bootstrap-icons/fonts/*`

These files are served locally (no CDN dependency) and are embedded in release binaries.

## Other Assets (`assets/`)

- `assets/icon.ico` — Windows executable icon
- `assets/image.jpg` — default portal wallpaper

## Landing Page (`web-dashboard/`)

Static marketing/documentation site deployed to GitHub Pages by `.github/workflows/pages.yml`.
