# Catatan Perubahan (Changelog) NoraNAS

Semua catatan pembaruan, peningkatan keamanan, penambahan fitur, dan perbaikan antarmuka untuk **NoraNAS** *(sebelumnya WAN File Station)*.

---

## [3.1.5] - 2026-12-16
### Stabilitas Produksi & Paket Instalasi Bersih (Windows & Linux)
* **Instalasi Bersih via Paket Rilis Tanpa `git clone` (`install.ps1` & `install.sh`)**: Installer Windows maupun Ubuntu/Debian kini langsung mengunduh arsip rilis resmi OS terkait dan hanya memasang file aplikasi inti (`app.py`, `nas_modules/`, `templates/`, `static/`, aset bawaan) tanpa `git` dan tanpa menyalin file repositori yang tidak diperlukan. Pembaruan di Linux otomatis me-restart service `noranas` agar versi terbaru langsung aktif.
* **Anti Double-Launch di Windows (`app.py`)**: Jika NoraNAS sudah berjalan pada port aktif dan pengguna menjalankan `Start-NoraNAS.bat` lagi, proses baru langsung membuka browser ke portal aktif lalu keluar bersih tanpa membuat ikon tray ganda/zombie.
* **Menu `Restart NoraNAS` di System Tray**: Klik kanan ikon tray Windows kini menyediakan tombol **Restart NoraNAS** agar perubahan port/host di Settings dapat diterapkan langsung tanpa mencari file launcher.
* **Auto-Start Login & Aturan Windows Firewall (`install.ps1`)**: Menambahkan opsi auto-start di folder Startup Windows (otomatis dibersihkan oleh `Uninstall-NoraNAS.bat`), membuka port TCP inbound di Windows Firewall secara otomatis bila dijalankan sebagai Administrator, serta menampilkan perintah izin Firewall bila dijalankan sebagai user biasa.
* **Panduan Update Aman (`README.md`)**: Menambahkan petunjuk pembaruan 1-baris tanpa menimpa `settings.db` maupun file NAS pengguna.

---

## [3.1.4] - 2026-12-16
### Mode System Tray Windows Tanpa Jendela CMD
* **Berjalan Senyap di System Tray (`pythonw.exe`)**: `Start-NoraNAS.bat` dan installer Windows kini menjalankan NoraNAS melalui `pythonw.exe` langsung di Windows System Tray tanpa memunculkan jendela CMD, dengan menu klik kanan **Open NoraNAS** (Lokal & LAN IPv4) serta **Exit NoraNAS**.
* **Logging File Aman Tanpa Console**: Log server otomatis dicatat ke `noranas.log` (maksimal 1 MB x 2 file rotasi) saat berjalan tanpa jendela console.

---

## [3.1.3] - 2026-12-16
### Tampilan URL Lokal/LAN & Uninstaller Windows
* **URL Siap Klik Saat Server Berjalan (`127.0.0.1` & IPv4 LAN)**: Saat server terikat ke `0.0.0.0`, log startup `app.py` dan ringkasan `install.ps1` kini menampilkan alamat `http://127.0.0.1:<port>` serta `http://<IPv4-LAN>:<port>` yang langsung bisa dibuka (menggantikan tampilan `0.0.0.0`).
* **Uninstaller Windows (`Uninstall-NoraNAS.bat`)**: `install.ps1` kini otomatis membuat `Uninstall-NoraNAS.bat` di folder instalasi untuk menghentikan proses dan menghapus aplikasi serta `.venv` secara bersih tanpa menyentuh folder data NAS pengguna.

---

## [3.1.2] - 2026-12-16
### Perbaikan Installer Windows (`install.ps1`)
* **Pilihan Folder Instalasi Kustom**: Installer PowerShell kini menanyakan folder instalasi aplikasi (`Application install folder`) dan otomatis memakai direktori tempat PowerShell dibuka (bukan terkunci ke `AppData\Local\NoraNAS`), serta menyarankan subfolder terpisah untuk data NAS agar file sistem aplikasi tidak ikut terbuka di File Station.
* **Fix Error Upgrade `pip` di Windows**: Mengganti pemanggilan langsung `pip.exe` menjadi `python.exe -m pip install --no-cache-dir` sehingga upgrade `pip` tidak lagi gagal dengan error *To modify pip...* maupun terganggu warning cache lokal.
* **Penanganan Folder Target yang Sudah Dibuat**: Mendukung instalasi langsung ke folder kustom yang sudah dibuat sebelumnya.

---

## [3.1.1] - 2026-12-16
### Optimasi Memori Linux (~40 MB Idle)
* **Footprint Memori Lebih Ringan (~40 MB Idle)**: Menambahkan konfigurasi `MALLOC_ARENA_MAX=2` pada service systemd Linux (`install.sh`) dan memuat pustaka pemrosesan gambar (*Pillow*) secara *on-demand* hanya saat thumbnail atau wallpaper diproses.
* **Efisiensi Thread Server (`NORANAS_THREADS`)**: Menyesuaikan jumlah default worker Waitress ke `8` thread (dapat dikonfigurasi via environment variable `NORANAS_THREADS`) serta menjalankan server langsung di *main thread* pada Linux headless (`21` -> `12` thread aktif) tanpa mengurangi performa transfer file maupun Samba.

---

## [3.1.0] - 2026-12-15
### Offline Assets, Portal Metric Modals, Active Sessions & Samba UX
* **Offline-Ready Local Vendor Assets (`/static/vendor/`)**: Mengganti seluruh referensi CDN Tailwind CSS dan Bootstrap Icons di `base_portal.html` serta semua halaman inline `app.py` (Login, File Station, Share Download, Guest Upload) dengan `tailwind.min.css` dan font Bootstrap Icons lokal agar berjalan penuh tanpa internet di jaringan LAN.
* **Portal Metric Modals & Live Indicators (`/portal`)**:
  * Menambahkan grafik SVG *sparkline* (24 sampel terakhir) pada kartu **CPU**, **RAM**, dan **Network**, plus badge suhu CPU dan indikator status **Power/Battery** otomatis untuk host laptop/UPS.
  * Menambahkan popup **Top System Processes** (`/api/nas/top-processes`, sort CPU/RAM) pada kartu CPU & RAM.
  * Menambahkan popup **Network & Clients** (`/api/nas/network-details`) berisi *Quick Connect* 1-klik copy (LAN & VPN/Tailscale), daftar interface fisik/VPN bebas interface virtual Docker, peringatan link `100 Mbps`/packet error, dan klien SMB aktif.
  * Menambahkan popup **Storage & Disk Health** (`/api/nas/storage-details` & `/api/nas/storage-top-folders`) berisi daftar filesystem, model disk fisik (`SSD`/`HDD`, SMART/suhu jika tersedia), dan pemindaian folder terbesar on-demand.
* **Header Recent Activity & Navigasi Mobile**:
  * Menambahkan tombol lonceng **Activity** di header untuk melihat 15 `audit_logs` terbaru (`/api/nas/recent-activity`) dan bar navigasi ringkas khusus layar mobile/tablet (`< lg`).
* **Wallpaper Fix & Backdrop Dimming**:
  * Memperbaiki cache wallpaper dengan URL berversi (`?v=...`) + header `immutable` untuk mencegah render ulang/kedip saat pindah tab, menambahkan endpoint khusus `/api/settings/wallpaper/custom` untuk preview kartu *Custom Upload*, penulisan file secara *atomic*, serta slider **Backdrop Dimming (`0%–80%`)**.
* **Keamanan Akun, Sesi Web & Proteksi Samba**:
  * Menambahkan **Active Web Sessions** berbasis SQLite (`web_sessions`) di Settings dengan tombol **Revoke** per perangkat dan **Logout Other Devices**.
  * Isolasi akun **Super Admin (`admin`)**: sesama user `role = admin` tidak saling melihat atau mengelola akun, sinkronisasi Samba, maupun sesi Web milik `admin` dan sesama admin lainnya (`HTTP 403`).
  * Memindahkan tombol `Validate` dan `Force Apply & Reload` ke tab `smb.conf Preview`, menyembunyikan tombol Delete untuk `Shared Root` (UI + API), menonaktifkan & meredupkan baris user *Suspended* di ACL Matrix, menambahkan spinner progress pada form *Add/Edit User*, mengaktifkan default `Sync to Samba` di Linux, me-restart `smbd` otomatis saat perubahan ACL/user agar penurunan izin langsung berlaku, serta mengganti penanda blok `smb.conf` menjadi `# BEGIN NoraNAS MANAGED SHARES`.
* **Telegram Bot Alerts & Positioning**:
  * Menyimpan `message_id` terakhir di `settings.db` agar tombol menu Telegram selalu mengirim respon di paling bawah setelah alert baru masuk.
  * Menambahkan alert proaktif otomatis (listrik/charger putus & nyala, baterai `≤ 20%`, suhu CPU `≥ 80°C`, disk `≥ 85%` untuk semua partisi fisik) dan merapikan format *Login Activity Alert* dengan label jaringan (`Local LAN`, `Tailscale`, `Public IPv4/IPv6`) serta Browser/OS ringkas.

---

## [3.0.0] - 2026-12-07
### ⚙️ Unified Settings Hub, Per-Share Quotas, Audit Export & Backup (Tahap 4)
* **Unified 4-Tab Settings Hub (`/settings` & `templates/settings_hub.html`)**: Halaman Settings kini terintegrasi penuh dengan tema dark frosted-glass Portal, lengkap dengan tombol `Portal` sejajar tab, global `Esc` close, dan 4 tab utama:
  1. **Server & Security**: Konfigurasi host/port, storage root, allowed extensions, PIN PBKDF2 terenkripsi (masked), Telegram Bot/2FA, dan Beszel monitoring.
  2. **Storage & Quotas (`/api/nas/storage_usage` & `/api/shares/<id>/quota`)**: Pemindaian pemakaian kapasitas per share folder berbasis `os.scandir` (cached 60 detik + tombol Rescan), lengkap dengan kuota penyimpanan per share (`quota_gb`, `0 = Unlimited`) yang ditegakkan langsung di backend saat upload (`HTTP 413` jika melebihi kuota).
  3. **Activity Log & Export (`/api/audit_logs/export`)**: Tabel audit multi-user terfilter langsung di Settings dengan tombol **Export CSV**, **Export JSON**, dan **Clear Logs**.
  4. **Backup & Maintenance (`/api/nas/backup` & `/api/nas/maintenance/cleanup`)**: Unduh backup `.zip` 1-klik berisi snapshot konsisten `settings.db` (via SQLite `conn.backup()`) + `shared_links.json` + `shared_upload_links.json`, serta pembersihan `.upload_temp` dan Recycle Bin kadaluarsa (`>30 hari`).
* **Auto-Sync Samba & Strict Department ACL**: Perubahan Share, Access Matrix, dan User otomatis memvalidasi (`testparm -s`), memperbarui `/etc/samba/smb.conf`, dan me-reload `smbd`. User yang sudah masuk departemen kini terkunci mengikuti **Department Access Matrix** tanpa bisa di-bypass melalui Direct User ACL.
* **Skalabilitas UI & Upgrade `deploy.sh`**: Pencarian, filter departemen/status, dan pagination (10 baris per halaman) pada daftar Users & Samba Users, kunci seluruh backdrop modal agar tidak tertutup saat klik di luar, wrapping teks nama file panjang, serta pembaruan `deploy.sh` agar otomatis memasang Samba & membuka UFW di Ubuntu Server.

### 🖧 Samba Share Manager Linux & Polish UI (Tahap 3)
* **Samba Share Manager (`/samba` & `nas_modules/samba_manager.py`)**:
  * Deteksi otomatis status `smbd`, versi Samba, LAN IP, daftar user terdaftar (`pdbedit -L`), dan klien SMB aktif (`smbstatus -b`).
  * Generator konfigurasi aman berbasis blok terkelola (`# BEGIN WAN-FILE-STATION MANAGED SHARES ... # END WAN-FILE-STATION MANAGED SHARES`) sehingga konfigurasi `[global]` maupun share manual yang sudah ada di `/etc/samba/smb.conf` tidak pernah tertimpa.
  * Pemetaan `valid users` & `write list` otomatis dari **Department Access Matrix**, lengkap dengan VFS Samba Recycle Bin (`.trash_smb`) dan `veto files` untuk menyembunyikan folder internal.
  * Validasi wajib `testparm -s` sebelum menerapkan ke `/etc/samba/smb.conf` + backup otomatis `.wfs.bak` + reload `smbd` tanpa downtime.
  * Sinkronisasi akun `smbpasswd` (buat user Linux `nologin`, set/update password via stdin aman, disable otomatis saat user di-set Inactive, dan hapus entri SMB) serta kontrol service `Start / Reload / Restart / Stop` untuk `smbd`.
  * Salin cepat path jaringan Windows (`\\IP\Share`) dan macOS (`smb://IP/Share`).
* **Floating Frosted-Glass Bento Portal (`/portal`) & Live System Metrics (`/api/nas/telemetry`)**:
  * Redesain beranda 4-Grid button mengambang di atas wallpaper dilengkapi 6 kartu metrik real-time (CPU, RAM, Storage, Network Up/Down, Services & Uptime, dan Firewall UFW) dengan auto-refresh tiap 3 detik.
* **Custom Frosted-Glass Popups & Global `Esc` Key Close**:
  * Menghapus total seluruh popup bawaan browser (`confirm()`) dan menggantinya dengan modal konfirmasi & feedback dark glass seragam di Portal maupun File Station.
  * Menambahkan tombol **Edit** untuk Departments & Shared Folders, tombol 1-klik **Inactive / Activate** pada User, mencegah penutupan modal form saat klik di luar, serta memastikan **seluruh popup modal bisa ditutup menggunakan tombol `Esc` di keyboard**.

### 🏢 NAS Home Portal, Multi-User RBAC & Recycle Bin (Tahap 1 & 2)
* **Arsitektur Modular Rapi**: Memecah modul NAS Portal & RBAC ke paket `nas_modules/` (`database.py`, `auth.py`, `users_bp.py`) serta template Jinja2 di `templates/` agar kode mudah dibaca, dipelihara, dan dibagikan di GitHub tanpa merusak dukungan build `FileStation.exe` di `FileStation.spec`.
* **Login Username + Password & Auto-Migrasi Admin**: Halaman `/login` kini memakai autentikasi akun **Username + Password** (PBKDF2-SHA256) dengan tab **Admin OTP** Telegram sebagai cadangan. Akun default `admin` dibuat otomatis dan langsung mewarisi password dari `login_pin` lama di `settings.db` tanpa perlu setup ulang.
* **Home Portal 4-Grid (`/portal`)**: Setelah login, Administrator langsung masuk ke beranda 4-Grid (**File Station**, **Samba Share**, **User Management**, **Settings**) lengkap dengan metrik disk dan jumlah active links. User biasa melihat tampilan khusus berisi daftar folder departemen yang diizinkan, badge hak akses, serta form ganti password mandiri (`/api/account/password`).
* **User, Department & Access Matrix Manager (`/users`)**:
  * Kelola **Users**, **Departments**, **Shared Folders**, dan **Access Matrix (Folder ACL)** dari satu antarmuka bertab.
  * Kontrol granular per user: `Download`, `Upload`, `Edit / Delete`, `Create Share Link`, `Create Upload Link`, serta **Max Link Duration (jam)** untuk membatasi durasi share link publik yang dibuat staff.
  * Isolasi folder lintas departemen secara ketat di seluruh endpoint File Station (`list_files`, `upload_chunk`, `upload`, `delete`, `rename`, `move`, `compress`, `extract`, `save_text`, `get_folder_list`, `api_global_search`, dan `api_list_links`).
  * Fitur **Suspend User** langsung memutus sesi aktif user tersebut pada request berikutnya.
* **Soft-Delete Recycle Bin (`/api/trash`)**: Penghapusan file/folder kini memindahkan item ke `.trash/` (bukan langsung hapus permanen) dengan metadata pemilik & waktu hapus, panel **Recycle Bin** di sidebar File Station (lengkap dengan badge jumlah item, **Restore**, hapus permanen, dan **Empty Bin** oleh Admin), serta pembersihan otomatis item berusia lebih dari 30 hari.
* **Samba Share Preview (`/samba`)**: Halaman status kesiapan Samba Linux (`smbd`, `testparm`, `smbpasswd`) dan daftar folder yang sudah terdaftar sebagai fondasi Tahap 3.

---

## [2.5.0] - 2026-12-06
### 🤖 Bot Telegram Interaktif 2-Arah & Integrasi Beszel
* **Menu Interaktif Telegram (`/menu`)**: Kendali penuh via *Inline Keyboard* (tombol klik) menggunakan *Long Polling* dengan otorisasi ketat berdasarkan `tg_chat_id` dan pembersihan webhook otomatis (`deleteWebhook`).
* **Browser Subfolder untuk Public Upload Link (`/uploadlink`)**: Navigasi masuk ke subfolder bertingkat, pilih folder tujuan, atur durasi kadaluarsa (`1 Jam`, `6 Jam`, `24 Jam`, `3 Hari`, `7 Hari`, `Unlimited`), dan terima URL publik + gambar QR Code siap forward.
* **Browser File & Folder untuk Public Download Link (`/sharelink`)**: Pilih file tertentu atau seluruh folder langsung dari Telegram untuk membuat tautan unduhan publik berbatas waktu + QR Code.
* **Manajemen Link Lengkap (`/links` & `/resetlinks`)**: Lihat semua link aktif, tombol **Revoke** per link, **Clear Link Expired**, dan **Reset Semua Link** (dengan konfirmasi untuk mematikan seluruh link termasuk Unlimited).
* **Integrasi Beszel Monitoring (`/status`)**: Penarikan metrik real-time (CPU, RAM, Disk, Suhu, Bandwidth, Uptime) dari Beszel Hub via PocketBase REST API, dengan *fallback* otomatis ke metrik lokal (`psutil` interval 1 detik + Load Average + Suhu CPU).
* **Notifikasi Tamu Upload & Pembersihan Temp (`/cleanup`)**: Laporan otomatis ke Telegram saat tamu selesai mengunggah berkas, serta pengecekan/pembersihan `.upload_temp` dari Telegram.
* **Pengaturan Public Base URL (`/seturl` & `/settings`)**: Konfigurasi domain publik untuk link yang dihasilkan bot.

### 🔒 Perbaikan Keamanan Menyeluruh & Perbaikan Bug Move Modal
* **Tutup Kebocoran `edit_pin` & Hashing PIN PBKDF2**: Menghapus total `const editPin` dan seluruh atribut `value="{{ edit_pin }}"` dari HTML/JS dashboard, mengenkripsi seluruh PIN (`login_pin`, `upload_pin`, `edit_pin`) otomatis ke hash PBKDF2-SHA256 di `settings.db`, menyembunyikan secret di halaman `/settings`, dan menghapus pencatatan PIN di file log.
* **Proteksi Brute-Force & Rate Limiting**: Lockout otomatis 5 menit (`HTTP 429`) setelah 5 percobaan salah pada `/login` (PIN & OTP + hangus OTP otomatis), `/toggle_edit_mode`, `/upload`, `/upload_chunk`, serta halaman password `/share/<token>` dan `/upload_request/<token>`.
* **Anti Stored XSS Preview (`?preview=1`)**: File berisiko aktif (`.html`, `.htm`, `.svg`, `.xml`, `.js`, dll.) dipaksa tampil sebagai `text/plain` dengan header `Content-Security-Policy: default-src 'none'; sandbox` dan `X-Content-Type-Options: nosniff`.
* **Anti Symlink Escape & Streaming Zip Bomb Guard**: Kompresi ZIP kini mengabaikan symlink dan memverifikasi containment; ekstraksi ZIP menolak entri symlink dan menghitung byte dekompresi aktual per chunk 64 KB (tidak lagi memakai `extractall()`).
* **Kontrol Akses Edit Mode, CSRF, Kuota Guest Upload, Trusted Proxy & QR Lokal**: Mewajibkan `edit_mode_active` untuk aksi manajemen link & clear log, memblokir request `POST` lintas origin (CSRF), menambahkan security headers + cookie `Secure` otomatis di HTTPS, membatasi kuota file & byte per Guest Upload Link, hanya mempercayai header proxy dari IP lokal/privat, memblokir root sistem OS di `/settings`, serta mengganti QR Code pihak ketiga menjadi **QR lokal di browser** (`qrcodejs`).
* **Perbaikan Bug Move File/Folder Stuck `Loading...`**: Mengganti `/get_folder_list` dari full-disk `os.walk` menjadi lazy single-level `os.scandir` instan dengan navigasi breadcrumb + dukungan pindah langsung ke Shared Root (`/`).

### 📁 Peningkatan Dashboard Web
* **Upgrade Share File Link & Share Upload Link Modal (Opsi 1 - Atur Dulu Baru Generate)**: Pemilih waktu presisi tanggal + jam/menit (`datetime-local`), tombol preset cepat (`1h`, `6h`, `24h`, `3d`, `7d`, `Unlimited`), banner info file/folder target, proteksi **Password Link** opsional (tersimpan aman sebagai hash SHA-256), batas **Max Downloads** opsional (misal 1x unduh), tombol eksplisit **Generate Link** / **Update Settings** (mencegah link sampah jika modal ditutup sebelum dibuat), banner notifikasi hijau konfirmasi (berhasil dibuat, diperbarui, di-regenerate, disalin), serta tombol **Regenerate Token**.
* **Global Recursive Search (`Ctrl+K` / `/api/search`)**: Pencarian file dan folder lintas seluruh subfolder bertingkat secara instan langsung dari tombol **Search All** di toolbar atau pintasan keyboard `Ctrl+K`, lengkap dengan tombol langsung buka folder tujuan maupun unduh file.
* **Audit Trail & Activity Log Lintas OS (`/api/audit_logs`)**: Menggantikan tab *System Log* khusus Windows dengan tab **Activity Log** berbasis SQLite (`audit_logs`) yang bekerja di **Linux maupun Windows**, mencatat Login/Logout, Upload, Download tamu, Create Folder, Rename, Move, Delete, serta manajemen link beserta IP address, aktor, filter tipe aksi, pencarian, dan tombol bersihkan log.
* **Global Drag & Drop + Full Directory Uploading**: *Fullscreen dropzone* di dashboard untuk menarik file maupun folder utuh langsung dari Explorer/Finder, tombol **Select Files** & **Select Folder** (`webkitdirectory`) di modal Upload, serta dukungan backend `relative_path` dengan sanitasi ketat per segmen (aman terhadap CWE-22) untuk mempertahankan struktur subfolder bertingkat.
* **Active Links Manager & Pembersihan Footer Bar**: Mengganti tombol `Shared Root` yang redundan dengan panel manajemen link publik (`Active Links Manager`) lengkap dengan badge jumlah link aktif, indikator proteksi password & batas unduhan, fitur **Perpanjang / Atur Expired** (`+1h`, `+24h`, `+7d`, `Unlimited`, atau tanggal/jam kustom), **Disable / Enable** sementara (blokir HTTP 403), **Delete**, **Clear Expired**, dan **Reset All**. Status bar bawah yang redundan dihapus agar jendela utama tampil penuh, tombol **Logout** dipindahkan ke pojok kanan atas *title bar* (sejajar dengan Settings), serta pintasan mobile (`Links`, `Resources`, `Network`) disatukan rapi di *header* untuk layar kecil.
* **Kolom `Type` Sortable & Persistent ala Windows File Explorer**: Mengganti kolom `Version` menjadi kolom `Type` yang urutannya tersimpan di `localStorage` lintas folder lengkap dengan indikator panah aktif.
* **Live System Resources**: Perbaikan pembacaan CPU `0%`, pembacaan nama Processor & distro Linux asli, suhu CPU, Load Average, serta auto-refresh setiap 3 detik saat modal terbuka.
* **Perbaikan Scroll & Responsivitas Mobile**: Memperbaiki *viewport scroll-lock* pada halaman Upload Request & Login, daftar file scrollable, serta pembungkusan nama file panjang di halaman Download & Shared Folder.

---

## [2.4.0] - 2026-11-19
### ✨ Fitur Baru & Peningkatan UX
* **Multiple File Upload & Queue Manager**:
  * Pengguna terotentikasi dapat memilih atau menjatuhkan (*drag and drop*) banyak berkas sekaligus pada modal Upload.
  * Antarmuka visual pelacak antrean berkas dengan badge status real-time (`Ready` -> `Uploading... (persen)` -> `Done`).
  * Pemrosesan bertahap berurutan (*sequential chunking*) dengan pelacakan nama file aktif dan nomor antrean (misal: *File 2 of 5*).
  * Tamu yang mengakses link unggah bersama kini dapat mengirim banyak berkas sekaligus dalam satu sesi.
* **Modal Sukses Upload Bergaya Netral Dark Glass**:
  * Tampilan popup notifikasi sukses unggah modern berdesain *Dark Glass* (`uploadSuccessModal`).
  * Penyelarasan bahasa Inggris profesional secara menyeluruh (*"Upload Successful!"*, pesan dinamis jumlah file, dan tombol konfirmasi *"Done"*).
  * Efek interaksi hover taktil (`translateY(-1.5px)`), border halus, kontras WCAG AA (> 12:1), serta drop shadow netral alami tanpa glow warna acak.
  * Aksesibilitas keyboard terintegrasi: auto-focus ke tombol Done saat modal terbuka, tombol `Escape` untuk menutup modal, serta fallback timer otomatis 5 detik.
* **Checksum Kriptografis On-Demand (`/api/file_hash`)**:
  * Menghitung nilai hash SHA-256 dan MD5 untuk berkas apa pun secara instan.
  * Algoritma *buffered chunking* (64 KB) memastikan kalkulasi berjalan hemat RAM bahkan untuk berkas berukuran gigabyte.
  * Modal Checksum dilengkapi tombol salin 1-klik (*copy to clipboard*).
* **Kalkulator Ukuran Folder On-Demand (`/api/folder_size`)**:
  * Tombol kalkulator asinkron (AJAX) pada kolom ukuran folder di tabel utama.
  * Menghitung total ukuran berkas dan jumlah file rekursif tanpa memperlambat pemuatan awal halaman.
* **Viewer Markdown Terintegrasi (Marked.js)**:
  * Dukungan pratinjau dokumen `.md` dan `.markdown` langsung di dalam browser.
  * Tombol toggle instan untuk beralih antara tampilan **Edit Source** (Monaco Code Editor) dan **Preview Rendered** (dokumen rapi terformat).
* **Anti-IDM In-Memory PDF Streaming**:
  * Berkas PDF dialirkan langsung ke memori peramban web (`Uint8Array`) menuju *engine* `PDF.js`.
  * Mencegah ekstensi *download manager* eksternal (seperti IDM) mencegat koneksi pratinjau lightbox.
* **Pencarian Cepat Tabel & Shortcut Keyboard**:
  * Pencarian instan (*client-side filtering*) pada tabel berkas.
  * Shortcut `/` untuk langsung memindahkan fokus kursor ke kolom pencarian dan shortcut `Escape` untuk membersihkan filter.
* **Regenerasi Token Upload Instan**:
  * Tombol segarkan (*refresh*) pada modal *Share Upload Link* untuk membuat tautan unggah unik baru seketika.

### 🔒 Keamanan & Audit Sistem
* **Ekspor Log Audit Server (`/export_logs`)**:
  * Administrator dapat mengunduh rekaman aktivitas sistem dalam format **CSV** (kompatibel Excel/Sheets) dan **JSON** (kompatibel SIEM/log aggregator).
* **Penguatan Keamanan Path Traversal (CWE-22)**:
  * Sanitasi nama berkas menyeluruh menggunakan `secure_filename` dengan fallback regex UTF-8 aman.
  * Proteksi direktori root bersama dari operasi delete, rename, move, dan compress.
  * Normalisasi jalur berkas *case-insensitive* untuk sistem operasi Windows via `os.path.normcase`.
* **Proteksi DoS & Decompression (Zip Bomb)**:
  * Batas keamanan kuota ekstraksi (maksimal 10 GB) untuk mencegah serangan dekompresi *Zip Bomb*.
  * Verifikasi integritas fisik seluruh file partisi `.part` sebelum perakitan file akhir.

---

## [2.3.0] - 2026-10-08
### 🔒 Audit Keamanan Backend & Manajemen Partisi
* Penanganan eksepsi pada pembacaan ukuran berkas `get_file_info` untuk mencegah HTTP 500 saat berkas terkunci oleh OS.
* Streaming I/O perakitan partisi berkas menggunakan `shutil.copyfileobj` untuk mencegah lonjakan RAM pada unggahan besar.
* Sinkronisasi berkas `shared_upload_links.json` dengan `threading.Lock()` untuk mencegah *race condition* antar pengunggah simultan.
* Background daemon thread otomatis untuk membersihkan berkas sampah `.upload_temp` usang (>12 jam).

---

## [2.2.0] - 2026-08-31
### ⚙️ Database Pengaturan Web (SQLite) & Glassmorphism
* **SQLite Backend**: Migrasi konfigurasi dari file teks `config.ini` ke Database SQLite lokal (`settings.db`) dengan script migrasi otomatis.
* **Dashboard Pengaturan UI**: Halaman admin *Glassmorphism* untuk mengubah folder penyimpanan, port, PIN akses, whitelist ekstensi, dan konfigurasi Telegram Bot secara visual.
* **Ikon Favicon Baru**: Penggantian ikon favicon menjadi *Box Seam Fill* dengan warna aksen blurple (`#5865f2`).

---

## [2.1.0] - 2026-08-07
### 🎨 Desain macOS Glassmorphism & Tampilan Responsif
* **Sistem Wallpaper Global**: Merender wallpaper `image.jpg` dengan efek `backdrop-filter: blur(25px)` pada seluruh halaman.
* **Responsivitas Seluler**: Optimasi tata letak antarmuka, tabel berkas, toolbar, dan menu modal untuk layar smartphone.
* **Menu Aksi Radial (Pie Menu)**: Menu mengambang dinamis berbasis lingkaran pada perangkat mobile untuk menghemat ruang layar.
* **Navigasi Breadcrumbs Finder**: Tombol navigasi berjenjang ala macOS Finder dimulai dari "Shared Root".
* **Format Ukuran Presisi**: Perhitungan byte akurat (`data-size-bytes`) pada tabel berkas dan penanganan visual placeholder untuk diagram Chart.js.
