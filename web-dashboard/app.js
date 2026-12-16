(function () {
  "use strict";

  const I18N = {
    id: {
      page_title: "NoraNAS | Self-Hosted NAS & Samba Manager untuk Ubuntu dan Windows",
      skip: "Langsung ke konten utama",
      nav_screens: "Tampilan",
      nav_capabilities: "Fitur Utama",
      nav_install: "Install",
      nav_connect: "Koneksi",
      mnav_screens: "Tampilan aplikasi",
      mnav_capabilities: "Fitur utama",
      mnav_install: "Perintah Install",
      mnav_connect: "Koneksi Windows, macOS & iOS",
      mnav_github: "Repository GitHub",
      hero_title: "Self-hosted NAS dan Samba Manager untuk Ubuntu dan Windows.",
      hero_lead: "Ubah mini PC Ubuntu, laptop lama, atau PC Windows menjadi file server berbasis browser tanpa Docker. Atur Samba share, hak akses folder per departemen, penyimpanan multi-disk SSD dan HDD, serta notifikasi Telegram dari satu aplikasi Python yang ringan.",
      cta_install: "Install di Ubuntu",
      cta_download: "Download v3.1.5",
      spec_license: "Lisensi MIT",
      spec_mem_k: "Memori idle",
      spec_mem_v: "~40 MB RAM (Ubuntu idle)",
      spec_rt_k: "Runtime",
      spec_rt_v: "Windows EXE mandiri / Linux Python, tanpa Docker",
      spec_os_k: "Server host",
      spec_client_k: "Akses klien",
      spec_client_v: "Web, Windows, macOS & iOS (SMB)",
      img_fallback: "Gambar preview tidak tersedia. Buka repository GitHub untuk melihat screenshot.",
      hero_caption: "Home Portal dengan refresh telemetri tiap 3 detik, grafik sparkline, serta popup detail CPU, jaringan, dan disk.",
      btn_fullscreen: "Lihat layar penuh",
      idx_screens: "01 / TAMPILAN",
      screens_title: "Empat modul utama dalam satu portal browser.",
      screens_sub: "Klik tiap modul di bawah untuk melihat tampilan asli pengelolaan Samba share, matriks akses departemen, penyimpanan dua disk, dan Web File Station.",
      tab_samba_desc: "Sinkronisasi share ke /etc/samba/smb.conf, pantau klien SMB aktif, dan copy alamat jaringan Windows atau macOS.",
      tab_acl_title: "Users, Departemen & ACL Matrix",
      tab_acl_desc: "Atur izin Read Only, Read / Write, atau No Access per departemen yang otomatis diterapkan ke Web dan Samba.",
      tab_storage_title: "Multi-Disk Storage & Kuota",
      tab_storage_desc: "Pantau SSD utama dan HDD tambahan berdampingan, pasang kuota kapasitas per share, dan pindah folder antar disk.",
      tab_files_desc: "Tampilan grid dan list, drag-drop folder, kompresi ZIP, pratinjau media, serta buat link download atau upload tamu.",
      stage_fallback: "Gagal memuat preview screenshot ini.",
      btn_zoom: "Perbesar gambar",
      idx_cap: "02 / FITUR UTAMA",
      cap_title: "Dirancang untuk hardware hemat daya tanpa beban Docker.",
      cap_lead: "NoraNAS berjalan langsung di atas Python dan SQLite. Setiap fitur di v3.1.5 fokus pada pengelolaan file, izin tim, multi-disk, dan keamanan server rumahan maupun kantor kecil.",
      cap1_t: "Auto-sync Samba dengan validasi aman",
      cap1_d: "NoraNAS hanya mengelola blok khusus di <code>/etc/samba/smb.conf</code>, menjalankan validasi <code>testparm -s</code> sebelum menyimpan, membuat backup otomatis, lalu me-reload <code>smbd</code> agar perubahan izin langsung aktif.",
      cap2_t: "ACL per departemen & isolasi akun admin",
      cap2_d: "Pengguna di dalam departemen otomatis mengikuti aturan folder yang sama di Web File Station maupun Samba. Akun yang dinonaktifkan langsung terputus sesinya, sementara akun utama <code>admin</code> terisolasi dari sesama admin lain.",
      cap3_t: "Multi-disk SSD + HDD, kuota & migrasi folder",
      cap3_d: "Simpan folder aktif di SSD utama dan arsip besar di HDD tambahan seperti <code>/mnt/hdd</code>. Pasang batas kuota kapasitas per share dan pindahkan folder antar disk langsung dari menu Settings.",
      cap4_t: "Link download publik, upload tamu & Recycle Bin",
      cap4_d: "Bagikan file atau buka folder upload untuk tamu tanpa akun dengan masa berlaku, password opsional, batas jumlah download, dan QR Code instan. File terhapus masuk ke Recycle Bin 30 hari agar aman dari salah hapus.",
      cap5_t: "Bot Telegram, 2FA OTP & peringatan hardware",
      cap5_d: "Terima notifikasi login dengan label jaringan (Local LAN, Tailscale, atau publik), buat link share langsung dari Telegram, serta dapatkan peringatan otomatis saat listrik/charger putus, baterai di bawah 20%, suhu CPU 80 C ke atas, atau disk terpakai 85% ke atas.",
      idx_install: "03 / INSTALL",
      install_title: "Install dalam satu perintah atau download paket v3.1.5.",
      install_sub: "Pilih sistem operasi server Anda di bawah. Di Ubuntu dan Debian, installer otomatis menyiapkan environment Python, integrasi Samba, aturan UFW, dan service systemd.",
      os_linux_note: "Memasang NoraNAS ke <code>/opt/noranas</code> dan menjalankan service systemd <code>noranas</code> di port <code>5000</code>.",
      os_linux_foot: "Ingin uninstall bersih nanti? Jalankan <code>bash /opt/noranas/install.sh --uninstall</code> (file NAS Anda tidak ikut terhapus).",
      os_win_note: "Jalankan di PowerShell untuk memasang aplikasi mandiri <code>NoraNAS.exe</code> (Windows 10/11) beserta opsi auto-start.",
      os_win_foot: "Tidak membutuhkan Python — otomatis memasang aplikasi <code>NoraNAS.exe</code> siap pakai di Windows System Tray.",
      os_manual_note: "Clone dari GitHub, install dependensi Python, lalu jalankan server Waitress secara langsung.",
      os_manual_foot: "Buka <code>http://localhost:5000</code> lalu login memakai akun admin default yang dibuat saat boot pertama.",
      btn_copy_cmd: "Copy perintah",
      rel_title: "Download paket rilis",
      rel_desc: "Arsip siap pakai lengkap dengan checksum SHA-256 yang diterbitkan otomatis lewat GitHub Releases.",
      rel_verify: "Verifikasi",
      rel_notes: "Baca catatan rilis v3.1.5 di GitHub",
      idx_connect: "04 / KONEKSI KLIEN",
      connect_title: "Akses folder Samba dari Windows, macOS, dan iOS.",
      connect_sub: "Masukkan IP LAN atau Tailscale server Anda di samping untuk melihat alamat mount yang tepat, lalu copy ke file manager perangkat Anda.",
      lbl_host: "IP server atau hostname",
      lbl_share: "Nama folder share",
      th_platform: "Platform",
      th_how: "Cara membuka",
      th_path: "Alamat koneksi",
      th_action: "Aksi",
      win_how: "Tekan <code>Win + R</code> atau tempel di address bar File Explorer.",
      mac_how: "Tekan <code>Cmd + K</code> (Connect to Server) lalu login memakai akun NAS.",
      ios_how: "Buka aplikasi Files, ketuk ikon menu, lalu pilih Connect to Server.",
      btn_copy_path: "Copy path",
      footer_tag: "Self-hosted NAS & Samba Manager. Lisensi MIT.",
      footer_top: "Kembali ke atas",
      btn_close: "Tutup",
      btn_prev: "Sebelumnya",
      btn_next: "Berikutnya",
      copied: "Tersalin",
      copy_failed: "Gagal copy",
      copy_announced: "Berhasil disalin ke clipboard: ",
      err_empty: "Isi IP/hostname server dan nama folder share untuk menampilkan alamat koneksi.",
      err_chars: "Gunakan huruf, angka, titik, underscore, atau strip tanpa spasi atau garis miring.",
      menu_open: "Menu",
      menu_close: "Tutup",
      theme_to_light: "Ganti ke tema terang",
      theme_to_dark: "Ganti ke tema gelap",
      lang_btn_label: "EN",
      lang_btn_aria: "Switch language to English",
      screens: [
        {
          title: "Home Portal & Telemetri Hardware Live",
          alt: "Home Portal NoraNAS menampilkan modul File Station, Samba Share Manager, User Management, Settings serta enam kartu telemetri hardware",
          caption: "Empat modul pengelolaan NAS dilengkapi kartu status real-time CPU, RAM, storage, jaringan, uptime, dan firewall."
        },
        {
          title: "Samba Share Manager",
          alt: "Samba Share Manager NoraNAS menampilkan status service smbd, daftar share aktif, akun tersinkronisasi, dan path jaringan Windows serta macOS",
          caption: "Menulis hanya pada blok terkelola di smb.conf, memvalidasi lewat testparm, dan me-reload smbd otomatis tanpa menimpa konfigurasi lain."
        },
        {
          title: "Users, Departemen & ACL Matrix",
          alt: "Matriks akses pengguna dan departemen NoraNAS menampilkan hak akses Finance dan HRD per folder share",
          caption: "Izin departemen otomatis mengendalikan isolasi folder di Web File Station sekaligus valid users dan write list pada Samba."
        },
        {
          title: "Multi-Disk Storage & Kuota",
          alt: "Menu Settings Storage dan Kuota NoraNAS menampilkan inspektor disk SSD utama dan HDD tambahan berdampingan",
          caption: "Memantau volume SSD dan HDD, menghitung pemakaian kuota tiap share, serta memindahkan folder antar disk secara langsung."
        },
        {
          title: "Web File Station",
          alt: "Tampilan grid Web File Station NoraNAS dengan sidebar folder, navigasi breadcrumb, dan menu klik kanan aksi file",
          caption: "Browser file mode grid dan list dengan menu aksi klik kanan, kompresi ZIP, preview media, serta link download atau upload tamu."
        }
      ]
    },
    en: {
      page_title: "NoraNAS | Self-Hosted NAS & Samba Manager for Ubuntu and Windows",
      skip: "Skip to main content",
      nav_screens: "Interface",
      nav_capabilities: "Capabilities",
      nav_install: "Install",
      nav_connect: "Connect",
      mnav_screens: "Interface walkthrough",
      mnav_capabilities: "Core capabilities",
      mnav_install: "Install commands",
      mnav_connect: "Connect Windows, macOS & iOS",
      mnav_github: "GitHub repository",
      hero_title: "Self-hosted NAS and Samba manager for Ubuntu and Windows.",
      hero_lead: "Turn an Ubuntu mini PC, spare laptop, or Windows host into a browser-managed file server without Docker. Configure Samba shares, department access matrices, multi-disk SSD and HDD storage, and Telegram alerts from one lightweight Python app.",
      cta_install: "Install on Ubuntu",
      cta_download: "Download v3.1.5",
      spec_license: "MIT Licensed",
      spec_mem_k: "Idle memory",
      spec_mem_v: "~40 MB RAM (Ubuntu idle)",
      spec_rt_k: "Runtime",
      spec_rt_v: "Standalone Windows EXE / Linux Python, no Docker",
      spec_os_k: "Host platforms",
      spec_client_k: "Client access",
      spec_client_v: "Web, Windows, macOS & iOS (SMB)",
      img_fallback: "Preview image unavailable. Open the live repository on GitHub to view screenshots.",
      hero_caption: "Home Portal with 3-second telemetry refresh, sparklines, and clickable detail drawers for CPU, network, and disks.",
      btn_fullscreen: "Inspect full screen",
      idx_screens: "01 / INTERFACE",
      screens_title: "Four core modules inside one browser portal.",
      screens_sub: "Switch between the shipped screens below to inspect how Samba shares, department permissions, dual-disk quotas, and the file browser are organized.",
      tab_samba_desc: "Sync shares to /etc/samba/smb.conf, track active SMB clients, and copy Windows or macOS network paths.",
      tab_acl_title: "Users, Departments & ACL Matrix",
      tab_acl_desc: "Assign Read Only, Read / Write, or No Access per department with automatic Samba write-list derivation.",
      tab_storage_title: "Multi-Disk Storage & Quotas",
      tab_storage_desc: "Monitor SSD root and secondary HDD mounts side by side, enforce per-share quotas, and migrate shares live.",
      tab_files_desc: "Browse in grid or list mode, drag-drop folders, compress ZIP archives, and issue expiring share or guest upload links.",
      stage_fallback: "Could not load this screenshot preview.",
      btn_zoom: "Zoom image",
      idx_cap: "02 / CAPABILITIES",
      cap_title: "Built for low-power hardware without Docker overhead.",
      cap_lead: "NoraNAS runs directly on Python and SQLite. Every feature in v3.1.5 focuses on file management, team permissions, multi-disk storage, and reliability for home servers and small offices.",
      cap1_t: "Safe Samba configuration sync",
      cap1_d: "NoraNAS writes exclusively inside its managed block in <code>/etc/samba/smb.conf</code>, runs <code>testparm -s</code> before applying changes, saves an automatic backup, and reloads <code>smbd</code> so permission updates take effect right away.",
      cap2_t: "Department ACLs and root admin isolation",
      cap2_d: "Users assigned to a department inherit identical folder rules across Web File Station and Samba. Suspended accounts drop active sessions immediately, while the root <code>admin</code> account remains isolated from peer admins.",
      cap3_t: "Dual SSD + HDD storage, quotas & live migration",
      cap3_d: "Keep active work on an internal SSD and archive bulk folders on a secondary HDD mount such as <code>/mnt/hdd</code>. Enforce per-share upload quotas and migrate existing shares between drives from Settings.",
      cap4_t: "Public share links, guest uploads & Recycle Bin",
      cap4_d: "Share files or open guest upload links without requiring accounts, complete with expiration timers, optional passwords, download limits, and instant QR codes. Deleted files move to a 30-day Recycle Bin to prevent accidental data loss.",
      cap5_t: "Telegram bot, 2FA OTP & hardware alerts",
      cap5_d: "Receive login alerts labeled by network type (Local LAN, Tailscale, or public IP), create share links directly from Telegram, and get automatic alerts for AC power loss, battery below 20%, CPU temperature at or above 80 C, or disk usage at or above 85%.",
      idx_install: "03 / DEPLOYMENT",
      install_title: "Install in one command or download the v3.1.5 archive.",
      install_sub: "Choose your host operating system below. On Ubuntu and Debian, the installer sets up Python dependencies, Samba integration, UFW rules, and a systemd service automatically.",
      os_linux_note: "Installs NoraNAS to <code>/opt/noranas</code> and registers the <code>noranas</code> systemd service on port <code>5000</code>.",
      os_linux_foot: "Need a clean removal later? Run <code>bash /opt/noranas/install.sh --uninstall</code> (your NAS files stay untouched).",
      os_win_note: "Run in PowerShell to install the standalone <code>NoraNAS.exe</code> app (Windows 10/11) with optional auto-start.",
      os_win_foot: "No Python required — installs the standalone <code>NoraNAS.exe</code> app directly into Windows System Tray.",
      os_manual_note: "Clone from GitHub, install Python packages, and launch the Waitress server directly.",
      os_manual_foot: "Open <code>http://localhost:5000</code> and sign in with the default admin credentials created on first boot.",
      btn_copy_cmd: "Copy command",
      rel_title: "Direct release packages",
      rel_desc: "Pre-packaged archives with SHA-256 checksums published automatically from GitHub Releases.",
      rel_verify: "Verify",
      rel_notes: "Read full v3.1.5 release notes on GitHub",
      idx_connect: "04 / CLIENT ACCESS",
      connect_title: "Mount your Samba shares from Windows, macOS, and iOS.",
      connect_sub: "Preview exact mount paths for your own LAN or Tailscale IP below, then copy them into your file manager.",
      lbl_host: "Server IP or hostname",
      lbl_share: "Share folder name",
      th_platform: "Platform",
      th_how: "How to open",
      th_path: "Connection path",
      th_action: "Action",
      win_how: "Press <code>Win + R</code> or paste into the Explorer address bar.",
      mac_how: "Press <code>Cmd + K</code> (Connect to Server) and sign in with your NAS user.",
      ios_how: "Open Files app, tap the menu button, choose Connect to Server.",
      btn_copy_path: "Copy path",
      footer_tag: "Self-hosted NAS & Samba Manager. MIT License.",
      footer_top: "Back to top",
      btn_close: "Close",
      btn_prev: "Previous",
      btn_next: "Next",
      copied: "Copied",
      copy_failed: "Copy failed",
      copy_announced: "Copied to clipboard: ",
      err_empty: "Enter both a server IP/hostname and a share folder name to build valid mount paths.",
      err_chars: "Use only letters, numbers, dots, underscores, or hyphens without spaces or slashes.",
      menu_open: "Menu",
      menu_close: "Close",
      theme_to_light: "Switch to light theme",
      theme_to_dark: "Switch to dark theme",
      lang_btn_label: "ID",
      lang_btn_aria: "Ganti bahasa ke Indonesia",
      screens: [
        {
          title: "Home Portal & Live Hardware Telemetry",
          alt: "NoraNAS Home Portal displaying File Station, Samba Share Manager, Users and ACL, Settings modules and six live hardware telemetry panels",
          caption: "Four NAS management modules paired with live CPU, RAM, storage, network, uptime, and firewall status cards."
        },
        {
          title: "Samba Share Manager",
          alt: "NoraNAS Samba Share Manager showing active SMB service status, synced accounts, connected clients, and Windows and macOS share paths",
          caption: "Manages only the managed block in smb.conf, validates with testparm, and reloads smbd automatically without overwriting custom shares."
        },
        {
          title: "Users, Departments & ACL Matrix",
          alt: "NoraNAS Users and Access Matrix displaying Finance and HRD department permissions across shared folders",
          caption: "Department permissions automatically govern both Web File Station isolation and Samba valid users and write list entries."
        },
        {
          title: "Multi-Disk Storage & Quotas",
          alt: "NoraNAS Settings Hub Storage and Quotas tab showing SSD root and secondary HDD disk inspectors side by side",
          caption: "Inspects SSD and HDD volumes, tracks per-share usage with quotas, and migrates shared folders between drives."
        },
        {
          title: "Web File Station",
          alt: "NoraNAS File Station grid view with folder sidebar, breadcrumb navigation, and file action context menu",
          caption: "Grid and list browser with context menu actions, ZIP compression, media preview, and expiring public download or upload links."
        }
      ]
    }
  };

  const SCREEN_MEDIA = [
    { src: "assets/01-portal.jpg", width: 1917, height: 872 },
    { src: "assets/03-samba.jpg", width: 1901, height: 867 },
    { src: "assets/04-users.jpg", width: 1901, height: 872 },
    { src: "assets/05-storage.jpg", width: 1901, height: 867 },
    { src: "assets/02-files.jpg", width: 1917, height: 862 }
  ];

  const HTML_I18N_KEYS = new Set([
    "cap1_d", "cap2_d", "cap3_d",
    "os_linux_note", "os_linux_foot", "os_win_note", "os_win_foot", "os_manual_foot",
    "win_how", "mac_how"
  ]);

  const htmlEl = document.documentElement;
  const langToggle = document.getElementById("langToggle");
  const langLabel = document.getElementById("langLabel");
  const themeToggle = document.getElementById("themeToggle");
  const themeLabel = document.getElementById("themeLabel");
  const menuToggle = document.getElementById("menuToggle");
  const menuToggleLabel = document.getElementById("menuToggleLabel");
  const mobileDrawer = document.getElementById("mobileDrawer");

  const screenTabs = Array.from(document.querySelectorAll(".screen-tab"));
  const activeScreenImg = document.getElementById("activeScreenImg");
  const activeScreenTitle = document.getElementById("activeScreenTitle");
  const activeScreenCaption = document.getElementById("activeScreenCaption");
  const stagePanel = document.getElementById("screenStagePanel");
  const stageFallback = document.getElementById("stageFallback");
  const zoomActiveBtn = document.getElementById("zoomActiveScreen");
  const copyStatus = document.getElementById("copyStatus");

  const hostInput = document.getElementById("hostInput");
  const shareInput = document.getElementById("shareInput");
  const pathError = document.getElementById("pathError");
  const pathWindows = document.getElementById("path-windows");
  const pathMacos = document.getElementById("path-macos");
  const pathIos = document.getElementById("path-ios");
  const tableCopyBtns = [
    document.getElementById("copy-win-btn"),
    document.getElementById("copy-mac-btn"),
    document.getElementById("copy-ios-btn")
  ];
  const pathForm = document.getElementById("pathBuilderForm");

  const lightbox = document.getElementById("lightbox");
  const lightboxImg = document.getElementById("lightboxImg");
  const lightboxTitle = document.getElementById("lightboxTitle");
  const lightboxCaption = document.getElementById("lightboxCaption");
  const lightboxCounter = document.getElementById("lightboxCounter");
  const lightboxClose = document.getElementById("lightboxClose");
  const lightboxPrev = document.getElementById("lightboxPrev");
  const lightboxNext = document.getElementById("lightboxNext");

  let currentLang = "id";
  let currentStageIndex = 1;
  let lightboxIndex = 0;
  let lastTrigger = null;

  function t(key) {
    return I18N[currentLang][key];
  }

  function getScreen(idx) {
    const media = SCREEN_MEDIA[idx];
    const copy = I18N[currentLang].screens[idx];
    return {
      src: media.src,
      width: media.width,
      height: media.height,
      title: copy.title,
      alt: copy.alt,
      caption: copy.caption
    };
  }

  function applyTheme(theme) {
    const isLight = theme === "light";
    htmlEl.setAttribute("data-theme", isLight ? "light" : "dark");
    themeToggle.setAttribute("aria-pressed", String(isLight));
    themeToggle.setAttribute("aria-label", isLight ? t("theme_to_dark") : t("theme_to_light"));
    themeLabel.textContent = isLight ? "Dark" : "Light";
    try {
      localStorage.setItem("noranas-landing-theme", isLight ? "light" : "dark");
    } catch (_err) {
      /* ignore */
    }
  }

  function applyLanguage(lang) {
    currentLang = lang === "en" ? "en" : "id";
    htmlEl.setAttribute("lang", currentLang);
    document.title = t("page_title");
    langLabel.textContent = t("lang_btn_label");
    langToggle.setAttribute("aria-label", t("lang_btn_aria"));

    document.querySelectorAll("[data-i18n]").forEach(function (el) {
      const key = el.getAttribute("data-i18n");
      const val = t(key);
      if (typeof val !== "string") return;
      if (HTML_I18N_KEYS.has(key)) {
        el.innerHTML = val;
      } else {
        el.textContent = val;
      }
    });

    // Update mobile table data-labels cleanly
    const colLabels = [t("th_platform"), t("th_how"), t("th_path"), t("th_action")];
    document.querySelectorAll(".connect-table tbody tr").forEach(function (row) {
      Array.from(row.children).forEach(function (td, i) {
        if (colLabels[i]) td.setAttribute("data-label", colLabels[i]);
      });
    });

    // Refresh hero image alt & active screen / lightbox copy
    const heroImg = document.querySelector(".hero-stage img");
    if (heroImg) heroImg.alt = getScreen(0).alt;

    const currentItem = getScreen(currentStageIndex);
    activeScreenImg.alt = currentItem.alt;
    activeScreenTitle.textContent = currentItem.title;
    activeScreenCaption.textContent = currentItem.caption;

    if (!lightbox.hidden) {
      renderLightbox(lightboxIndex);
    }

    const isLight = htmlEl.getAttribute("data-theme") === "light";
    themeToggle.setAttribute("aria-label", isLight ? t("theme_to_dark") : t("theme_to_light"));
    menuToggleLabel.textContent = mobileDrawer.hidden ? t("menu_open") : t("menu_close");
    updateConnectionPaths();

    try {
      localStorage.setItem("noranas-landing-lang", currentLang);
    } catch (_err) {
      /* ignore */
    }
  }

  let initialTheme = "dark";
  let initialLang = "id";
  try {
    const savedTheme = localStorage.getItem("noranas-landing-theme");
    if (savedTheme === "light" || savedTheme === "dark") initialTheme = savedTheme;
    const savedLang = localStorage.getItem("noranas-landing-lang");
    if (savedLang === "en" || savedLang === "id") initialLang = savedLang;
  } catch (_err) {
    /* ignore */
  }

  themeToggle.addEventListener("click", function () {
    const next = htmlEl.getAttribute("data-theme") === "light" ? "dark" : "light";
    applyTheme(next);
  });

  langToggle.addEventListener("click", function () {
    applyLanguage(currentLang === "id" ? "en" : "id");
  });

  function setMenuOpen(open) {
    mobileDrawer.hidden = !open;
    menuToggle.setAttribute("aria-expanded", String(open));
    menuToggleLabel.textContent = open ? t("menu_close") : t("menu_open");
  }

  menuToggle.addEventListener("click", function () {
    setMenuOpen(mobileDrawer.hidden);
  });

  mobileDrawer.querySelectorAll("a").forEach(function (link) {
    link.addEventListener("click", function () {
      setMenuOpen(false);
    });
  });

  function selectScreenTab(tabEl) {
    const idx = Number(tabEl.getAttribute("data-screen-index"));
    if (!SCREEN_MEDIA[idx]) return;
    const item = getScreen(idx);

    currentStageIndex = idx;
    screenTabs.forEach(function (btn) {
      const selected = btn === tabEl;
      btn.classList.toggle("is-active", selected);
      btn.setAttribute("aria-selected", String(selected));
      btn.tabIndex = selected ? 0 : -1;
    });

    stagePanel.setAttribute("aria-labelledby", tabEl.id);
    stageFallback.hidden = true;
    activeScreenImg.hidden = false;
    activeScreenImg.src = item.src;
    activeScreenImg.alt = item.alt;
    activeScreenImg.width = item.width;
    activeScreenImg.height = item.height;
    activeScreenTitle.textContent = item.title;
    activeScreenCaption.textContent = item.caption;
  }

  screenTabs.forEach(function (tab, pos) {
    tab.addEventListener("click", function () {
      selectScreenTab(tab);
    });
    tab.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown" || event.key === "ArrowRight") {
        event.preventDefault();
        const next = screenTabs[(pos + 1) % screenTabs.length];
        next.focus();
        selectScreenTab(next);
      } else if (event.key === "ArrowUp" || event.key === "ArrowLeft") {
        event.preventDefault();
        const prev = screenTabs[(pos - 1 + screenTabs.length) % screenTabs.length];
        prev.focus();
        selectScreenTab(prev);
      }
    });
  });

  document.querySelectorAll(".stage-frame img").forEach(function (imgEl) {
    imgEl.addEventListener("error", function () {
      imgEl.hidden = true;
      const fallback = imgEl.parentElement.querySelector(".img-fallback");
      if (fallback) fallback.hidden = false;
    });
  });

  const osTabs = Array.from(document.querySelectorAll(".os-tab"));
  const osPanels = {
    linux: document.getElementById("os-panel-linux"),
    windows: document.getElementById("os-panel-windows"),
    manual: document.getElementById("os-panel-manual")
  };

  function selectOsTab(tabEl) {
    const key = tabEl.getAttribute("data-os");
    osTabs.forEach(function (btn) {
      const selected = btn === tabEl;
      btn.classList.toggle("is-active", selected);
      btn.setAttribute("aria-selected", String(selected));
      btn.tabIndex = selected ? 0 : -1;
    });
    Object.keys(osPanels).forEach(function (panelKey) {
      osPanels[panelKey].hidden = panelKey !== key;
    });
  }

  osTabs.forEach(function (tab, pos) {
    tab.addEventListener("click", function () {
      selectOsTab(tab);
    });
    tab.addEventListener("keydown", function (event) {
      if (event.key === "ArrowRight") {
        event.preventDefault();
        const next = osTabs[(pos + 1) % osTabs.length];
        next.focus();
        selectOsTab(next);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        const prev = osTabs[(pos - 1 + osTabs.length) % osTabs.length];
        prev.focus();
        selectOsTab(prev);
      }
    });
  });

  async function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_err) {
        /* fallback */
      }
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_err) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    let timerId = null;

    btn.addEventListener("click", async function () {
      const targetId = btn.getAttribute("data-copy-target");
      const targetEl = document.getElementById(targetId);
      if (!targetEl) return;

      const text = targetEl.textContent.trim();
      const copied = await copyText(text);
      const key = btn.getAttribute("data-i18n");
      btn.textContent = copied ? t("copied") : t("copy_failed");
      copyStatus.textContent = copied ? t("copy_announced") + text : t("copy_failed");

      if (timerId) clearTimeout(timerId);
      timerId = setTimeout(function () {
        if (key) btn.textContent = t(key);
      }, 1800);
    });
  });

  function updateConnectionPaths() {
    const host = hostInput.value.trim();
    const share = shareInput.value.trim();
    const validHost = /^[a-zA-Z0-9.-]+$/.test(host);
    const validShare = /^[a-zA-Z0-9._-]+$/.test(share);

    hostInput.setAttribute("aria-invalid", String(!host || !validHost));
    shareInput.setAttribute("aria-invalid", String(!share || !validShare));

    if (!host || !share) {
      pathError.textContent = t("err_empty");
      pathError.hidden = false;
      tableCopyBtns.forEach(function (b) { b.disabled = true; });
      return;
    }

    if (!validHost || !validShare) {
      pathError.textContent = t("err_chars");
      pathError.hidden = false;
      tableCopyBtns.forEach(function (b) { b.disabled = true; });
      return;
    }

    pathError.hidden = true;
    pathError.textContent = "";
    pathWindows.textContent = "\\\\" + host + "\\" + share;
    pathMacos.textContent = "smb://" + host + "/" + share;
    pathIos.textContent = "smb://" + host;
    tableCopyBtns.forEach(function (b) { b.disabled = false; });
  }

  hostInput.addEventListener("input", updateConnectionPaths);
  shareInput.addEventListener("input", updateConnectionPaths);
  pathForm.addEventListener("submit", function (event) {
    event.preventDefault();
    updateConnectionPaths();
  });

  function renderLightbox(index) {
    const total = SCREEN_MEDIA.length;
    lightboxIndex = (index + total) % total;
    const item = getScreen(lightboxIndex);
    lightboxImg.src = item.src;
    lightboxImg.alt = item.alt;
    lightboxImg.width = item.width;
    lightboxImg.height = item.height;
    lightboxTitle.textContent = item.title;
    lightboxCaption.textContent = item.caption;
    lightboxCounter.textContent = (lightboxIndex + 1) + " / " + total;
  }

  function openLightbox(index, triggerEl) {
    lastTrigger = triggerEl || document.activeElement;
    renderLightbox(index);
    lightbox.hidden = false;
    document.body.style.overflow = "hidden";
    lightboxClose.focus();
  }

  function closeLightbox() {
    if (lightbox.hidden) return;
    lightbox.hidden = true;
    document.body.style.overflow = "";
    if (lastTrigger && typeof lastTrigger.focus === "function") {
      lastTrigger.focus();
    }
  }

  document.querySelectorAll("[data-open-lightbox]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      openLightbox(Number(btn.getAttribute("data-open-lightbox")), btn);
    });
  });

  zoomActiveBtn.addEventListener("click", function () {
    openLightbox(currentStageIndex, zoomActiveBtn);
  });

  lightboxClose.addEventListener("click", closeLightbox);
  lightboxPrev.addEventListener("click", function () {
    renderLightbox(lightboxIndex - 1);
  });
  lightboxNext.addEventListener("click", function () {
    renderLightbox(lightboxIndex + 1);
  });

  lightbox.querySelectorAll("[data-close-lightbox]").forEach(function (el) {
    el.addEventListener("click", closeLightbox);
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      if (!lightbox.hidden) {
        closeLightbox();
      } else if (!mobileDrawer.hidden) {
        setMenuOpen(false);
        menuToggle.focus();
      }
    } else if (!lightbox.hidden && event.key === "ArrowRight") {
      renderLightbox(lightboxIndex + 1);
    } else if (!lightbox.hidden && event.key === "ArrowLeft") {
      renderLightbox(lightboxIndex - 1);
    }
  });

  applyTheme(initialTheme);
  applyLanguage(initialLang);
})();
