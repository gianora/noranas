//! Native Windows First-Time Setup Wizard + Control Panel Window + System Tray.
//!
//! Strictly `#[cfg(windows)]` — Linux builds stay 100% headless with zero GUI dependencies.
//!
//! Lifecycle:
//! - First run (no DB yet): displays a crisp native Setup Wizard to configure the NAS storage
//!   folder (with native Folder Browser), Web Portal port, Admin password, and LAN access.
//! - Running: displays the native Control Panel window with server status, Local/LAN URLs,
//!   Storage folder, Database path, and quick-action buttons.
//! - When closed (`X`) or "Hide to System Tray": hides the window cleanly and shows the NoraNAS
//!   System Tray icon while the HTTP server keeps running in the background.
//! - Double-click the tray icon (or pick "Show NoraNAS Window") to restore the window.

#![cfg(windows)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Mutex, OnceLock};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::{
    GlobalFree, COLORREF, HMODULE, HWND, LPARAM, LRESULT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint,
    FillRect, GetDC, GetDeviceCaps, InvalidateRect, ReleaseDC, RoundRect, SelectObject, SetBkMode,
    SetTextColor, UpdateWindow, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET,
    DEFAULT_PITCH, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER, FF_SWISS, HBRUSH, HDC,
    HFONT, LOGPIXELSX, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, ShellExecuteW, BIF_NEWDIALOGSTYLE,
    BIF_RETURNONLYFSDIRS, BROWSEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow,
    DispatchMessageW, DrawIconEx, FindWindowW, GetMessageW, GetSystemMetrics, GetWindowTextLengthW,
    GetWindowTextW, IsDialogMessageW, LoadCursorW, LoadImageW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SendMessageW, SetForegroundWindow, SetProcessDPIAware, SetWindowTextW,
    ShowWindow, TranslateMessage, UnregisterClassW, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON,
    BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, DI_NORMAL, ES_AUTOHSCROLL, ES_NUMBER, ES_PASSWORD,
    HICON, IDC_ARROW, IMAGE_ICON, LR_DEFAULTCOLOR, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_HIDE,
    SW_RESTORE, SW_SHOW, SW_SHOWNORMAL, WM_APP, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_PAINT,
    WM_SETFONT, WNDCLASSEXW, WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE, WS_MINIMIZEBOX, WS_OVERLAPPED,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CF_UNICODETEXT: u32 = 13;
const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
const BST_CHECKED: usize = 1;

const EMBEDDED_ICO: &[u8] = include_bytes!("../assets/icon.ico");
const CONTROL_CLASS_NAME: &str = "NoraNASControlWindowClass";
const SETUP_CLASS_NAME: &str = "NoraNASSetupWizardClass";

const WM_APP_SHOW_WINDOW: u32 = WM_APP + 1;
const WM_APP_HIDE_TO_TRAY: u32 = WM_APP + 2;
const WM_APP_RESTART: u32 = WM_APP + 3;
const WM_APP_EXIT: u32 = WM_APP + 4;
const WM_APP_UPDATE_EVENT: u32 = WM_APP + 5;
const WM_APP_CHECK_UPDATE: u32 = WM_APP + 6;

// Control Panel button IDs
const IDC_BTN_OPEN_WEB: u16 = 1001;
const IDC_BTN_OPEN_DIR: u16 = 1002;
const IDC_BTN_COPY_URL: u16 = 1003;
const IDC_BTN_HIDE_TRAY: u16 = 1004;
const IDC_BTN_EXIT: u16 = 1005;
const IDC_BTN_UPDATE: u16 = 1006;

// Setup Wizard control IDs
const IDC_SETUP_EDIT_DIR: u16 = 2001;
const IDC_SETUP_BTN_BROWSE: u16 = 2002;
const IDC_SETUP_EDIT_PORT: u16 = 2003;
const IDC_SETUP_CHK_LAN: u16 = 2004;
const IDC_SETUP_EDIT_PW1: u16 = 2005;
const IDC_SETUP_EDIT_PW2: u16 = 2006;
const IDC_SETUP_BTN_SAVE: u16 = 1; // IDOK — Enter key submits via IsDialogMessageW
const IDC_SETUP_BTN_CANCEL: u16 = 2; // IDCANCEL — Escape key cancels via IsDialogMessageW

static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);

enum UpdateUiEvent {
    CheckDone {
        result: Result<crate::updater::UpdateInfo, String>,
        silent: bool,
    },
    ApplyDone(Result<(), String>),
}

static PENDING_UPDATE_EVENT: OnceLock<Mutex<VecDeque<UpdateUiEvent>>> = OnceLock::new();

fn post_update_event(hwnd_raw: isize, ev: UpdateUiEvent) {
    let lock = PENDING_UPDATE_EVENT.get_or_init(|| Mutex::new(VecDeque::new()));
    if let Ok(mut guard) = lock.lock() {
        guard.push_back(ev);
    }
    if hwnd_raw != 0 {
        unsafe {
            PostMessageW(hwnd_raw as HWND, WM_APP_UPDATE_EVENT, 0, 0);
        }
    }
}

fn spawn_update_check(hwnd: HWND, silent: bool) {
    let hwnd_raw = hwnd as isize;
    std::thread::spawn(move || {
        let result = crate::updater::check_for_update_blocking();
        post_update_event(hwnd_raw, UpdateUiEvent::CheckDone { result, silent });
    });
}

fn spawn_update_apply(hwnd: HWND, info: crate::updater::UpdateInfo) {
    let hwnd_raw = hwnd as isize;
    std::thread::spawn(move || {
        let result = crate::updater::download_and_apply_windows_update(&info);
        post_update_event(hwnd_raw, UpdateUiEvent::ApplyDone(result));
    });
}

pub struct SetupWizardResult {
    pub nas_dir: String,
    pub port: u16,
    pub admin_password: String,
    pub allow_lan: bool,
}

pub struct WindowsUiConfig {
    pub host: String,
    pub port: u16,
    pub storage_dir: PathBuf,
    pub db_path: PathBuf,
    pub start_minimized: bool,
}

struct SetupState {
    edit_dir: HWND,
    edit_port: HWND,
    chk_lan: HWND,
    edit_pw1: HWND,
    edit_pw2: HWND,
    app_dir_norm: String,
    error_msg: String,
    dpi_scale: f32,
    font_title: HFONT,
    font_subtitle: HFONT,
    font_label: HFONT,
    font_small: HFONT,
    header_icon: HICON,
    result: Option<SetupWizardResult>,
}

struct UiState {
    local_url: String,
    lan_url: String,
    show_lan: bool,
    is_admin: bool,
    storage_dir: String,
    db_path: String,
    status_line: String,
    btn_update: HWND,
    update_busy: bool,
    available_update: Option<crate::updater::UpdateInfo>,
    dpi_scale: f32,
    font_title: HFONT,
    font_subtitle: HFONT,
    font_badge: HFONT,
    font_label: HFONT,
    font_value: HFONT,
    font_small: HFONT,
    header_icon: HICON,
    tray: Option<TrayIcon>,
}

thread_local! {
    static SETUP_STATE: RefCell<Option<SetupState>> = const { RefCell::new(None) };
    static UI_STATE: RefCell<Option<UiState>> = const { RefCell::new(None) };
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn strip_windows_verbatim(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", rest)
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path.to_string()
    }
}

fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

fn sc(val: i32, scale: f32) -> i32 {
    (val as f32 * scale).round() as i32
}

/// Apply `FILE_ATTRIBUTE_HIDDEN` to a Windows file or folder (e.g. `.noranas`).
pub fn mark_path_hidden(path: &Path) {
    let wide = to_wide(&path.to_string_lossy());
    unsafe {
        let cur = GetFileAttributesW(wide.as_ptr());
        if cur != INVALID_FILE_ATTRIBUTES && (cur & FILE_ATTRIBUTE_HIDDEN) == 0 {
            SetFileAttributesW(wide.as_ptr(), cur | FILE_ATTRIBUTE_HIDDEN);
        }
    }
}

pub fn open_url_in_browser(url: &str) {
    let trimmed = url.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        || trimmed.chars().any(|c| c.is_control())
    {
        return;
    }
    let verb_w = to_wide("open");
    let url_w = to_wide(trimmed);
    unsafe {
        ShellExecuteW(
            null_mut(),
            verb_w.as_ptr(),
            url_w.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
    }
}

fn open_folder_in_explorer(path: &str) {
    let _ = Command::new("explorer").arg(path).spawn();
}

/// If a NoraNAS Control Panel window is already running, restore it to the foreground.
pub fn bring_existing_window_to_front() -> bool {
    let class_w = to_wide(CONTROL_CLASS_NAME);
    unsafe {
        let hwnd = FindWindowW(class_w.as_ptr(), null());
        if !hwnd.is_null() {
            PostMessageW(hwnd, WM_APP_SHOW_WINDOW, 0, 0);
            return true;
        }
    }
    false
}

fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let wide = to_wide(text);
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return false;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        GlobalUnlock(hmem);
        let ok = !SetClipboardData(CF_UNICODETEXT, hmem).is_null();
        if !ok {
            GlobalFree(hmem);
        }
        CloseClipboard();
        ok
    }
}

unsafe fn get_edit_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if copied <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..copied as usize])
}

unsafe fn browse_for_folder(owner: HWND) -> Option<String> {
    let com_hr = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
    let title = to_wide("Select NAS Storage Root Folder:");
    let bi = BROWSEINFOW {
        hwndOwner: owner,
        pidlRoot: null_mut(),
        pszDisplayName: null_mut(),
        lpszTitle: title.as_ptr(),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
        lpfn: None,
        lParam: 0,
        iImage: 0,
    };
    let pidl = SHBrowseForFolderW(&bi);
    let selected = if pidl.is_null() {
        None
    } else {
        let mut path_buf = [0u16; 260];
        let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
        CoTaskMemFree(pidl as _);
        if ok == 0 {
            None
        } else {
            let end = path_buf.iter().position(|&c| c == 0).unwrap_or(path_buf.len());
            Some(String::from_utf16_lossy(&path_buf[..end]))
        }
    };
    if com_hr >= 0 {
        CoUninitialize();
    }
    selected
}

fn load_tray_icon() -> Icon {
    if let Ok(img) = image::load_from_memory(EMBEDDED_ICO) {
        let rgba = img
            .resize_exact(32, 32, image::imageops::FilterType::Lanczos3)
            .to_rgba8();
        let (w, h) = rgba.dimensions();
        if let Ok(icon) = Icon::from_rgba(rgba.into_raw(), w, h) {
            return icon;
        }
    }
    let mut fallback = Vec::with_capacity(32 * 32 * 4);
    for _ in 0..(32 * 32) {
        fallback.extend_from_slice(&[99, 102, 241, 255]);
    }
    Icon::from_rgba(fallback, 32, 32).expect("fallback tray icon")
}

unsafe fn get_dpi_scale() -> f32 {
    SetProcessDPIAware();
    let screen_dc = GetDC(null_mut());
    let dpi = if !screen_dc.is_null() {
        let d = GetDeviceCaps(screen_dc, LOGPIXELSX as i32);
        ReleaseDC(null_mut(), screen_dc);
        if d > 0 {
            d
        } else {
            96
        }
    } else {
        96
    };
    dpi as f32 / 96.0
}

unsafe fn make_font(point_size: i32, weight: i32, scale: f32) -> HFONT {
    let height = -((point_size as f32 * 96.0 / 72.0) * scale).round() as i32;
    let face = to_wide("Segoe UI");
    CreateFontW(
        height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        OUT_DEFAULT_PRECIS as u32,
        CLIP_DEFAULT_PRECIS as u32,
        CLEARTYPE_QUALITY as u32,
        (DEFAULT_PITCH | FF_SWISS) as u32,
        face.as_ptr(),
    )
}

unsafe fn fill_rect_color(hdc: HDC, rect: &RECT, color: COLORREF) {
    let brush: HBRUSH = CreateSolidBrush(color);
    FillRect(hdc, rect, brush);
    DeleteObject(brush as _);
}

unsafe fn draw_text_line(
    hdc: HDC,
    font: HFONT,
    color: COLORREF,
    rect: &RECT,
    text: &str,
    flags: u32,
) {
    let old = SelectObject(hdc, font as _);
    SetTextColor(hdc, color);
    let wide = to_wide(text);
    let mut r = *rect;
    DrawTextW(hdc, wide.as_ptr(), -1, &mut r, flags);
    SelectObject(hdc, old);
}

// ============================================================================
// First-Time Setup Wizard (shown once on fresh Windows launch before DB exists)
// ============================================================================

unsafe fn paint_setup_window(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    SetBkMode(hdc, TRANSPARENT as i32);

    SETUP_STATE.with(|slot| {
        let borrow = slot.borrow();
        let Some(st) = borrow.as_ref() else {
            return;
        };
        let s = st.dpi_scale;

        // Background
        fill_rect_color(
            hdc,
            &RECT {
                left: 0,
                top: 0,
                right: sc(540, s),
                bottom: sc(470, s),
            },
            rgb(248, 250, 252),
        );

        // Indigo Header Banner
        fill_rect_color(
            hdc,
            &RECT {
                left: 0,
                top: 0,
                right: sc(540, s),
                bottom: sc(74, s),
            },
            rgb(30, 27, 75),
        );
        if !st.header_icon.is_null() {
            let ico_sz = sc(34, s);
            DrawIconEx(
                hdc,
                sc(20, s),
                sc(20, s),
                st.header_icon,
                ico_sz,
                ico_sz,
                0,
                null_mut(),
                DI_NORMAL,
            );
        }
        draw_text_line(
            hdc,
            st.font_title,
            rgb(255, 255, 255),
            &RECT {
                left: sc(66, s),
                top: sc(14, s),
                right: sc(500, s),
                bottom: sc(42, s),
            },
            &format!("NoraNAS V{} - First-Time Setup", crate::updater::CURRENT_VERSION),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text_line(
            hdc,
            st.font_subtitle,
            rgb(199, 210, 254),
            &RECT {
                left: sc(66, s),
                top: sc(42, s),
                right: sc(500, s),
                bottom: sc(62, s),
            },
            "Configure NAS storage folder, port, and admin password to get started",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        // White Form Card
        let card_brush = CreateSolidBrush(rgb(255, 255, 255));
        let card_pen = CreatePen(PS_SOLID, 1, rgb(203, 213, 225));
        let old_cb = SelectObject(hdc, card_brush as _);
        let old_cp = SelectObject(hdc, card_pen as _);
        RoundRect(
            hdc,
            sc(18, s),
            sc(88, s),
            sc(502, s),
            sc(366, s),
            sc(10, s),
            sc(10, s),
        );
        SelectObject(hdc, old_cb);
        SelectObject(hdc, old_cp);
        DeleteObject(card_brush as _);
        DeleteObject(card_pen as _);

        let lbl_color = rgb(30, 41, 59);
        draw_text_line(
            hdc,
            st.font_label,
            lbl_color,
            &RECT {
                left: sc(34, s),
                top: sc(102, s),
                right: sc(486, s),
                bottom: sc(122, s),
            },
            "1. NAS Storage Folder (Storage Root)",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text_line(
            hdc,
            st.font_label,
            lbl_color,
            &RECT {
                left: sc(34, s),
                top: sc(166, s),
                right: sc(200, s),
                bottom: sc(186, s),
            },
            "2. Web Portal Port",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text_line(
            hdc,
            st.font_label,
            lbl_color,
            &RECT {
                left: sc(34, s),
                top: sc(230, s),
                right: sc(486, s),
                bottom: sc(250, s),
            },
            "3. New Admin Password (username: admin, min. 8 chars)",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text_line(
            hdc,
            st.font_label,
            lbl_color,
            &RECT {
                left: sc(34, s),
                top: sc(294, s),
                right: sc(486, s),
                bottom: sc(314, s),
            },
            "4. Confirm Admin Password",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        // Validation / status line
        let (msg_text, msg_color) = if st.error_msg.is_empty() {
            (
                "Database & secret key are stored automatically in hidden folder .noranas",
                rgb(100, 116, 139),
            )
        } else {
            (st.error_msg.as_str(), rgb(220, 38, 38))
        };
        draw_text_line(
            hdc,
            st.font_small,
            msg_color,
            &RECT {
                left: sc(20, s),
                top: sc(374, s),
                right: sc(502, s),
                bottom: sc(396, s),
            },
            msg_text,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    });

    EndPaint(hwnd, &ps);
}

unsafe extern "system" fn setup_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_PAINT => {
            paint_setup_window(hwnd);
            0
        }
        WM_COMMAND => {
            let cmd_id = (wparam & 0xFFFF) as u16;
            match cmd_id {
                IDC_SETUP_BTN_BROWSE => {
                    if let Some(chosen) = browse_for_folder(hwnd) {
                        SETUP_STATE.with(|slot| {
                            if let Some(st) = slot.borrow().as_ref() {
                                let w = to_wide(&chosen);
                                SetWindowTextW(st.edit_dir, w.as_ptr());
                            }
                        });
                    }
                }
                IDC_SETUP_BTN_SAVE => {
                    let mut validated: Option<SetupWizardResult> = None;
                    let mut err_text = String::new();
                    let mut focus_target: HWND = null_mut();

                    SETUP_STATE.with(|slot| {
                        if let Some(st) = slot.borrow().as_ref() {
                            let dir_raw = get_edit_text(st.edit_dir).trim().trim_matches('"').to_string();
                            let port_raw = get_edit_text(st.edit_port).trim().to_string();
                            let pw1 = get_edit_text(st.edit_pw1);
                            let pw2 = get_edit_text(st.edit_pw2);
                            let lan_checked =
                                SendMessageW(st.chk_lan, BM_GETCHECK, 0, 0) as usize == BST_CHECKED;

                            let dir_norm = dir_raw.trim_end_matches(['\\', '/']).to_lowercase();
                            if dir_raw.is_empty() {
                                err_text = "NAS storage folder cannot be empty.".into();
                                focus_target = st.edit_dir;
                            } else if !st.app_dir_norm.is_empty() && dir_norm == st.app_dir_norm {
                                err_text = "Please choose a separate subfolder (e.g. NAS_Data) so system files stay isolated.".into();
                                focus_target = st.edit_dir;
                            } else {
                                match port_raw.parse::<u16>() {
                                    Ok(p) if p >= 1 => {
                                        if crate::auth::validate_password_strength(pw1.trim(), Some("admin")).is_err() {
                                            err_text = "Admin password must be at least 8 characters and not a common password.".into();
                                            focus_target = st.edit_pw1;
                                        } else if pw1 != pw2 {
                                            err_text = "Password confirmation does not match.".into();
                                            focus_target = st.edit_pw2;
                                        } else {
                                            validated = Some(SetupWizardResult {
                                                nas_dir: dir_raw,
                                                port: p,
                                                admin_password: pw1,
                                                allow_lan: lan_checked,
                                            });
                                        }
                                    }
                                    _ => {
                                        err_text = "Port must be a number between 1 and 65535.".into();
                                        focus_target = st.edit_port;
                                    }
                                }
                            }
                        }
                    });

                    if let Some(res) = validated {
                        SETUP_STATE.with(|slot| {
                            if let Some(st) = slot.borrow_mut().as_mut() {
                                st.result = Some(res);
                            }
                        });
                        DestroyWindow(hwnd);
                    } else {
                        SETUP_STATE.with(|slot| {
                            if let Some(st) = slot.borrow_mut().as_mut() {
                                st.error_msg = err_text;
                            }
                        });
                        InvalidateRect(hwnd, null(), 1);
                        if !focus_target.is_null() {
                            SetFocus(focus_target);
                        }
                    }
                }
                IDC_SETUP_BTN_CANCEL => {
                    DestroyWindow(hwnd);
                }
                _ => {}
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Displays the native Windows First-Time Setup Wizard dialog and returns the user's choices,
/// or `None` if cancelled.
pub fn run_first_time_setup_wizard(
    default_nas_dir: &Path,
    default_port: u16,
    default_lan: bool,
) -> Option<SetupWizardResult> {
    let default_dir_str = strip_windows_verbatim(&default_nas_dir.to_string_lossy());
    let app_dir_norm = std::env::current_dir()
        .map(|p| {
            strip_windows_verbatim(&p.to_string_lossy())
                .trim_end_matches(['\\', '/'])
                .to_lowercase()
        })
        .unwrap_or_default();

    unsafe {
        let s = get_dpi_scale();
        let hinst: HMODULE = GetModuleHandleW(null());
        let icon_res: *const u16 = std::ptr::without_provenance(1);
        let icon_big = LoadImageW(
            hinst,
            icon_res,
            IMAGE_ICON,
            sc(32, s),
            sc(32, s),
            LR_DEFAULTCOLOR,
        ) as HICON;
        let icon_small = LoadImageW(
            hinst,
            icon_res,
            IMAGE_ICON,
            sc(16, s),
            sc(16, s),
            LR_DEFAULTCOLOR,
        ) as HICON;
        let header_icon = LoadImageW(
            hinst,
            icon_res,
            IMAGE_ICON,
            sc(34, s),
            sc(34, s),
            LR_DEFAULTCOLOR,
        ) as HICON;

        let font_title = make_font(14, 700, s);
        let font_subtitle = make_font(9, 400, s);
        let font_label = make_font(9, 600, s);
        let font_input = make_font(9, 400, s);
        let font_small = make_font(8, 400, s);
        let font_btn = make_font(9, 600, s);

        let class_w = to_wide(SETUP_CLASS_NAME);
        let title_w = to_wide(&format!("NoraNAS V{} - First-Time Setup", crate::updater::CURRENT_VERSION));

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(setup_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: icon_big,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_w.as_ptr(),
            hIconSm: icon_small,
        };
        RegisterClassExW(&wc);

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: sc(520, s),
            bottom: sc(456, s),
        };
        AdjustWindowRectEx(&mut rect, style, 0, 0);
        let win_w = rect.right - rect.left;
        let win_h = rect.bottom - rect.top;
        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - win_w) / 2).max(20);
        let pos_y = ((screen_h - win_h) / 2).max(20);

        let cleanup_setup_resources = || {
            for f in [
                font_title,
                font_subtitle,
                font_label,
                font_input,
                font_small,
                font_btn,
            ] {
                if !f.is_null() {
                    DeleteObject(f as _);
                }
            }
            for ico in [header_icon, icon_big, icon_small] {
                if !ico.is_null() {
                    DestroyIcon(ico);
                }
            }
            UnregisterClassW(class_w.as_ptr(), hinst);
        };

        let hwnd = CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            style,
            pos_x,
            pos_y,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            cleanup_setup_resources();
            return None;
        }

        let edit_class = to_wide("EDIT");
        let btn_class = to_wide("BUTTON");

        let make_edit = |text: &str, x: i32, y: i32, w: i32, h: i32, id: u16, extra: u32| -> HWND {
            let val = to_wide(text);
            let hctl = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                edit_class.as_ptr(),
                val.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32 | extra,
                sc(x, s),
                sc(y, s),
                sc(w, s),
                sc(h, s),
                hwnd,
                id as usize as _,
                hinst,
                null(),
            );
            if !hctl.is_null() {
                SendMessageW(hctl, WM_SETFONT, font_input as usize, 1);
            }
            hctl
        };

        let edit_dir = make_edit(&default_dir_str, 34, 126, 358, 28, IDC_SETUP_EDIT_DIR, 0);
        let btn_browse_lbl = to_wide("Browse...");
        let btn_browse = CreateWindowExW(
            0,
            btn_class.as_ptr(),
            btn_browse_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            sc(400, s),
            sc(125, s),
            sc(86, s),
            sc(30, s),
            hwnd,
            IDC_SETUP_BTN_BROWSE as usize as _,
            hinst,
            null(),
        );
        if !btn_browse.is_null() {
            SendMessageW(btn_browse, WM_SETFONT, font_btn as usize, 1);
        }

        let edit_port = make_edit(
            &default_port.to_string(),
            34,
            190,
            120,
            28,
            IDC_SETUP_EDIT_PORT,
            ES_NUMBER as u32,
        );

        let chk_lbl = to_wide("Allow LAN network access (0.0.0.0)");
        let chk_lan = CreateWindowExW(
            0,
            btn_class.as_ptr(),
            chk_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            sc(176, s),
            sc(192, s),
            sc(300, s),
            sc(24, s),
            hwnd,
            IDC_SETUP_CHK_LAN as usize as _,
            hinst,
            null(),
        );
        if !chk_lan.is_null() {
            SendMessageW(chk_lan, WM_SETFONT, font_input as usize, 1);
            if default_lan {
                SendMessageW(chk_lan, BM_SETCHECK, BST_CHECKED, 0);
            }
        }

        let edit_pw1 = make_edit("", 34, 254, 452, 28, IDC_SETUP_EDIT_PW1, ES_PASSWORD as u32);
        let edit_pw2 = make_edit("", 34, 318, 452, 28, IDC_SETUP_EDIT_PW2, ES_PASSWORD as u32);

        let save_lbl = to_wide("Save && Start NoraNAS");
        let btn_save = CreateWindowExW(
            0,
            btn_class.as_ptr(),
            save_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            sc(18, s),
            sc(404, s),
            sc(344, s),
            sc(36, s),
            hwnd,
            IDC_SETUP_BTN_SAVE as usize as _,
            hinst,
            null(),
        );
        if !btn_save.is_null() {
            SendMessageW(btn_save, WM_SETFONT, font_btn as usize, 1);
        }

        let cancel_lbl = to_wide("Cancel");
        let btn_cancel = CreateWindowExW(
            0,
            btn_class.as_ptr(),
            cancel_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            sc(372, s),
            sc(404, s),
            sc(130, s),
            sc(36, s),
            hwnd,
            IDC_SETUP_BTN_CANCEL as usize as _,
            hinst,
            null(),
        );
        if !btn_cancel.is_null() {
            SendMessageW(btn_cancel, WM_SETFONT, font_btn as usize, 1);
        }

        SETUP_STATE.with(|slot| {
            *slot.borrow_mut() = Some(SetupState {
                edit_dir,
                edit_port,
                chk_lan,
                edit_pw1,
                edit_pw2,
                app_dir_norm,
                error_msg: String::new(),
                dpi_scale: s,
                font_title,
                font_subtitle,
                font_label,
                font_small,
                header_icon,
                result: None,
            });
        });

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetForegroundWindow(hwnd);
        SetFocus(edit_pw1);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        let out = SETUP_STATE.with(|slot| slot.borrow_mut().take().and_then(|st| st.result));

        cleanup_setup_resources();

        out
    }
}

// ============================================================================
// Running Control Panel Window + Close-to-Tray Lifecycle
// ============================================================================

fn hide_window_to_tray(hwnd: HWND) {
    unsafe {
        ShowWindow(hwnd, SW_HIDE);
    }
    UI_STATE.with(|slot| {
        if let Some(st) = slot.borrow().as_ref() {
            if let Some(ref tray) = st.tray {
                let _ = tray.set_visible(true);
            }
        }
    });
}

fn show_window_from_tray(hwnd: HWND) {
    UI_STATE.with(|slot| {
        if let Some(st) = slot.borrow().as_ref() {
            if let Some(ref tray) = st.tray {
                let _ = tray.set_visible(false);
            }
        }
    });
    unsafe {
        ShowWindow(hwnd, SW_RESTORE);
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        InvalidateRect(hwnd, null(), 1);
    }
}

fn exit_cleanly(restart: bool) -> ! {
    UI_STATE.with(|slot| {
        if let Some(st) = slot.borrow_mut().as_mut() {
            if let Some(ref tray) = st.tray {
                let _ = tray.set_visible(false);
            }
            st.tray = None;
        }
    });
    if restart {
        if let Ok(exe) = std::env::current_exe() {
            let mut cmd = Command::new(exe);
            cmd.env("NORANAS_RESTARTING", "1");
            cmd.creation_flags(CREATE_NO_WINDOW);
            if let Ok(cwd) = std::env::current_dir() {
                cmd.current_dir(cwd);
            }
            let _ = cmd.spawn();
        }
    }
    unsafe {
        PostQuitMessage(0);
    }
    std::process::exit(0);
}

unsafe fn paint_window(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    SetBkMode(hdc, TRANSPARENT as i32);

    UI_STATE.with(|slot| {
        let borrow = slot.borrow();
        let Some(st) = borrow.as_ref() else {
            return;
        };
        let s = st.dpi_scale;

        // 1. Light slate background
        fill_rect_color(
            hdc,
            &RECT {
                left: 0,
                top: 0,
                right: sc(520, s),
                bottom: sc(465, s),
            },
            rgb(248, 250, 252),
        );

        // 2. Deep Indigo top header banner
        fill_rect_color(
            hdc,
            &RECT {
                left: 0,
                top: 0,
                right: sc(520, s),
                bottom: sc(74, s),
            },
            rgb(30, 27, 75),
        );

        if !st.header_icon.is_null() {
            let ico_sz = sc(34, s);
            DrawIconEx(
                hdc,
                sc(20, s),
                sc(20, s),
                st.header_icon,
                ico_sz,
                ico_sz,
                0,
                null_mut(),
                DI_NORMAL,
            );
        }

        draw_text_line(
            hdc,
            st.font_title,
            rgb(255, 255, 255),
            &RECT {
                left: sc(66, s),
                top: sc(14, s),
                right: sc(360, s),
                bottom: sc(42, s),
            },
            "NoraNAS Server",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let subtitle = format!(
            "All-in-One Self-Hosted NAS Portal (V{})",
            crate::updater::CURRENT_VERSION
        );
        draw_text_line(
            hdc,
            st.font_subtitle,
            rgb(199, 210, 254),
            &RECT {
                left: sc(66, s),
                top: sc(42, s),
                right: sc(385, s),
                bottom: sc(62, s),
            },
            &subtitle,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        // Emerald RUNNING pill badge
        let badge_brush = CreateSolidBrush(rgb(6, 95, 70));
        let badge_pen = CreatePen(PS_SOLID, 1, rgb(16, 185, 129));
        let old_b = SelectObject(hdc, badge_brush as _);
        let old_p = SelectObject(hdc, badge_pen as _);
        RoundRect(
            hdc,
            sc(396, s),
            sc(23, s),
            sc(496, s),
            sc(50, s),
            sc(14, s),
            sc(14, s),
        );
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
        DeleteObject(badge_brush as _);
        DeleteObject(badge_pen as _);

        draw_text_line(
            hdc,
            st.font_badge,
            rgb(167, 243, 208),
            &RECT {
                left: sc(404, s),
                top: sc(23, s),
                right: sc(490, s),
                bottom: sc(50, s),
            },
            "\u{25CF} RUNNING",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        // 3. White Info Card
        let card_brush = CreateSolidBrush(rgb(255, 255, 255));
        let card_pen = CreatePen(PS_SOLID, 1, rgb(203, 213, 225));
        let old_cb = SelectObject(hdc, card_brush as _);
        let old_cp = SelectObject(hdc, card_pen as _);
        RoundRect(
            hdc,
            sc(18, s),
            sc(88, s),
            sc(498, s),
            sc(256, s),
            sc(10, s),
            sc(10, s),
        );
        SelectObject(hdc, old_cb);
        SelectObject(hdc, old_cp);
        DeleteObject(card_brush as _);
        DeleteObject(card_pen as _);

        let lan_display = if st.show_lan {
            st.lan_url.as_str()
        } else {
            "Localhost only (non-LAN mode)"
        };

        let mode_display = if st.is_admin {
            "Administrator (Auto-Sync SMB & Firewall Active)"
        } else {
            "Standard Mode (Run as Admin for Auto-Sync SMB)"
        };

        let rows: [(&str, &str); 5] = [
            ("Local URL", &st.local_url),
            ("LAN URL", lan_display),
            ("NAS Storage", &st.storage_dir),
            ("Database", &st.db_path),
            ("Server Mode", mode_display),
        ];

        let mut y = 100;
        for (idx, (label, value)) in rows.iter().enumerate() {
            draw_text_line(
                hdc,
                st.font_label,
                rgb(100, 116, 139),
                &RECT {
                    left: sc(32, s),
                    top: sc(y, s),
                    right: sc(138, s),
                    bottom: sc(y + 24, s),
                },
                label,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            let val_color = if idx == 0 || (idx == 1 && st.show_lan) {
                rgb(67, 56, 202)
            } else {
                rgb(15, 23, 42)
            };
            draw_text_line(
                hdc,
                st.font_value,
                val_color,
                &RECT {
                    left: sc(142, s),
                    top: sc(y, s),
                    right: sc(484, s),
                    bottom: sc(y + 24, s),
                },
                value,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            if idx < rows.len() - 1 {
                fill_rect_color(
                    hdc,
                    &RECT {
                        left: sc(32, s),
                        top: sc(y + 27, s),
                        right: sc(484, s),
                        bottom: sc(y + 28, s),
                    },
                    rgb(241, 245, 249),
                );
            }
            y += 30;
        }

        // 4. Status feedback strip
        draw_text_line(
            hdc,
            st.font_small,
            rgb(51, 65, 85),
            &RECT {
                left: sc(20, s),
                top: sc(264, s),
                right: sc(498, s),
                bottom: sc(284, s),
            },
            &st.status_line,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // 5. Footer hint
        draw_text_line(
            hdc,
            st.font_small,
            rgb(100, 116, 139),
            &RECT {
                left: sc(20, s),
                top: sc(416, s),
                right: sc(498, s),
                bottom: sc(440, s),
            },
            "Tip: Click Close (X) to minimize to System Tray - server keeps running in background.",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    });

    EndPaint(hwnd, &ps);
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_PAINT => {
            paint_window(hwnd);
            0
        }
        WM_CLOSE => {
            hide_window_to_tray(hwnd);
            0
        }
        WM_APP_SHOW_WINDOW => {
            show_window_from_tray(hwnd);
            0
        }
        WM_APP_HIDE_TO_TRAY => {
            hide_window_to_tray(hwnd);
            0
        }
        WM_APP_RESTART => {
            exit_cleanly(true);
        }
        WM_APP_EXIT => {
            exit_cleanly(false);
        }
        WM_APP_CHECK_UPDATE => {
            show_window_from_tray(hwnd);
            let mut should_start = false;
            UI_STATE.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    if !st.update_busy {
                        st.update_busy = true;
                        st.status_line = "Checking GitHub for updates...".to_string();
                        if !st.btn_update.is_null() {
                            let lbl = to_wide("Checking...");
                            SetWindowTextW(st.btn_update, lbl.as_ptr());
                            EnableWindow(st.btn_update, 0);
                        }
                        should_start = true;
                    }
                }
            });
            InvalidateRect(hwnd, null(), 0);
            if should_start {
                spawn_update_check(hwnd, false);
            }
            0
        }
        WM_APP_UPDATE_EVENT => {
            loop {
                let ev = PENDING_UPDATE_EVENT
                    .get()
                    .and_then(|m| m.lock().ok().and_then(|mut g| g.pop_front()));
                let Some(ev) = ev else {
                    break;
                };
                match ev {
                    UpdateUiEvent::CheckDone { result, silent } => {
                        UI_STATE.with(|slot| {
                            if let Some(st) = slot.borrow_mut().as_mut() {
                                st.update_busy = false;
                                if !st.btn_update.is_null() {
                                    EnableWindow(st.btn_update, 1);
                                }
                                match result {
                                    Ok(info) if info.update_available => {
                                        let btn_txt = format!("Update Now (V{})", info.latest_version);
                                        if !st.btn_update.is_null() {
                                            let w = to_wide(&btn_txt);
                                            SetWindowTextW(st.btn_update, w.as_ptr());
                                        }
                                        st.status_line = format!(
                                            "Update available: V{} (installed V{}). Click Update Now!",
                                            info.latest_version, info.current_version
                                        );
                                        st.available_update = Some(info);
                                    }
                                    Ok(info) => {
                                        let btn_txt = format!("Check Update (V{})", info.current_version);
                                        if !st.btn_update.is_null() {
                                            let w = to_wide(&btn_txt);
                                            SetWindowTextW(st.btn_update, w.as_ptr());
                                        }
                                        st.available_update = None;
                                        if !silent {
                                            st.status_line = format!(
                                                "NoraNAS is up to date (V{}).",
                                                info.current_version
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        let btn_txt =
                                            format!("Check Update (V{})", crate::updater::CURRENT_VERSION);
                                        if !st.btn_update.is_null() {
                                            let w = to_wide(&btn_txt);
                                            SetWindowTextW(st.btn_update, w.as_ptr());
                                        }
                                        if !silent {
                                            st.status_line = format!("Update check failed: {}", err);
                                        }
                                    }
                                }
                            }
                        });
                        InvalidateRect(hwnd, null(), 0);
                    }
                    UpdateUiEvent::ApplyDone(res) => match res {
                        Ok(()) => {
                            exit_cleanly(false);
                        }
                        Err(err) => {
                            UI_STATE.with(|slot| {
                                if let Some(st) = slot.borrow_mut().as_mut() {
                                    st.update_busy = false;
                                    if !st.btn_update.is_null() {
                                        EnableWindow(st.btn_update, 1);
                                        let lbl = match st.available_update.as_ref() {
                                            Some(u) => format!("Update Now (V{})", u.latest_version),
                                            None => format!(
                                                "Check Update (V{})",
                                                crate::updater::CURRENT_VERSION
                                            ),
                                        };
                                        let w = to_wide(&lbl);
                                        SetWindowTextW(st.btn_update, w.as_ptr());
                                    }
                                    st.status_line = format!("Update failed: {}", err);
                                }
                            });
                            InvalidateRect(hwnd, null(), 0);
                        }
                    },
                }
            }
            0
        }
        WM_COMMAND => {
            let cmd_id = (wparam & 0xFFFF) as u16;
            match cmd_id {
                IDC_BTN_OPEN_WEB => {
                    UI_STATE.with(|slot| {
                        if let Some(st) = slot.borrow_mut().as_mut() {
                            let portal_url = format!("{}/portal", st.local_url.trim_end_matches('/'));
                            open_url_in_browser(&portal_url);
                            st.status_line = format!("Opening {} in browser...", portal_url);
                        }
                    });
                    InvalidateRect(hwnd, null(), 0);
                }
                IDC_BTN_OPEN_DIR => {
                    UI_STATE.with(|slot| {
                        if let Some(st) = slot.borrow_mut().as_mut() {
                            open_folder_in_explorer(&st.storage_dir);
                            st.status_line = "Opening storage folder in Explorer...".to_string();
                        }
                    });
                    InvalidateRect(hwnd, null(), 0);
                }
                IDC_BTN_COPY_URL => {
                    let url_to_copy = UI_STATE.with(|slot| {
                        slot.borrow()
                            .as_ref()
                            .map(|st| {
                                if st.show_lan {
                                    st.lan_url.clone()
                                } else {
                                    st.local_url.clone()
                                }
                            })
                            .unwrap_or_default()
                    });
                    let copied = copy_text_to_clipboard(hwnd, &url_to_copy);
                    UI_STATE.with(|slot| {
                        if let Some(st) = slot.borrow_mut().as_mut() {
                            st.status_line = if copied {
                                format!("Copied to clipboard: {}", url_to_copy)
                            } else {
                                "Failed to copy URL to clipboard.".to_string()
                            };
                        }
                    });
                    InvalidateRect(hwnd, null(), 0);
                }
                IDC_BTN_UPDATE => {
                    enum Action {
                        Check,
                        Apply(crate::updater::UpdateInfo),
                        OpenRelease(String),
                        Busy,
                    }
                    let act = UI_STATE.with(|slot| {
                        let mut borrow = slot.borrow_mut();
                        let Some(st) = borrow.as_mut() else {
                            return Action::Busy;
                        };
                        if st.update_busy {
                            return Action::Busy;
                        }
                        if let Some(info) = st.available_update.clone() {
                            if info.download_url.is_some() {
                                st.update_busy = true;
                                st.status_line = format!(
                                    "Downloading NoraNAS V{}... please wait.",
                                    info.latest_version
                                );
                                if !st.btn_update.is_null() {
                                    let w = to_wide("Downloading...");
                                    SetWindowTextW(st.btn_update, w.as_ptr());
                                    EnableWindow(st.btn_update, 0);
                                }
                                Action::Apply(info)
                            } else {
                                st.status_line = format!(
                                    "Opening GitHub release page V{}...",
                                    info.latest_version
                                );
                                Action::OpenRelease(info.release_url)
                            }
                        } else {
                            st.update_busy = true;
                            st.status_line = "Checking GitHub for updates...".to_string();
                            if !st.btn_update.is_null() {
                                let w = to_wide("Checking...");
                                SetWindowTextW(st.btn_update, w.as_ptr());
                                EnableWindow(st.btn_update, 0);
                            }
                            Action::Check
                        }
                    });
                    InvalidateRect(hwnd, null(), 0);
                    match act {
                        Action::Check => spawn_update_check(hwnd, false),
                        Action::Apply(info) => spawn_update_apply(hwnd, info),
                        Action::OpenRelease(url) => open_url_in_browser(&url),
                        Action::Busy => {}
                    }
                }
                IDC_BTN_HIDE_TRAY => {
                    hide_window_to_tray(hwnd);
                }
                IDC_BTN_EXIT => {
                    exit_cleanly(false);
                }
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Runs the native Windows Control Panel Window + System Tray message loop on the main thread.
pub fn run_windows_ui(cfg: WindowsUiConfig) {
    let local_url = format!("http://127.0.0.1:{}", cfg.port);
    let lan_ip = crate::samba::detect_lan_ips()
        .into_iter()
        .find(|ip| !ip.starts_with("127."));
    let show_lan = lan_ip
        .as_deref()
        .map(|ip| cfg.host == "0.0.0.0" || cfg.host == ip)
        .unwrap_or(false);
    let lan_url = lan_ip
        .as_ref()
        .map(|ip| format!("http://{}:{}", ip, cfg.port))
        .unwrap_or_else(|| local_url.clone());

    let storage_display = strip_windows_verbatim(
        &std::fs::canonicalize(&cfg.storage_dir)
            .unwrap_or(cfg.storage_dir)
            .to_string_lossy(),
    );
    let db_display = strip_windows_verbatim(
        &std::fs::canonicalize(&cfg.db_path)
            .unwrap_or(cfg.db_path)
            .to_string_lossy(),
    );

    // Build System Tray menu
    let menu = Menu::new();
    let item_show = MenuItem::new("Show NoraNAS Window", true, None);
    let item_open = MenuItem::new(format!("Open Web Dashboard ({})", local_url), true, None);
    let item_lan = if show_lan {
        Some(MenuItem::new(format!("Open LAN ({})", lan_url), true, None))
    } else {
        None
    };
    let item_update = MenuItem::new("Check for Updates...", true, None);
    let item_restart = MenuItem::new("Restart NoraNAS", true, None);
    let item_exit = MenuItem::new("Exit NoraNAS", true, None);

    let _ = menu.append(&item_show);
    let _ = menu.append(&item_open);
    if let Some(ref lan_item) = item_lan {
        let _ = menu.append(lan_item);
    }
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_update);
    let _ = menu.append(&item_restart);
    let _ = menu.append(&item_exit);

    let show_id = item_show.id().clone();
    let open_id = item_open.id().clone();
    let lan_id = item_lan.as_ref().map(|i| i.id().clone());
    let update_id = item_update.id().clone();
    let restart_id = item_restart.id().clone();
    let exit_id = item_exit.id().clone();

    let local_for_menu = local_url.clone();
    let lan_for_menu = lan_url.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let hwnd = MAIN_HWND.load(Ordering::SeqCst) as HWND;
        if event.id == show_id {
            if !hwnd.is_null() {
                unsafe { PostMessageW(hwnd, WM_APP_SHOW_WINDOW, 0, 0) };
            }
        } else if event.id == open_id {
            open_url_in_browser(&format!("{}/portal", local_for_menu.trim_end_matches('/')));
        } else if lan_id.as_ref().is_some_and(|id| *id == event.id) {
            open_url_in_browser(&format!("{}/portal", lan_for_menu.trim_end_matches('/')));
        } else if event.id == update_id {
            if !hwnd.is_null() {
                unsafe { PostMessageW(hwnd, WM_APP_CHECK_UPDATE, 0, 0) };
            }
        } else if event.id == restart_id {
            if !hwnd.is_null() {
                unsafe { PostMessageW(hwnd, WM_APP_RESTART, 0, 0) };
            } else {
                exit_cleanly(true);
            }
        } else if event.id == exit_id {
            if !hwnd.is_null() {
                unsafe { PostMessageW(hwnd, WM_APP_EXIT, 0, 0) };
            } else {
                exit_cleanly(false);
            }
        }
    }));

    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if let TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } = event
        {
            let hwnd = MAIN_HWND.load(Ordering::SeqCst) as HWND;
            if !hwnd.is_null() {
                unsafe { PostMessageW(hwnd, WM_APP_SHOW_WINDOW, 0, 0) };
            }
        }
    }));

    let tray = match TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(format!("NoraNAS ({})", local_url))
        .with_icon(load_tray_icon())
        .build()
    {
        Ok(t) => {
            let _ = t.set_visible(cfg.start_minimized);
            Some(t)
        }
        Err(err) => {
            tracing::error!("Failed to create Windows System Tray icon: {}", err);
            None
        }
    };

    unsafe {
        let s = get_dpi_scale();
        let hinst: HMODULE = GetModuleHandleW(null());
        let icon_res: *const u16 = std::ptr::without_provenance(1);
        let icon_big = LoadImageW(
            hinst,
            icon_res,
            IMAGE_ICON,
            sc(32, s),
            sc(32, s),
            LR_DEFAULTCOLOR,
        ) as HICON;
        let icon_small = LoadImageW(
            hinst,
            icon_res,
            IMAGE_ICON,
            sc(16, s),
            sc(16, s),
            LR_DEFAULTCOLOR,
        ) as HICON;
        let header_icon = LoadImageW(
            hinst,
            icon_res,
            IMAGE_ICON,
            sc(34, s),
            sc(34, s),
            LR_DEFAULTCOLOR,
        ) as HICON;

        let font_title = make_font(15, 700, s);
        let font_subtitle = make_font(9, 400, s);
        let font_badge = make_font(9, 700, s);
        let font_label = make_font(9, 600, s);
        let font_value = make_font(9, 400, s);
        let font_small = make_font(8, 400, s);
        let font_btn = make_font(9, 600, s);

        let class_w = to_wide(CONTROL_CLASS_NAME);
        let title_w = to_wide(&format!("NoraNAS V{} - All-in-One Self-Hosted NAS Portal", crate::updater::CURRENT_VERSION));

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: icon_big,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_w.as_ptr(),
            hIconSm: icon_small,
        };
        RegisterClassExW(&wc);

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: sc(516, s),
            bottom: sc(448, s),
        };
        AdjustWindowRectEx(&mut rect, style, 0, 0);
        let win_w = rect.right - rect.left;
        let win_h = rect.bottom - rect.top;
        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - win_w) / 2).max(20);
        let pos_y = ((screen_h - win_h) / 2).max(20);

        let is_admin = crate::windows_smb::is_windows_admin();
        UI_STATE.with(|slot| {
            *slot.borrow_mut() = Some(UiState {
                local_url: local_url.clone(),
                lan_url: lan_url.clone(),
                show_lan,
                is_admin,
                storage_dir: storage_display,
                db_path: db_display,
                status_line: "Server is ready. Click Open Web Dashboard to begin.".to_string(),
                btn_update: null_mut(),
                update_busy: false,
                available_update: None,
                dpi_scale: s,
                font_title,
                font_subtitle,
                font_badge,
                font_label,
                font_value,
                font_small,
                header_icon,
                tray,
            });
        });

        let hwnd = CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            style,
            pos_x,
            pos_y,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );

        if hwnd.is_null() {
            tracing::error!("Failed to create Windows Control Panel window");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
        MAIN_HWND.store(hwnd as isize, Ordering::SeqCst);

        let btn_class = to_wide("BUTTON");
        let add_btn = |text: &str, x: i32, y: i32, w: i32, h: i32, id: u16, is_default: bool| -> HWND {
            let lbl = to_wide(text);
            let btn_style = WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | if is_default {
                    BS_DEFPUSHBUTTON as u32
                } else {
                    BS_PUSHBUTTON as u32
                };
            let b = CreateWindowExW(
                0,
                btn_class.as_ptr(),
                lbl.as_ptr(),
                btn_style,
                sc(x, s),
                sc(y, s),
                sc(w, s),
                sc(h, s),
                hwnd,
                id as usize as _,
                hinst,
                null(),
            );
            if !b.is_null() {
                SendMessageW(b, WM_SETFONT, font_btn as usize, 1);
            }
            b
        };

        add_btn("Open Web Dashboard", 18, 290, 186, 36, IDC_BTN_OPEN_WEB, true);
        add_btn("Open Storage Folder", 214, 290, 152, 36, IDC_BTN_OPEN_DIR, false);
        add_btn("Copy URL", 376, 290, 122, 36, IDC_BTN_COPY_URL, false);

        let update_lbl = format!("Check Update (V{})", crate::updater::CURRENT_VERSION);
        let btn_update = add_btn(&update_lbl, 18, 334, 235, 34, IDC_BTN_UPDATE, false);
        add_btn("Hide to System Tray", 263, 334, 235, 34, IDC_BTN_HIDE_TRAY, false);
        add_btn("Stop && Exit Server", 18, 376, 480, 32, IDC_BTN_EXIT, false);

        UI_STATE.with(|slot| {
            if let Some(st) = slot.borrow_mut().as_mut() {
                st.btn_update = btn_update;
            }
        });

        // Silent background GitHub Release check on startup (unless disabled in tests)
        if std::env::var("NORANAS_NO_UPDATE_CHECK").unwrap_or_default() != "1" {
            let hwnd_bg = hwnd as isize;
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let result = crate::updater::check_for_update_blocking();
                post_update_event(
                    hwnd_bg,
                    UpdateUiEvent::CheckDone {
                        result,
                        silent: true,
                    },
                );
            });
        }

        if cfg.start_minimized {
            ShowWindow(hwnd, SW_HIDE);
        } else {
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            SetForegroundWindow(hwnd);
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        for f in [
            font_title,
            font_subtitle,
            font_badge,
            font_label,
            font_value,
            font_small,
            font_btn,
        ] {
            if !f.is_null() {
                DeleteObject(f as _);
            }
        }
        if !header_icon.is_null() {
            DestroyIcon(header_icon);
        }
    }
}
