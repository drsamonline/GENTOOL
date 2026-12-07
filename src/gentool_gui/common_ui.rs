//! Modern Windows 10 Style Win32 UI Framework
//! Clean-room Win32 control wrapper for gentool (MIT License)

#![allow(non_snake_case, dead_code)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

pub type HWND = usize;
pub type HINSTANCE = usize;
pub type HDC = usize;
pub type HFONT = usize;
pub type HBRUSH = usize;
pub type HPEN = usize;
pub type LRESULT = isize;
pub type UINT = u32;
pub type WPARAM = usize;
pub type LPARAM = isize;

pub const WS_OVERLAPPED: u32 = 0x00000000;
pub const WS_POPUP: u32 = 0x80000000;
pub const WS_CHILD: u32 = 0x40000000;
pub const WS_MINIMIZE: u32 = 0x20000000;
pub const WS_VISIBLE: u32 = 0x10000000;
pub const WS_DISABLED: u32 = 0x08000000;
pub const WS_CLIPSIBLINGS: u32 = 0x04000000;
pub const WS_CLIPCHILDREN: u32 = 0x02000000;
pub const WS_MAXIMIZE: u32 = 0x01000000;
pub const WS_CAPTION: u32 = 0x00C00000;
pub const WS_BORDER: u32 = 0x00800000;
pub const WS_DLGFRAME: u32 = 0x00400000;
pub const WS_VSCROLL: u32 = 0x00200000;
pub const WS_HSCROLL: u32 = 0x00100000;
pub const WS_SYSMENU: u32 = 0x00080000;
pub const WS_THICKFRAME: u32 = 0x00040000;
pub const WS_MINIMIZEBOX: u32 = 0x00020000;
pub const WS_MAXIMIZEBOX: u32 = 0x00010000;
pub const WS_OVERLAPPEDWINDOW: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
pub const WS_EX_CLIENTEDGE: u32 = 0x00000200;

pub const BS_PUSHBUTTON: u32 = 0x00000000;
pub const BS_CHECKBOX: u32 = 0x00000002;
pub const BS_AUTOCHECKBOX: u32 = 0x00000003;
pub const BS_GROUPBOX: u32 = 0x00000007;
pub const BS_AUTORADIOBUTTON: u32 = 0x00000009;
pub const BS_OWNERDRAW: u32 = 0x0000000B;
pub const BS_FLAT: u32 = 0x00008000;

pub const ES_LEFT: u32 = 0x0000;
pub const ES_MULTILINE: u32 = 0x0004;
pub const ES_AUTOVSCROLL: u32 = 0x0040;
pub const ES_AUTOHSCROLL: u32 = 0x0080;
pub const ES_READONLY: u32 = 0x0800;

pub const CBS_DROPDOWN: u32 = 0x0002;
pub const CBS_DROPDOWNLIST: u32 = 0x0003;
pub const CBS_AUTOHSCROLL: u32 = 0x0040;

pub const SS_LEFT: u32 = 0x00000000;
pub const SS_CENTER: u32 = 0x00000001;
pub const SS_RIGHT: u32 = 0x00000002;

pub const WM_CREATE: u32 = 0x0001;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_DRAWITEM: u32 = 0x002B;
pub const WM_SETFONT: u32 = 0x0030;
pub const WM_GETFONT: u32 = 0x0031;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_NOTIFY: u32 = 0x004E;
pub const WM_DROPFILES: u32 = 0x0233;
pub const WM_CTLCOLORMSGBOX: u32 = 0x0132;
pub const WM_CTLCOLOREDIT: u32 = 0x0133;
pub const WM_CTLCOLORLISTBOX: u32 = 0x0134;
pub const WM_CTLCOLORBTN: u32 = 0x0135;
pub const WM_CTLCOLORDLG: u32 = 0x0136;
pub const WM_CTLCOLORSTATIC: u32 = 0x0138;

pub const ODT_BUTTON: u32 = 4;
pub const ODS_SELECTED: u32 = 0x0001;
pub const ODS_GRAYED: u32 = 0x0002;
pub const ODS_DISABLED: u32 = 0x0004;
pub const ODS_CHECKED: u32 = 0x0008;
pub const ODS_FOCUS: u32 = 0x0010;

pub const DT_TOP: u32 = 0x00000000;
pub const DT_LEFT: u32 = 0x00000000;
pub const DT_CENTER: u32 = 0x00000001;
pub const DT_RIGHT: u32 = 0x00000002;
pub const DT_VCENTER: u32 = 0x00000004;
pub const DT_BOTTOM: u32 = 0x00000008;
pub const DT_WORDBREAK: u32 = 0x00000010;
pub const DT_SINGLELINE: u32 = 0x00000020;

pub const CB_ADDSTRING: u32 = 0x0143;
pub const CB_SETCURSEL: u32 = 0x014E;
pub const CB_GETCURSEL: u32 = 0x0147;
pub const CB_GETLBTEXT: u32 = 0x0148;
pub const CB_GETLBTEXTLEN: u32 = 0x0149;

pub const BM_GETCHECK: u32 = 0x00F0;
pub const BM_SETCHECK: u32 = 0x00F1;
pub const BST_UNCHECKED: usize = 0;
pub const BST_CHECKED: usize = 1;
pub const BST_INDETERMINATE: usize = 2;

pub const EM_SETSEL: u32 = 0x00B1;
pub const EM_REPLACESEL: u32 = 0x00C2;
pub const EM_SCROLLCARET: u32 = 0x00B7;

pub const SB_SETTEXTW: u32 = 0x040B;

pub const PM_NOREMOVE: u32 = 0x0000;
pub const PM_REMOVE: u32 = 0x0001;

pub const BN_CLICKED: u16 = 0;
pub const CBN_SELCHANGE: u16 = 1;
pub const CBN_DROPDOWN: u16 = 7;
pub const CBN_CLOSEUP: u16 = 8;

pub const NM_CLICK: u32 = 0u32.wrapping_sub(2);
pub const NM_DBLCLK: u32 = 0u32.wrapping_sub(3);
pub const NM_RCLICK: u32 = 0u32.wrapping_sub(5);
pub const TPM_RIGHTBUTTON: u32 = 0x0002;
pub const TPM_RETURNCMD: u32 = 0x0100;
pub const LVN_ITEMCHANGED: u32 = 0u32.wrapping_sub(101);
pub const TCN_SELCHANGE: u32 = 0u32.wrapping_sub(551);

pub const TCM_FIRST: u32 = 0x1300;
pub const TCM_GETITEMCOUNT: u32 = TCM_FIRST + 4;
pub const TCM_DELETEALLITEMS: u32 = TCM_FIRST + 9;
pub const TCM_GETCURSEL: u32 = TCM_FIRST + 11;
pub const TCM_SETCURSEL: u32 = TCM_FIRST + 12;
pub const TCM_INSERTITEMW: u32 = TCM_FIRST + 62;
pub const TCIF_TEXT: u32 = 0x0001;

#[repr(C)]
pub struct TCITEMW {
    pub mask: u32,
    pub dwState: u32,
    pub dwStateMask: u32,
    pub pszText: *mut u16,
    pub cchTextMax: i32,
    pub iImage: i32,
    pub lParam: isize,
}

#[repr(C)]
pub struct NMHDR {
    pub hwndFrom: HWND,
    pub idFrom: usize,
    pub code: u32,
}

pub const MF_STRING: u32 = 0x00000000;
pub const MF_POPUP: u32 = 0x00000010;
pub const MF_SEPARATOR: u32 = 0x00000800;
pub const MF_BYCOMMAND: u32 = 0x00000000;
pub const MF_CHECKED: u32 = 0x00000008;
pub const MF_UNCHECKED: u32 = 0x00000000;
pub const MF_ENABLED: u32 = 0x00000000;
pub const MF_GRAYED: u32 = 0x00000001;
pub const MF_DISABLED: u32 = 0x00000002;

pub const IDM_FILE_OPEN: usize = 9001;
pub const IDM_FILE_SAVE: usize = 9002;
pub const IDM_FILE_EXIT: usize = 9003;
pub const IDM_EDIT_COPY: usize = 9004;
pub const IDM_EDIT_CLEAR: usize = 9005;
pub const IDM_VIEW_REFRESH: usize = 9006;
pub const IDM_HELP_ABOUT: usize = 9007;

// Common Controls & ListView
pub const ICC_LISTVIEW_CLASSES: u32 = 0x00000001;
pub const ICC_BAR_CLASSES: u32 = 0x00000004;
pub const ICC_TAB_CLASSES: u32 = 0x00000008;
pub const ICC_PROGRESS_CLASS: u32 = 0x00000020;

pub const LVS_REPORT: u32 = 0x0001;
pub const LVS_SINGLESEL: u32 = 0x0004;
pub const LVS_SHOWSELALWAYS: u32 = 0x0008;

pub const LVM_FIRST: u32 = 0x1000;
pub const LVM_INSERTCOLUMNW: u32 = LVM_FIRST + 97;
pub const LVM_INSERTITEMW: u32 = LVM_FIRST + 77;
pub const LVM_SETITEMTEXTW: u32 = LVM_FIRST + 116;
pub const LVM_DELETEALLITEMS: u32 = LVM_FIRST + 9;
pub const LVM_DELETECOLUMN: u32 = LVM_FIRST + 28;
pub const LVM_GETNEXTITEM: u32 = LVM_FIRST + 12;
pub const LVM_GETITEMTEXTW: u32 = LVM_FIRST + 115;
pub const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = LVM_FIRST + 54;
pub const LVS_EX_FULLROWSELECT: u32 = 0x00000020;
pub const LVS_EX_GRIDLINES: u32 = 0x00000001;

pub const LVCF_FMT: u32 = 0x0001;
pub const LVCF_WIDTH: u32 = 0x0002;
pub const LVCF_TEXT: u32 = 0x0004;
pub const LVCF_SUBITEM: u32 = 0x0008;

pub const LVIF_TEXT: u32 = 0x0001;
pub const LVIF_IMAGE: u32 = 0x0002;
pub const LVIF_PARAM: u32 = 0x0004;
pub const LVIF_STATE: u32 = 0x0008;

pub const PBM_SETRANGE32: u32 = 0x0406;
pub const PBM_SETPOS: u32 = 0x0402;
pub const PBM_GETPOS: u32 = 0x0408;
pub const PBS_SMOOTH: u32 = 0x01;
pub const PBS_MARQUEE: u32 = 0x08;

#[repr(C)]
pub struct INITCOMMONCONTROLSEX {
    pub dwSize: u32,
    pub dwICC: u32,
}

#[repr(C)]
pub struct LVCOLUMNW {
    pub mask: u32,
    pub fmt: i32,
    pub cx: i32,
    pub pszText: *mut u16,
    pub cchTextMax: i32,
    pub iSubItem: i32,
    pub iImage: i32,
    pub iOrder: i32,
    pub cxMin: i32,
    pub cxDefault: i32,
    pub cxIdeal: i32,
}

#[repr(C)]
pub struct LVITEMW {
    pub mask: u32,
    pub iItem: i32,
    pub iSubItem: i32,
    pub state: u32,
    pub stateMask: u32,
    pub pszText: *mut u16,
    pub cchTextMax: i32,
    pub iImage: i32,
    pub lParam: isize,
    pub iIndent: i32,
    pub iGroupId: i32,
    pub cColumns: u32,
    pub puColumns: *mut u32,
    pub piColFmt: *mut i32,
    pub iGroup: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
pub struct PAINTSTRUCT {
    pub hdc: HDC,
    pub fErase: i32,
    pub rcPaint: RECT,
    pub fRestore: i32,
    pub fIncUpdate: i32,
    pub rgbReserved: [u8; 32],
}

#[repr(C)]
pub struct DRAWITEMSTRUCT {
    pub CtlType: UINT,
    pub CtlID: UINT,
    pub itemID: UINT,
    pub itemAction: UINT,
    pub itemState: UINT,
    pub hwndItem: HWND,
    pub hDC: HDC,
    pub rcItem: RECT,
    pub itemData: usize,
}

#[repr(C)]
pub struct WNDCLASSEXW {
    pub cbSize: UINT,
    pub style: UINT,
    pub lpfnWndProc: Option<unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT>,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: HINSTANCE,
    pub hIcon: usize,
    pub hCursor: usize,
    pub hbrBackground: usize,
    pub lpszMenuName: *const u16,
    pub lpszClassName: *const u16,
    pub hIconSm: usize,
}

#[repr(C)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: UINT,
    pub wParam: WPARAM,
    pub lParam: LPARAM,
    pub time: u32,
    pub pt_x: i32,
    pub pt_y: i32,
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
pub struct OPENFILENAMEW {
    pub lStructSize: u32,
    pub hwndOwner: HWND,
    pub hInstance: HINSTANCE,
    pub lpstrFilter: *const u16,
    pub lpstrCustomFilter: *mut u16,
    pub nMaxCustFilter: u32,
    pub nFilterIndex: u32,
    pub lpstrFile: *mut u16,
    pub nMaxFile: u32,
    pub lpstrFileTitle: *mut u16,
    pub nMaxFileTitle: u32,
    pub lpstrInitialDir: *const u16,
    pub lpstrTitle: *const u16,
    pub Flags: u32,
    pub nFileOffset: u16,
    pub nFileExtension: u16,
    pub lpstrDefExt: *const u16,
    pub lCustData: usize,
    pub lpfnHook: usize,
    pub lpTemplateName: *const u16,
    pub pvReserved: *mut std::ffi::c_void,
    pub dwReserved: u32,
    pub FlagsEx: u32,
}

#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> u16;
    /// System DPI awareness. Declaring it stops Windows bitmap-stretching the
    /// whole window on a scaled display; `dpi_scale_factor()` then sizes fonts
    /// and metrics to match. Present since Windows Vista.
    pub fn SetProcessDPIAware() -> i32;
    /// Session DPI, Windows 10 1607+. Returns 0 on older builds.
    pub fn GetDpiForSystem() -> u32;
    pub fn CreateWindowExW(
        dwExStyle: u32, lpClassName: *const u16, lpWindowName: *const u16,
        dwStyle: u32, X: i32, Y: i32, nWidth: i32, nHeight: i32,
        hWndParent: HWND, hMenu: usize, hInstance: HINSTANCE, lpParam: *mut std::ffi::c_void,
    ) -> HWND;
    pub fn ShowWindow(hWnd: HWND, nCmdShow: i32) -> i32;
    pub fn UpdateWindow(hWnd: HWND) -> i32;
    pub fn DefWindowProcW(hWnd: HWND, Msg: UINT, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    pub fn DestroyWindow(hWnd: HWND) -> i32;
    pub fn PostQuitMessage(nExitCode: i32);
    pub fn PeekMessageW(lpMsg: *mut MSG, hWnd: HWND, wMsgFilterMin: UINT, wMsgFilterMax: UINT, wRemoveMsg: UINT) -> i32;
    pub fn GetMessageW(lpMsg: *mut MSG, hWnd: HWND, wMsgFilterMin: UINT, wMsgFilterMax: UINT) -> i32;
    pub fn TranslateMessage(lpMsg: *const MSG) -> i32;
    pub fn DispatchMessageW(lpMsg: *const MSG) -> LRESULT;
    pub fn PostMessageW(hWnd: HWND, Msg: UINT, wParam: WPARAM, lParam: LPARAM) -> i32;
    pub fn SendMessageW(hWnd: HWND, Msg: UINT, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    pub fn SetWindowTextW(hWnd: HWND, lpString: *const u16) -> i32;
    pub fn GetWindowTextW(hWnd: HWND, lpString: *mut u16, nMaxCount: i32) -> i32;
    pub fn GetWindowTextLengthW(hWnd: HWND) -> i32;
    pub fn BeginPaint(hWnd: HWND, lpPaint: *mut PAINTSTRUCT) -> HDC;
    pub fn EndPaint(hWnd: HWND, lpPaint: *const PAINTSTRUCT) -> i32;
    pub fn FillRect(hDC: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
    pub fn FrameRect(hDC: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
    pub fn DrawTextW(hDC: HDC, lpchText: *const u16, cchText: i32, lprc: *mut RECT, format: UINT) -> i32;
    pub fn DrawFocusRect(hDC: HDC, lprc: *const RECT) -> i32;
    pub fn InvalidateRect(hWnd: HWND, lpRect: *const RECT, bErase: i32) -> i32;
    pub fn GetClientRect(hWnd: HWND, lpRect: *mut RECT) -> i32;
    pub fn MoveWindow(hWnd: HWND, X: i32, Y: i32, nWidth: i32, nHeight: i32, bRepaint: i32) -> i32;
    pub fn SetWindowPos(hWnd: HWND, hWndInsertAfter: HWND, X: i32, Y: i32, cx: i32, cy: i32, uFlags: UINT) -> i32;
    pub fn MessageBoxW(hWnd: HWND, lpText: *const u16, lpCaption: *const u16, uType: UINT) -> i32;
    pub fn EnableWindow(hWnd: HWND, bEnable: i32) -> i32;
    pub fn SetActiveWindow(hWnd: HWND) -> HWND;
    pub fn SetForegroundWindow(hWnd: HWND) -> i32;
    pub fn SetFocus(hWnd: HWND) -> HWND;

    // Menus
    pub fn CreateMenu() -> usize;
    pub fn CreatePopupMenu() -> usize;
    pub fn AppendMenuW(hMenu: usize, uFlags: u32, uIDNewItem: usize, lpNewItem: *const u16) -> i32;
    pub fn SetMenu(hWnd: HWND, hMenu: usize) -> i32;
    pub fn DrawMenuBar(hWnd: HWND) -> i32;
    pub fn GetCursorPos(lpPoint: *mut POINT) -> i32;
    pub fn TrackPopupMenu(hMenu: usize, uFlags: u32, x: i32, y: i32, nReserved: i32, hWnd: HWND, prcRect: *const RECT) -> i32;
    pub fn DestroyMenu(hMenu: usize) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn CreateSolidBrush(color: u32) -> HBRUSH;
    pub fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> usize;
    pub fn RoundRect(hdc: HDC, left: i32, top: i32, right: i32, bottom: i32, width: i32, height: i32) -> i32;
    pub fn DeleteObject(ho: usize) -> i32;
    pub fn SelectObject(hdc: HDC, h: usize) -> usize;
    pub fn SetTextColor(hdc: HDC, color: u32) -> u32;
    pub fn SetBkColor(hdc: HDC, color: u32) -> u32;
    pub fn SetBkMode(hdc: HDC, mode: i32) -> i32;
    pub fn CreateFontW(
        cHeight: i32, cWidth: i32, cEscapement: i32, cOrientation: i32, cWeight: i32,
        bItalic: u32, bUnderline: u32, bStrikeOut: u32, iCharSet: u32,
        iOutPrecision: u32, iClipPrecision: u32, iQuality: u32, iPitchAndFamily: u32,
        pszFaceName: *const u16,
    ) -> HFONT;
}

#[link(name = "comctl32")]
extern "system" {
    pub fn InitCommonControlsEx(picce: *const INITCOMMONCONTROLSEX) -> i32;
}

#[link(name = "comdlg32")]
extern "system" {
    pub fn GetOpenFileNameW(lpofn: *mut OPENFILENAMEW) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    pub fn DragAcceptFiles(hWnd: HWND, fAccept: i32);
    pub fn DragQueryFileW(hDrop: usize, iFile: UINT, lpszFile: *mut u16, cch: UINT) -> UINT;
    pub fn DragFinish(hDrop: usize);
}

pub fn ensure_common_controls_initialized() {
    let mut icce = INITCOMMONCONTROLSEX {
        dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_TAB_CLASSES | ICC_PROGRESS_CLASS,
    };
    unsafe {
        InitCommonControlsEx(&mut icce);
    }
}

pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn from_wide(ptr: *const u16) -> String {
    if ptr.is_null() { return String::new(); }
    unsafe {
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }
}

pub fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Danger,
    Success,
    Warning,
}

pub struct Win10Theme {
    pub theme_id: usize,
    pub font_regular: HFONT,
    pub font_semibold: HFONT,
    pub font_title: HFONT,
    pub font_mono: HFONT,
    pub font_book: HFONT,
    pub font_book_bold: HFONT,
    pub bg_brush: HBRUSH,
    pub header_brush: HBRUSH,
    pub log_bg_brush: HBRUSH,
    pub book_brush: HBRUSH,
    pub aero_bg_brush: HBRUSH,
    pub header_grad_top: u32,
    pub header_grad_bottom: u32,
    pub header_title_color: u32,
    pub header_subtitle_color: u32,
    pub header_badge_bg: u32,
    pub header_badge_text: u32,
    pub book_text_color: u32,
}

/// DPI scale factor for this session: 1.0 at 96 DPI, 1.5 at 144 DPI.
///
/// The process declares system DPI awareness at startup, so Windows stops
/// bitmap-stretching the window and these values are the only thing that makes
/// the UI proportionate. Clamped to 1.0..=3.0 so a bogus reading cannot produce
/// a zero-sized font.
pub fn dpi_scale_factor() -> f64 {
    unsafe {
        let dpi = GetDpiForSystem();
        if dpi == 0 {
            return 1.0;
        }
        (dpi as f64 / 96.0).clamp(1.0, 3.0)
    }
}

/// Convert a logical pixel value to physical pixels at the session DPI.
pub fn dpi_scale(logical: i32) -> i32 {
    let scaled = (logical as f64 * dpi_scale_factor()).round();
    (scaled as i32).max(1)
}

impl Drop for Win10Theme {
    /// Release every GDI object the theme owns.
    ///
    /// `for_theme()` creates six fonts and five brushes per call and nothing
    /// freed them, so any code path that built more than one theme leaked until
    /// the process hit the 10,000-handle GDI limit and stopped drawing. The
    /// single-theme case in `main.rs` is covered by a `OnceLock` and therefore
    /// lives for the process lifetime, which is correct; this makes an owned
    /// `Win10Theme` safe to drop.
    fn drop(&mut self) {
        unsafe {
            for font in [
                self.font_regular,
                self.font_semibold,
                self.font_title,
                self.font_mono,
                self.font_book,
                self.font_book_bold,
            ] {
                if font != 0 {
                    DeleteObject(font);
                }
            }
            for brush in [
                self.bg_brush,
                self.header_brush,
                self.log_bg_brush,
                self.book_brush,
                self.aero_bg_brush,
            ] {
                if brush != 0 {
                    DeleteObject(brush);
                }
            }
        }
    }
}

/// Return the shared theme for `id`, building it at most once.
///
/// `for_theme()` allocates GDI objects on every call, so a caller that switches
/// themes must not call it in a paint or resize path. Cached themes are leaked
/// deliberately: they live for the process lifetime, exactly like the single
/// theme `main.rs` keeps in its `OnceLock`.
pub fn cached_theme(id: usize) -> &'static Win10Theme {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static CACHE: OnceLock<Mutex<HashMap<usize, &'static Win10Theme>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .entry(id)
        .or_insert_with(|| Box::leak(Box::new(Win10Theme::for_theme(id))))
}

impl Win10Theme {
    pub fn init() -> Self {
        Self::for_theme(0)
    }

    pub fn for_theme(id: usize) -> Self {
        ensure_common_controls_initialized();
        let segoe = to_wide("Segoe UI");
        let consolas = to_wide("Consolas");
        let georgia = to_wide("Georgia");

        unsafe {
            // Heights are logical and scaled once, here, by the session DPI.
            // They used to be fixed at -13/-18/-12/-16, so at 125% or 150% the
            // text was bitmap-stretched and unreadable.
            let scale = dpi_scale_factor();
            let h_body = -((13.0 * scale).round() as i32);
            let h_title = -((18.0 * scale).round() as i32);
            let h_mono = -((12.0 * scale).round() as i32);
            let h_book = -((16.0 * scale).round() as i32);

            let font_regular = CreateFontW(
                h_body, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, segoe.as_ptr(),
            );
            let font_semibold = CreateFontW(
                h_body, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, segoe.as_ptr(),
            );
            let font_title = CreateFontW(
                h_title, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, segoe.as_ptr(),
            );
            let font_mono = CreateFontW(
                h_mono, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, consolas.as_ptr(),
            );
            let font_book = CreateFontW(
                h_book, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, georgia.as_ptr(),
            );
            let font_book_bold = CreateFontW(
                h_book, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, georgia.as_ptr(),
            );

            match id {
                // 1. Royal Navy Classic
                1 => {
                    let bg_brush = CreateSolidBrush(rgb(238, 242, 248));
                    let header_brush = CreateSolidBrush(rgb(13, 37, 72));
                    let log_bg_brush = CreateSolidBrush(rgb(25, 30, 40));
                    let book_brush = CreateSolidBrush(rgb(254, 254, 250));
                    let aero_bg_brush = CreateSolidBrush(rgb(238, 242, 248));
                    Win10Theme {
                        theme_id: 1,
                        font_regular, font_semibold, font_title, font_mono, font_book, font_book_bold,
                        bg_brush, header_brush, log_bg_brush, book_brush, aero_bg_brush,
                        header_grad_top: rgb(13, 37, 72),
                        header_grad_bottom: rgb(24, 76, 120),
                        header_title_color: rgb(255, 255, 255),
                        header_subtitle_color: rgb(190, 220, 250),
                        header_badge_bg: rgb(255, 204, 0),
                        header_badge_text: rgb(20, 30, 45),
                        book_text_color: rgb(20, 30, 45),
                    }
                }
                // 2. Emerald Healing Sanctuary
                2 => {
                    let bg_brush = CreateSolidBrush(rgb(240, 246, 242));
                    let header_brush = CreateSolidBrush(rgb(20, 60, 40));
                    let log_bg_brush = CreateSolidBrush(rgb(20, 32, 24));
                    let book_brush = CreateSolidBrush(rgb(252, 250, 242));
                    let aero_bg_brush = CreateSolidBrush(rgb(240, 246, 242));
                    Win10Theme {
                        theme_id: 2,
                        font_regular, font_semibold, font_title, font_mono, font_book, font_book_bold,
                        bg_brush, header_brush, log_bg_brush, book_brush, aero_bg_brush,
                        header_grad_top: rgb(20, 60, 40),
                        header_grad_bottom: rgb(35, 95, 60),
                        header_title_color: rgb(255, 255, 255),
                        header_subtitle_color: rgb(160, 230, 180),
                        header_badge_bg: rgb(220, 180, 80),
                        header_badge_text: rgb(20, 40, 20),
                        book_text_color: rgb(25, 40, 30),
                    }
                }
                // 3. Dark Modern Studio
                3 => {
                    let bg_brush = CreateSolidBrush(rgb(24, 26, 32));
                    let header_brush = CreateSolidBrush(rgb(20, 24, 30));
                    let log_bg_brush = CreateSolidBrush(rgb(18, 20, 24));
                    let book_brush = CreateSolidBrush(rgb(30, 34, 42));
                    let aero_bg_brush = CreateSolidBrush(rgb(24, 26, 32));
                    Win10Theme {
                        theme_id: 3,
                        font_regular, font_semibold, font_title, font_mono, font_book, font_book_bold,
                        bg_brush, header_brush, log_bg_brush, book_brush, aero_bg_brush,
                        header_grad_top: rgb(20, 24, 30),
                        header_grad_bottom: rgb(35, 42, 54),
                        header_title_color: rgb(255, 255, 255),
                        header_subtitle_color: rgb(0, 220, 255),
                        header_badge_bg: rgb(255, 170, 0),
                        header_badge_text: rgb(20, 24, 30),
                        book_text_color: rgb(240, 244, 250),
                    }
                }
                // 4. Antique Parchment Heritage
                4 => {
                    let bg_brush = CreateSolidBrush(rgb(245, 241, 232));
                    let header_brush = CreateSolidBrush(rgb(75, 25, 30));
                    let log_bg_brush = CreateSolidBrush(rgb(40, 30, 25));
                    let book_brush = CreateSolidBrush(rgb(250, 246, 236));
                    let aero_bg_brush = CreateSolidBrush(rgb(245, 241, 232));
                    Win10Theme {
                        theme_id: 4,
                        font_regular, font_semibold, font_title, font_mono, font_book, font_book_bold,
                        bg_brush, header_brush, log_bg_brush, book_brush, aero_bg_brush,
                        header_grad_top: rgb(75, 25, 30),
                        header_grad_bottom: rgb(110, 45, 45),
                        header_title_color: rgb(255, 255, 255),
                        header_subtitle_color: rgb(240, 210, 140),
                        header_badge_bg: rgb(212, 160, 23),
                        header_badge_text: rgb(45, 25, 15),
                        book_text_color: rgb(50, 35, 25),
                    }
                }
                // Default: 0 = Aero Teal & Glass
                _ => {
                    let bg_brush = CreateSolidBrush(rgb(240, 244, 248));
                    let header_brush = CreateSolidBrush(rgb(0, 77, 64));
                    let log_bg_brush = CreateSolidBrush(rgb(30, 30, 30));
                    let book_brush = CreateSolidBrush(rgb(253, 252, 248));
                    let aero_bg_brush = CreateSolidBrush(rgb(240, 244, 248));
                    Win10Theme {
                        theme_id: 0,
                        font_regular, font_semibold, font_title, font_mono, font_book, font_book_bold,
                        bg_brush, header_brush, log_bg_brush, book_brush, aero_bg_brush,
                        header_grad_top: rgb(0, 77, 64),
                        header_grad_bottom: rgb(0, 105, 92),
                        header_title_color: rgb(255, 255, 255),
                        header_subtitle_color: rgb(178, 223, 219),
                        header_badge_bg: rgb(255, 179, 0),
                        header_badge_text: rgb(33, 33, 33),
                        book_text_color: rgb(35, 40, 48),
                    }
                }
            }
        }
    }
}

pub fn draw_win10_button(dis: &DRAWITEMSTRUCT, kind: ButtonKind, font: HFONT) {
    unsafe {
        let is_selected = (dis.itemState & ODS_SELECTED) != 0;
        let is_disabled = (dis.itemState & ODS_DISABLED) != 0;
        let is_focused = (dis.itemState & ODS_FOCUS) != 0;

        let (bg_color, border_color, text_color) = match kind {
            ButtonKind::Primary => {
                if is_disabled {
                    (rgb(204, 204, 204), rgb(180, 180, 180), rgb(120, 120, 120))
                } else if is_selected {
                    (rgb(0, 75, 130), rgb(0, 60, 105), rgb(255, 255, 255))
                } else {
                    (rgb(0, 105, 180), rgb(0, 85, 150), rgb(255, 255, 255))
                }
            }
            ButtonKind::Secondary => {
                if is_disabled {
                    (rgb(230, 230, 230), rgb(200, 200, 200), rgb(140, 140, 140))
                } else if is_selected {
                    (rgb(210, 215, 220), rgb(150, 155, 165), rgb(20, 20, 20))
                } else {
                    (rgb(245, 247, 250), rgb(195, 200, 210), rgb(26, 26, 26))
                }
            }
            ButtonKind::Danger => {
                if is_disabled {
                    (rgb(220, 180, 180), rgb(190, 150, 150), rgb(120, 120, 120))
                } else if is_selected {
                    (rgb(168, 0, 0), rgb(130, 0, 0), rgb(255, 255, 255))
                } else {
                    (rgb(209, 52, 56), rgb(180, 30, 35), rgb(255, 255, 255))
                }
            }
            ButtonKind::Success => {
                if is_disabled {
                    (rgb(180, 220, 180), rgb(150, 190, 150), rgb(120, 120, 120))
                } else if is_selected {
                    (rgb(0, 100, 45), rgb(0, 75, 25), rgb(255, 255, 255))
                } else {
                    (rgb(16, 124, 65), rgb(12, 100, 50), rgb(255, 255, 255))
                }
            }
            ButtonKind::Warning => {
                if is_disabled {
                    (rgb(220, 210, 180), rgb(190, 180, 150), rgb(120, 120, 120))
                } else if is_selected {
                    (rgb(180, 120, 0), rgb(150, 95, 0), rgb(255, 255, 255))
                } else {
                    (rgb(215, 145, 0), rgb(180, 115, 0), rgb(255, 255, 255))
                }
            }
        };

        let bg_brush = CreateSolidBrush(bg_color);
        let pen = CreatePen(0, 1, border_color);

        let old_brush = SelectObject(dis.hDC, bg_brush);
        let old_pen = SelectObject(dis.hDC, pen);

        // Design engineering rounded corners (6px radius)
        RoundRect(dis.hDC, dis.rcItem.left, dis.rcItem.top, dis.rcItem.right, dis.rcItem.bottom, 6, 6);

        SelectObject(dis.hDC, old_brush);
        SelectObject(dis.hDC, old_pen);
        DeleteObject(bg_brush);
        DeleteObject(pen);

        let mut buf = [0u16; 128];
        let len = GetWindowTextW(dis.hwndItem, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 {
            SelectObject(dis.hDC, font);
            SetTextColor(dis.hDC, text_color);
            SetBkMode(dis.hDC, 1);
            let mut rc = dis.rcItem;
            if is_selected {
                rc.left += 1;
                rc.top += 1;
            }
            DrawTextW(dis.hDC, buf.as_ptr(), len, &mut rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }

        if is_focused && !is_disabled {
            let mut rc_focus = dis.rcItem;
            rc_focus.left += 3;
            rc_focus.top += 3;
            rc_focus.right -= 3;
            rc_focus.bottom -= 3;
            DrawFocusRect(dis.hDC, &rc_focus);
        }
    }
}

pub fn paint_header(
    hdc: HDC,
    width: i32,
    title: &str,
    subtitle: &str,
    badge: &str,
    badge_color: u32,
    theme: &Win10Theme,
) {
    unsafe {
        let rc_header = RECT { left: 0, top: 0, right: width, bottom: 60 };
        FillRect(hdc, &rc_header, theme.header_brush);

        let border_pen = CreateSolidBrush(rgb(220, 220, 220));
        let rc_line = RECT { left: 0, top: 59, right: width, bottom: 60 };
        FillRect(hdc, &rc_line, border_pen);
        DeleteObject(border_pen);

        SelectObject(hdc, theme.font_title);
        SetTextColor(hdc, rgb(30, 30, 30));
        SetBkMode(hdc, 1);
        let wide_title = to_wide(title);
        let mut rc_title = RECT { left: 16, top: 10, right: width - 200, bottom: 34 };
        DrawTextW(hdc, wide_title.as_ptr(), wide_title.len() as i32 - 1, &mut rc_title, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, theme.font_regular);
        SetTextColor(hdc, rgb(100, 100, 100));
        let wide_sub = to_wide(subtitle);
        let mut rc_sub = RECT { left: 16, top: 34, right: width - 200, bottom: 54 };
        DrawTextW(hdc, wide_sub.as_ptr(), wide_sub.len() as i32 - 1, &mut rc_sub, DT_LEFT | DT_SINGLELINE);

        if !badge.is_empty() {
            let wide_badge = to_wide(badge);
            let badge_w = (wide_badge.len() as i32 * 8) + 16;
            let rc_badge = RECT { left: width - badge_w - 16, top: 16, right: width - 16, bottom: 42 };
            let b_brush = CreateSolidBrush(badge_color);
            FillRect(hdc, &rc_badge, b_brush);
            DeleteObject(b_brush);

            SelectObject(hdc, theme.font_semibold);
            SetTextColor(hdc, rgb(255, 255, 255));
            let mut rc_btxt = rc_badge;
            DrawTextW(hdc, wide_badge.as_ptr(), wide_badge.len() as i32 - 1, &mut rc_btxt, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }
}

pub fn paint_aero_header(
    hdc: HDC,
    width: i32,
    title: &str,
    subtitle: &str,
    badge: &str,
    theme: &Win10Theme,
) {
    paint_theme_header(hdc, width, title, subtitle, badge, theme);
}

pub fn paint_theme_header(
    hdc: HDC,
    width: i32,
    title: &str,
    subtitle: &str,
    badge: &str,
    theme: &Win10Theme,
) {
    unsafe {
        let rc_header = RECT { left: 0, top: 0, right: width, bottom: 64 };
        let top_bg = CreateSolidBrush(theme.header_grad_top);
        FillRect(hdc, &rc_header, top_bg);
        DeleteObject(top_bg);

        // Glass highlight line
        let glass_line = CreateSolidBrush(theme.header_grad_bottom);
        let rc_glass = RECT { left: 0, top: 62, right: width, bottom: 64 };
        FillRect(hdc, &rc_glass, glass_line);
        DeleteObject(glass_line);

        SelectObject(hdc, theme.font_title);
        SetTextColor(hdc, theme.header_title_color);
        SetBkMode(hdc, 1);
        let wide_title = to_wide(title);
        let mut rc_title = RECT { left: 20, top: 10, right: width - 280, bottom: 36 };
        DrawTextW(hdc, wide_title.as_ptr(), wide_title.len() as i32 - 1, &mut rc_title, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, theme.font_regular);
        SetTextColor(hdc, theme.header_subtitle_color);
        let wide_sub = to_wide(subtitle);
        let mut rc_sub = RECT { left: 20, top: 36, right: width - 280, bottom: 58 };
        DrawTextW(hdc, wide_sub.as_ptr(), wide_sub.len() as i32 - 1, &mut rc_sub, DT_LEFT | DT_SINGLELINE);

        if !badge.is_empty() {
            let wide_badge = to_wide(badge);
            let badge_w = (wide_badge.len() as i32 * 7) + 24;
            let rc_badge = RECT { left: width - badge_w - 20, top: 16, right: width - 20, bottom: 46 };
            let b_brush = CreateSolidBrush(theme.header_badge_bg);
            let b_pen = CreatePen(0, 1, theme.header_badge_bg);
            let old_b = SelectObject(hdc, b_brush);
            let old_p = SelectObject(hdc, b_pen);
            RoundRect(hdc, rc_badge.left, rc_badge.top, rc_badge.right, rc_badge.bottom, 6, 6);
            SelectObject(hdc, old_b);
            SelectObject(hdc, old_p);
            DeleteObject(b_brush);
            DeleteObject(b_pen);

            SelectObject(hdc, theme.font_semibold);
            SetTextColor(hdc, theme.header_badge_text);
            let mut rc_btxt = rc_badge;
            DrawTextW(hdc, wide_badge.as_ptr(), wide_badge.len() as i32 - 1, &mut rc_btxt, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }
}

pub fn create_tab_control(parent: HWND, id: usize, x: i32, y: i32, w: i32, h: i32, font: HFONT) -> HWND {
    ensure_common_controls_initialized();
    let class_name = to_wide("SysTabControl32");
    unsafe {
        let hwnd = CreateWindowExW(
            0, class_name.as_ptr(), null_mut(),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
            x, y, w, h, parent, id, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        hwnd
    }
}

pub fn add_tab_item(hwnd_tab: HWND, index: i32, text: &str) {
    let mut wide_text = to_wide(text);
    let mut tci = TCITEMW {
        mask: TCIF_TEXT,
        dwState: 0,
        dwStateMask: 0,
        pszText: wide_text.as_mut_ptr(),
        cchTextMax: wide_text.len() as i32,
        iImage: -1,
        lParam: 0,
    };
    unsafe {
        SendMessageW(hwnd_tab, TCM_INSERTITEMW, index as WPARAM, &mut tci as *mut _ as LPARAM);
    }
}

pub fn get_tab_selected(hwnd_tab: HWND) -> i32 {
    unsafe { SendMessageW(hwnd_tab, TCM_GETCURSEL, 0, 0) as i32 }
}

pub fn set_tab_selected(hwnd_tab: HWND, index: i32) {
    unsafe { SendMessageW(hwnd_tab, TCM_SETCURSEL, index as WPARAM, 0); }
}

pub fn create_label(parent: HWND, text: &str, x: i32, y: i32, w: i32, h: i32, font: HFONT) -> HWND {
    let wide_cls = to_wide("STATIC");
    let wide_txt = to_wide(text);
    unsafe {
        let hwnd = CreateWindowExW(
            0, wide_cls.as_ptr(), wide_txt.as_ptr(),
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            x, y, w, h, parent, 0, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        hwnd
    }
}

pub fn create_groupbox(parent: HWND, text: &str, x: i32, y: i32, w: i32, h: i32, font: HFONT) -> HWND {
    let wide_btn = to_wide("BUTTON");
    let wide_txt = to_wide(text);
    unsafe {
        let hwnd = CreateWindowExW(
            0, wide_btn.as_ptr(), wide_txt.as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
            x, y, w, h, parent, 0, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        hwnd
    }
}

pub fn create_textbox(parent: HWND, id: usize, x: i32, y: i32, w: i32, h: i32, font: HFONT) -> HWND {
    let wide_edit = to_wide("EDIT");
    unsafe {
        let hwnd = CreateWindowExW(
            WS_EX_CLIENTEDGE, wide_edit.as_ptr(), null_mut(),
            WS_CHILD | WS_VISIBLE | ES_LEFT | ES_AUTOHSCROLL | WS_BORDER,
            x, y, w, h, parent, id, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        hwnd
    }
}

pub fn create_multiline_textbox(parent: HWND, id: usize, x: i32, y: i32, w: i32, h: i32, font: HFONT) -> HWND {
    let wide_edit = to_wide("EDIT");
    unsafe {
        let hwnd = CreateWindowExW(
            WS_EX_CLIENTEDGE, wide_edit.as_ptr(), null_mut(),
            WS_CHILD | WS_VISIBLE | ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL | WS_BORDER,
            x, y, w, h, parent, id, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        hwnd
    }
}

pub fn create_win10_button(parent: HWND, text: &str, id: usize, x: i32, y: i32, w: i32, h: i32) -> HWND {
    let wide_btn = to_wide("BUTTON");
    let wide_txt = to_wide(text);
    unsafe {
        CreateWindowExW(
            0, wide_btn.as_ptr(), wide_txt.as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
            x, y, w, h, parent, id, 0, null_mut(),
        )
    }
}

pub fn create_checkbox(parent: HWND, text: &str, id: usize, x: i32, y: i32, w: i32, h: i32, checked: bool, font: HFONT) -> HWND {
    let wide_btn = to_wide("BUTTON");
    let wide_txt = to_wide(text);
    unsafe {
        let hwnd = CreateWindowExW(
            0, wide_btn.as_ptr(), wide_txt.as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            x, y, w, h, parent, id, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        if checked { SendMessageW(hwnd, BM_SETCHECK, BST_CHECKED, 0); }
        hwnd
    }
}

pub fn is_checked(hwnd_chk: HWND) -> bool {
    unsafe { SendMessageW(hwnd_chk, BM_GETCHECK, 0, 0) == (BST_CHECKED as isize) }
}

pub fn set_checked(hwnd_chk: HWND, checked: bool) {
    unsafe {
        let state = if checked { BST_CHECKED } else { BST_UNCHECKED };
        SendMessageW(hwnd_chk, BM_SETCHECK, state, 0);
    }
}

pub fn create_combobox(parent: HWND, items: &[&str], id: usize, x: i32, y: i32, w: i32, h: i32, font: HFONT) -> HWND {
    let wide_cb = to_wide("COMBOBOX");
    unsafe {
        let hwnd = CreateWindowExW(
            0, wide_cb.as_ptr(), null_mut(),
            WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
            x, y, w, h, parent, id, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        for item in items {
            let wide_item = to_wide(item);
            SendMessageW(hwnd, CB_ADDSTRING, 0, wide_item.as_ptr() as LPARAM);
        }
        if !items.is_empty() { SendMessageW(hwnd, CB_SETCURSEL, 0, 0); }
        hwnd
    }
}

pub fn get_combobox_text(hwnd: HWND) -> String {
    unsafe {
        let idx = SendMessageW(hwnd, CB_GETCURSEL, 0, 0);
        if idx >= 0 {
            let len = SendMessageW(hwnd, CB_GETLBTEXTLEN, idx as WPARAM, 0) as usize;
            let mut buf = vec![0u16; len + 1];
            SendMessageW(hwnd, CB_GETLBTEXT, idx as WPARAM, buf.as_mut_ptr() as LPARAM);
            from_wide(buf.as_ptr())
        } else {
            String::new()
        }
    }
}

pub fn create_listview(parent: HWND, id: usize, x: i32, y: i32, w: i32, h: i32, font: HFONT) -> HWND {
    ensure_common_controls_initialized();
    let wide_lv = to_wide("SysListView32");
    unsafe {
        let hwnd = CreateWindowExW(
            WS_EX_CLIENTEDGE, wide_lv.as_ptr(), null_mut(),
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER,
            x, y, w, h, parent, id, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        SendMessageW(
            hwnd, LVM_SETEXTENDEDLISTVIEWSTYLE as UINT,
            (LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES) as WPARAM,
            (LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES) as LPARAM,
        );
        hwnd
    }
}

pub fn add_listview_column(hwnd_lv: HWND, col_idx: i32, text: &str, width: i32) {
    let mut wide_text = to_wide(text);
    let mut lvc = LVCOLUMNW {
        mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
        fmt: 0,
        cx: width,
        pszText: wide_text.as_mut_ptr(),
        cchTextMax: wide_text.len() as i32,
        iSubItem: col_idx,
        iImage: 0,
        iOrder: col_idx,
        cxMin: 20,
        cxDefault: width,
        cxIdeal: width,
    };
    unsafe {
        SendMessageW(hwnd_lv, LVM_INSERTCOLUMNW, col_idx as WPARAM, &mut lvc as *mut _ as LPARAM);
    }
}

pub fn add_listview_row(hwnd_lv: HWND, row_idx: i32, text: &str) -> i32 {
    let mut wide_text = to_wide(text);
    let mut lvi = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row_idx,
        iSubItem: 0,
        state: 0,
        stateMask: 0,
        pszText: wide_text.as_mut_ptr(),
        cchTextMax: wide_text.len() as i32,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: null_mut(),
        piColFmt: null_mut(),
        iGroup: 0,
    };
    unsafe {
        SendMessageW(hwnd_lv, LVM_INSERTITEMW, 0, &mut lvi as *mut _ as LPARAM) as i32
    }
}

pub fn set_listview_subitem(hwnd_lv: HWND, row_idx: i32, col_idx: i32, text: &str) {
    let mut wide_text = to_wide(text);
    let mut lvi = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row_idx,
        iSubItem: col_idx,
        state: 0,
        stateMask: 0,
        pszText: wide_text.as_mut_ptr(),
        cchTextMax: wide_text.len() as i32,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: null_mut(),
        piColFmt: null_mut(),
        iGroup: 0,
    };
    unsafe {
        SendMessageW(hwnd_lv, LVM_SETITEMTEXTW, row_idx as WPARAM, &mut lvi as *mut _ as LPARAM);
    }
}

pub fn clear_listview(hwnd_lv: HWND) {
    unsafe {
        SendMessageW(hwnd_lv, LVM_DELETEALLITEMS, 0, 0);
        while SendMessageW(hwnd_lv, LVM_DELETECOLUMN, 0, 0) != 0 {}
    }
}

pub fn set_listview_selected(hwnd_lv: HWND, row_idx: i32) {
    let mut lvi = LVITEMW {
        mask: LVIF_STATE,
        iItem: row_idx,
        iSubItem: 0,
        state: 0x0002 | 0x0001, // LVIS_SELECTED | LVIS_FOCUSED
        stateMask: 0x0002 | 0x0001,
        pszText: null_mut(),
        cchTextMax: 0,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: null_mut(),
        piColFmt: null_mut(),
        iGroup: 0,
    };
    unsafe {
        SendMessageW(hwnd_lv, LVM_FIRST + 43, row_idx as WPARAM, &mut lvi as *mut _ as LPARAM);
    }
}

pub fn get_listview_selected(hwnd_lv: HWND) -> Option<i32> {
    unsafe {
        let sel = SendMessageW(hwnd_lv, LVM_GETNEXTITEM, usize::MAX, 0x0002 as LPARAM);
        if sel >= 0 { Some(sel as i32) } else { None }
    }
}

pub fn get_listview_text(hwnd_lv: HWND, row: i32, col: i32) -> String {
    let mut buf = vec![0u16; 512];
    let mut lvi = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: col,
        state: 0,
        stateMask: 0,
        pszText: buf.as_mut_ptr(),
        cchTextMax: buf.len() as i32,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: null_mut(),
        piColFmt: null_mut(),
        iGroup: 0,
    };
    unsafe {
        SendMessageW(hwnd_lv, LVM_GETITEMTEXTW, row as WPARAM, &mut lvi as *mut _ as LPARAM);
        from_wide(buf.as_ptr())
    }
}

pub fn create_progressbar(parent: HWND, id: usize, x: i32, y: i32, w: i32, h: i32) -> HWND {
    ensure_common_controls_initialized();
    let class_name = to_wide("msctls_progress32");
    unsafe {
        CreateWindowExW(
            0, class_name.as_ptr(), null_mut(),
            WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
            x, y, w, h, parent, id, 0, null_mut(),
        )
    }
}

pub fn set_progressbar_range(hwnd: HWND, min: u32, max: u32) {
    unsafe { SendMessageW(hwnd, PBM_SETRANGE32, min as usize, max as isize); }
}

pub fn set_progressbar_pos(hwnd: HWND, pos: u32) {
    unsafe { SendMessageW(hwnd, PBM_SETPOS, pos as usize, 0); }
}

pub fn create_log_terminal(parent: HWND, id: usize, x: i32, y: i32, w: i32, h: i32, font: HFONT) -> HWND {
    let wide_edit = to_wide("EDIT");
    unsafe {
        let hwnd = CreateWindowExW(
            WS_EX_CLIENTEDGE, wide_edit.as_ptr(), null_mut(),
            WS_CHILD | WS_VISIBLE | ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL | ES_READONLY | WS_BORDER,
            x, y, w, h, parent, id, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        hwnd
    }
}

pub fn append_log(hwnd_log: HWND, text: &str) {
    let wide = to_wide(text);
    unsafe {
        SendMessageW(hwnd_log, EM_SETSEL, usize::MAX - 1, -1);
        SendMessageW(hwnd_log, EM_REPLACESEL, 0, wide.as_ptr() as LPARAM);
        SendMessageW(hwnd_log, EM_SCROLLCARET, 0, 0);
    }
}

pub fn set_text(hwnd: HWND, text: &str) {
    let wide = to_wide(text);
    unsafe { SetWindowTextW(hwnd, wide.as_ptr()); }
}

pub fn create_statusbar(parent: HWND, id: usize, initial_text: &str, font: HFONT) -> HWND {
    ensure_common_controls_initialized();
    let wide_sb = to_wide("msctls_statusbar32");
    let wide_txt = to_wide(initial_text);
    unsafe {
        let hwnd = CreateWindowExW(
            0, wide_sb.as_ptr(), wide_txt.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            0, 0, 0, 0, parent, id, 0, null_mut(),
        );
        if font != 0 { SendMessageW(hwnd, WM_SETFONT, font, 1); }
        hwnd
    }
}

pub fn set_statusbar_text(hwnd: HWND, text: &str) {
    let wide = to_wide(text);
    unsafe { SendMessageW(hwnd, SB_SETTEXTW, 0, wide.as_ptr() as LPARAM); }
}

pub fn pump_messages() {
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while PeekMessageW(&mut msg, 0, 0, 0, PM_REMOVE) != 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

pub fn create_standard_app_menu(hwnd: HWND, app_title: &str, custom_actions: &[(&str, usize)]) {
    unsafe {
        let hmenu = CreateMenu();
        let hmenu_file = CreatePopupMenu();
        for (label, id) in custom_actions {
            let wide = to_wide(label);
            AppendMenuW(hmenu_file, MF_STRING, *id, wide.as_ptr());
        }
        let wide_sep = to_wide("-");
        AppendMenuW(hmenu_file, MF_SEPARATOR, 0, wide_sep.as_ptr());
        let wide_exit = to_wide("Exit\tAlt+F4");
        AppendMenuW(hmenu_file, MF_STRING, IDM_FILE_EXIT, wide_exit.as_ptr());

        let wide_file_title = to_wide(app_title);
        AppendMenuW(hmenu, MF_POPUP, hmenu_file, wide_file_title.as_ptr());

        let hmenu_help = CreatePopupMenu();
        let wide_about = to_wide("About...\tF1");
        AppendMenuW(hmenu_help, MF_STRING, IDM_HELP_ABOUT, wide_about.as_ptr());
        let wide_help_title = to_wide("Help");
        AppendMenuW(hmenu, MF_POPUP, hmenu_help, wide_help_title.as_ptr());

        SetMenu(hwnd, hmenu);
        DrawMenuBar(hwnd);
    }
}

pub fn show_about_dialog(hwnd: HWND, app_name: &str, version: &str, description: &str) {
    let title = to_wide(&format!("About {}", app_name));
    let body = to_wide(&format!(
        "{}\nVersion {}\n\n{}\n\nAuthor: Dr. Sohil Momin, BHMS\nLicense: MIT License",
        app_name, version, description
    ));
    unsafe {
        MessageBoxW(hwnd, body.as_ptr(), title.as_ptr(), 0x00000040 /* MB_ICONINFORMATION */);
    }
}

pub fn open_file_dialog(owner: HWND, filter: &str, title: &str) -> Option<String> {
    let mut file_buf = vec![0u16; 1024];
    let mut filter_bytes = Vec::new();
    for part in filter.split('|') {
        for u in OsStr::new(part).encode_wide() {
            filter_bytes.push(u);
        }
        filter_bytes.push(0);
    }
    filter_bytes.push(0);

    let wide_title = to_wide(title);
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter_bytes.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = wide_title.as_ptr();
    ofn.Flags = 0x00000800 | 0x00001000; // OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST

    unsafe {
        if GetOpenFileNameW(&mut ofn) != 0 {
            Some(from_wide(file_buf.as_ptr()))
        } else {
            None
        }
    }
}

pub fn get_dropped_file(drop_handle: usize) -> Option<String> {
    unsafe {
        let count = DragQueryFileW(drop_handle, 0xFFFFFFFF, null_mut(), 0);
        if count > 0 {
            let mut buf = [0u16; 1024];
            let len = DragQueryFileW(drop_handle, 0, buf.as_mut_ptr(), buf.len() as u32);
            DragFinish(drop_handle);
            if len > 0 {
                return Some(String::from_utf16_lossy(&buf[..len as usize]));
            }
        }
        DragFinish(drop_handle);
        None
    }
}
