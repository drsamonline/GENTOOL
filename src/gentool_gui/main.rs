//! Native 64-bit Win32 GUI for gentool (Windows 10/11 Legacy Compatibility Toolkit)
#![windows_subsystem = "windows"]
#![allow(non_snake_case, dead_code)]

mod common_ui;

use common_ui::*;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::OnceLock;

static THEME: OnceLock<Win10Theme> = OnceLock::new();

/// Injected by `tools/build_all.ps1` from `src/gentool/VERSION`, so the GUI cannot
/// drift from the Python package. Falls back to a clearly-dev value when building
/// by hand with plain `rustc`.
const VERSION: &str = match option_env!("GENTOOL_VERSION") {
    Some(v) => v,
    None => "0.0.0-dev",
};

static mut MAIN_HWND: HWND = 0;
static mut COMBO_ACTION: HWND = 0;
static mut LABEL_TARGET: HWND = 0;
static mut LABEL_EXTRA: HWND = 0;
static mut EDIT_TARGET: HWND = 0;
static mut EDIT_EXTRA: HWND = 0;
static mut CHK_DRYRUN: HWND = 0;
static mut CHK_BACKUP: HWND = 0;
static mut EDIT_LOG: HWND = 0;
static mut STATUSBAR: HWND = 0;
static mut BTN_RUN: HWND = 0;
static mut BTN_CANCEL: HWND = 0;
static RUNNING: AtomicBool = AtomicBool::new(false);
static CHILD_PID: AtomicU32 = AtomicU32::new(0);
static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);
static LOG_LINES: AtomicUsize = AtomicUsize::new(0);
static SELFTEST: AtomicBool = AtomicBool::new(false);
static CANCEL_SELFTEST: AtomicBool = AtomicBool::new(false);
static LAST_EXIT: AtomicI32 = AtomicI32::new(0);

const ID_BTN_BROWSE_TARGET: usize = 101;
const ID_BTN_BROWSE_EXTRA: usize = 102;
const ID_BTN_RUN: usize = 103;
const ID_BTN_CLEAR: usize = 104;
const ID_BTN_CANCEL: usize = 105;
const ID_COMBO_ACTION: usize = 201;
const ID_EDIT_TARGET: usize = 202;
const ID_EDIT_EXTRA: usize = 203;
const ID_CHK_DRYRUN: usize = 301;
const ID_CHK_BACKUP: usize = 302;
const ID_EDIT_LOG: usize = 401;
const ID_STATUSBAR: usize = 501;

const EM_SETCUEBANNER: u32 = 0x1501;
const ID_MENU_SCAN: usize = 601;
const ID_MENU_LAUNCH_SHIM: usize = 602;
const ID_MENU_EXIT: usize = 603;
const WM_APP_LOG: u32 = 0x8000 + 1;
const WM_APP_DONE: u32 = 0x8000 + 2;

const PROCESS_TERMINATE: u32 = 0x0001;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
}

fn get_theme() -> &'static Win10Theme {
    THEME.get_or_init(Win10Theme::init)
}

fn find_repo_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            if p.join("src").join("gentool_cli.py").exists() {
                return p.to_path_buf();
            }
            if let Some(pp) = p.parent() {
                if pp.join("src").join("gentool_cli.py").exists() {
                    return pp.to_path_buf();
                }
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn python_works(exe: &PathBuf) -> bool {
    Command::new(exe)
        .args(["-c", "import encodings, pefile"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn find_python() -> String {
    if let Ok(p) = std::env::var("GENTOOL_PYTHON") {
        if !p.is_empty() {
            return p;
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let uv_root = PathBuf::from(appdata).join("uv").join("python");
        if let Ok(entries) = std::fs::read_dir(&uv_root) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("python.exe");
                if candidate.exists() && python_works(&candidate) {
                    return candidate.to_string_lossy().into_owned();
                }
            }
        }
    }
    if python_works(&PathBuf::from("python")) {
        return "python".to_string();
    }
    if let Ok(out) = Command::new("py").args(["-3", "-c", "import sys; print(sys.executable)"]).output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "python".to_string()
}

unsafe fn get_window_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
    if copied <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..copied as usize])
}

unsafe fn set_cue_banner(hwnd: HWND, text: &str) {
    let wide = to_wide(text);
    SendMessageW(hwnd, EM_SETCUEBANNER, 1, wide.as_ptr() as LPARAM);
}

/// Per-operation guidance: relabel the secondary path row and show greyed-out
/// placeholder text so users know what each field expects before running.
unsafe fn update_action_hints() {
    let idx = SendMessageW(COMBO_ACTION, CB_GETCURSEL, 0, 0);
    let (target_cue, extra_label, extra_cue) = match idx {
        0 => (
            "Folder containing the legacy app (.exe/.dll/.ini)",
            "Spec / Extra:",
            "(not used by scan)",
        ),
        1 => ("Path to a .exe or .dll to inspect", "Spec / Extra:", "(not used by inspect-pe)"),
        2 => ("Path to the legacy .ini file", "Spec / Extra:", "(not used by sanitize-ini)"),
        3 => (
            "Disk1 folder containing data1.hdr",
            "Spec / Extra:",
            "(not used by is6-list)",
        ),
        4 => (
            "Folder containing the binary to patch",
            "Patch Spec:",
            "JSON patch spec (.json) - required",
        ),
        5 => (
            "32-bit .exe to launch through wincompat32.dll",
            "Spec / Extra:",
            "(not used by shim launch)",
        ),
        6 => (
            "(not used - rebuilds bin\\wincompat32.dll)",
            "Spec / Extra:",
            "(not used by build-shim)",
        ),
        _ => (
            "32-bit .exe to launch and inspect",
            "Launcher (opt):",
            "Optional WinCompatLaunch32.exe path",
        ),
    };
    if LABEL_EXTRA != 0 {
        set_text(LABEL_EXTRA, extra_label);
    }
    set_cue_banner(EDIT_TARGET, target_cue);
    set_cue_banner(EDIT_EXTRA, extra_cue);
}

unsafe fn set_status(text: &str) {
    if STATUSBAR != 0 {
        set_statusbar_text(STATUSBAR, text);
    }
}

fn browse_folder(owner: HWND, title: &str) -> Option<String> {
    let ps_script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = '{}'; if ($d.ShowDialog() -eq 'OK') {{ Write-Output $d.SelectedPath }}",
        title.replace('\'', "''")
    );
    let _ = owner;
    if let Ok(out) = Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", &ps_script])
        .output()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

unsafe fn run_selected_action() {
    let idx = SendMessageW(COMBO_ACTION, CB_GETCURSEL, 0, 0);
    let target = get_window_text(EDIT_TARGET).trim().to_string();
    let extra = get_window_text(EDIT_EXTRA).trim().to_string();
    let dry_run = SendMessageW(CHK_DRYRUN, BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
    let backup = SendMessageW(CHK_BACKUP, BM_GETCHECK, 0, 0) == BST_CHECKED as isize;

    if RUNNING.load(Ordering::SeqCst) {
        append_log(EDIT_LOG, "[!] An operation is still running; wait for it to finish.\r\n");
        return;
    }
    if target.is_empty() && idx != 6 {
        append_log(EDIT_LOG, "[!] Please enter or browse for a Target path first.\r\n");
        return;
    }

    let root = find_repo_root();
    let cli = root.join("src").join("gentool_cli.py");
    let py = find_python();
    let mut argv: Vec<String> = Vec::new();

    if idx == 5 {
        // Launch 32-bit app with wincompat32.dll runtime shim.
        let launcher = root.join("bin").join("WinCompatLaunch32.exe");
        let dll = root.join("bin").join("wincompat32.dll");
        if !launcher.exists() || !dll.exists() {
            append_log(
                EDIT_LOG,
                "[ERR] Build WinCompatLaunch32.exe & wincompat32.dll first via tools/build_all.ps1\r\n",
            );
            set_status("Missing shim binaries");
            return;
        }
        argv.push(launcher.to_string_lossy().into_owned());
        argv.push("--dll".into());
        argv.push(dll.to_string_lossy().into_owned());
        argv.push("--no-wait".into());
        argv.push(target.clone());
    } else {
        argv.push(py);
        argv.push(cli.to_string_lossy().into_owned());
        match idx {
            0 => {
                argv.push("scan".into());
                argv.push(target.clone());
                argv.push("--json".into());
            }
            1 => {
                argv.push("inspect-pe".into());
                argv.push(target.clone());
                argv.push("--json".into());
            }
            2 => {
                argv.push("sanitize-ini".into());
                argv.push(target.clone());
                if dry_run { argv.push("--dry-run".into()); }
                if !backup { argv.push("--no-backup".into()); }
            }
            3 => {
                argv.push("is6-list".into());
                argv.push(target.clone());
            }
            4 => {
                if extra.is_empty() {
                    append_log(EDIT_LOG, "[!] Specify JSON Patch Spec path in Secondary Path.\r\n");
                    set_status("Missing spec path");
                    return;
                }
                argv.push("patch-pe".into());
                argv.push(target.clone());
                argv.push("--spec".into());
                argv.push(extra.clone());
                if dry_run { argv.push("--dry-run".into()); }
                if !backup { argv.push("--no-backup".into()); }
            }
            6 => {
                argv.push("build-shim".into());
                argv.push("--out".into());
                argv.push(root.join("bin").join("wincompat32.dll").to_string_lossy().into_owned());
            }
            _ => {
                argv.push("verify-ui".into());
                argv.push(target.clone());
                argv.push("--json".into());
                if !extra.is_empty() {
                    argv.push("--launcher".into());
                    argv.push(extra.clone());
                } else {
                    let default_launcher = root.join("bin").join("WinCompatLaunch32.exe");
                    if default_launcher.exists() {
                        argv.push("--launcher".into());
                        argv.push(default_launcher.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }

    append_log(EDIT_LOG, &format!("--- Action #{} ---\r\n", idx + 1));
    set_status("Running operation...");
    start_worker(MAIN_HWND, argv);
}

/// Post one log line to the UI thread; ownership of the String moves with it.
fn post_log(hwnd: HWND, text: String) {
    let raw = Box::into_raw(Box::new(text)) as LPARAM;
    unsafe {
        if PostMessageW(hwnd, WM_APP_LOG, 0, raw) == 0 {
            drop(Box::from_raw(raw as *mut String));
        }
    }
}

fn post_done(hwnd: HWND, code: i32) {
    unsafe { PostMessageW(hwnd, WM_APP_DONE, code as WPARAM, 0); }
}

/// Terminate the worker's child process tree root.
unsafe fn cancel_running_job() {
    if !RUNNING.load(Ordering::SeqCst) {
        return;
    }
    let pid = CHILD_PID.load(Ordering::SeqCst);
    if pid == 0 {
        return;
    }
    CANCEL_REQUESTED.store(true, Ordering::SeqCst);
    append_log(EDIT_LOG, "[!] Cancelling running operation...\r\n");
    set_status("Cancelling...");
    let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
    if handle != 0 {
        TerminateProcess(handle, 1);
        CloseHandle(handle);
    }
}

/// Run a command off the UI thread, streaming stdout/stderr into the log control.
/// A single worker at a time keeps the log ordered and prevents double runs.
fn start_worker(hwnd: HWND, argv: Vec<String>) {
    RUNNING.store(true, Ordering::SeqCst);
    CHILD_PID.store(0, Ordering::SeqCst);
    CANCEL_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        EnableWindow(BTN_RUN, 0);
        if BTN_CANCEL != 0 {
            EnableWindow(BTN_CANCEL, 1);
        }
    }
    std::thread::spawn(move || {
        let mut child = match Command::new(&argv[0])
            .args(&argv[1..])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                post_log(hwnd, format!("[ERR] Failed to start: {e}\n"));
                CHILD_PID.store(0, Ordering::SeqCst);
                post_done(hwnd, -1);
                return;
            }
        };
        CHILD_PID.store(child.id(), Ordering::SeqCst);
        let stderr_pipe = child.stderr.take();
        let err_thread = stderr_pipe.map(|pipe| {
            std::thread::spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    post_log(hwnd, format!("[STDERR] {line}\n"));
                }
            })
        });
        if let Some(pipe) = child.stdout.take() {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                post_log(hwnd, format!("{line}\n"));
            }
        }
        if let Some(handle) = err_thread {
            let _ = handle.join();
        }
        let code = child.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
        post_done(hwnd, code);
    });
}

fn main() {
    let test_mode = std::env::var("GENTOOL_TEST_MODE").is_ok()
        || std::env::var("GUI_TEST_MODE").is_ok();

    // Declare DPI awareness before any window exists. Without it Windows treats
    // the process as 96 DPI and bitmap-stretches everything, which is why the UI
    // was blurry at 125% and 150% — the default scaling on most modern laptops.
    //
    // System awareness rather than per-monitor-v2 on purpose: per-monitor needs
    // WM_DPICHANGED handling to rebuild fonts and reposition every control, and
    // an app that declares it without handling that message renders worse when
    // dragged between monitors. System awareness is sharp on the primary display
    // and never worse than before.
    unsafe {
        SetProcessDPIAware();
    }

    unsafe {
        let theme = get_theme();
        let class_name = to_wide("GentoolWin32Class");
        let title = to_wide("gentool - Legacy Win32 Compatibility & Packaging Studio");

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as UINT,
            style: 0x0003,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: 0,
            hIcon: 0,
            hCursor: 0,
            hbrBackground: theme.bg_brush,
            lpszMenuName: null_mut(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: 0,
        };
        RegisterClassExW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            dpi_scale(100), dpi_scale(100), dpi_scale(740), dpi_scale(590),
            0, 0, 0, null_mut(),
        );
        if hwnd == 0 {
            return;
        }
        MAIN_HWND = hwnd;
        DragAcceptFiles(hwnd, 1);

        create_standard_app_menu(
            hwnd,
            "Gentool",
            &[
                ("Scan Directory\tF5", ID_MENU_SCAN),
                ("Launch 32-bit App with Shim", ID_MENU_LAUNCH_SHIM),
                ("Exit", ID_MENU_EXIT),
            ],
        );

        if test_mode {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }

        ShowWindow(hwnd, 1);
        UpdateWindow(hwnd);

        if std::env::var("GENTOOL_ASYNC_SELFTEST").is_ok() {
            // Headless proof that execution happens off the UI thread and log
            // lines arrive via messages before the completion message.
            SELFTEST.store(true, Ordering::SeqCst);
            start_worker(
                hwnd,
                vec![
                    find_python(),
                    "-c".to_string(),
                    "import time;print('one',flush=True);time.sleep(0.4);print('two',flush=True)"
                        .to_string(),
                ],
            );
        }

        if std::env::var("GENTOOL_CANCEL_SELFTEST").is_ok() {
            // Headless proof that Cancel terminates a running worker and that
            // the UI only quits after the matching WM_APP_DONE arrives.
            CANCEL_SELFTEST.store(true, Ordering::SeqCst);
            start_worker(
                hwnd,
                vec![
                    find_python(),
                    "-c".to_string(),
                    "import time; time.sleep(30)".to_string(),
                ],
            );
            let target = hwnd;
            std::thread::spawn(move || {
                for _ in 0..100 {
                    if CHILD_PID.load(Ordering::SeqCst) != 0 {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
                PostMessageW(target, WM_COMMAND, ID_BTN_CANCEL, 0);
            });
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let exit_code = if SELFTEST.load(Ordering::SeqCst) {
            LAST_EXIT.load(Ordering::SeqCst)
        } else {
            0
        };
        std::process::exit(exit_code);
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: UINT, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let theme = get_theme();
    match msg {
        WM_CREATE => {
            create_groupbox(hwnd, "Configuration & Target", 14, 12, 696, 152, theme.font_semibold);

            create_label(hwnd, "Operation:", 28, 38, 100, 22, theme.font_regular);
            let actions = [
                "Scan Directory for Win10/11 Risks",
                "Inspect PE32/PE64 Metadata & Imports",
                "Sanitize Legacy INI (Offscreen Coords)",
                "List InstallShield 6 CAB (Disk1)",
                "Apply JSON PE Patch Spec",
                "Launch 32-bit EXE with wincompat32.dll Shim",
                "Rebuild wincompat32.dll Shim",
                "Verify Live App UI Windows",
            ];
            COMBO_ACTION = create_combobox(hwnd, &actions, ID_COMBO_ACTION, 134, 35, 360, 220, theme.font_regular);

            LABEL_TARGET = create_label(hwnd, "Target Path:", 28, 70, 100, 22, theme.font_regular);
            EDIT_TARGET = create_textbox(hwnd, ID_EDIT_TARGET, 134, 67, 468, 24, theme.font_regular);
            create_win10_button(hwnd, "Browse...", ID_BTN_BROWSE_TARGET, 610, 66, 86, 26);

            LABEL_EXTRA = create_label(hwnd, "Spec / Extra:", 28, 100, 100, 22, theme.font_regular);
            EDIT_EXTRA = create_textbox(hwnd, ID_EDIT_EXTRA, 134, 97, 468, 24, theme.font_regular);
            create_win10_button(hwnd, "Browse...", ID_BTN_BROWSE_EXTRA, 610, 96, 86, 26);

            CHK_DRYRUN = create_checkbox(hwnd, "Dry Run (Preview Only)", ID_CHK_DRYRUN, 134, 130, 180, 22, false, theme.font_regular);
            CHK_BACKUP = create_checkbox(hwnd, "Create Backups", ID_CHK_BACKUP, 326, 130, 150, 22, true, theme.font_regular);

            BTN_RUN = create_win10_button(hwnd, "Run Action", ID_BTN_RUN, 14, 174, 130, 28);
            BTN_CANCEL = create_win10_button(hwnd, "Cancel", ID_BTN_CANCEL, 154, 174, 100, 28);
            EnableWindow(BTN_CANCEL, 0);
            create_win10_button(hwnd, "Clear Log", ID_BTN_CLEAR, 264, 174, 100, 28);

            create_groupbox(hwnd, "Diagnostics & Output Log (Drag & Drop supported)", 14, 212, 696, 282, theme.font_semibold);
            EDIT_LOG = create_log_terminal(hwnd, ID_EDIT_LOG, 26, 234, 672, 248, theme.font_mono);
            set_text(
                EDIT_LOG,
                &format!(
                    "gentool v{VERSION} ready.\r\nDrop a folder, .exe, .dll, or .ini onto this window, or choose an operation above.\r\n"
                ),
            );

            STATUSBAR = create_statusbar(hwnd, ID_STATUSBAR, "Ready", theme.font_regular);
            update_action_hints();
            0
        }
        WM_COMMAND => {
            let id = wp & 0xFFFF;
            let notification = ((wp >> 16) & 0xFFFF) as u16;
            if id == ID_COMBO_ACTION && notification == CBN_SELCHANGE {
                update_action_hints();
                return 0;
            }
            match id {
                ID_BTN_BROWSE_TARGET => {
                    if let Some(folder) = browse_folder(hwnd, "Select target legacy app folder") {
                        set_text(EDIT_TARGET, &folder);
                    }
                }
                ID_BTN_BROWSE_EXTRA => {
                    if let Some(file) = open_file_dialog(hwnd, "JSON Files|*.json|All Files|*.*", "Select JSON spec or config") {
                        set_text(EDIT_EXTRA, &file);
                    }
                }
                ID_BTN_RUN => run_selected_action(),
                ID_BTN_CANCEL => cancel_running_job(),
                ID_BTN_CLEAR => set_text(EDIT_LOG, ""),
                ID_MENU_SCAN => {
                    SendMessageW(COMBO_ACTION, CB_SETCURSEL, 0, 0);
                    run_selected_action();
                }
                ID_MENU_LAUNCH_SHIM => {
                    SendMessageW(COMBO_ACTION, CB_SETCURSEL, 5, 0);
                    run_selected_action();
                }
                ID_MENU_EXIT | IDM_FILE_EXIT => {
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
                IDM_HELP_ABOUT => {
                    show_about_dialog(
                        hwnd,
                        "gentool",
                        VERSION,
                        "Universal Windows 10/11 legacy 32-bit compatibility diagnostics, runtime IAT shimming, PE patching, IS6 extraction, and x64 packaging toolkit.",
                    );
                }
                _ => {}
            }
            0
        }
        WM_APP_LOG => {
            // Worker hands over an owned String through the message payload.
            let line = Box::from_raw(lp as *mut String);
            LOG_LINES.fetch_add(1, Ordering::SeqCst);
            append_log(EDIT_LOG, &line.replace('\n', "\r\n"));
            0
        }
        WM_APP_DONE => {
            let code = wp as i32;
            let cancelled = CANCEL_REQUESTED.swap(false, Ordering::SeqCst);
            CHILD_PID.store(0, Ordering::SeqCst);
            RUNNING.store(false, Ordering::SeqCst);
            if BTN_RUN != 0 {
                EnableWindow(BTN_RUN, 1);
            }
            if BTN_CANCEL != 0 {
                EnableWindow(BTN_CANCEL, 0);
            }
            if cancelled {
                set_status("Cancelled");
                append_log(EDIT_LOG, "--- Cancelled ---\r\n\r\n");
            } else {
                set_status(&format!("Completed (exit={})", code));
                append_log(EDIT_LOG, &format!("--- Finished (exit={}) ---\r\n\r\n", code));
            }
            if SELFTEST.load(Ordering::SeqCst) {
                let ok = code == 0 && LOG_LINES.load(Ordering::SeqCst) >= 2;
                LAST_EXIT.store(if ok { 0 } else { 1 }, Ordering::SeqCst);
                PostQuitMessage(if ok { 0 } else { 1 });
            }
            if CANCEL_SELFTEST.load(Ordering::SeqCst) {
                let ok = cancelled && code != 0;
                LAST_EXIT.store(if ok { 0 } else { 1 }, Ordering::SeqCst);
                PostQuitMessage(if ok { 0 } else { 1 });
            }
            0
        }
        WM_DROPFILES => {
            if let Some(p) = get_dropped_file(wp) {
                set_text(EDIT_TARGET, &p);
                append_log(EDIT_LOG, &format!("[DROP] Target set to: {}\r\n", p));
            }
            0
        }
        WM_DRAWITEM => {
            let dis = &*(lp as *const DRAWITEMSTRUCT);
            let kind = if dis.CtlID == ID_BTN_RUN as u32 { ButtonKind::Primary } else { ButtonKind::Secondary };
            draw_win10_button(dis, kind, theme.font_semibold);
            1
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            SetBkMode(wp, 1);
            SetBkColor(wp, rgb(240, 244, 248));
            theme.bg_brush as isize
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_SIZE => {
            if STATUSBAR != 0 {
                SendMessageW(STATUSBAR, WM_SIZE, 0, 0);
            }
            0
        }
        WM_CLOSE => {
            if RUNNING.load(Ordering::SeqCst) {
                cancel_running_job();
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
