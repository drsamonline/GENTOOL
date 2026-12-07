"""Live Win32 UI diagnostic verifier for legacy Windows desktop applications."""

import ctypes
import pathlib
import subprocess
import time
from typing import Any, Dict, List

from ._win32 import KERNEL32 as k32
from ._win32 import USER32 as u32
from ._win32 import LazyFuncType, wt

WNDENUMPROC = LazyFuncType(wt.BOOL, wt.HWND, wt.LPARAM)

GWL_STYLE = -16
GWL_EXSTYLE = -20
WS_DISABLED = 0x08000000
WS_VISIBLE = 0x10000000
WS_CHILD = 0x40000000
GW_OWNER = 4


def _cls(h: int) -> str:
    b = ctypes.create_unicode_buffer(128)
    u32.GetClassNameW(h, b, 128)
    return b.value


def _txt(h: int) -> str:
    b = ctypes.create_unicode_buffer(256)
    u32.GetWindowTextW(h, b, 256)
    return b.value


def _rect(h: int) -> List[int]:
    r = wt.RECT()
    u32.GetWindowRect(h, ctypes.byref(r))
    return [r.left, r.top, r.right, r.bottom]


def inspect_process_windows(pid: int) -> Dict[str, Any]:
    """Enumerate all windows owned by pid and diagnose Win10/11 lock/offscreen anomalies."""
    tops = []
    anomalies = []

    def cb(h, _lp):
        pw = wt.DWORD()
        u32.GetWindowThreadProcessId(h, ctypes.byref(pw))
        if pw.value != pid:
            return 1
        vis = bool(u32.IsWindowVisible(h))
        en = bool(u32.IsWindowEnabled(h))
        st = u32.GetWindowLongW(h, GWL_STYLE) & 0xFFFFFFFF
        rc = _rect(h)
        owner = u32.GetWindow(h, GW_OWNER)
        last_popup = u32.GetLastActivePopup(h)
        rec = {
            "hwnd": hex(h),
            "class": _cls(h),
            "title": _txt(h),
            "visible": vis,
            "enabled": en,
            "style": hex(st),
            "rect": rc,
            "owner": hex(owner) if owner else None,
            "last_active_popup": hex(last_popup) if last_popup else None,
        }
        tops.append(rec)

        if vis and not en:
            anomalies.append(f"Visible top window {hex(h)} ({rec['class']}) is disabled (WS_DISABLED)")
        if vis and not (st & WS_CHILD) and (abs(rc[0]) >= 3200 or abs(rc[1]) >= 3200):
            anomalies.append(f"Visible popup {hex(h)} ({rec['class']}) parked offscreen at {rc}")
        if vis and owner and not u32.IsWindowVisible(owner):
            anomalies.append(f"Visible window {hex(h)} owned by INVISIBLE owner {hex(owner)}")
        if vis and last_popup and last_popup != h:
            lprc = _rect(last_popup)
            if abs(lprc[0]) >= 3200 or abs(lprc[1]) >= 3200 or not u32.IsWindowVisible(last_popup):
                anomalies.append(
                    f"GetLastActivePopup({hex(h)}) points to offscreen/hidden {hex(last_popup)} at {lprc}"
                )
        return 1

    u32.EnumWindows(WNDENUMPROC(cb), 0)
    return {"pid": pid, "top_windows": tops, "anomalies": anomalies}


def _child_pids(parent_pid: int) -> List[int]:
    """Return direct child PIDs for parent_pid using Toolhelp32 snapshot."""
    TH32CS_SNAPPROCESS = 0x00000002

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD),
            ("cntUsage", wt.DWORD),
            ("th32ProcessID", wt.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wt.DWORD),
            ("cntThreads", wt.DWORD),
            ("th32ParentProcessID", wt.DWORD),
            ("pcPriClassBase", wt.LONG),
            ("dwFlags", wt.DWORD),
            ("szExeFile", wt.WCHAR * 260),
        ]

    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (-1, 0, ctypes.c_void_p(-1).value):
        return []
    children: List[int] = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            if pe.th32ParentProcessID == parent_pid:
                children.append(int(pe.th32ProcessID))
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return children


def _terminate_pid(pid: int) -> None:
    PROCESS_TERMINATE = 0x0001
    h = k32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if h:
        try:
            k32.TerminateProcess(h, 0)
        finally:
            k32.CloseHandle(h)


def _wait_pid_exit(pid: int, timeout: float = 3.0) -> None:
    """Block until a terminated child is really gone, so its image is unlocked."""
    SYNCHRONIZE = 0x00100000
    handle = k32.OpenProcess(SYNCHRONIZE, False, pid)
    if not handle:
        return
    try:
        k32.WaitForSingleObject(handle, int(timeout * 1000))
    finally:
        k32.CloseHandle(handle)


def snapshot_windows(pid: int) -> List[Dict[str, Any]]:
    """Capture the current top-level window set in Z-order (top-most first)."""
    out: List[Dict[str, Any]] = []

    def cb(h, _lp):
        pw = wt.DWORD()
        u32.GetWindowThreadProcessId(h, ctypes.byref(pw))
        if pw.value != pid:
            return 1
        owner = u32.GetWindow(h, GW_OWNER)
        out.append({
            "hwnd": hex(h),
            "class": _cls(h),
            "title": _txt(h),
            "visible": bool(u32.IsWindowVisible(h)),
            "enabled": bool(u32.IsWindowEnabled(h)),
            "hung": bool(u32.IsHungAppWindow(h)),
            "owner": hex(owner) if owner else None,
            "rect": _rect(h),
        })
        return 1

    u32.EnumWindows(WNDENUMPROC(cb), 0)
    return out


def analyze_timeline(samples: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Turn timestamped window snapshots into anomalies.

    Pure function (no Win32 calls) so the detection rules are unit-testable:
    ``samples`` is ``[{"t": float, "windows": [snapshot_windows()-shaped dicts]}]``.

    Detects hung windows, visible disabled windows (modal deadlock), windows that
    flip visibility repeatedly (flashing), and owned popups sitting *below* their
    owner in Z-order instead of above it.
    """
    events: List[Dict[str, Any]] = []
    hung_streak: Dict[str, int] = {}
    disabled_streak: Dict[str, int] = {}
    seen_visible: Dict[str, bool] = {}
    toggles: Dict[str, int] = {}
    meta: Dict[str, Dict[str, Any]] = {}

    for sample in samples:
        for win in sample.get("windows", []):
            key = win.get("hwnd") or f"{win.get('class')}#{win.get('title')}"
            meta.setdefault(key, win)
            if win.get("hung"):
                hung_streak[key] = hung_streak.get(key, 0) + 1
            else:
                hung_streak[key] = 0
            if win.get("visible") and not win.get("enabled"):
                disabled_streak[key] = disabled_streak.get(key, 0) + 1
            else:
                disabled_streak[key] = 0
            if key in seen_visible and seen_visible[key] != win.get("visible"):
                toggles[key] = toggles.get(key, 0) + 1
            seen_visible[key] = win.get("visible")

    n = max(1, len(samples))
    for key, streak in hung_streak.items():
        if streak >= 2:
            w = meta[key]
            events.append({
                "kind": "not_responding", "severity": "high", "hwnd": key,
                "class": w.get("class"), "title": w.get("title"),
                "detail": f"IsHungAppWindow stayed true for {streak} consecutive samples",
            })
    for key, streak in disabled_streak.items():
        if streak and streak >= max(2, int(n * 0.6)):
            w = meta[key]
            events.append({
                "kind": "modal_deadlock", "severity": "high", "hwnd": key,
                "class": w.get("class"), "title": w.get("title"),
                "detail": f"visible window stayed disabled for {streak}/{n} samples "
                          "- a modal owner is blocking it or the message loop is stuck",
            })
    for key, count in toggles.items():
        if count >= 2:
            w = meta[key]
            events.append({
                "kind": "flashing", "severity": "medium", "hwnd": key,
                "class": w.get("class"), "title": w.get("title"),
                "detail": f"visibility flipped {count} times - timer/modal retry loop",
            })

    # Z-order: an owned, visible dialog should enumerate above (before) its owner.
    inversion_seen = set()
    for sample in samples:
        windows = sample.get("windows", [])
        index = {w.get("hwnd"): i for i, w in enumerate(windows) if w.get("hwnd")}
        for w in windows:
            owner = w.get("owner")
            if not owner or not w.get("visible") or owner not in index or w["hwnd"] not in index:
                continue
            if index[w["hwnd"]] > index[owner] and w["hwnd"] not in inversion_seen:
                inversion_seen.add(w["hwnd"])
                events.append({
                    "kind": "z_order_inversion", "severity": "medium", "hwnd": w["hwnd"],
                    "class": w.get("class"), "title": w.get("title"),
                    "detail": f"owned window sits below owner {owner} in Z-order; "
                              "it can open hidden behind the main window",
                })

    timeline = []
    for sample in samples:
        windows = sample.get("windows", [])
        timeline.append({
            "t": round(float(sample.get("t", 0.0)), 2),
            "windows": len(windows),
            "visible": sum(1 for w in windows if w.get("visible")),
            "hung": sum(1 for w in windows if w.get("hung")),
            "titles": [w.get("title") for w in windows if w.get("visible")][:6],
        })

    severe = [e for e in events if e["severity"] == "high"]
    return {
        "ok": not events,
        "samples": len(samples),
        "events": events,
        "timeline": timeline,
        "anomalies": [f"{e['kind']}: {e['detail']}" for e in severe],
        "summary": ("no anomalies observed" if not events else
                    f"{len(events)} event(s) across {n} samples "
                    f"({len(severe)} high severity)"),
    }


def trace_window_events(
    exe_path: pathlib.Path,
    duration: float = 5.0,
    interval: float = 0.25,
    cwd: pathlib.Path | None = None,
    launcher_exe: pathlib.Path | None = None,
) -> Dict[str, Any]:
    """Launch the app and poll its window tree for ``duration`` seconds."""
    if interval <= 0:
        raise ValueError("interval must be > 0")
    if duration <= 0:
        raise ValueError("duration must be > 0")

    work_dir = cwd or exe_path.parent
    cmd = [str(launcher_exe), str(exe_path)] if launcher_exe else [str(exe_path)]
    proc = subprocess.Popen(cmd, cwd=str(work_dir))
    started = time.time()
    samples: List[Dict[str, Any]] = []
    child_pids: List[int] = []
    exited_early = False
    try:
        deadline = started + duration
        while time.time() < deadline:
            elapsed = time.time() - started
            if launcher_exe and not child_pids:
                child_pids = _child_pids(proc.pid)
            target_pid = child_pids[0] if child_pids else proc.pid
            samples.append({"t": elapsed, "windows": snapshot_windows(target_pid)})
            if proc.poll() is not None and not child_pids:
                exited_early = True
                break
            time.sleep(min(interval, max(0.0, deadline - time.time())))
    finally:
        for cpid in child_pids:
            _terminate_pid(cpid)
            _wait_pid_exit(cpid)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    report = analyze_timeline(samples)
    report["exe"] = str(exe_path)
    report["duration"] = round(time.time() - started, 2)
    report["exited_early"] = exited_early
    if exited_early:
        report["ok"] = False
        report["anomalies"].append("process exited before the trace finished")
    return report


def _window_fingerprint(info: Dict[str, Any]) -> tuple:
    """Stable identity for a window snapshot, used to detect when the UI settles.

    Title and rect alone are not enough: a legacy app typically creates its main
    window *enabled*, then calls EnableWindow(hwnd, FALSE) a moment later. With
    only title and rect in the fingerprint that transition is invisible, so the
    settle timer never restarts and the snapshot can predate the very WS_DISABLED
    state this module exists to report. `enabled`, `visible` and `hung` are part
    of the fingerprint for that reason.
    """
    return tuple(
        sorted(
            (
                window.get("title") or "",
                tuple(window.get("rect") or ()),
                bool(window.get("enabled")),
                bool(window.get("visible")),
                bool(window.get("hung")),
            )
            for window in info.get("top_windows") or []
        )
    )


def verify_live_launch(
    exe_path: pathlib.Path,
    cwd: pathlib.Path | None = None,
    wait_seconds: float = 3.5,
    launcher_exe: pathlib.Path | None = None,
    min_windows: int = 1,
    settle_seconds: float = 0.3,
) -> Dict[str, Any]:
    """Launch an executable and diagnose its Win32 windows.

    `wait_seconds` is a deadline, not a fixed sleep: the window tree is polled
    until at least `min_windows` top-level windows exist and the snapshot has
    been unchanged for `settle_seconds`. A slow or loaded machine therefore
    still produces the same report instead of a partial first look.
    """
    work_dir = cwd or exe_path.parent
    cmd = [str(launcher_exe), str(exe_path)] if launcher_exe else [str(exe_path)]
    proc = subprocess.Popen(cmd, cwd=str(work_dir))
    child_pids: List[int] = []
    deadline = time.monotonic() + max(wait_seconds, 0.0)
    try:
        last_info: Dict[str, Any] = {}
        last_fp = None
        stable_since = None
        while True:
            now = time.monotonic()
            exited = proc.poll() is not None
            if launcher_exe:
                if not child_pids:
                    child_pids = _child_pids(proc.pid)
                target_pid = child_pids[0] if child_pids else proc.pid
                if exited and not child_pids:
                    return {"running": False, "exit_code": proc.returncode, "top_windows": [], "anomalies": ["Process exited early"]}
            else:
                target_pid = proc.pid
                if exited:
                    return {"running": False, "exit_code": proc.returncode, "top_windows": [], "anomalies": ["Process exited early"]}
            last_info = inspect_process_windows(target_pid)
            last_info["running"] = (not exited) or bool(child_pids)
            fingerprint = _window_fingerprint(last_info)
            if fingerprint != last_fp:
                last_fp = fingerprint
                stable_since = now
            windows = last_info.get("top_windows") or []
            if (
                len(windows) >= min_windows
                and stable_since is not None
                and now - stable_since >= settle_seconds
            ):
                return last_info
            if now >= deadline:
                return last_info
            time.sleep(0.05)
    finally:
        for cpid in child_pids:
            _terminate_pid(cpid)
            _wait_pid_exit(cpid)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
