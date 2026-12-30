"""Cross-platform compatibility helpers (POSIX / Windows 11, stdlib only)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import IO, Any

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"

if not IS_WINDOWS:
    import fcntl
else:
    import ctypes
    import ctypes.wintypes as wintypes
    import msvcrt

    _LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
    _LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
    _ERROR_LOCK_VIOLATION = 33
    _ERROR_ACCESS_DENIED = 5
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _STILL_ACTIVE = 259
    _TH32CS_SNAPPROCESS = 0x00000002
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _WINDOWS_TO_UNIX_EPOCH_100NS = 116444736000000000

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class _FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", wintypes.DWORD),
            ("dwHighDateTime", wintypes.DWORD),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.LockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.LockFileEx.restype = wintypes.BOOL
    _kernel32.UnlockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.UnlockFileEx.restype = wintypes.BOOL
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32FirstW.restype = wintypes.BOOL
    _kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = wintypes.BOOL
    _kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
    ]
    _kernel32.GetProcessTimes.restype = wintypes.BOOL
    _kernel32.GetSystemTimeAsFileTime.argtypes = [ctypes.POINTER(_FILETIME)]
    _kernel32.GetSystemTimeAsFileTime.restype = None


def default_state_dir() -> Path:
    override = os.environ.get("GEMINI_APP_RUN_STATE_DIR", "").strip()
    if override:
        return Path(override)
    if IS_WINDOWS:
        return Path(tempfile.gettempdir()) / "gemini-app-run-state"
    return Path("/tmp/gemini-app-run-state")


def default_helper_bin(script_dir: Path) -> Path:
    override = os.environ.get("GEMINI_APP_RUN_HELPER_BIN", "").strip()
    if override:
        return Path(override)
    if IS_WINDOWS:
        return script_dir / "gemini-win-helper.exe"
    return script_dir / "gemini-ax-helper"


def build_exec_cmd(binary: Path | str, args: list[str] | None = None) -> list[str]:
    extra = list(args) if args else []
    p = Path(binary)
    if IS_WINDOWS and p.suffix.lower() not in (".exe", ".cmd", ".bat", ".com"):
        return [sys.executable, str(p)] + extra
    return [str(p)] + extra


def lock_file_nonblocking(fh: IO[Any]) -> bool:
    """Acquire an exclusive non-blocking lock. Returns False if contended."""
    if not IS_WINDOWS:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
    handle = msvcrt.get_osfhandle(fh.fileno())
    ov = _OVERLAPPED()
    ok = _kernel32.LockFileEx(
        handle,
        _LOCKFILE_EXCLUSIVE_LOCK | _LOCKFILE_FAIL_IMMEDIATELY,
        0,
        1,
        0,
        ctypes.byref(ov),
    )
    if ok:
        return True
    err = ctypes.get_last_error()
    if err == _ERROR_LOCK_VIOLATION:
        return False
    raise OSError(err, f"LockFileEx failed (winerror={err})")


def lock_file_blocking(fh: IO[Any]) -> None:
    """Acquire an exclusive blocking lock."""
    if not IS_WINDOWS:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        return
    handle = msvcrt.get_osfhandle(fh.fileno())
    ov = _OVERLAPPED()
    ok = _kernel32.LockFileEx(
        handle,
        _LOCKFILE_EXCLUSIVE_LOCK,
        0,
        1,
        0,
        ctypes.byref(ov),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(err, f"LockFileEx blocking failed (winerror={err})")


def unlock_file(fh: IO[Any]) -> None:
    """Release an exclusive file lock (best-effort)."""
    if not IS_WINDOWS:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        return
    try:
        handle = msvcrt.get_osfhandle(fh.fileno())
        ov = _OVERLAPPED()
        _kernel32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(ov))
    except OSError:
        pass


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if not IS_WINDOWS:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
    handle = _kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return ctypes.get_last_error() == _ERROR_ACCESS_DENIED
    try:
        exit_code = wintypes.DWORD(0)
        if not _kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return False
        return exit_code.value == _STILL_ACTIVE
    finally:
        _kernel32.CloseHandle(handle)


def no_window_kwargs() -> dict[str, Any]:
    if not IS_WINDOWS:
        return {}
    return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}


def detached_popen_kwargs() -> dict[str, Any]:
    if not IS_WINDOWS:
        return {"start_new_session": True}
    flags = (
        getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
        | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    )
    return {"creationflags": flags}


def canonical_path(raw: str) -> str:
    resolved = os.path.realpath(os.path.expanduser(str(raw)))
    if IS_WINDOWS and len(resolved) >= 2 and resolved[1] == ":":
        resolved = resolved[0].upper() + resolved[1:]
    return resolved


def is_subpath(target: str, root: str) -> bool:
    try:
        t = os.path.normcase(canonical_path(target))
        r = os.path.normcase(canonical_path(root))
        return os.path.commonpath([t, r]) == r
    except ValueError:
        return False


def paths_equal(a: str, b: str) -> bool:
    return os.path.normcase(canonical_path(a)) == os.path.normcase(canonical_path(b))


def restrict_file_permissions(path: Path) -> None:
    if not IS_WINDOWS:
        os.chmod(path, 0o600)
        return
    user = os.environ.get("USERNAME", "").strip()
    domain = os.environ.get("USERDOMAIN", "").strip()
    principal = f"{domain}\\{user}" if (domain and user) else user
    if not principal:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(R,W)"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            **no_window_kwargs(),
        )
    except Exception:
        pass


def merge_path_env(env: dict[str, str], extra_paths: list[str] | None = None) -> dict[str, str]:
    merged = env.copy()
    if extra_paths is None:
        if IS_WINDOWS:
            local_app = os.environ.get("LOCALAPPDATA", "")
            extras: list[str] = []
            if local_app:
                extras.append(str(Path(local_app) / "geminidock" / "bin"))
            extras.append(str(Path.home() / ".local" / "bin"))
        else:
            extras = [
                "/opt/homebrew/bin",
                "/opt/homebrew/sbin",
                "/usr/local/bin",
                str(Path.home() / ".local" / "bin"),
                "/usr/bin",
                "/bin",
                "/usr/sbin",
                "/sbin",
            ]
    else:
        extras = list(extra_paths)

    sep = os.pathsep
    cur = [p for p in merged.get("PATH", "").split(sep) if p]
    seen = {os.path.normcase(p) for p in cur}
    for p in extras:
        if p and os.path.normcase(p) not in seen:
            cur.append(p)
            seen.add(os.path.normcase(p))
    merged["PATH"] = sep.join(cur)
    return merged


def _filetime_to_int(ft: Any) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def get_windows_process_uptimes(exe_name: str = "Gemini.exe") -> list[tuple[int, float]]:
    if not IS_WINDOWS:
        return []
    target = exe_name.lower()
    snap = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return []
    now_ft = _FILETIME()
    _kernel32.GetSystemTimeAsFileTime(ctypes.byref(now_ft))
    now_100ns = _filetime_to_int(now_ft)
    out: list[tuple[int, float]] = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.lower() == target:
                pid = int(entry.th32ProcessID)
                uptime = 0.0
                hproc = _kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if hproc:
                    try:
                        c_ft, e_ft, k_ft, u_ft = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
                        if _kernel32.GetProcessTimes(
                            hproc,
                            ctypes.byref(c_ft),
                            ctypes.byref(e_ft),
                            ctypes.byref(k_ft),
                            ctypes.byref(u_ft),
                        ):
                            elapsed_100ns = max(0, now_100ns - _filetime_to_int(c_ft))
                            uptime = elapsed_100ns / 10_000_000.0
                    finally:
                        _kernel32.CloseHandle(hproc)
                out.append((pid, uptime))
            ok = _kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _kernel32.CloseHandle(snap)
    return out


def _read_protobuf_varint(buf: bytes, offset: int) -> tuple[int, int] | None:
    val = 0
    shift = 0
    while offset < len(buf) and shift < 64:
        b = buf[offset]
        offset += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, offset
        shift += 7
    return None


def parse_account_config_active_alias_bytes(data: bytes) -> str | None:
    """Decode protobuf field 4 (active_user_alias, wire type 2) from AccountManagerConfig."""
    offset = 0
    while offset < len(data):
        res = _read_protobuf_varint(data, offset)
        if res is None:
            return None
        tag, offset = res
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            res = _read_protobuf_varint(data, offset)
            if res is None:
                return None
            _, offset = res
        elif wire_type == 1:
            if offset + 8 > len(data):
                return None
            offset += 8
        elif wire_type == 2:
            res = _read_protobuf_varint(data, offset)
            if res is None:
                return None
            length, offset = res
            if offset + length > len(data):
                return None
            chunk = data[offset : offset + length]
            offset += length
            if field_num == 4:
                alias = chunk.decode("utf-8", errors="ignore").strip()
                return alias or None
        elif wire_type == 5:
            if offset + 4 > len(data):
                return None
            offset += 4
        else:
            return None
    return None


def default_account_config_path() -> Path | None:
    custom = os.environ.get("GEMINI_APP_RUN_ACCOUNT_CONFIG", "").strip()
    if custom:
        return Path(custom)
    if IS_WINDOWS:
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if not local_app:
            return None
        return Path(local_app) / "Google" / "Gemini" / "Config" / "account_config"
    return Path.home() / "Library" / "Application Support" / "com.google.GeminiMacOS" / "account_config"


def parse_account_config_active_alias(path: Path | None = None) -> str | None:
    override = os.environ.get("GEMINI_APP_RUN_USER_ALIAS", "").strip()
    if override:
        return override
    target = path if path is not None else default_account_config_path()
    if target is None or not target.is_file():
        return None
    try:
        return parse_account_config_active_alias_bytes(target.read_bytes())
    except OSError:
        return None


def find_csc_exe() -> Path | None:
    if not IS_WINDOWS:
        found = shutil.which("csc")
        return Path(found) if found else None
    win_dir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    for rel in (
        Path("Microsoft.NET") / "Framework64" / "v4.0.30319" / "csc.exe",
        Path("Microsoft.NET") / "Framework" / "v4.0.30319" / "csc.exe",
    ):
        cand = win_dir / rel
        if cand.is_file():
            return cand
    return None


def find_gemini_windows_exe() -> Path | None:
    if not IS_WINDOWS:
        return None
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if not local_app:
        return None
    base = Path(local_app) / "Google" / "Gemini"
    candidates: list[tuple[tuple[int, ...], Path]] = []
    if base.is_dir():
        for entry in base.iterdir():
            if entry.is_dir() and entry.name.startswith("app-"):
                exe = entry / "Gemini.exe"
                if exe.is_file():
                    ver_str = entry.name[4:]
                    parts: list[int] = []
                    for tok in ver_str.split("."):
                        try:
                            parts.append(int(tok))
                        except ValueError:
                            parts.append(0)
                    candidates.append((tuple(parts), exe))
    if candidates:
        candidates.sort(key=lambda item: item[0], reverse=True)
        return candidates[0][1]
    fallback = base / "Gemini.exe"
    return fallback if fallback.is_file() else None
