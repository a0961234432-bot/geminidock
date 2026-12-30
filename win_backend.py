"""Windows 11 backend policy: L2/L3 confirmation-card filter and connected folders registry."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from platform_compat import canonical_path, is_subpath, parse_account_config_active_alias, paths_equal

# L3 high-risk patterns that MUST NEVER be auto-approved (return block_l3 -> exit 17).
_L3_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "git_destructive_or_remote",
        re.compile(
            r"\bgit(?:\.exe)?\s+(?:(?:--?[a-zA-Z0-9-]+(?:=[^\s\"']+|\s+(?!push\b|reset\b|rebase\b|clean\b|checkout\b|restore\b|branch\b|tag\b)[^\s\"']+)?)\s+)*"
            r"(?:(?:push|reset|rebase|clean|branch\s+(?:-[dD]|--delete)|tag\s+-d)\b|(?:checkout\s+(?:--force|-f|--|\.)|restore\s+(?:--staged\s+)?\.)(?=$|[\s\"';&|]))",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_file_or_system_op",
        re.compile(
            r"(?:\brm\s+-[a-z]*[rf][a-z]*\b|\bremove-item\b|\bri\s+-|"
            r"\b(?:del|erase)(?:\s+|/[a-z])|\brmdir\b|\brd\s+/s|"
            r"\bformat-volume\b|\bdiskpart\b|\breg\s+(?:delete|add)\b|\bicacls\b|\btakeown\b|"
            r"\bschtasks\b|\bnet\s+user\b|\bshutdown\b|\brestart-computer\b|"
            r"\binvoke-expression\b|\biex\b|\bsetx\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_target",
        re.compile(
            r"(?:\.env(?:\.[a-z0-9_-]+)?\b|keystore|\bcredentials\b|\bid_rsa\b|\bid_ed25519\b|"
            r"\.gemini[/\\]config|appdata[/\\]local[/\\]google[/\\]gemini[/\\]config|"
            r"c:[/\\]windows|\bsystem32\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "relative_path_traversal",
        re.compile(r"(?:^|[\s\"'=:,;\\/])(?:\.\.(?:[/\\]|$))"),
    ),
    (
        "unc_path_outside_scope",
        re.compile(r"\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+"),
    ),
]

_MAX_CARD_TEXT_LEN = 16384
_QUOTED_PATH_RE = re.compile(r"""["']([A-Za-z]:[\\/][^"']+)["']""")
_UNQUOTED_DRIVE_PATH_RE = re.compile(r"""[A-Za-z]:[\\/][^\s"'<>|,;)]+""")

# Strictly anchored read-only system runtime prefixes (only .exe/.dll binaries allowed, never arbitrary scripts/data).
_BENIGN_RUNTIME_PREFIXES = (
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\Windows\Microsoft.NET",
)


def _is_benign_runtime_exe(candidate: str) -> bool:
    norm = os.path.normcase(os.path.normpath(candidate.replace("/", "\\")))
    if not norm.endswith((".exe", ".dll")):
        return False
    for prefix in _BENIGN_RUNTIME_PREFIXES:
        p = os.path.normcase(os.path.normpath(prefix))
        if norm.startswith(p + os.sep):
            return True
    return False


def _is_path_allowed(candidate: str, allowed_root: str) -> bool:
    cand = candidate.strip().rstrip(".:").replace("/", "\\")
    if not cand:
        return True
    if _is_benign_runtime_exe(cand):
        return True
    return is_subpath(cand, allowed_root)


def classify_confirmation_card(card_text: str, allowed_root: str) -> tuple[str, str]:
    """Classify a Gemini Task Mode tool confirmation card as allow_l2 or block_l3 (fail-closed)."""
    text = (card_text or "").strip()
    if not text:
        return "block_l3", "empty_or_unreadable_card"
    if len(text) > _MAX_CARD_TEXT_LEN:
        return "block_l3", "card_text_too_long"

    root = (allowed_root or "").strip()
    if not root:
        return "block_l3", "missing_mount_root"

    for reason, pat in _L3_PATTERNS:
        if pat.search(text):
            return "block_l3", reason

    canon_root = canonical_path(root)

    # 1. Check quoted Windows paths (preserves spaces inside quotes).
    remaining = text
    for m in _QUOTED_PATH_RE.finditer(text):
        if not _is_path_allowed(m.group(1), canon_root):
            return "block_l3", "path_outside_mount_root"
    remaining = _QUOTED_PATH_RE.sub(" ", remaining)

    # 2. Consume unquoted paths anchored at allowed_root AND anchored benign runtime exe/dll prefixes (preserves spaces).
    root_variants = {canon_root, canon_root.replace("\\", "/")}
    for rv in sorted(root_variants, key=len, reverse=True):
        esc = re.escape(rv)
        in_root_re = re.compile(esc + r"(?=[\\/\s\"'<>|,;)]|$)(?:[\\/][^\s\"'<>|,;)]*)?", re.IGNORECASE)
        remaining = in_root_re.sub(" ", remaining)
    for bp in _BENIGN_RUNTIME_PREFIXES:
        for bpv in (bp, bp.replace("\\", "/")):
            bp_re = re.compile(re.escape(bpv) + r"[\\/][^\s\"'<>|,;)]+\.(?:exe|dll)\b", re.IGNORECASE)
            remaining = bp_re.sub(" ", remaining)

    # 3. Any remaining drive-letter path is outside allowed_root unless it is a benign anchored runtime exe/dll.
    for m in _UNQUOTED_DRIVE_PATH_RE.finditer(remaining):
        if not _is_path_allowed(m.group(0), canon_root):
            return "block_l3", "path_outside_mount_root"

    return "allow_l2", "safe_l2_in_scope"


def default_connected_folders_file() -> Path:
    custom = os.environ.get("GEMINI_APP_RUN_CONNECTED_FOLDERS_FILE", "").strip()
    if custom:
        return Path(custom)
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        return Path(local_app) / "geminidock" / "connected_folders.json"
    return Path.home() / ".local" / "share" / "geminidock" / "connected_folders.json"


def _forbidden_roots() -> set[str]:
    roots = {
        os.path.normcase(os.path.normpath(tempfile.gettempdir())),
        os.path.normcase(os.path.normpath(str(Path.home()))),
    }
    for env_key in ("USERPROFILE", "PUBLIC", "WINDIR", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)"):
        val = os.environ.get(env_key, "").strip()
        if val:
            roots.add(os.path.normcase(os.path.normpath(val)))
    home_parent = Path.home().parent
    roots.add(os.path.normcase(os.path.normpath(str(home_parent))))
    return roots


def is_allowed_mount_root(path: str) -> bool:
    if not path or not str(path).strip():
        return False
    raw = str(path).strip()
    # Reject relative paths like "." or ".."
    if not Path(raw).is_absolute():
        return False
    canon = canonical_path(raw)
    p = Path(canon)
    if p.parent == p:
        return False
    if os.path.normcase(os.path.normpath(canon)) in _forbidden_roots():
        return False
    return True


def _parse_connected_folders_env(raw: str) -> list[str]:
    s = raw.strip()
    if not s:
        return []
    if s.startswith("["):
        try:
            data = json.loads(s)
            if isinstance(data, list):
                return [canonical_path(str(item)) for item in data if str(item).strip()]
        except json.JSONDecodeError:
            return []
    return [canonical_path(part.strip()) for part in s.split(";") if part.strip()]


def load_connected_folders(
    active_user_alias: str | None = None,
    config_file: Path | None = None,
) -> list[str]:
    env_override = os.environ.get("GEMINI_APP_RUN_CONNECTED_FOLDERS", "").strip()
    if env_override:
        seen: list[str] = []
        for item in _parse_connected_folders_env(env_override):
            if is_allowed_mount_root(item) and not any(paths_equal(item, x) for x in seen):
                seen.append(item)
        return seen

    alias = (active_user_alias or parse_account_config_active_alias() or "default").strip() or "default"
    target = config_file if config_file is not None else default_connected_folders_file()
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    raw_list = None
    if isinstance(data.get("accounts"), dict) and isinstance(data["accounts"].get(alias), list):
        raw_list = data["accounts"][alias]
    elif isinstance(data.get(alias), list):
        raw_list = data[alias]
    elif isinstance(data.get("folders"), list):
        raw_list = data["folders"]
    if not isinstance(raw_list, list):
        return []
    out: list[str] = []
    for entry in raw_list:
        s = str(entry).strip()
        if not s:
            continue
        c = canonical_path(s)
        if is_allowed_mount_root(c) and not any(paths_equal(c, x) for x in out):
            out.append(c)
    return out


def save_connected_folders(
    active_user_alias: str | None,
    folders: list[str],
    config_file: Path | None = None,
) -> Path:
    alias = (active_user_alias or parse_account_config_active_alias() or "default").strip() or "default"
    target = config_file if config_file is not None else default_connected_folders_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    data: dict = {}
    if target.is_file():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8", errors="replace"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}
    cleaned: list[str] = []
    for item in folders:
        c = canonical_path(item)
        if is_allowed_mount_root(c) and not any(paths_equal(c, x) for x in cleaned):
            cleaned.append(c)
    accounts = data.get("accounts")
    if not isinstance(accounts, dict):
        accounts = {}
    accounts[alias] = cleaned
    data["accounts"] = accounts
    tmp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(target)
    return target


def find_best_connected_root(target_dir: str, roots: list[str]) -> str:
    best = ""
    for root in roots:
        if not is_allowed_mount_root(root):
            continue
        if is_subpath(target_dir, root):
            c_root = canonical_path(root)
            if len(c_root) > len(best):
                best = c_root
    return best
