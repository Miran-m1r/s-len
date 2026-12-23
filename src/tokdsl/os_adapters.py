"""Cross-platform OS command builders (macOS, Linux .desktop/Wayland/X11, Windows PowerShell)."""

from __future__ import annotations

import os
import shlex
import shutil
import sys
from pathlib import Path

_WIN_BLOCKED_APP_EXTS = frozenset(
    {
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".msi",
        ".msp",
        ".scr",
        ".reg",
        ".cpl",
    }
)
_WIN_DISPLAY_ALIASES: dict[str, str] = {
    "visual studio code": "code",
    "vs code": "code",
    "vscode": "code",
    "notepad": "notepad",
    "calculator": "calc",
    "terminal": "wt",
    "windows terminal": "wt",
    "file explorer": "explorer",
    "explorer": "explorer",
    "chrome": "chrome",
    "google chrome": "chrome",
    "firefox": "firefox",
    "edge": "msedge",
    "microsoft edge": "msedge",
    "powershell": "pwsh",
}
_DESKTOP_FIELD_CODES = frozenset({"%f", "%F", "%u", "%U", "%d", "%D", "%n", "%N", "%i", "%c", "%k", "%v", "%m"})


def linux_clip_get_argv() -> list[str]:
    if shutil.which("wl-paste"):
        return ["wl-paste", "--no-newline"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard", "-o"]
    if shutil.which("xsel"):
        return ["xsel", "--clipboard", "--output"]
    return ["xclip", "-selection", "clipboard", "-o"]


def linux_clip_set_argv() -> list[str]:
    if shutil.which("wl-copy"):
        return ["wl-copy"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard", "-i"]
    if shutil.which("xsel"):
        return ["xsel", "--clipboard", "--input"]
    return ["xclip", "-selection", "clipboard", "-i"]


def resolve_linux_desktop_exec(
    name: str,
    *,
    desktop_dirs: tuple[Path, ...] | None = None,
) -> list[str] | None:
    """Resolve a Linux application display name or desktop stem from .desktop files safely."""
    target = name.strip().lower()
    if not target or "/" in name or ":" in name:
        return None
    dirs = (
        desktop_dirs
        if desktop_dirs is not None
        else (
            Path.home() / ".local" / "share" / "applications",
            Path("/usr/local/share/applications"),
            Path("/usr/share/applications"),
        )
    )
    for directory in dirs:
        try:
            if not directory.is_dir():
                continue
            entries = sorted(directory.glob("*.desktop"))
        except OSError:
            continue
        for entry in entries:
            try:
                text = entry.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            in_main = False
            disp_name = ""
            exec_line = ""
            no_display = False
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    in_main = line == "[Desktop Entry]"
                    continue
                if not in_main or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip()
                if key == "Name" and not disp_name:
                    disp_name = val
                elif key == "Exec" and not exec_line:
                    exec_line = val
                elif key == "NoDisplay":
                    no_display = val.lower() == "true"
            if no_display or not exec_line:
                continue
            stem_lower = entry.stem.lower()
            if disp_name.lower() == target or stem_lower == target or stem_lower.endswith(f".{target}"):
                try:
                    parts = [p for p in shlex.split(exec_line) if p not in _DESKTOP_FIELD_CODES]
                except ValueError:
                    continue
                if not parts:
                    continue
                if os.path.basename(parts[0]) == "env":
                    idx = 1
                    while idx < len(parts) and ("=" in parts[idx] or parts[idx].startswith("-")):
                        idx += 1
                    parts = parts[idx:]
                if parts:
                    return parts
    return None


def win32_powershell_exe() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or "powershell"


def check_windows_app_target(safe_name: str, *, allow_script: bool = False) -> str:
    """Validate and resolve a Windows app name; block dangerous script extensions unless allowlisted."""
    if "://" in safe_name:
        raise ValueError("use 'url' op for URLs instead of 'app'")
    mapped = _WIN_DISPLAY_ALIASES.get(safe_name.strip().lower(), safe_name)
    if mapped == "pwsh" and shutil.which("pwsh") is None:
        mapped = "powershell"
    ext = Path(mapped).suffix.lower()
    if ext in _WIN_BLOCKED_APP_EXTS and not allow_script:
        raise ValueError(
            f"blocked executable script extension {ext!r} on Windows; add to allowed_apps if intended"
        )
    return mapped


def build_os_app_open_argv(
    safe_name: str,
    *,
    platform: str = sys.platform,
    allow_script: bool = False,
    desktop_dirs: tuple[Path, ...] | None = None,
) -> tuple[list[str], dict[str, str] | None]:
    if platform == "darwin":
        return ["open", "-a", safe_name], None
    if platform == "win32":
        target = check_windows_app_target(safe_name, allow_script=allow_script)
        return (
            [
                win32_powershell_exe(),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath $env:SLEN_TARGET",
            ],
            {"SLEN_TARGET": target},
        )
    if "/" not in safe_name and ":" not in safe_name:
        resolved_bin = shutil.which(safe_name)
        if resolved_bin:
            return [resolved_bin], None
        desktop_argv = resolve_linux_desktop_exec(safe_name, desktop_dirs=desktop_dirs)
        if desktop_argv:
            return desktop_argv, None
    return ["xdg-open", safe_name], None


def build_os_url_open_argv(
    target_url: str,
    *,
    platform: str = sys.platform,
) -> tuple[list[str], dict[str, str] | None]:
    if platform == "darwin":
        return ["open", "--", target_url], None
    if platform == "win32":
        return (
            [
                win32_powershell_exe(),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath $env:SLEN_TARGET",
            ],
            {"SLEN_TARGET": target_url},
        )
    return ["xdg-open", target_url], None


def filter_netstat_port(output: str, port_num: int) -> str:
    """Filter ``netstat -ano -p TCP`` rows to LISTENING sockets matching ``port_num``."""
    target_suffix = f":{port_num}"
    matched: list[str] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        if parts[0].upper() != "TCP":
            continue
        if parts[3].upper() != "LISTENING":
            continue
        if parts[1].endswith(target_suffix):
            matched.append(line)
    return "\n".join(matched)


def build_os_reveal_argv(resolved: Path, *, platform: str = sys.platform) -> list[str]:
    if platform == "darwin":
        return ["open", "-R", "--", str(resolved)]
    if platform == "win32":
        return ["explorer.exe", f'/select,"{resolved}"']
    return ["xdg-open", str(resolved.parent)]


def build_os_ps_argv(*, platform: str = sys.platform) -> list[str]:
    if platform == "win32":
        return ["tasklist", "/FO", "TABLE", "/NH"]
    return ["ps", "-eo", "pid,ppid,pcpu,pmem,comm"]


def build_os_port_argv(port_num: int, *, platform: str = sys.platform) -> list[str]:
    if platform == "win32":
        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if ps_bin or shutil.which("netstat") is None:
            return [
                ps_bin or "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    f"Get-NetTCPConnection -LocalPort {port_num} -State Listen "
                    "-ErrorAction SilentlyContinue | "
                    "Select-Object LocalAddress,LocalPort,OwningProcess"
                ),
            ]
        return ["netstat", "-ano", "-p", "TCP"]
    if platform.startswith("linux") and not shutil.which("lsof") and shutil.which("ss"):
        return ["ss", "-ltnp", f"sport = :{port_num}"]
    return ["lsof", f"-iTCP:{port_num}", "-sTCP:LISTEN", "-n", "-P"]


def build_os_kill_argv(pid: int, signal_name: str, *, platform: str = sys.platform) -> list[str]:
    if platform == "win32":
        if signal_name in ("INT", "HUP"):
            raise ValueError(
                f"signal {signal_name} is not natively supported via taskkill on Windows; use TERM or KILL"
            )
        argv = ["taskkill", "/PID", str(pid)]
        if signal_name == "KILL":
            argv.insert(1, "/F")
        return argv
    return ["kill", f"-{signal_name}", str(pid)]


def build_os_clip_get_argv(*, platform: str = sys.platform) -> list[str]:
    if platform == "darwin":
        return ["pbpaste"]
    if platform == "win32":
        return [
            win32_powershell_exe(),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw",
        ]
    return linux_clip_get_argv()


def build_os_clip_set_argv(*, platform: str = sys.platform) -> list[str]:
    if platform == "darwin":
        return ["pbcopy"]
    if platform == "win32":
        return [
            win32_powershell_exe(),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            (
                "[Console]::InputEncoding=[Text.Encoding]::UTF8; "
                "$v=[Console]::In.ReadToEnd(); "
                "if ($v.Length -eq 0) { Set-Clipboard -Value $null } else { Set-Clipboard -Value $v }"
            ),
        ]
    return linux_clip_set_argv()
