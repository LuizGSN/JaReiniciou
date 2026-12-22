"""Read-only collectors for Revitalização.

Every section is isolated: a failing collector becomes a note in
``snapshot.collector_notes`` (skip/warn) and never aborts the module.
Collection only reads sizes and program names - never file contents,
browsing history or user documents.
"""

from __future__ import annotations

import json
import os
import platform
import re
import socket
import subprocess
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from jareiniciou.checks.base import run_subprocess_safe
from jareiniciou.cleanup import CleanupTarget, run_cleanup
from jareiniciou.revitalization.models import (
    DiskInfo,
    DiskUsageItem,
    ProgramInfo,
    Snapshot,
    StartupItem,
)
from jareiniciou.revitalization.paths import (
    is_structural_delete_path,
    is_system_file_path,
    paths_overlap,
)

# Read-only DISM analysis. /ResetBase is banned in this module.
# DISM analysis is slow on old machines; keep the default budget short so
# collection never stalls. --dism-timeout raises it, --skip-dism skips it.
DEFAULT_DISM_TIMEOUT_SEC = 30.0

DISM_ANALYZE_COMMAND: list[str] = [
    "dism.exe",
    "/Online",
    "/Cleanup-Image",
    "/AnalyzeComponentStore",
]


def parse_windows_label(os_name: str, os_version: str) -> tuple[str, bool]:
    """Return (human label, is_windows7) from platform version strings."""
    version = (os_version or "").strip()
    build_match = re.findall(r"\d+", version)
    build = build_match[-1] if build_match else ""
    if os_name.lower() != "windows":
        return (f"{os_name} {version}".strip(), False)
    if version.startswith("6.1"):
        return (f"Windows 7 (build {build})" if build else "Windows 7", True)
    if version.startswith("6.2"):
        return (f"Windows 8 (build {build})" if build else "Windows 8", False)
    if version.startswith("6.3"):
        return (f"Windows 8.1 (build {build})" if build else "Windows 8.1", False)
    if version.startswith("10."):
        major_build = int(build) if build.isdigit() else 0
        name = "Windows 11" if major_build >= 22000 else "Windows 10"
        return (f"{name} (build {build})" if build else name, False)
    return (f"Windows {version}".strip(), False)


def _parse_size_to_bytes(value: str, unit: str) -> int:
    try:
        number = float(value.replace(",", "."))
    except ValueError:
        return 0
    factor = {"GB": 1024**3, "MB": 1024**2, "KB": 1024}.get(unit.upper(), 1)
    return int(number * factor)


def parse_dism_analyze(output: str) -> dict[str, Any]:
    """Parse DISM /AnalyzeComponentStore output (EN/PT) into structured data."""
    result: dict[str, Any] = {
        "cleanup_recommended": False,
        "reclaimable_packages": 0,
        "actual_size_bytes": 0,
        "reclaimable_bytes": 0,
    }
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        low = line.lower()
        if "cleanup recommended" in low or "limpeza" in low and "recomendada" in low:
            result["cleanup_recommended"] = bool(re.search(r":\s*(yes|sim)\b", low))
        elif "reclaimable packages" in low or "pacotes recuper" in low:
            match = re.search(r":\s*(\d+)", line)
            if match:
                result["reclaimable_packages"] = int(match.group(1))
        elif "actual size" in low or "tamanho real" in low:
            match = re.search(r":\s*([\d.,]+)\s*(GB|MB|KB)", line, re.IGNORECASE)
            if match:
                result["actual_size_bytes"] = _parse_size_to_bytes(match.group(1), match.group(2))
        elif "backups and disabled" in low or "backups e recursos" in low:
            match = re.search(r":\s*([\d.,]+)\s*(GB|MB|KB)", line, re.IGNORECASE)
            if match:
                result["reclaimable_bytes"] = _parse_size_to_bytes(match.group(1), match.group(2))
    if result["reclaimable_packages"] and not result["cleanup_recommended"]:
        # Some locales omit the recommendation line; packages imply review.
        result["cleanup_recommended"] = True
    return result


def collect_component_store(
    platform_name: str,
    timeout_sec: float = DEFAULT_DISM_TIMEOUT_SEC,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    if platform_name != "Windows":
        return {}
    try:
        proc = (runner or run_subprocess_safe)(list(DISM_ANALYZE_COMMAND), timeout_sec=max(1.0, float(timeout_sec)))
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"DISM AnalyzeComponentStore excedeu {float(timeout_sec):g}s e foi interrompido; "
            "coleta seguiu sem Component Store (use --dism-timeout maior ou --skip-dism)."
        ) from None
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "DISM analyze failed").strip()[:250])
    return parse_dism_analyze(proc.stdout)


def _classify_path(path: Path, *, is_dir: bool = True) -> tuple[str, str]:
    if is_system_file_path(str(path)):
        return "arquivos_sistema", "nao_mexer"
    parts = [p.lower() for p in path.parts]
    joined = "/".join(parts)
    if is_structural_delete_path(str(path), is_dir=is_dir):
        if any(p.startswith("program files") or p == "programdata" for p in parts):
            return "programas", "nao_mexer"
        if any(p in parts for p in ("windows", "winsxs", "system32", "syswow64")):
            return "sistema", "nao_mexer"
        return "estrutural", "nao_mexer"
    if any(p in parts for p in ("winsxs", "system32", "syswow64")) or (
        "windows" in parts and "temp" not in parts
    ):
        return "sistema", "nao_mexer"
    if any(p.startswith("program files") or p == "programdata" for p in parts):
        return "programas", "nao_mexer"
    if "users" in parts or "home" in parts:
        # Inside a profile, only AppData temp/cache areas are safe; the rest
        # of the profile is personal data and always needs review.
        if "appdata" in parts and any(p in parts for p in ("temp", "tmp")):
            return "temporarios", "seguro"
        if "appdata" in parts and "cache" in joined:
            return "caches", "seguro"
        return "perfil_usuario", "revisar"
    if any(p in parts for p in ("temp", "tmp")):
        return "temporarios", "seguro"
    if "cache" in joined:
        return "caches", "seguro"
    return "desconhecido", "revisar"


def scan_disk_usage(
    roots: list[Path],
    max_depth: int = 4,
    top_n: int = 20,
    time_budget_sec: float = 20.0,
    max_entries: int = 200_000,
) -> list[DiskUsageItem]:
    """TreeSize-style bounded scan: largest dirs/files by category and risk.

    Read-only, does not follow symlinks, stops at the entry/time budget.
    """
    deadline = time.monotonic() + max(0.1, time_budget_sec)
    entries_seen = 0
    dir_sizes: dict[Path, int] = {}
    dir_depth: dict[Path, int] = {}
    files: list[tuple[Path, int, float]] = []

    for root in roots:
        try:
            root_resolved = root.resolve()
        except OSError:
            continue
        if not root_resolved.is_dir():
            continue
        stack: list[tuple[Path, int]] = [(root_resolved, 0)]
        while stack:
            if entries_seen >= max_entries or time.monotonic() > deadline:
                break
            current, depth = stack.pop()
            try:
                with os.scandir(current) as iterator:
                    entries = list(iterator)
            except OSError:
                continue
            for entry in entries:
                if entries_seen >= max_entries or time.monotonic() > deadline:
                    break
                entries_seen += 1
                try:
                    if entry.is_symlink():
                        continue
                    entry_path = Path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        rel_depth = depth + 1
                        dir_depth[entry_path] = rel_depth
                        dir_sizes.setdefault(entry_path, 0)
                        if rel_depth <= max_depth:
                            stack.append((entry_path, rel_depth))
                    elif entry.is_file(follow_symlinks=False):
                        stat = entry.stat(follow_symlinks=False)
                        files.append((entry_path, stat.st_size, stat.st_mtime))
                        ancestor = entry_path.parent
                        while ancestor != root_resolved and root_resolved in ancestor.parents:
                            dir_sizes[ancestor] = dir_sizes.get(ancestor, 0) + stat.st_size
                            ancestor = ancestor.parent
                except OSError:
                    continue

    items: list[DiskUsageItem] = []
    for path, size in dir_sizes.items():
        if size <= 0 or dir_depth.get(path, 0) < 1:
            continue
        # Structural directories are scanned through, never emitted as
        # candidates.  Their specific descendants can still be reported.
        if is_structural_delete_path(str(path), is_dir=True):
            continue
        category, risk = _classify_path(path, is_dir=True)
        try:
            modified = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()
        except OSError:
            modified = ""
        items.append(
            DiskUsageItem(
                path=str(path),
                size_bytes=size,
                category=category,
                risk=risk,  # type: ignore[arg-type]
                modified_at=modified,
                is_dir=True,
            )
        )
    for path, size, mtime in files:
        if size <= 0:
            continue
        category, risk = _classify_path(path, is_dir=False)
        items.append(
            DiskUsageItem(
                path=str(path),
                size_bytes=size,
                category=category,
                risk=risk,  # type: ignore[arg-type]
                modified_at=datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(),
                is_dir=False,
            )
        )

    # Bound the overlap work on very large scans: only the largest pool can
    # plausibly reach top_n after parent/child deduplication.
    items.sort(key=lambda candidate: candidate.size_bytes, reverse=True)
    items = items[: max(top_n * 50, 500)]

    # Do not report the same bytes as both parent and child.  When a deeper
    # item accounts for at least 80% of an actionable parent, prefer that
    # specific file/subfolder; otherwise keep the larger parent.
    dominated_parents = {
        id(parent)
        for parent in items
        if any(
            child is not parent
            and (parent.risk == "nao_mexer" or child.risk != "nao_mexer")
            and len(child.path) > len(parent.path)
            and paths_overlap(parent.path, child.path)
            and child.size_bytes >= parent.size_bytes * 0.8
            for child in items
        )
    }
    selected: list[DiskUsageItem] = []
    for item in sorted(items, key=lambda candidate: candidate.size_bytes, reverse=True):
        if id(item) in dominated_parents:
            continue
        if any(paths_overlap(item.path, chosen.path) for chosen in selected):
            continue
        selected.append(item)
        if len(selected) >= top_n:
            break
    return selected


def directory_size(
    path: Path,
    max_entries: int = 100_000,
    time_budget_sec: float = 10.0,
) -> int:
    """Bounded recursive size of a directory (sizes only, no content)."""
    if not path.is_dir():
        return 0
    deadline = time.monotonic() + max(0.1, time_budget_sec)
    total = 0
    seen = 0
    stack = [path]
    while stack:
        if seen >= max_entries or time.monotonic() > deadline:
            break
        current = stack.pop()
        try:
            with os.scandir(current) as iterator:
                for entry in iterator:
                    if seen >= max_entries or time.monotonic() > deadline:
                        break
                    seen += 1
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


# --- Windows providers (real implementations; injected fakes in tests) -----


def _collect_programs_windows() -> list[ProgramInfo]:
    import winreg  # type: ignore[import-not-found]

    programs: dict[str, ProgramInfo] = {}
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", getattr(winreg, "KEY_WOW64_64KEY", 0)),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", getattr(winreg, "KEY_WOW64_32KEY", 0)),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0),
    ]
    for hive, subkey, view in roots:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | view) as key:
                count = winreg.QueryInfoKey(key)[0]
                for index in range(count):
                    try:
                        child_name = winreg.EnumKey(key, index)
                        with winreg.OpenKey(key, child_name) as child:
                            def _value(name: str) -> Any:
                                try:
                                    return winreg.QueryValueEx(child, name)[0]
                                except OSError:
                                    return ""

                            display = str(_value("DisplayName") or "").strip()
                            if not display:
                                continue
                            size_kb = _value("EstimatedSize")
                            programs[display.lower()] = ProgramInfo(
                                name=display,
                                version=str(_value("DisplayVersion") or ""),
                                publisher=str(_value("Publisher") or ""),
                                size_bytes=int(size_kb) * 1024 if isinstance(size_kb, int) else 0,
                                install_date=str(_value("InstallDate") or ""),
                                uninstall_string=str(_value("UninstallString") or ""),
                            )
                    except OSError:
                        continue
        except OSError:
            continue
    return sorted(programs.values(), key=lambda p: p.name.lower())


def _collect_startup_windows(env: Mapping[str, str]) -> list[StartupItem]:
    import winreg  # type: ignore[import-not-found]

    items: list[StartupItem] = []
    run_keys = [
        (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ]
    for hive, hive_name, subkey in run_keys:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                count = winreg.QueryInfoKey(key)[1]
                for index in range(count):
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                        items.append(
                            StartupItem(
                                name=str(name),
                                command=str(value),
                                location=f"{hive_name}\\{subkey}",
                            )
                        )
                    except OSError:
                        continue
        except OSError:
            continue

    appdata = env.get("APPDATA")
    if appdata:
        startup_dir = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        if startup_dir.is_dir():
            for entry in sorted(startup_dir.iterdir()):
                if entry.is_file() and entry.name.lower() != "desktop.ini":
                    items.append(
                        StartupItem(name=entry.stem, command=str(entry), location=str(startup_dir))
                    )
    return items


def _collect_services_windows() -> list[dict[str, Any]]:
    ps_cmd = (
        "@(Get-CimInstance Win32_Service -Filter \"StartMode='Auto'\" -ErrorAction SilentlyContinue | "
        "Select-Object Name, DisplayName, State, StartMode, ProcessId) | ConvertTo-Json -Depth 3 -Compress"
    )
    proc = run_subprocess_safe(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
        timeout_sec=15.0,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError("Nao foi possivel consultar servicos automaticos")
    data = json.loads(proc.stdout.strip())
    rows = data if isinstance(data, list) else [data]
    services: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        memory_mb = 0.0
        pid = row.get("ProcessId")
        if isinstance(pid, int) and pid > 0:
            try:
                memory_mb = round(psutil.Process(pid).memory_info().rss / (1024**2), 1)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                memory_mb = 0.0
        services.append(
            {
                "name": str(row.get("Name") or ""),
                "display_name": str(row.get("DisplayName") or ""),
                "state": str(row.get("State") or ""),
                "start_mode": str(row.get("StartMode") or ""),
                "memory_mb": memory_mb,
            }
        )
    return services


def _collect_physical_disks_windows() -> list[dict[str, Any]]:
    ps_cmd = (
        "@(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object { "
        "@{ media_type = [string]$_.MediaType; health = [string]$_.HealthStatus; size_bytes = [int64]$_.Size } }) "
        "| ConvertTo-Json -Depth 3 -Compress"
    )
    proc = run_subprocess_safe(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
        timeout_sec=12.0,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError("Nao foi possivel consultar discos fisicos")
    data = json.loads(proc.stdout.strip())
    rows = data if isinstance(data, list) else [data]
    return [row for row in rows if isinstance(row, dict)]


def _collect_printing_windows(env: Mapping[str, str]) -> dict[str, Any]:
    from jareiniciou.print_fix import clean_orphan_printer_drivers

    status = ""
    try:
        status = str(psutil.win_service_get("Spooler").as_dict().get("status", "")).lower()
    except Exception:  # noqa: BLE001
        status = "unknown"
    windir = env.get("WINDIR", r"C:\Windows")
    queue_dir = Path(windir) / "System32" / "spool" / "PRINTERS"
    queue_files = 0
    queue_bytes = 0
    if queue_dir.is_dir():
        for entry in queue_dir.iterdir():
            try:
                if entry.is_file() and not entry.is_symlink():
                    queue_files += 1
                    queue_bytes += entry.stat().st_size
            except OSError:
                continue
    preview = clean_orphan_printer_drivers(dry_run=True)
    return {
        "spooler_status": status,
        "queue_files": queue_files,
        "queue_bytes": queue_bytes,
        "orphan_drivers": list(preview.unused_drivers),
    }


def _cleanup_targets_from_env(env: Mapping[str, str], min_age_hours: float) -> list[CleanupTarget]:
    targets: list[CleanupTarget] = []
    temp_env = env.get("TEMP") or env.get("TMP")
    if temp_env:
        targets.append(CleanupTarget("TEMP do usuario", Path(temp_env), min_age_hours=min_age_hours))
    windir = env.get("WINDIR")
    if windir:
        targets.append(CleanupTarget("Windows Temp", Path(windir) / "Temp", min_age_hours=min_age_hours))
    local_app = env.get("LOCALAPPDATA")
    if local_app:
        local_path = Path(local_app)
        targets.append(
            CleanupTarget(
                "Cache de Miniaturas (Explorer)",
                local_path / "Microsoft" / "Windows" / "Explorer",
                pattern="thumbcache_*.db",
                min_age_hours=0.0,
            )
        )
        for browser, rel_root in (
            ("Chrome", Path("Google") / "Chrome" / "User Data"),
            ("Edge", Path("Microsoft") / "Edge" / "User Data"),
        ):
            user_data = local_path / rel_root
            if not user_data.is_dir():
                continue
            for profile_dir in sorted(user_data.iterdir()):
                if not profile_dir.is_dir():
                    continue
                if profile_dir.name != "Default" and not profile_dir.name.startswith("Profile "):
                    continue
                for cache_sub in (
                    profile_dir / "Cache" / "Cache_Data",
                    profile_dir / "Code Cache",
                    profile_dir / "GPUCache",
                ):
                    if cache_sub.is_dir():
                        targets.append(
                            CleanupTarget(
                                f"Cache {browser} ({profile_dir.name}/{cache_sub.name})",
                                cache_sub,
                                min_age_hours=0.0,
                            )
                        )
    return targets


def collect_snapshot(
    config: Any = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
    disk_usage_roots: list[Path] | None = None,
    providers: Mapping[str, Callable[[], Any]] | None = None,
    min_age_hours: float = 24.0,
    skip_dism: bool = False,
    dism_timeout_sec: float = DEFAULT_DISM_TIMEOUT_SEC,
) -> Snapshot:
    """Collect a read-only snapshot; each section fails in isolation."""
    del config  # reserved for future thresholds; policy lives in recommendations
    system = platform_name or platform.system()
    environ: Mapping[str, str] = env if env is not None else os.environ
    snapshot = Snapshot()
    notes: list[dict[str, str]] = []

    def run_section(section: str, fn: Callable[[], Any], windows_only: bool = False) -> Any:
        if windows_only and system != "Windows" and not (providers and section in providers):
            notes.append({"section": section, "status": "skip", "message": "Somente Windows"})
            return None
        try:
            if providers and section in providers:
                return providers[section]()
            return fn()
        except Exception as exc:  # noqa: BLE001 - isolated collector failure
            notes.append({"section": section, "status": "warn", "message": str(exc)[:250]})
            return None

    # System / hardware basics (psutil, cross-platform)
    try:
        snapshot.hostname = socket.gethostname()
        snapshot.os_name = system
        snapshot.os_version = platform.version()
        snapshot.windows_label, snapshot.is_windows7 = parse_windows_label(system, snapshot.os_version)
        snapshot.uptime_seconds = max(0, int(time.time() - psutil.boot_time()))
        snapshot.cpu_model = platform.processor() or ""
        snapshot.cpu_cores = psutil.cpu_count(logical=True) or 0
        mem = psutil.virtual_memory()
        snapshot.ram_total_bytes = int(mem.total)
        snapshot.ram_used_percent = round(float(mem.percent), 1)
        snapshot.ram_available_bytes = int(mem.available)
    except Exception as exc:  # noqa: BLE001
        notes.append({"section": "system", "status": "warn", "message": str(exc)[:250]})

    # Disks (usage via psutil; media/health via Get-PhysicalDisk on Windows)
    try:
        for part in psutil.disk_partitions(all=False):
            if "cdrom" in part.opts.lower() or not part.fstype:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError):
                continue
            snapshot.disks.append(
                DiskInfo(
                    mountpoint=part.mountpoint,
                    total_bytes=int(usage.total),
                    free_bytes=int(usage.free),
                )
            )
    except Exception as exc:  # noqa: BLE001
        notes.append({"section": "disks", "status": "warn", "message": str(exc)[:250]})

    physical = run_section("physical_disks", _collect_physical_disks_windows, windows_only=True)
    if physical:
        media_types = [str(row.get("media_type") or "").upper() for row in physical]
        health = str(physical[0].get("health") or "")
        uniform = media_types[0] if media_types and len(set(media_types)) == 1 else ""
        for disk in snapshot.disks:
            if uniform:
                disk.media_type = uniform
            disk.health = health

    snapshot.programs = run_section("programs", _collect_programs_windows, windows_only=True) or []
    snapshot.startup_items = (
        run_section("startup", lambda: _collect_startup_windows(environ), windows_only=True) or []
    )
    snapshot.services = run_section("services", _collect_services_windows, windows_only=True) or []

    printing = run_section("printing", lambda: _collect_printing_windows(environ), windows_only=True)
    if printing:
        snapshot.print_spooler_status = str(printing.get("spooler_status") or "")
        snapshot.print_queue_files = int(printing.get("queue_files") or 0)
        snapshot.print_queue_bytes = int(printing.get("queue_bytes") or 0)
        snapshot.orphan_printer_drivers = list(printing.get("orphan_drivers") or [])

    if skip_dism:
        notes.append(
            {
                "section": "component_store",
                "status": "skip",
                "message": "DISM pulado (--skip-dism); Component Store nao analisado nesta coleta.",
            }
        )
        snapshot.component_store = {"skipped": True}
    else:
        component = run_section(
            "component_store",
            lambda: collect_component_store(system, timeout_sec=dism_timeout_sec),
            windows_only=True,
        )
        if component:
            snapshot.component_store = dict(component)

    # Top processes by RAM (names only, no command lines)
    try:
        procs: list[dict[str, Any]] = []
        for proc in psutil.process_iter(["pid", "name", "memory_info"]):
            try:
                info = proc.info
                mem_info = info.get("memory_info")
                procs.append(
                    {
                        "pid": info.get("pid"),
                        "name": info.get("name") or "unknown",
                        "memory_mb": round(mem_info.rss / (1024**2), 1) if mem_info else 0.0,
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        snapshot.top_processes = sorted(procs, key=lambda p: float(p["memory_mb"]), reverse=True)[:10]
    except Exception as exc:  # noqa: BLE001
        notes.append({"section": "processes", "status": "warn", "message": str(exc)[:250]})

    # Temp/cache sizes (dry-run scan only)
    try:
        preview = run_cleanup(_cleanup_targets_from_env(environ, min_age_hours), dry_run=True)
        for target in preview.targets:
            if "cache" in target.label.lower():
                snapshot.cache_bytes += target.bytes_matched
            else:
                snapshot.temp_bytes += target.bytes_matched
    except Exception as exc:  # noqa: BLE001
        notes.append({"section": "temp", "status": "warn", "message": str(exc)[:250]})

    # Profile / recycle bin / Windows Update cache sizes (bounded)
    try:
        profile_env = environ.get("USERPROFILE") or environ.get("HOME")
        if profile_env:
            snapshot.profile_bytes = directory_size(Path(profile_env))
        system_drive = environ.get("SystemDrive")
        if system_drive:
            snapshot.recycle_bin_bytes = directory_size(Path(system_drive + "\\") / "$Recycle.Bin")
        windir = environ.get("WINDIR")
        if windir:
            snapshot.windows_update_cache_bytes = directory_size(
                Path(windir) / "SoftwareDistribution" / "Download"
            )
    except Exception as exc:  # noqa: BLE001
        notes.append({"section": "storage", "status": "warn", "message": str(exc)[:250]})

    # TreeSize-style disk usage (bounded)
    try:
        if disk_usage_roots is not None:
            roots = disk_usage_roots
        elif system == "Windows":
            drive = environ.get("SystemDrive", "C:")
            roots = [Path(drive + "\\")]
        else:
            home = environ.get("HOME")
            roots = [Path(home)] if home else []
        snapshot.disk_usage = scan_disk_usage(roots) if roots else []
    except Exception as exc:  # noqa: BLE001
        notes.append({"section": "disk_usage", "status": "warn", "message": str(exc)[:250]})

    snapshot.collector_notes = notes
    return snapshot
