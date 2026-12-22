"""Typed models for the Revitalização module (offline, agent-first)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Risk = Literal["seguro", "revisar", "nao_mexer"]
Impact = Literal["alto", "medio", "baixo"]


@dataclass(slots=True)
class DiskInfo:
    mountpoint: str
    total_bytes: int = 0
    free_bytes: int = 0
    media_type: str = ""
    health: str = ""

    @property
    def free_percent(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return round((self.free_bytes / self.total_bytes) * 100, 1)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["free_percent"] = self.free_percent
        return data


@dataclass(slots=True)
class ProgramInfo:
    name: str
    version: str = ""
    publisher: str = ""
    size_bytes: int = 0
    install_date: str = ""
    uninstall_string: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class StartupItem:
    name: str
    command: str = ""
    location: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DiskUsageItem:
    path: str
    size_bytes: int = 0
    category: str = "desconhecido"
    risk: Risk = "revisar"
    modified_at: str = ""
    is_dir: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Snapshot:
    """Read-only measurement of a station at one point in time."""

    hostname: str = ""
    os_name: str = ""
    os_version: str = ""
    windows_label: str = ""
    is_windows7: bool = False
    uptime_seconds: int = 0
    cpu_model: str = ""
    cpu_cores: int = 0
    ram_total_bytes: int = 0
    ram_used_percent: float = 0.0
    ram_available_bytes: int = 0
    disks: list[DiskInfo] = field(default_factory=list)
    startup_items: list[StartupItem] = field(default_factory=list)
    programs: list[ProgramInfo] = field(default_factory=list)
    temp_bytes: int = 0
    cache_bytes: int = 0
    profile_bytes: int = 0
    recycle_bin_bytes: int = 0
    windows_update_cache_bytes: int = 0
    disk_usage: list[DiskUsageItem] = field(default_factory=list)
    top_processes: list[dict[str, Any]] = field(default_factory=list)
    services: list[dict[str, Any]] = field(default_factory=list)
    print_spooler_status: str = ""
    print_queue_files: int = 0
    print_queue_bytes: int = 0
    orphan_printer_drivers: list[str] = field(default_factory=list)
    component_store: dict[str, Any] = field(default_factory=dict)
    collector_notes: list[dict[str, str]] = field(default_factory=list)

    @property
    def min_free_percent(self) -> float | None:
        # Ignore tiny system/EFI partitions; only real data volumes count.
        eligible = [d for d in self.disks if d.total_bytes >= 20 * 1024**3]
        percents = [d.free_percent for d in (eligible or self.disks) if d.total_bytes > 0]
        return min(percents) if percents else None

    @property
    def system_disk(self) -> DiskInfo | None:
        if not self.disks:
            return None
        for disk in self.disks:
            if disk.mountpoint.upper().startswith("C:"):
                return disk
        return max(self.disks, key=lambda d: d.total_bytes)

    @property
    def has_only_hdd(self) -> bool:
        media = [d.media_type.upper() for d in self.disks if d.media_type]
        return bool(media) and all(m == "HDD" for m in media)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "windows_label": self.windows_label,
            "is_windows7": self.is_windows7,
            "uptime_seconds": self.uptime_seconds,
            "cpu_model": self.cpu_model,
            "cpu_cores": self.cpu_cores,
            "ram_total_bytes": self.ram_total_bytes,
            "ram_used_percent": self.ram_used_percent,
            "ram_available_bytes": self.ram_available_bytes,
            "disks": [d.to_dict() for d in self.disks],
            "startup_items": [s.to_dict() for s in self.startup_items],
            "programs": [p.to_dict() for p in self.programs],
            "temp_bytes": self.temp_bytes,
            "cache_bytes": self.cache_bytes,
            "profile_bytes": self.profile_bytes,
            "recycle_bin_bytes": self.recycle_bin_bytes,
            "windows_update_cache_bytes": self.windows_update_cache_bytes,
            "disk_usage": [d.to_dict() for d in self.disk_usage],
            "top_processes": self.top_processes,
            "services": self.services,
            "print_spooler_status": self.print_spooler_status,
            "print_queue_files": self.print_queue_files,
            "print_queue_bytes": self.print_queue_bytes,
            "orphan_printer_drivers": self.orphan_printer_drivers,
            "component_store": self.component_store,
            "collector_notes": self.collector_notes,
            "min_free_percent": self.min_free_percent,
            "has_only_hdd": self.has_only_hdd,
        }


@dataclass(slots=True)
class Recommendation:
    id: str
    title: str
    evidence: str
    risk: Risk
    impact: Impact = "baixo"
    action_kind: str | None = None
    action_payload: dict[str, Any] = field(default_factory=dict)
    requires_admin: bool = False
    reversible: bool = False
    estimated_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScoreResult:
    score: int
    penalties: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"score": self.score, "penalties": self.penalties}


@dataclass(slots=True)
class RestoreResult:
    attempted: bool = False
    created: bool = False
    message: str = ""
    exception_without_restore: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ActionLog:
    item_id: str
    title: str
    risk: Risk
    status: str  # success | failed | blocked | skipped
    started_at: str = ""
    finished_at: str = ""
    bytes_freed: int = 0
    message: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
