"""Configuration loading and strict input validation for JaReiniciou agent."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SAFE_UNIT_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


class ConfigError(ValueError):
    """Raised when configuration file contains invalid or unsafe values."""


@dataclass(frozen=True, slots=True)
class TcpTarget:
    """TCP endpoint connectivity target."""

    name: str
    host: str
    port: int
    timeout_sec: float = 3.0


@dataclass(frozen=True, slots=True)
class AgentConfig:
    """Validated runtime configuration for the diagnostic collector."""

    unit_code: str | None = None
    server_url: str = "http://localhost:4000"
    disk_warn_free_percent: float = 15.0
    disk_critical_free_percent: float = 5.0
    memory_warn_used_percent: float = 85.0
    memory_critical_used_percent: float = 95.0
    cpu_warn_used_percent: float = 85.0
    dns_targets: tuple[str, ...] = ("github.com", "cloudflare.com")
    ping_targets: tuple[str, ...] = ("1.1.1.1",)
    tcp_targets: tuple[TcpTarget, ...] = field(
        default_factory=lambda: (TcpTarget(name="GitHub HTTPS", host="github.com", port=443),)
    )
    critical_services: tuple[str, ...] = ("Spooler", "Dnscache", "W32Time")
    check_print_spooler: bool = True
    check_event_log_hours: int = 24
    # Extra Revitalização policy patterns, on top of the built-in defaults
    # (protected: Bitdefender/GLPI/Shift/Protheus WebAgent; approved standard:
    # Office 2013/TightVNC/Chrome/MicroSIP).
    revitalization_protected_patterns: tuple[str, ...] = ()
    revitalization_approved_patterns: tuple[str, ...] = ()


def _validate_identifier(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not SAFE_IDENTIFIER_RE.fullmatch(value.strip()):
        raise ConfigError(f"Invalid {field_name}: must match {SAFE_IDENTIFIER_RE.pattern}")
    return value.strip()


def validate_unit_code(value: str | None) -> str | None:
    """Validate optional unit/sector code."""
    if value is None or value == "":
        return None
    cleaned = value.strip().upper()
    if not SAFE_UNIT_CODE_RE.fullmatch(cleaned):
        raise ConfigError("unit_code must be 1-32 alphanumeric characters, '-' or '_'")
    return cleaned


def validate_server_url(url: str) -> str:
    """Ensure server_url uses http or https and has a valid netloc."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigError("server_url must be a valid http:// or https:// URL")
    return url.strip().rstrip("/")


def _parse_float_range(value: Any, field_name: str, min_val: float, max_val: float) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ConfigError(f"{field_name} must be a number")
    num = float(value)
    if not (min_val <= num <= max_val):
        raise ConfigError(f"{field_name} must be between {min_val} and {max_val}")
    return num


def _parse_int_range(value: Any, field_name: str, min_val: int, max_val: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ConfigError(f"{field_name} must be an integer")
    if not (min_val <= value <= max_val):
        raise ConfigError(f"{field_name} must be between {min_val} and {max_val}")
    return value


def load_config(path: str | Path | None = None) -> AgentConfig:
    """Load and validate configuration from JSON file or return safe defaults."""
    if path is None:
        return AgentConfig()

    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"Config file not found: {config_path}")

    try:
        raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in config file: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError("Config root must be a JSON object")

    defaults = AgentConfig()

    unit_code = validate_unit_code(raw.get("unit_code"))
    server_url = validate_server_url(str(raw.get("server_url", defaults.server_url)))

    disk_warn = _parse_float_range(
        raw.get("disk_warn_free_percent", defaults.disk_warn_free_percent),
        "disk_warn_free_percent",
        1,
        99,
    )
    disk_crit = _parse_float_range(
        raw.get("disk_critical_free_percent", defaults.disk_critical_free_percent),
        "disk_critical_free_percent",
        1,
        99,
    )
    if disk_crit >= disk_warn:
        raise ConfigError("disk_critical_free_percent must be lower than disk_warn_free_percent")

    mem_warn = _parse_float_range(
        raw.get("memory_warn_used_percent", defaults.memory_warn_used_percent),
        "memory_warn_used_percent",
        1,
        99,
    )
    mem_crit = _parse_float_range(
        raw.get("memory_critical_used_percent", defaults.memory_critical_used_percent),
        "memory_critical_used_percent",
        1,
        99,
    )
    if mem_warn >= mem_crit:
        raise ConfigError("memory_warn_used_percent must be lower than memory_critical_used_percent")

    cpu_warn = _parse_float_range(
        raw.get("cpu_warn_used_percent", defaults.cpu_warn_used_percent),
        "cpu_warn_used_percent",
        1,
        100,
    )

    dns_raw = raw.get("dns_targets", list(defaults.dns_targets))
    if not isinstance(dns_raw, list):
        raise ConfigError("dns_targets must be a list")
    dns_targets = tuple(_validate_identifier(item, "dns_target") for item in dns_raw[:20])

    ping_raw = raw.get("ping_targets", list(defaults.ping_targets))
    if not isinstance(ping_raw, list):
        raise ConfigError("ping_targets must be a list")
    ping_targets = tuple(_validate_identifier(item, "ping_target") for item in ping_raw[:20])

    tcp_raw = raw.get("tcp_targets")
    if tcp_raw is None:
        tcp_targets = defaults.tcp_targets
    else:
        if not isinstance(tcp_raw, list):
            raise ConfigError("tcp_targets must be a list")
        parsed_tcp: list[TcpTarget] = []
        for idx, entry in enumerate(tcp_raw[:20]):
            if not isinstance(entry, dict):
                raise ConfigError(f"tcp_targets[{idx}] must be an object")
            name = str(entry.get("name", f"target-{idx}")).strip()[:64] or f"target-{idx}"
            host = _validate_identifier(entry.get("host"), f"tcp_targets[{idx}].host")
            port = _parse_int_range(entry.get("port"), f"tcp_targets[{idx}].port", 1, 65535)
            timeout_sec = _parse_float_range(
                entry.get("timeout_sec", 3.0),
                f"tcp_targets[{idx}].timeout_sec",
                0.5,
                30.0,
            )
            parsed_tcp.append(TcpTarget(name=name, host=host, port=port, timeout_sec=timeout_sec))
        tcp_targets = tuple(parsed_tcp)

    svc_raw = raw.get("critical_services", list(defaults.critical_services))
    if not isinstance(svc_raw, list):
        raise ConfigError("critical_services must be a list")
    critical_services = tuple(_validate_identifier(item, "critical_service") for item in svc_raw[:30])

    check_spooler = raw.get("check_print_spooler", defaults.check_print_spooler)
    if not isinstance(check_spooler, bool):
        raise ConfigError("check_print_spooler must be a boolean")

    event_hours = _parse_int_range(
        raw.get("check_event_log_hours", defaults.check_event_log_hours),
        "check_event_log_hours",
        1,
        168,
    )

    revitalization_raw = raw.get("revitalization", {})
    if not isinstance(revitalization_raw, dict):
        raise ConfigError("revitalization must be an object")

    def _parse_patterns(field_name: str) -> tuple[str, ...]:
        value = revitalization_raw.get(field_name, [])
        if not isinstance(value, list):
            raise ConfigError(f"revitalization.{field_name} must be a list")
        patterns: list[str] = []
        for item in value[:50]:
            if not isinstance(item, str) or not item.strip() or len(item.strip()) > 80:
                raise ConfigError(
                    f"revitalization.{field_name} entries must be non-empty strings up to 80 chars"
                )
            patterns.append(item.strip())
        return tuple(patterns)

    return AgentConfig(
        unit_code=unit_code,
        server_url=server_url,
        disk_warn_free_percent=disk_warn,
        disk_critical_free_percent=disk_crit,
        memory_warn_used_percent=mem_warn,
        memory_critical_used_percent=mem_crit,
        cpu_warn_used_percent=cpu_warn,
        dns_targets=dns_targets,
        ping_targets=ping_targets,
        tcp_targets=tcp_targets,
        critical_services=critical_services,
        check_print_spooler=check_spooler,
        check_event_log_hours=event_hours,
        revitalization_protected_patterns=_parse_patterns("protected_patterns"),
        revitalization_approved_patterns=_parse_patterns("approved_patterns"),
    )
