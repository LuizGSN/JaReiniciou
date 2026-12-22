"""Collector tests for Revitalização: read-only, isolated failures, bounded scans."""

from __future__ import annotations

import os
import time
from pathlib import Path
from unittest.mock import MagicMock

from jareiniciou.revitalization.collectors import (
    DISM_ANALYZE_COMMAND,
    _classify_path,
    collect_snapshot,
    parse_dism_analyze,
    parse_windows_label,
    scan_disk_usage,
)


def test_parse_windows_label_detects_windows7() -> None:
    label, is7 = parse_windows_label("Windows", "6.1.7601")
    assert is7 is True
    assert "Windows 7" in label
    label11, is7_11 = parse_windows_label("Windows", "10.0.22631")
    assert is7_11 is False
    assert "22631" in label11


def test_dism_analyze_command_is_read_only_without_resetbase() -> None:
    joined = " ".join(DISM_ANALYZE_COMMAND)
    assert "/AnalyzeComponentStore" in joined
    assert "/ResetBase" not in joined
    assert "/StartComponentCleanup" not in joined


def test_parse_dism_analyze_english_and_portuguese() -> None:
    english = """
Deployment Image Servicing and Management tool
Actual Size of Component Store : 8.42 GB
    Shared with Windows : 4.10 GB
    Backups and Disabled Features : 3.90 GB
    Cache and Temporary Data : 0.42 GB
Date of Last Cleanup : 2026-11-01 10:00:00
Number of Reclaimable Packages : 12
Component Store Cleanup Recommended : Yes
"""
    parsed = parse_dism_analyze(english)
    assert parsed["cleanup_recommended"] is True
    assert parsed["reclaimable_packages"] == 12
    assert parsed["actual_size_bytes"] > 8 * 1024**3

    portuguese = "Limpeza do Repositorio de Componentes Recomendada : Sim\nNumero de Pacotes Recuperaveis : 3\n"
    parsed_pt = parse_dism_analyze(portuguese)
    assert parsed_pt["cleanup_recommended"] is True
    assert parsed_pt["reclaimable_packages"] == 3


def test_scan_disk_usage_ranks_and_classifies(tmp_path: Path) -> None:
    profile = tmp_path / "Users" / "alguem" / "Downloads"
    profile.mkdir(parents=True)
    big = profile / "grande.iso"
    big.write_bytes(b"x" * 4096)
    windows_dir = tmp_path / "Windows" / "WinSxS"
    windows_dir.mkdir(parents=True)
    (windows_dir / "comp.dat").write_bytes(b"y" * 2048)
    temp_dir = tmp_path / "Temp"
    temp_dir.mkdir()
    (temp_dir / "a.tmp").write_bytes(b"z" * 1024)

    items = scan_disk_usage([tmp_path], max_depth=4, top_n=20, time_budget_sec=5.0)
    assert items
    assert items[0].size_bytes >= items[-1].size_bytes
    by_path = {item.path: item for item in items}
    assert any("grande.iso" in path and item.risk == "revisar" for path, item in by_path.items())
    assert any("WinSxS" in path and item.risk == "nao_mexer" for path, item in by_path.items())
    assert any(item.category == "temporarios" and item.risk == "seguro" for item in items)
    # Read-only: nothing was removed.
    assert big.exists()


def test_scan_disk_usage_respects_entry_cap(tmp_path: Path) -> None:
    for index in range(50):
        (tmp_path / f"file-{index}.bin").write_bytes(b"x" * 128)
    items = scan_disk_usage([tmp_path], max_depth=2, top_n=5, max_entries=10, time_budget_sec=5.0)
    assert len(items) <= 5


def test_collect_snapshot_isolates_collector_failures(tmp_path: Path, monkeypatch) -> None:
    def boom() -> list:
        raise RuntimeError("registry unavailable")

    snapshot = collect_snapshot(
        platform_name="Windows",
        env={"TEMP": str(tmp_path), "WINDIR": str(tmp_path / "Windows")},
        disk_usage_roots=[tmp_path],
        providers={
            "programs": boom,
            "startup": lambda: [],
            "services": lambda: [],
            "physical_disks": lambda: [{"media_type": "HDD", "health": "Healthy", "size_bytes": 500}],
            "printing": lambda: {"spooler_status": "running", "queue_files": 0, "queue_bytes": 0, "orphan_drivers": []},
            "component_store": lambda: {"cleanup_recommended": False},
        },
    )
    assert snapshot.hostname
    assert any(note["section"] == "programs" and note["status"] in ("warn", "skip") for note in snapshot.collector_notes)
    assert snapshot.programs == []
    assert snapshot.disks  # psutil disks still collected


def test_collect_snapshot_windows7_from_version(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("jareiniciou.revitalization.collectors.platform.version", lambda: "6.1.7601")
    snapshot = collect_snapshot(
        platform_name="Windows",
        env={"TEMP": str(tmp_path)},
        disk_usage_roots=[tmp_path],
        providers={
            "programs": lambda: [],
            "startup": lambda: [],
            "services": lambda: [],
            "physical_disks": lambda: [],
            "printing": lambda: {"spooler_status": "", "queue_files": 0, "queue_bytes": 0, "orphan_drivers": []},
            "component_store": lambda: {},
        },
    )
    assert snapshot.is_windows7 is True


def test_temp_sizes_only_count_old_files(tmp_path: Path) -> None:
    old = tmp_path / "old.tmp"
    old.write_bytes(b"x" * 2048)
    new = tmp_path / "new.tmp"
    new.write_bytes(b"y" * 1024)
    now = time.time()
    os.utime(old, (now - 72 * 3600, now - 72 * 3600))
    snapshot = collect_snapshot(
        platform_name="Linux",
        env={"TEMP": str(tmp_path)},
        disk_usage_roots=[tmp_path],
        providers={
            "programs": lambda: [],
            "startup": lambda: [],
            "services": lambda: [],
            "physical_disks": lambda: [],
            "printing": lambda: {"spooler_status": "", "queue_files": 0, "queue_bytes": 0, "orphan_drivers": []},
            "component_store": lambda: {},
        },
    )
    assert snapshot.temp_bytes >= 2048
    assert old.exists() and new.exists()  # collection never deletes


def test_component_store_provider_uses_analyze_command(monkeypatch) -> None:
    from jareiniciou.revitalization import collectors

    fake = MagicMock(returncode=0, stdout="Component Store Cleanup Recommended : No\n", stderr="")
    calls: list[tuple[list[str], float]] = []

    def fake_runner(args, timeout_sec=8.0):
        calls.append((list(args), timeout_sec))
        return fake

    monkeypatch.setattr(collectors, "run_subprocess_safe", fake_runner)
    result = collectors.collect_component_store("Windows")
    assert result["cleanup_recommended"] is False
    assert calls and "/AnalyzeComponentStore" in calls[0][0]
    assert calls[0][1] == collectors.DEFAULT_DISM_TIMEOUT_SEC == 30.0
    assert all("/ResetBase" not in arg for arg in calls[0][0])


def test_dism_timeout_becomes_clear_note_and_skip_dism(tmp_path: Path) -> None:
    import subprocess

    import pytest

    from jareiniciou.revitalization import collectors

    def timeout_runner(args, timeout_sec=8.0):
        raise subprocess.TimeoutExpired(cmd=args, timeout=timeout_sec)

    with pytest.raises(RuntimeError, match="excedeu 5s"):
        collectors.collect_component_store("Windows", timeout_sec=5.0, runner=timeout_runner)

    snapshot = collect_snapshot(
        platform_name="Windows",
        env={"TEMP": str(tmp_path)},
        disk_usage_roots=[tmp_path],
        skip_dism=True,
        providers={
            "programs": lambda: [],
            "startup": lambda: [],
            "services": lambda: [],
            "physical_disks": lambda: [],
            "printing": lambda: {"spooler_status": "", "queue_files": 0, "queue_bytes": 0, "orphan_drivers": []},
        },
    )
    assert snapshot.component_store == {"skipped": True}
    assert any(
        note["section"] == "component_store" and note["status"] == "skip" and "--skip-dism" in note["message"]
        for note in snapshot.collector_notes
    )


def test_classify_root_system_files_as_nao_mexer() -> None:
    for raw in ("C:\\hiberfil.sys", "D:\\pagefile.sys", "C:\\swapfile.sys"):
        assert _classify_path(Path(raw)) == ("arquivos_sistema", "nao_mexer")
    assert _classify_path(Path("C:\\Users\\alguem\\Downloads\\pagefile.sys"))[1] == "revisar"


def test_scan_disk_usage_prefers_specific_items_without_structural_roots(
    tmp_path: Path,
) -> None:
    downloads = tmp_path / "Users" / "alguem" / "Downloads"
    specific = downloads / "PastaEspecifica"
    specific.mkdir(parents=True)
    (specific / "grande.iso").write_bytes(b"x" * 8192)
    (downloads / "solto.iso").write_bytes(b"y" * 4096)

    items = scan_disk_usage([tmp_path], max_depth=5, top_n=20, time_budget_sec=5.0)
    paths = [item.path for item in items]
    # The specific folder dominates its parent chain, so neither Downloads
    # nor the profile/Users ancestors are emitted as duplicate candidates.
    assert str(specific) in paths or str(specific / "grande.iso") in paths
    assert str(downloads) not in paths
    assert str(downloads.parent) not in paths
    assert str(downloads.parent.parent) not in paths
    # No ancestor/descendant pair represents the same bytes twice.
    for index, first in enumerate(paths):
        for second in paths[index + 1 :]:
            assert not (
                first.startswith(second + os.sep)
                or second.startswith(first + os.sep)
            )
