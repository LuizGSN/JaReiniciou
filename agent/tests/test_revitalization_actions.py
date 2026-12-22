"""Execution tests: approval, Windows 7 block, restore exception, DISM safety."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock

from jareiniciou.revitalization.actions import (
    DISM_CLEANUP_COMMAND,
    ActionOutcome,
    execute_recommendations,
    make_default_handlers,
    parse_selection,
    select_yes_safe,
)
from jareiniciou.revitalization.models import Recommendation, RestoreResult, Snapshot

GB = 1024**3


def rec(item_id: str, risk: str, kind: str | None) -> Recommendation:
    return Recommendation(
        id=item_id,
        title=f"Item {item_id}",
        evidence="evidencia",
        risk=risk,  # type: ignore[arg-type]
        action_kind=kind,
    )


def test_yes_safe_only_selects_safe_items() -> None:
    recs = [rec("a", "seguro", "cleanup_temp"), rec("b", "revisar", "dism_cleanup"), rec("c", "nao_mexer", None)]
    assert select_yes_safe(recs) == ["a"]


def test_parse_selection_numbers_safe_and_cancel() -> None:
    recs = [rec("a", "seguro", "cleanup_temp"), rec("b", "revisar", "dism_cleanup")]
    assert parse_selection("1,2", recs) == ["a", "b"]
    assert parse_selection("seguro", recs) == ["a"]
    assert parse_selection("", recs) == []
    assert parse_selection("99", recs) == []


def test_windows7_blocks_all_execution() -> None:
    snapshot = Snapshot(hostname="WS-OLD", os_name="Windows", is_windows7=True)
    recs = [rec("a", "seguro", "cleanup_temp")]
    calls: list[str] = []

    def handler(recommendation: Recommendation) -> ActionOutcome:
        calls.append(recommendation.id)
        return ActionOutcome(bytes_freed=123, message="ok")

    logs, restore = execute_recommendations(
        snapshot,
        recs,
        ["a"],
        restore_creator=lambda: RestoreResult(attempted=True, created=True),
        action_handlers={"cleanup_temp": handler},
    )
    assert calls == []
    assert logs[0].status == "blocked"
    assert "Windows 7" in logs[0].message
    assert restore.attempted is False


def test_without_restore_point_approved_item_still_executes_with_exception_log() -> None:
    snapshot = Snapshot(hostname="WS-1", os_name="Windows", is_windows7=False)
    recs = [rec("a", "revisar", "dism_cleanup")]

    logs, restore = execute_recommendations(
        snapshot,
        recs,
        ["a"],
        restore_creator=lambda: RestoreResult(
            attempted=True, created=False, message="Protecao do sistema desativada"
        ),
        action_handlers={"dism_cleanup": lambda r: ActionOutcome(bytes_freed=GB, message="limpo")},
    )
    assert restore.created is False
    assert restore.exception_without_restore is True
    assert logs[0].status == "success"
    assert logs[0].bytes_freed == GB
    assert logs[0].details["restore_exception"] is True
    assert logs[0].started_at and logs[0].finished_at


def test_failed_item_does_not_stop_others_and_is_logged() -> None:
    snapshot = Snapshot(hostname="WS-1", os_name="Windows")
    recs = [rec("a", "seguro", "cleanup_temp"), rec("b", "seguro", "print_drivers")]

    def boom(recommendation: Recommendation) -> ActionOutcome:
        raise RuntimeError("falhou")

    logs, _ = execute_recommendations(
        snapshot,
        recs,
        ["a", "b"],
        restore_creator=lambda: RestoreResult(attempted=True, created=True, message="ok"),
        action_handlers={
            "cleanup_temp": boom,
            "print_drivers": lambda r: ActionOutcome(bytes_freed=10, message="ok"),
        },
    )
    assert [log.status for log in logs] == ["failed", "success"]


def test_protected_item_never_executes_even_if_selected() -> None:
    snapshot = Snapshot(hostname="WS-1", os_name="Windows")
    recs = [rec("p", "nao_mexer", "uninstall_program")]
    logs, _ = execute_recommendations(
        snapshot,
        recs,
        ["p"],
        restore_creator=lambda: RestoreResult(attempted=True, created=True),
        action_handlers={"uninstall_program": lambda r: ActionOutcome(message="nunca")},
    )
    assert logs[0].status == "blocked"


def test_dism_cleanup_command_has_no_resetbase() -> None:
    joined = " ".join(DISM_CLEANUP_COMMAND)
    assert "/StartComponentCleanup" in joined
    assert "/ResetBase" not in joined


def test_delete_path_handler_guards_system_paths(tmp_path: Path) -> None:
    handlers = make_default_handlers(platform_name="Linux", env={})
    target = tmp_path / "grande.iso"
    target.write_bytes(b"x" * 2048)
    recommendation = Recommendation(
        id="d1",
        title="Revisar uso de disco",
        evidence="",
        risk="revisar",
        action_kind="delete_path",
        action_payload={"path": str(target), "category": "perfil_usuario"},
    )
    outcome = handlers["delete_path"](recommendation)
    assert outcome.bytes_freed == 2048
    assert not target.exists()

    system_rec = Recommendation(
        id="d2",
        title="Sistema",
        evidence="",
        risk="revisar",
        action_kind="delete_path",
        action_payload={"path": "C:\\Windows\\System32", "category": "sistema"},
    )
    try:
        handlers["delete_path"](system_rec)
        raised = False
    except (ValueError, PermissionError):
        raised = True
    assert raised


def test_uninstall_uses_official_uninstaller_without_silent_flags() -> None:
    calls: list[list[str]] = []

    def fake_runner(args, timeout_sec=8.0):
        calls.append(list(args))
        return MagicMock(returncode=0, stdout="", stderr="")

    handlers = make_default_handlers(platform_name="Windows", env={}, runner=fake_runner)
    recommendation = Recommendation(
        id="u1",
        title="Revisar programa",
        evidence="",
        risk="revisar",
        action_kind="uninstall_program",
        action_payload={"name": "App X", "uninstall_string": '"C:\\Apps\\App X\\unins.exe"'},
    )
    outcome = handlers["uninstall_program"](recommendation)
    assert calls and calls[0][0].endswith("unins.exe")
    assert not any(flag in " ".join(calls[0]).lower() for flag in ("/s", "/silent", "/quiet", "/verysilent"))
    assert "App X" in outcome.message


def test_delete_path_handler_blocks_root_system_files_even_if_selected() -> None:
    handlers = make_default_handlers(platform_name="Windows", env={})
    for raw_path in ("C:\\hiberfil.sys", "D:\\pagefile.sys", "C:\\swapfile.sys"):
        recommendation = Recommendation(
            id="sys",
            title="Arquivo de sistema",
            evidence="",
            risk="revisar",
            action_kind="delete_path",
            action_payload={"path": raw_path, "category": "desconhecido"},
        )
        try:
            handlers["delete_path"](recommendation)
            raised = False
        except PermissionError as exc:
            raised = True
            assert "exclusao direta recusada" in str(exc)
        assert raised, raw_path


def _recycle_rec() -> Recommendation:
    return Recommendation(
        id="lixeira-01",
        title="Esvaziar a Lixeira",
        evidence="",
        risk="seguro",
        action_kind="empty_recycle_bin",
        estimated_bytes=GB,
    )


def test_recycle_bin_already_empty_succeeds_without_powershell(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(args, timeout_sec=8.0):
        calls.append(list(args))
        return MagicMock(returncode=0, stdout="", stderr="")

    handlers = make_default_handlers(
        platform_name="Windows", env={"SystemDrive": "C:"}, runner=runner,
        recycle_bin_root=tmp_path / "$Recycle.Bin",
    )
    outcome = handlers["empty_recycle_bin"](_recycle_rec())
    assert calls == []
    assert outcome.bytes_freed == 0
    assert outcome.details["verified_empty"] is True
    assert "ja estava vazia" in outcome.message


def test_recycle_bin_error_but_verified_empty_is_success(tmp_path: Path) -> None:
    root = tmp_path / "$Recycle.Bin" / "S-1-5-21"
    root.mkdir(parents=True)
    item = root / "$R123"
    item.write_bytes(b"x" * 1024)
    calls: list[tuple[list[str], float]] = []

    def runner(args, timeout_sec=8.0):
        calls.append((list(args), timeout_sec))
        item.unlink()  # Clear-RecycleBin did the work, then errored elsewhere.
        return MagicMock(
            returncode=1,
            stdout="",
            stderr="Clear-RecycleBin : O sistema n\ufffdo pode encontrar o arquivo especificado\n+ Clear-RecycleBin\n    + CategoryInfo : InvalidOperation",
        )

    handlers = make_default_handlers(
        platform_name="Windows", env={"SystemDrive": "C:"}, runner=runner,
        recycle_bin_root=tmp_path / "$Recycle.Bin",
    )
    outcome = handlers["empty_recycle_bin"](_recycle_rec())
    assert outcome.bytes_freed == GB
    assert outcome.details["verified_empty"] is True
    assert "\ufffd" not in outcome.details["warning"]
    assert "CategoryInfo" not in outcome.details["warning"]
    script = calls[0][0][-1]
    assert "Clear-RecycleBin -DriveLetter C" in script
    assert "OutputEncoding" in script
    assert calls[0][1] == 120.0


def test_recycle_bin_timeout_but_verified_empty_is_success(tmp_path: Path) -> None:
    root = tmp_path / "$Recycle.Bin"
    root.mkdir()
    item = root / "$R123"
    item.write_bytes(b"x")

    def runner(args, timeout_sec=8.0):
        item.unlink()
        raise subprocess.TimeoutExpired(args, timeout_sec)

    handlers = make_default_handlers(
        platform_name="Windows", env={"SystemDrive": "D:"}, runner=runner,
        recycle_bin_root=root,
    )
    outcome = handlers["empty_recycle_bin"](_recycle_rec())
    assert outcome.bytes_freed == GB
    assert outcome.details == {"drive": "D:", "verified_empty": True, "warning": "timeout"}


def test_recycle_bin_error_with_items_remaining_fails_readably(tmp_path: Path) -> None:
    root = tmp_path / "$Recycle.Bin"
    root.mkdir()
    (root / "$R123").write_bytes(b"x")

    def runner(args, timeout_sec=8.0):
        return MagicMock(returncode=1, stdout="", stderr="Clear-RecycleBin : acesso negado\n+ stack")

    handlers = make_default_handlers(
        platform_name="Windows", env={"SystemDrive": "C:"}, runner=runner,
        recycle_bin_root=root,
    )
    try:
        handlers["empty_recycle_bin"](_recycle_rec())
        raised = False
    except RuntimeError as exc:
        raised = True
        assert str(exc) == "Clear-RecycleBin : acesso negado"
    assert raised
