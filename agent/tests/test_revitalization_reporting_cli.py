"""Reporting, GLPI summary, sanitization, orchestration and CLI tests."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from jareiniciou.cli import main
from jareiniciou.config import AgentConfig
from jareiniciou.revitalization.actions import ActionOutcome
from jareiniciou.revitalization.models import (
    ActionLog,
    DiskInfo,
    ProgramInfo,
    Recommendation,
    RestoreResult,
    Snapshot,
)
from jareiniciou.revitalization.reporting import (
    build_report_dict,
    render_glpi_summary,
    sanitize_report_dict,
    write_reports,
)
from jareiniciou.revitalization.scoring import compute_revitalization_score
from jareiniciou.revitalization.service import RevitalizationOptions, run_revitalization
from jareiniciou.terminal_ui import ActivityIndicator

GB = 1024**3


def make_snapshot(**overrides: object) -> Snapshot:
    base: dict[str, object] = {
        "hostname": "ESTACAO-SECRETA-01",
        "os_name": "Windows",
        "os_version": "10.0.22631",
        "windows_label": "Windows 11 (build 22631)",
        "ram_total_bytes": 8 * GB,
        "ram_used_percent": 70.0,
        "disks": [DiskInfo(mountpoint="C:\\", total_bytes=500 * GB, free_bytes=100 * GB, media_type="HDD")],
        "temp_bytes": 2 * GB,
        "programs": [
            ProgramInfo(name="Bitdefender Endpoint Security"),
            ProgramInfo(name="GLPI Agent"),
            ProgramInfo(name="Microsoft Office Professional Plus 2013"),
            ProgramInfo(
                name="Programa Fora do Padrao",
                size_bytes=GB,
                uninstall_string="C:\\Users\\maria.silva\\AppData\\unins.exe",
            ),
        ],
        "disk_usage": [],
    }
    base.update(overrides)
    return Snapshot(**base)  # type: ignore[arg-type]


def test_glpi_summary_is_detailed() -> None:
    before = make_snapshot()
    after = make_snapshot(
        temp_bytes=0,
        disks=[DiskInfo(mountpoint="C:\\", total_bytes=500 * GB, free_bytes=102 * GB, media_type="HDD")],
    )
    recs = [
        Recommendation(id="temp-01", title="Limpar temporarios", evidence="", risk="seguro", action_kind="cleanup_temp"),
        Recommendation(id="prog-01", title="Revisar programa", evidence="", risk="revisar", action_kind="uninstall_program"),
    ]
    logs = [
        ActionLog(item_id="temp-01", title="Limpar temporarios", risk="seguro", status="success", bytes_freed=2 * GB)
    ]
    report = build_report_dict(
        before=before,
        score_before=compute_revitalization_score(before),
        recommendations=recs,
        selected_ids=["temp-01"],
        logs=logs,
        restore=RestoreResult(attempted=True, created=False, message="protecao desativada", exception_without_restore=True),
        after=after,
        score_after=compute_revitalization_score(after),
        unit_code="LAB-01",
        sanitized=False,
    )
    summary = render_glpi_summary(report)
    for expected in (
        "Revitalizacao",
        "ESTACAO-SECRETA-01",
        "Windows 11",
        "Score:",
        "Disco livre:",
        "Executado:",
        "Limpar temporarios",
        "Nao executado:",
        "Ponto de restauracao:",
        "sem ponto de restauracao",
        "Protegidos detectados:",
        "Bitdefender",
        "Fora do padrao (final):",
        "Programa Fora do Padrao",
        "Gargalo restante:",
        "Pendencias:",
    ):
        assert expected in summary, expected


def test_sanitization_masks_hostname_ip_and_user_paths() -> None:
    before = make_snapshot()
    report = build_report_dict(
        before=before,
        score_before=compute_revitalization_score(before),
        recommendations=[],
        selected_ids=[],
        logs=[],
        restore=RestoreResult(),
        after=before,
        score_after=compute_revitalization_score(before),
        unit_code=None,
        sanitized=True,
    )
    # Inject an IP-bearing note to prove masking.
    report["revitalization"]["before"]["collector_notes"] = [
        {"section": "rede", "status": "warn", "message": "servidor 192.168.10.25 em C:\\Users\\maria.silva\\dados"}
    ]
    sanitized = sanitize_report_dict(report)
    text = json.dumps(sanitized, ensure_ascii=False)
    assert "ESTACAO-SECRETA-01" not in text
    assert "maria.silva" not in text
    assert "192.168.10.25" not in text
    assert "WS-" in text
    assert sanitized["sanitized"] is True


def test_write_reports_creates_json_html_and_txt(tmp_path: Path) -> None:
    before = make_snapshot()
    report = build_report_dict(
        before=before,
        score_before=compute_revitalization_score(before),
        recommendations=[],
        selected_ids=[],
        logs=[],
        restore=RestoreResult(),
        after=before,
        score_after=compute_revitalization_score(before),
        unit_code="LAB-01",
        sanitized=True,
    )
    paths = write_reports(report, tmp_path, unit_code="LAB-01", hostname="WS-ABC123")
    for key in ("json", "html", "txt"):
        assert paths[key].is_file(), key
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert "revitalization" in payload
    assert payload["revitalization"]["score_before"] == payload["revitalization"]["score_after"]
    assert "Revitalizacao" in paths["txt"].read_text(encoding="utf-8")
    assert "<html" in paths["html"].read_text(encoding="utf-8").lower()


def test_dry_run_changes_nothing_and_writes_reports(tmp_path: Path) -> None:
    target = tmp_path / "old.tmp"
    target.write_bytes(b"x" * 1024)
    snapshot = make_snapshot()
    calls: list[str] = []

    result = run_revitalization(
        AgentConfig(),
        RevitalizationOptions(dry_run=True, out_dir=tmp_path / "out", unit_code="LAB-01", sanitize=True),
        collector=lambda config: snapshot,
        output_fn=lambda *args, **kwargs: None,
        action_handlers={
            "cleanup_temp": lambda rec: calls.append(rec.id) or ActionOutcome(message="nunca")
        },
    )
    assert calls == []
    assert result.selected_ids == []
    assert result.logs == []
    assert target.exists()
    assert result.paths["json"].is_file()


def test_yes_safe_executes_only_safe_and_remeasures(tmp_path: Path) -> None:
    before = make_snapshot()
    after = make_snapshot(temp_bytes=0)
    snapshots = iter([before, after])
    executed: list[str] = []

    def handler(rec: Recommendation) -> ActionOutcome:
        executed.append(rec.action_kind or "")
        return ActionOutcome(bytes_freed=2 * GB, message="ok")

    result = run_revitalization(
        AgentConfig(),
        RevitalizationOptions(yes_safe=True, out_dir=tmp_path / "out", sanitize=True),
        collector=lambda config: next(snapshots),
        output_fn=lambda *args, **kwargs: None,
        restore_creator=lambda: RestoreResult(attempted=True, created=True, message="ok"),
        action_handlers={"cleanup_temp": handler, "uninstall_program": handler},
    )
    assert executed == ["cleanup_temp"]
    assert result.report["revitalization"]["score_after"] >= result.report["revitalization"]["score_before"]


def test_interactive_selection_can_approve_review_item(tmp_path: Path) -> None:
    before = make_snapshot()
    after = make_snapshot(temp_bytes=0)
    snapshots = iter([before, after])
    executed: list[str] = []

    def handler(rec: Recommendation) -> ActionOutcome:
        executed.append(rec.action_kind or "")
        return ActionOutcome(message="ok")

    # Numeric fallback (non-TTY in tests): plan order seguro, then revisar;
    # second answer is the final s/N confirmation.
    answers = iter(["2", "s"])
    result = run_revitalization(
        AgentConfig(),
        RevitalizationOptions(out_dir=tmp_path / "out", sanitize=True),
        collector=lambda config: next(snapshots),
        input_fn=lambda prompt="": next(answers),
        output_fn=lambda *args, **kwargs: None,
        restore_creator=lambda: RestoreResult(attempted=True, created=False, message="sem protecao"),
        action_handlers={"cleanup_temp": handler, "uninstall_program": handler},
    )
    assert executed == ["uninstall_program"]
    assert result.restore.exception_without_restore is True


def test_checkbox_selector_injected_requires_final_confirmation(tmp_path: Path) -> None:
    before = make_snapshot()
    after = make_snapshot(temp_bytes=0)
    snapshots = iter([before, after])
    executed: list[str] = []
    shown: list[str] = []

    def selector(recommendations: list[Recommendation]) -> list[str]:
        review = next(item for item in recommendations if item.risk == "revisar" and item.action_kind)
        return [review.id]

    result = run_revitalization(
        AgentConfig(),
        RevitalizationOptions(out_dir=tmp_path / "out", sanitize=True),
        collector=lambda config: next(snapshots),
        input_fn=lambda prompt="": "s",
        output_fn=lambda *args, **kwargs: shown.append(" ".join(str(arg) for arg in args)),
        restore_creator=lambda: RestoreResult(attempted=True, created=True, message="ok"),
        action_handlers={
            "uninstall_program": lambda rec: executed.append(rec.id) or ActionOutcome(message="ok")
        },
        selector_fn=selector,
    )
    assert executed == result.selected_ids
    assert any("[x] REVISAR" in line for line in shown)


def test_checkbox_selector_confirmation_refused_executes_nothing(tmp_path: Path) -> None:
    executed: list[str] = []

    def selector(recommendations: list[Recommendation]) -> list[str]:
        return [next(item.id for item in recommendations if item.action_kind)]

    result = run_revitalization(
        AgentConfig(),
        RevitalizationOptions(out_dir=tmp_path / "out", sanitize=True),
        collector=lambda config: make_snapshot(),
        input_fn=lambda prompt="": "",
        output_fn=lambda *args, **kwargs: None,
        action_handlers={
            "cleanup_temp": lambda rec: executed.append(rec.id) or ActionOutcome(message="nunca")
        },
        selector_fn=selector,
    )
    assert executed == []
    assert result.selected_ids == []
    assert result.logs == []


def test_cli_revitalize_dry_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    snapshot = make_snapshot()
    captured: dict[str, object] = {}

    def fake_collect(config, **kwargs):
        captured.update(kwargs)
        return snapshot

    monkeypatch.setattr("jareiniciou.cli.collect_revitalization_snapshot", fake_collect)
    exit_code = main(
        [
            "revitalize", "--dry-run", "--out-dir", str(tmp_path), "--unit", "LAB-01",
            "--sanitize", "--skip-dism", "--dism-timeout", "45", "--max-review-programs", "0",
        ]
    )
    assert captured == {"min_age_hours": 24.0, "skip_dism": True, "dism_timeout_sec": 45.0}
    assert exit_code == 0
    assert list(tmp_path.rglob("*.json"))
    assert list(tmp_path.rglob("*.html"))
    assert list(tmp_path.rglob("*.txt"))


def test_cli_revitalize_dry_run_and_yes_safe_are_exclusive() -> None:
    with pytest.raises(SystemExit):
        main(["revitalize", "--dry-run", "--yes-safe"])


def test_glpi_summary_groups_protected_and_limits_outside_standard() -> None:
    programs = (
        [ProgramInfo(name=f"Microsoft Visual C++ Redistributable {i}") for i in range(20)]
        + [ProgramInfo(name="ShiftApp versão 1.0.49"), ProgramInfo(name="Web Agent")]
        + [ProgramInfo(name=f"Fora do Padrao {i:02d}", size_bytes=(90 - i) * 1024**2) for i in range(88)]
    )
    before = make_snapshot(programs=programs)
    report = build_report_dict(
        before=before,
        score_before=compute_revitalization_score(before),
        recommendations=[],
        selected_ids=[],
        logs=[],
        restore=RestoreResult(),
        after=before,
        score_after=compute_revitalization_score(before),
        unit_code="LAB-01",
        sanitized=True,
    )
    summary = report["glpi_summary"]
    assert len(summary) < 4000
    assert "Protegidos detectados: 22" in summary
    assert "Runtimes Microsoft" in summary and "Shift" in summary
    assert "Fora do padrao (final): 88" in summary
    assert "+73 outro(s) agrupado(s)" in summary
    # Full detail remains available in JSON fields.
    assert len(report["revitalization"]["outside_standard"]) == 88
    assert len(report["revitalization"]["protected_detected"]) == 22


def test_glpi_outside_standard_uses_final_inventory_without_removed_programs() -> None:
    before = make_snapshot(
        programs=[
            ProgramInfo(name="Removido Na Execucao", size_bytes=2 * GB, uninstall_string="unins.exe"),
            ProgramInfo(name="Continua Fora do Padrao", size_bytes=GB, uninstall_string="unins.exe"),
            ProgramInfo(name="Microsoft Edge", size_bytes=4 * GB, uninstall_string="unins.exe"),
        ]
    )
    after = make_snapshot(
        programs=[
            ProgramInfo(name="Continua Fora do Padrao", size_bytes=GB, uninstall_string="unins.exe"),
            ProgramInfo(name="Microsoft Edge", size_bytes=4 * GB, uninstall_string="unins.exe"),
        ]
    )
    logs = [
        ActionLog(
            item_id="programa-01",
            title="Revisar programa fora do padrao: Removido Na Execucao",
            risk="revisar",
            status="success",
            bytes_freed=2 * GB,
            message="Desinstalacao oficial concluida: Removido Na Execucao",
        )
    ]
    report = build_report_dict(
        before=before,
        score_before=compute_revitalization_score(before),
        recommendations=[],
        selected_ids=["programa-01"],
        logs=logs,
        restore=RestoreResult(attempted=True, created=True, message="ok"),
        after=after,
        score_after=compute_revitalization_score(after),
        unit_code="LAB-01",
        sanitized=True,
    )
    summary = report["glpi_summary"]
    assert report["revitalization"]["outside_standard"] == ["Continua Fora do Padrao"]
    assert "Removido Na Execucao" in report["revitalization"]["outside_standard_before"]
    assert "Fora do padrao (final): 1 - Continua Fora do Padrao" in summary
    outside_line = next(line for line in summary.splitlines() if line.startswith("Fora do padrao"))
    assert "Removido Na Execucao" not in outside_line
    assert "Microsoft Edge" not in outside_line
    assert "Executado:" in summary and "Removido Na Execucao" in summary


def test_guided_maintenance_activity_phases_pause_for_selection_and_confirmation(
    tmp_path: Path,
) -> None:
    before = make_snapshot()
    after = make_snapshot(temp_bytes=0)
    snapshots = iter([before, after])
    stream = io.StringIO()
    activity = ActivityIndicator(stream, mode="text")
    states: list[tuple[str, bool]] = []

    def collector(config):
        states.append(("collect", activity.running))
        return next(snapshots)

    def selector(recommendations):
        states.append(("selector", activity.running))
        return [next(item.id for item in recommendations if item.risk == "seguro")]

    def confirm(prompt=""):
        states.append(("confirm", activity.running))
        return "s"

    def handler(rec):
        states.append(("execute", activity.running))
        return ActionOutcome(message="ok")

    shown: list[str] = []
    result = run_revitalization(
        AgentConfig(),
        RevitalizationOptions(out_dir=tmp_path / "out", sanitize=True),
        collector=collector,
        input_fn=confirm,
        output_fn=lambda *args, **kwargs: shown.append(" ".join(str(a) for a in args)),
        restore_creator=lambda: RestoreResult(attempted=True, created=True, message="ok"),
        action_handlers={"cleanup_temp": handler},
        selector_fn=selector,
        activity=activity,
    )
    assert result.selected_ids
    assert states == [
        ("collect", True),
        ("selector", False),
        ("confirm", False),
        ("execute", True),
        ("collect", True),
    ]
    feedback = stream.getvalue()
    assert "coletando e analisando" in feedback
    assert "executando itens aprovados" in feedback
    assert "medindo novamente" in feedback
    assert "gerando relatórios" in feedback
    assert "\x1b[" not in feedback
    assert any("MANUTENCAO GUIADA DA ESTACAO" in line for line in shown)
