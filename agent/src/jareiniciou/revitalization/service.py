"""Orchestration: measure -> propose -> approve item by item -> re-measure."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import contextlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jareiniciou.cleanup import format_bytes
from jareiniciou.config import AgentConfig
from jareiniciou.revitalization.actions import (
    Handler,
    actionable,
    execute_recommendations,
    parse_selection,
    select_yes_safe,
)
from jareiniciou.revitalization.collectors import DEFAULT_DISM_TIMEOUT_SEC, collect_snapshot
from jareiniciou.revitalization.models import (
    ActionLog,
    Recommendation,
    RestoreResult,
    Snapshot,
)
from jareiniciou.revitalization.recommendations import MAX_REVIEW_PROGRAMS_DEFAULT, build_recommendations
from jareiniciou.revitalization.reporting import (
    build_report_dict,
    sanitize_report_dict,
    write_reports,
)
from jareiniciou.revitalization.scoring import compute_revitalization_score
from jareiniciou.revitalization.selector import SelectorUnavailable, select_with_checkboxes
from jareiniciou.sanitizer import pseudonymize_hostname
from jareiniciou.terminal_ui import ActivityIndicator


@dataclass(slots=True)
class RevitalizationOptions:
    dry_run: bool = False
    yes_safe: bool = False
    out_dir: Path = Path("output")
    unit_code: str | None = None
    sanitize: bool = False
    min_age_hours: float = 24.0
    skip_dism: bool = False
    dism_timeout_sec: float = DEFAULT_DISM_TIMEOUT_SEC
    max_review_programs: int = MAX_REVIEW_PROGRAMS_DEFAULT


@dataclass(slots=True)
class RevitalizationResult:
    report: dict[str, Any]
    paths: dict[str, Path]
    selected_ids: list[str] = field(default_factory=list)
    logs: list[ActionLog] = field(default_factory=list)
    restore: RestoreResult = field(default_factory=RestoreResult)
    recommendations: list[Recommendation] = field(default_factory=list)


def _print_plan(
    snapshot: Snapshot,
    score: int,
    recommendations: list[Recommendation],
    output_fn: Callable[..., Any],
) -> None:
    output_fn(
        f"[JaReiniciou?] MANUTENCAO GUIADA DA ESTACAO - estacao {snapshot.hostname} "
        f"({snapshot.windows_label or snapshot.os_name}) score {score}/100"
    )
    if snapshot.is_windows7:
        output_fn(
            "[JaReiniciou?] AVISO: Windows 7 detectado - apenas deteccao e "
            "recomendacao de atualizacao/troca; nenhuma limpeza sera executada."
        )
    items = actionable(recommendations)
    numbering = {item.id: index + 1 for index, item in enumerate(items)}
    for risk, label in (
        ("seguro", "SEGURO (pode aplicar agora)"),
        ("revisar", "REVISAR COM CALMA (selecao manual, item a item)"),
        ("nao_mexer", "NAO MEXER (protegido)"),
    ):
        group = [r for r in recommendations if r.risk == risk]
        if not group:
            continue
        output_fn(f"  {label}")
        for item in group:
            number = numbering.get(item.id)
            prefix = f"[{number}] " if number else "- "
            estimate = f" (~{format_bytes(item.estimated_bytes)})" if item.estimated_bytes else ""
            output_fn(f"   {prefix}{item.title}{estimate}")
            output_fn(f"       {item.evidence}")


def _confirm_selected(
    recommendations: list[Recommendation],
    selected_ids: list[str],
    input_fn: Callable[..., str],
    output_fn: Callable[..., Any],
) -> bool:
    by_id = {item.id: item for item in recommendations}
    selected = [by_id[item_id] for item_id in selected_ids if item_id in by_id]
    if not selected:
        return False
    output_fn("[JaReiniciou?] Itens marcados para executar:")
    for item in selected:
        estimate = f" (~{format_bytes(item.estimated_bytes)})" if item.estimated_bytes else ""
        output_fn(f"  [x] {item.risk.upper()} - {item.title}{estimate}")
    try:
        answer = input_fn("Executar os itens marcados agora? [s/N]: ").strip().lower()
    except EOFError:
        answer = ""
    return answer in ("s", "sim", "y", "yes")


def run_revitalization(
    config: AgentConfig,
    options: RevitalizationOptions,
    *,
    collector: Callable[[AgentConfig], Snapshot] | None = None,
    input_fn: Callable[..., str] = input,
    output_fn: Callable[..., Any] = print,
    restore_creator: Callable[[], RestoreResult] | None = None,
    action_handlers: Mapping[str, Handler] | None = None,
    selector_fn: Callable[[list[Recommendation]], list[str]] | None = None,
    activity: ActivityIndicator | None = None,
) -> RevitalizationResult:
    """Run the full revitalization flow and write local reports."""
    collect = collector or (
        lambda cfg: collect_snapshot(
            cfg,
            min_age_hours=options.min_age_hours,
            skip_dism=options.skip_dism,
            dism_timeout_sec=options.dism_timeout_sec,
        )
    )
    def emit(text: str = "") -> None:
        if activity is not None:
            activity.write_line(text, output_fn=output_fn)
        else:
            output_fn(text)

    def phase(label: str):
        return activity.phase(label) if activity is not None else contextlib.nullcontext()

    # Collection includes the DISM analysis and can take a while; the
    # spinner/elapsed feedback is what keeps it from looking frozen.
    with phase("Manutenção guiada da estação — coletando e analisando"):
        before = collect(config)
        score_before = compute_revitalization_score(before)
        recommendations = build_recommendations(
            before,
            extra_protected=getattr(config, "revitalization_protected_patterns", ()),
            extra_approved=getattr(config, "revitalization_approved_patterns", ()),
            min_age_hours=options.min_age_hours,
            max_review_programs=options.max_review_programs,
        )
    _print_plan(before, score_before.score, recommendations, emit)

    selected_ids: list[str] = []
    if options.dry_run:
        emit("[JaReiniciou?] Dry-run: nada foi executado.")
    elif options.yes_safe:
        selected_ids = select_yes_safe(recommendations)
    else:
        try:
            selected_ids = (selector_fn or select_with_checkboxes)(recommendations)
        except SelectorUnavailable:
            emit(
                "[JaReiniciou?] Selecao com [x] indisponivel neste terminal; "
                "usando selecao numerica."
            )
            try:
                answer = input_fn(
                    'Aplicar quais itens? (ex.: 1,2,3 ou "seguro" ou Enter para cancelar): '
                )
            except EOFError:
                answer = ""
            selected_ids = parse_selection(answer, recommendations)
        # Only executable items can pass, even if an injected selector errs.
        allowed_ids = {item.id for item in actionable(recommendations)}
        selected_ids = [item_id for item_id in selected_ids if item_id in allowed_ids]
        if not selected_ids:
            emit("[JaReiniciou?] Nenhum item aprovado; nada foi executado.")
        elif not _confirm_selected(recommendations, selected_ids, input_fn, emit):
            selected_ids = []
            emit("[JaReiniciou?] Confirmacao recusada; nada foi executado.")

    logs: list[ActionLog] = []
    restore = RestoreResult()
    after = before
    if selected_ids:
        # No spinner while the technician selects/confirms above; feedback
        # resumes only for the approved execution itself.
        with phase("Manutenção guiada da estação — executando itens aprovados"):
            logs, restore = execute_recommendations(
                before,
                recommendations,
                selected_ids,
                restore_creator=restore_creator,
                action_handlers=action_handlers,
            )
        for log in logs:
            emit(f"[JaReiniciou?] [{log.status}] {log.title} - {log.message}")
        if restore.exception_without_restore:
            emit(
                "[JaReiniciou?] AVISO: execucao sem ponto de restauracao, "
                "autorizada pelo tecnico e registrada no relatorio."
            )
        if any(log.status == "success" for log in logs):
            with phase("Manutenção guiada da estação — medindo novamente"):
                after = collect(config)

    with phase("Manutenção guiada da estação — gerando relatórios"):
        score_after = compute_revitalization_score(after)
        unit_code = options.unit_code if options.unit_code is not None else config.unit_code
        report = build_report_dict(
            before=before,
            score_before=score_before,
            recommendations=recommendations,
            selected_ids=selected_ids,
            logs=logs,
            restore=restore,
            after=after,
            score_after=score_after,
            unit_code=unit_code,
            sanitized=options.sanitize,
        )
        hostname_for_file = before.hostname
        if options.sanitize:
            report = sanitize_report_dict(report)
            hostname_for_file = pseudonymize_hostname(before.hostname)
        paths = write_reports(
            report, options.out_dir, unit_code=unit_code, hostname=hostname_for_file
        )
    emit(
        f"[JaReiniciou?] Score {score_before.score} -> {score_after.score} | "
        f"liberado={format_bytes(report['revitalization']['bytes_freed'])}"
    )
    emit(f"[JaReiniciou?] JSON: {paths['json'].resolve()}")
    emit(f"[JaReiniciou?] HTML: {paths['html'].resolve()}")
    emit(f"[JaReiniciou?] Resumo GLPI: {paths['txt'].resolve()}")

    return RevitalizationResult(
        report=report,
        paths=paths,
        selected_ids=selected_ids,
        logs=logs,
        restore=restore,
        recommendations=recommendations,
    )
