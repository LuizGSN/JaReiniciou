"""Local HTML/JSON reports and the detailed GLPI summary text."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jareiniciou.cleanup import format_bytes
from jareiniciou.output_layout import build_report_basename, resolve_report_output_dir
from jareiniciou.revitalization.models import (
    ActionLog,
    Recommendation,
    RestoreResult,
    ScoreResult,
    Snapshot,
)
from jareiniciou.revitalization.recommendations import (
    MAX_REVIEW_PROGRAMS_DEFAULT,
    classify_program,
    protected_family,
)
from jareiniciou.sanitizer import pseudonymize_hostname, sanitize_value

HOME_PATH_RE = re.compile(r"(/home/)([^/\s]+)")


def build_report_dict(
    *,
    before: Snapshot,
    score_before: ScoreResult,
    recommendations: list[Recommendation],
    selected_ids: list[str],
    logs: list[ActionLog],
    restore: RestoreResult,
    after: Snapshot,
    score_after: ScoreResult,
    unit_code: str | None,
    sanitized: bool,
    collected_at: str | None = None,
) -> dict[str, Any]:
    """Structured revitalization report (own JSON, diagnostic schema untouched)."""
    # Final inventory is the source of truth after execution; dry-runs set
    # after=before. Removed programs must not reappear as pending/outside.
    protected_detected = sorted(
        {p.name for p in after.programs if classify_program(p.name) == "protegido"}
    )
    outside_standard = sorted(
        {p.name for p in after.programs if classify_program(p.name) == "revisar"}
    )
    outside_standard_before = sorted(
        {p.name for p in before.programs if classify_program(p.name) == "revisar"}
    )
    report: dict[str, Any] = {
        "module": "revitalization",
        "module_version": "1.0.0",
        "collected_at": collected_at
        or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "unit_code": unit_code,
        "sanitized": sanitized,
        "revitalization": {
            "before": before.to_dict(),
            "after": after.to_dict(),
            "score_before": score_before.score,
            "score_after": score_after.score,
            "penalties_before": score_before.penalties,
            "penalties_after": score_after.penalties,
            "plan": [r.to_dict() for r in recommendations],
            "selected_ids": list(selected_ids),
            "actions": [log.to_dict() for log in logs],
            "restore_point": restore.to_dict(),
            "protected_detected": protected_detected,
            "outside_standard": outside_standard,
            "outside_standard_before": outside_standard_before,
            "bytes_freed": sum(log.bytes_freed for log in logs if log.status == "success"),
        },
    }
    report["glpi_summary"] = render_glpi_summary(report)
    return report


def sanitize_report_dict(report: dict[str, Any]) -> dict[str, Any]:
    """Mask hostname, IPs and user paths; drop uninstall command strings."""
    sanitized = sanitize_value(json.loads(json.dumps(report, ensure_ascii=False)))
    revitalization = sanitized.get("revitalization", {})
    for phase in ("before", "after"):
        snapshot = revitalization.get(phase, {})
        hostname = snapshot.get("hostname")
        if isinstance(hostname, str) and hostname:
            snapshot["hostname"] = pseudonymize_hostname(hostname)
        for program in snapshot.get("programs", []):
            if isinstance(program, dict) and program.get("uninstall_string"):
                program["uninstall_string"] = "<REDACTED>"
    for item in revitalization.get("plan", []):
        payload = item.get("action_payload") if isinstance(item, dict) else None
        if isinstance(payload, dict) and payload.get("uninstall_string"):
            payload["uninstall_string"] = "<REDACTED>"

    def _mask_home(value: Any) -> Any:
        if isinstance(value, str):
            return HOME_PATH_RE.sub(r"\1<USER>", value)
        if isinstance(value, list):
            return [_mask_home(item) for item in value]
        if isinstance(value, dict):
            return {key: _mask_home(item) for key, item in value.items()}
        return value

    sanitized = _mask_home(sanitized)
    sanitized["sanitized"] = True
    # Regenerate the summary from sanitized data so it cannot leak identifiers.
    sanitized["glpi_summary"] = render_glpi_summary(sanitized)
    return sanitized


def _system_disk_free(snapshot: dict[str, Any]) -> int | None:
    disks = snapshot.get("disks") or []
    if not disks:
        return None
    for disk in disks:
        if str(disk.get("mountpoint", "")).upper().startswith("C:"):
            return int(disk.get("free_bytes") or 0)
    return int(max(disks, key=lambda d: int(d.get("total_bytes") or 0)).get("free_bytes") or 0)


def render_glpi_summary(report: dict[str, Any]) -> str:
    """Detailed plain-text summary ready to paste into a GLPI ticket."""
    revitalization = report.get("revitalization", {})
    before = revitalization.get("before", {})
    after = revitalization.get("after", {})
    plan = revitalization.get("plan", [])
    actions = revitalization.get("actions", [])
    restore = revitalization.get("restore_point", {})

    executed = [a for a in actions if a.get("status") == "success"]
    not_executed = [a for a in actions if a.get("status") != "success"]
    selected = set(revitalization.get("selected_ids") or [])
    refused = [
        item
        for item in plan
        if item.get("risk") in ("seguro", "revisar")
        and item.get("action_kind")
        and item.get("id") not in selected
    ]

    lines: list[str] = []
    lines.append("Revitalizacao JaReiniciou?")
    lines.append(
        f"Estacao: {before.get('hostname') or 'desconhecida'} · "
        f"Windows: {before.get('windows_label') or before.get('os_name') or 'desconhecido'}"
    )
    if report.get("unit_code"):
        lines.append(f"Unidade/setor: {report['unit_code']}")
    lines.append(
        f"Score: {revitalization.get('score_before')} -> {revitalization.get('score_after')}"
    )

    free_before = _system_disk_free(before)
    free_after = _system_disk_free(after)
    if free_before is not None and free_after is not None:
        delta = free_after - free_before
        sign = "+" if delta >= 0 else "-"
        lines.append(
            f"Disco livre: {format_bytes(free_before)} -> {format_bytes(free_after)} "
            f"({sign}{format_bytes(abs(delta))})"
        )
    lines.append(f"Espaco liberado pelas acoes: {format_bytes(int(revitalization.get('bytes_freed') or 0))}")

    lines.append("Executado:")
    if executed:
        for action in executed:
            lines.append(
                f"- {action.get('title')} ({format_bytes(int(action.get('bytes_freed') or 0))})"
                + (f" - {action.get('message')}" if action.get("message") else "")
            )
    else:
        lines.append("- Nenhum item executado (coleta/previa).")

    lines.append("Nao executado:")
    pending_lines: list[str] = []
    for action in not_executed:
        pending_lines.append(f"- {action.get('title')}: {action.get('status')} - {action.get('message')}")
    if refused:
        # Summarize refusals instead of repeating every plan item.
        for risk in ("seguro", "revisar"):
            group = [item for item in refused if item.get("risk") == risk]
            if not group:
                continue
            titles = "; ".join(str(item.get("title")) for item in group[:5])
            if len(group) > 5:
                titles += f"; +{len(group) - 5} outro(s) (detalhe no JSON)"
            pending_lines.append(
                f"- {len(group)} item(ns) '{risk}' nao aprovado(s) pelo tecnico: {titles}"
            )
    lines.extend(pending_lines or ["- Nada pendente de execucao."])

    if restore.get("created"):
        restore_line = "criado antes da execucao."
    elif restore.get("exception_without_restore"):
        restore_line = (
            "nao criado - execucao autorizada pelo tecnico sem ponto de restauracao"
            + (f" ({restore.get('message')})" if restore.get("message") else "")
            + "."
        )
    elif restore.get("attempted"):
        restore_line = f"tentativa sem sucesso ({restore.get('message')})."
    else:
        restore_line = "nao solicitado (sem execucao)."
    lines.append(f"Ponto de restauracao: {restore_line}")

    protected = revitalization.get("protected_detected") or []
    if protected:
        families: dict[str, int] = {}
        for name in protected:
            family = protected_family(str(name))
            families[family] = families.get(family, 0) + 1
        protected_text = ", ".join(
            f"{family} ({count})" if count > 1 else family
            for family, count in families.items()
        )
        lines.append(
            f"Protegidos detectados: {len(protected)} - {protected_text}. "
            "Detalhe completo no JSON."
        )
    else:
        lines.append("Protegidos detectados: nenhum detectado.")
    after_programs = [p for p in (after.get("programs") or []) if isinstance(p, dict)]
    if after_programs:
        outside = sorted(
            {
                str(program.get("name"))
                for program in after_programs
                if program.get("name") and classify_program(str(program.get("name"))) == "revisar"
            }
        )
    else:
        outside = revitalization.get("outside_standard") or []
    if outside:
        sizes = {
            str(program.get("name")): int(program.get("size_bytes") or 0)
            for program in after_programs
        }
        ranked = sorted(outside, key=lambda name: sizes.get(str(name), 0), reverse=True)
        shown = ranked[:MAX_REVIEW_PROGRAMS_DEFAULT]
        rest = ranked[MAX_REVIEW_PROGRAMS_DEFAULT:]
        outside_text = ", ".join(
            f"{name} ({format_bytes(sizes.get(str(name), 0))})" if sizes.get(str(name)) else str(name)
            for name in shown
        )
        if rest:
            rest_total = sum(sizes.get(str(name), 0) for name in rest)
            outside_text += (
                f"; +{len(rest)} outro(s) agrupado(s) ({format_bytes(rest_total)} estimados; "
                "lista completa no JSON)"
            )
        lines.append(f"Fora do padrao (final): {len(outside)} - {outside_text}.")
    else:
        lines.append("Fora do padrao (final): nenhum programa fora do padrao.")

    notes = [
        note
        for note in (before.get("collector_notes") or [])
        if isinstance(note, dict) and note.get("section") == "component_store"
    ]
    for note in notes:
        lines.append(f"Nota de coleta (DISM): {note.get('message')}")

    penalties_after = revitalization.get("penalties_after") or []
    if penalties_after:
        lines.append("Gargalo restante:")
        for penalty in penalties_after:
            lines.append(f"- {penalty.get('evidence')} (-{penalty.get('points')} pts)")
    else:
        lines.append("Gargalo restante: nenhum gargalo relevante medido.")

    hardware = [
        item.get("title")
        for item in plan
        if str(item.get("id", "")).startswith("hardware-") or str(item.get("id", "")).startswith("os-")
    ]
    if hardware:
        lines.append("Recomendacao: " + "; ".join(hardware) + ".")

    lines.append("Pendencias:")
    if pending_lines:
        lines.append("- Ver itens nao executados acima.")
    if outside:
        lines.append("- Revisar programas fora do padrao restantes listados acima.")
    if not pending_lines and not outside:
        lines.append("- Nenhuma pendencia registrada.")
    return "\n".join(lines)


def render_html(report: dict[str, Any]) -> str:
    revitalization = report.get("revitalization", {})
    before = revitalization.get("before", {})
    summary_text = html.escape(report.get("glpi_summary") or render_glpi_summary(report))

    def rows(items: list[dict[str, Any]], columns: list[str]) -> str:
        if not items:
            return "<tr><td colspan='4'>Nenhum item</td></tr>"
        rendered = []
        for item in items:
            cells = "".join(f"<td>{html.escape(str(item.get(col, '')))}</td>" for col in columns)
            rendered.append(f"<tr>{cells}</tr>")
        return "\n".join(rendered)

    plan_rows = rows(revitalization.get("plan", []), ["risk", "title", "evidence", "impact"])
    action_rows = rows(revitalization.get("actions", []), ["status", "title", "bytes_freed", "message"])
    penalty_rows = rows(revitalization.get("penalties_before", []), ["factor", "points", "evidence"])

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>Revitalizacao JaReiniciou? - {html.escape(str(before.get('hostname') or ''))}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #111; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border: 1px solid #ccc; padding: .4rem .6rem; text-align: left; vertical-align: top; }}
pre {{ background: #f4f4f4; padding: 1rem; white-space: pre-wrap; }}
</style>
</head>
<body>
<h1>Revitalizacao JaReiniciou?</h1>
<p>Estacao: {html.escape(str(before.get('hostname') or ''))} ·
{html.escape(str(before.get('windows_label') or ''))} ·
Score {revitalization.get('score_before')} -&gt; {revitalization.get('score_after')} ·
Sanitizado: {'sim' if report.get('sanitized') else 'nao'}</p>
<h2>Resumo para o GLPI</h2>
<pre>{summary_text}</pre>
<h2>Penalidades do score (antes)</h2>
<table><tr><th>Fator</th><th>Pontos</th><th>Evidencia</th></tr>{penalty_rows}</table>
<h2>Plano por risco</h2>
<table><tr><th>Risco</th><th>Item</th><th>Evidencia</th><th>Impacto</th></tr>{plan_rows}</table>
<h2>Acoes executadas</h2>
<table><tr><th>Status</th><th>Item</th><th>Bytes liberados</th><th>Mensagem</th></tr>{action_rows}</table>
</body>
</html>
"""


def write_reports(
    report: dict[str, Any],
    out_dir: Path,
    unit_code: str | None = None,
    hostname: str = "",
) -> dict[str, Path]:
    """Write JSON + HTML + GLPI txt following the existing output layout."""
    target_dir = resolve_report_output_dir(Path(out_dir), unit_code)
    target_dir.mkdir(parents=True, exist_ok=True)
    base = build_report_basename(hostname or "UNKNOWN", unit_code=unit_code)
    base = f"{base} - Revitalizacao"
    paths = {
        "json": target_dir / f"{base}.json",
        "html": target_dir / f"{base}.html",
        "txt": target_dir / f"{base}.txt",
    }
    paths["json"].write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    paths["html"].write_text(render_html(report), encoding="utf-8")
    paths["txt"].write_text(report.get("glpi_summary") or render_glpi_summary(report), encoding="utf-8")
    return paths
