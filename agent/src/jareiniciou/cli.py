"""Command-line interface for JaReiniciou station diagnostics."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from jareiniciou import SCHEMA_VERSION
from jareiniciou.checks.events_check import run_event_checks
from jareiniciou.checks.hardware_check import run_hardware_checks
from jareiniciou.checks.network_check import run_network_checks
from jareiniciou.checks.print_check import run_print_checks
from jareiniciou.checks.services_check import run_services_checks
from jareiniciou.checks.setup_check import run_setup_checks
from jareiniciou.checks.system_check import collect_host_info, run_system_checks
from jareiniciou.cleanup import default_windows_targets, format_bytes, run_cleanup
from jareiniciou.config import AgentConfig, ConfigError, load_config, validate_server_url, validate_unit_code
from jareiniciou.models import DiagnosticReport, HostInfo
from jareiniciou.network_fix import flush_dns_and_retest
from jareiniciou.output_layout import (
    build_report_basename,
    remove_previous_reports_for_machine,
    resolve_report_output_dir,
)
from jareiniciou.print_fix import clean_orphan_printer_drivers, fix_print_spooler
from jareiniciou.reporters.html_reporter import write_html_report
from jareiniciou.reporters.json_reporter import write_json_report
from jareiniciou.revitalization.collectors import collect_snapshot as _collect_revitalization_snapshot
from jareiniciou.revitalization.models import Snapshot
from jareiniciou.revitalization.selector import SelectorUnavailable, _default_key_reader
from jareiniciou.revitalization.service import RevitalizationOptions, run_revitalization
from jareiniciou.sanitizer import pseudonymize_hostname, sanitize_report_data
from jareiniciou.scoring import compute_summary
from jareiniciou.sync import sync_directory
from jareiniciou.terminal_ui import (
    HEADING_STYLE,
    ActivityIndicator,
    colors_enabled,
    highlight_line,
    style_text,
    truncate_visible,
)
from jareiniciou.uniqueness import ConflictError, check_identity_conflicts
from jareiniciou.uploader import ConflictUploadError, UploadError, upload_report


def collect_report(
    config: AgentConfig,
    unit_override: str | None = None,
    sanitize: bool = False,
    host_override: HostInfo | None = None,
    profile: str = "full",
) -> DiagnosticReport:
    """Run diagnostic modules and build a validated DiagnosticReport."""
    host = host_override or collect_host_info()

    checks = []
    checks.extend(run_system_checks(config, host))
    checks.extend(run_hardware_checks())
    checks.extend(run_network_checks(config))
    checks.extend(run_print_checks(config))
    checks.extend(run_services_checks(config))
    if profile == "setup":
        checks.extend(run_setup_checks())
    checks.extend(run_event_checks(config))

    if sanitize:
        host, checks = sanitize_report_data(host, checks)

    summary = compute_summary(checks)
    unit_code = validate_unit_code(unit_override) if unit_override is not None else config.unit_code

    return DiagnosticReport(
        schema_version=SCHEMA_VERSION,
        report_id=str(uuid.uuid4()),
        collected_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        unit_code=unit_code,
        sanitized=sanitize,
        host=host,
        summary=summary,
        checks=checks,
    )


def collect_revitalization_snapshot(
    config: AgentConfig,
    min_age_hours: float = 24.0,
    skip_dism: bool = False,
    dism_timeout_sec: float = 30.0,
) -> Snapshot:
    """Collect a read-only Revitalização snapshot (patchable in tests)."""
    return _collect_revitalization_snapshot(
        config,
        min_age_hours=min_age_hours,
        skip_dism=skip_dism,
        dism_timeout_sec=dism_timeout_sec,
    )


# The menu shows a spinner with elapsed time while collecting, so it can
# afford a longer DISM analysis wait than the `revitalize` command default.
MENU_DISM_TIMEOUT_SEC = 120.0

# (group, [(key, label, short description), ...]) — order is display order.
MENU_GROUPS: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...] = (
    ("Diagnóstico", (("1", "Diagnóstico da estação", "checks completos e relatório"),)),
    (
        "Manutenção",
        (
            (
                "2",
                "Manutenção guiada da estação",
                "mede/propõe por risco; só aprovados",
            ),
        ),
    ),
    (
        "Correções rápidas",
        (
            ("3", "Limpeza segura", "temporários/caches, com confirmação"),
            ("4", "Corrigir DNS", "flush e reteste"),
            ("5", "Fila de impressão", "reiniciar o spooler"),
            ("6", "Drivers de impressão órfãos", "preview e confirmação"),
        ),
    ),
    ("Sair", (("0", "Sair", "voltar ao terminal"),)),
)
MENU_OPTIONS: tuple[tuple[str, str, str], ...] = tuple(
    option for _group, options in MENU_GROUPS for option in options
)
MENU_FOOTER = "↑/↓ ou J/K: navegar | Enter: escolher | 1–6: atalho | Esc/Q: sair"
MENU_PROMPT = "Escolha uma opção [0-6]: "
MENU_WIDTH = 78


def render_menu_lines(
    cursor: int = 0,
    *,
    width: int = MENU_WIDTH,
    color: bool = False,
) -> list[str]:
    """Render the grouped start menu; exactly one line is current.

    The current line carries the ``>`` marker and, with ``color=True``, a
    full-width colored background. Every line fits ``width`` columns, so a
    narrow terminal truncates descriptions instead of wrapping the frame.
    """
    width = max(24, width)
    cursor = min(max(0, cursor), len(MENU_OPTIONS) - 1)
    separator = "=" * width
    lines = [separator, truncate_visible("  JaReiniciou? — Menu inicial", width), separator]
    option_index = 0
    for group, options in MENU_GROUPS:
        heading = truncate_visible(f"  {group}", width)
        lines.append(style_text(heading, HEADING_STYLE) if color else heading)
        for key, label, description in options:
            marker = ">" if option_index == cursor else " "
            plain = f"{marker} {key}  {label:<34} {description}"
            if color and option_index == cursor:
                lines.append(highlight_line(plain, width))
            else:
                lines.append(truncate_visible(plain, width).rstrip())
            option_index += 1
    lines.append(separator)
    lines.append(truncate_visible(f"  {MENU_FOOTER}", width))
    return lines


MENU_TEXT = "\n".join(render_menu_lines(0, width=MENU_WIDTH, color=False))


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="jareiniciou",
        description="JaReiniciou - Read-only Windows station diagnostics for IT Support.",
        epilog=(
            "Sem comando, em terminal interativo, abre o menu inicial em português. "
            "No menu, a Manutenção guiada espera até 120 segundos pela análise DISM, "
            "com spinner e tempo decorrido; no comando revitalize, o padrão é 30 segundos. "
            "Sem TTY, imprime esta ajuda e retorna código 2. "
            "Os subcomandos continuam disponíveis para automação."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=False)

    run_cmd = subparsers.add_parser("run", help="Run station diagnostic checks")
    run_cmd.add_argument("--config", type=str, default=None, help="Path to JSON configuration file")
    run_cmd.add_argument("--out-dir", type=str, default="output", help="Directory for JSON/HTML reports")
    run_cmd.add_argument("--unit", type=str, default=None, help="Override unit/sector code")
    run_cmd.add_argument(
        "--sanitize",
        action="store_true",
        help="Mask hostname, private IPs, and user paths for safe external sharing",
    )
    run_cmd.add_argument("--upload", action="store_true", help="Upload report to JaReiniciou backend API")
    run_cmd.add_argument("--server", type=str, default=None, help="Override backend server URL")
    run_cmd.add_argument(
        "--api-key",
        type=str,
        default=None,
        help="Agent API key (falls back to JAREINICIOU_API_KEY env var)",
    )
    run_cmd.add_argument(
        "--allow-conflict",
        action="store_true",
        help="Allow saving report even if another machine in out-dir shares the same hostname or code",
    )
    run_cmd.add_argument(
        "--profile",
        choices=("full", "setup"),
        default="full",
        help="Diagnostic profile: 'full' (default) or 'setup' (includes domain/default printer checklist)",
    )

    clean_cmd = subparsers.add_parser("clean", help="Safely clean temporary files and browser caches")
    clean_cmd.add_argument("--dry-run", action="store_true", help="Preview files and space without deleting")
    clean_cmd.add_argument(
        "--min-age-hours",
        type=float,
        default=24.0,
        help="Only remove temp files older than this age in hours (default: 24)",
    )
    clean_cmd.add_argument("--yes", action="store_true", help="Proceed without interactive confirmation")

    dns_cmd = subparsers.add_parser("fix-dns", help="Flush Windows DNS cache and re-test configured targets")
    dns_cmd.add_argument("--config", type=str, default=None, help="Path to JSON configuration file")

    subparsers.add_parser("fix-spooler", help="Stop Print Spooler, clear stuck jobs, and restart service")

    drv_cmd = subparsers.add_parser(
        "clean-print-drivers",
        help="List or remove unused/orphan Windows printer drivers",
    )
    drv_cmd.add_argument("--dry-run", action="store_true", help="Preview orphan drivers without removing")
    drv_cmd.add_argument("--yes", action="store_true", help="Proceed without interactive confirmation")

    revitalize_cmd = subparsers.add_parser(
        "revitalize",
        help="Manutenção guiada da estação: measure, propose by risk, apply only approved items",
    )
    revitalize_cmd.add_argument("--config", type=str, default=None, help="Path to JSON configuration file")
    mode_group = revitalize_cmd.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Only measure and propose; never execute anything (safe preview)",
    )
    mode_group.add_argument(
        "--yes-safe",
        action="store_true",
        help="Execute only 'seguro' items without prompting; 'revisar' items are never included",
    )
    revitalize_cmd.add_argument("--out-dir", type=str, default="output", help="Directory for JSON/HTML/GLPI reports")
    revitalize_cmd.add_argument("--unit", type=str, default=None, help="Override unit/sector code")
    revitalize_cmd.add_argument(
        "--sanitize",
        action="store_true",
        help="Mask hostname, private IPs, and user paths for safe external sharing",
    )
    revitalize_cmd.add_argument(
        "--min-age-hours",
        type=float,
        default=24.0,
        help="Only clean temp files older than this age in hours (default: 24)",
    )
    revitalize_cmd.add_argument(
        "--skip-dism",
        action="store_true",
        help="Skip the slow DISM Component Store analysis during collection",
    )
    revitalize_cmd.add_argument(
        "--dism-timeout",
        type=float,
        default=30.0,
        help=(
            "Seconds to wait for DISM AnalyzeComponentStore before skipping it "
            "(command default: 30; guided maintenance from the menu waits 120)"
        ),
    )
    revitalize_cmd.add_argument(
        "--max-review-programs",
        type=int,
        default=15,
        help="Outside-standard programs listed one by one, largest first; rest grouped (0 = all, default: 15)",
    )

    sync_cmd = subparsers.add_parser("sync", help="Upload offline JSON reports from a folder to backend API")
    sync_cmd.add_argument("--source-dir", type=str, required=True, help="Root folder containing JSON reports")
    sync_cmd.add_argument("--config", type=str, default=None, help="Path to JSON configuration file")
    sync_cmd.add_argument("--server", type=str, default=None, help="Override backend server URL")
    sync_cmd.add_argument(
        "--api-key",
        type=str,
        default=None,
        help="Agent API key (falls back to JAREINICIOU_API_KEY env var)",
    )
    sync_cmd.add_argument(
        "--state-file",
        type=str,
        default=None,
        help="Optional local JSON state file to skip previously synced report_ids",
    )
    return parser


def _handle_revitalize(
    args: argparse.Namespace, *, activity: ActivityIndicator | None = None
) -> int:
    try:
        config = load_config(args.config)
        unit_code = validate_unit_code(args.unit) if args.unit is not None else config.unit_code
    except ConfigError as exc:
        print(f"[JaReiniciou?] Configuration error: {exc}", file=sys.stderr)
        return 2

    min_age_hours = max(0.0, args.min_age_hours)
    if args.dism_timeout <= 0 or args.max_review_programs < 0:
        print("[JaReiniciou?] --dism-timeout must be > 0 and --max-review-programs >= 0", file=sys.stderr)
        return 2
    options = RevitalizationOptions(
        dry_run=args.dry_run,
        yes_safe=args.yes_safe,
        out_dir=Path(args.out_dir),
        unit_code=unit_code,
        sanitize=args.sanitize,
        min_age_hours=min_age_hours,
        skip_dism=args.skip_dism,
        dism_timeout_sec=args.dism_timeout,
        max_review_programs=args.max_review_programs,
    )
    result = run_revitalization(
        config,
        options,
        collector=lambda cfg: collect_revitalization_snapshot(
            cfg,
            min_age_hours=min_age_hours,
            skip_dism=args.skip_dism,
            dism_timeout_sec=args.dism_timeout,
        ),
        activity=activity if activity is not None else ActivityIndicator(sys.stdout),
    )
    if any(log.status == "failed" for log in result.logs):
        return 1
    return 0


def _handle_sync(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
        raw_server = args.server or os.environ.get("JAREINICIOU_SERVER_URL") or config.server_url
        server_url = validate_server_url(raw_server)
    except ConfigError as exc:
        print(f"[JaReiniciou?] Configuration error: {exc}", file=sys.stderr)
        return 2

    api_key = args.api_key or os.environ.get("JAREINICIOU_API_KEY", "")
    state_path = Path(args.state_file) if args.state_file else None

    try:
        stats = sync_directory(
            source_dir=Path(args.source_dir),
            server_url=server_url,
            api_key=api_key,
            state_file=state_path,
        )
    except UploadError as exc:
        print(f"[JaReiniciou?] Sync failed: {exc}", file=sys.stderr)
        return 3

    for msg in stats.messages:
        print(msg)

    print(
        f"[JaReiniciou?] Sync complete | scanned={stats.scanned} uploaded={stats.uploaded} "
        f"deduplicated={stats.deduplicated} already_synced={stats.already_synced} "
        f"conflicts={stats.conflicts} skipped={stats.skipped_invalid} errors={stats.errors}"
    )
    return 5 if stats.errors > 0 else 0


def _handle_clean(args: argparse.Namespace) -> int:
    targets = default_windows_targets(min_age_hours=max(0.0, args.min_age_hours))

    if args.dry_run:
        preview = run_cleanup(targets, dry_run=True)
        print("[JaReiniciou?] PREVIEW DE LIMPEZA (nenhum arquivo foi apagado):")
        for item in preview.targets:
            if item.files_matched > 0:
                print(f"  - {item.label}: {item.files_matched} arq. ({format_bytes(item.bytes_matched)})")
        print(
            f"[JaReiniciou?] Total elegivel: {preview.total_files_matched} arquivo(s) | "
            f"{format_bytes(preview.total_bytes_matched)}"
        )
        return 0

    if not args.yes:
        preview = run_cleanup(targets, dry_run=True)
        print(
            f"[JaReiniciou?] {preview.total_files_matched} arquivo(s) "
            f"({format_bytes(preview.total_bytes_matched)}) podem ser limpos."
        )
        answer = input("Confirmar limpeza segura agora? [s/N]: ").strip().lower()
        if answer not in ("s", "sim", "y", "yes"):
            print("[JaReiniciou?] Limpeza cancelada.")
            return 0

    result = run_cleanup(targets, dry_run=False)
    for item in result.targets:
        if item.files_removed > 0 or item.skipped_locked > 0:
            print(
                f"  - {item.label}: {item.files_removed} removido(s) "
                f"({format_bytes(item.bytes_freed)}), {item.skipped_locked} em uso"
            )
    print(
        f"[JaReiniciou?] Limpeza concluida | removidos={result.total_files_removed} | "
        f"liberado={format_bytes(result.total_bytes_freed)} | em_uso={result.total_skipped_locked}"
    )
    return 0


def _handle_fix_dns(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"[JaReiniciou?] Configuration error: {exc}", file=sys.stderr)
        return 2

    res = flush_dns_and_retest(config)
    print(f"[JaReiniciou?] DNS flush ({'OK' if res.flushed else 'INFO'}): {res.flush_message}")
    has_fail = False
    for check in res.checks:
        print(f"  - [{check.status.upper()}] {check.name}: {check.message}")
        if check.status == "fail":
            has_fail = True
    return 1 if has_fail else 0


def _handle_fix_spooler() -> int:
    res = fix_print_spooler()
    print(f"[JaReiniciou?] Spooler: {res.message}")
    if res.bytes_freed > 0:
        print(f"  - Espaco liberado na fila: {format_bytes(res.bytes_freed)}")
    return 0 if (res.stopped_ok and res.started_ok) else 1


def _handle_clean_print_drivers(args: argparse.Namespace) -> int:
    preview = clean_orphan_printer_drivers(dry_run=True)
    if preview.message:
        print(f"[JaReiniciou?] Impressao: {preview.message}", file=sys.stderr)
        return 1

    print("[JaReiniciou?] PREVIEW DE IMPRESSAO (nenhum driver foi removido):")
    if preview.flagged_printers:
        print(f"  - Impressoras com alerta/erro ({len(preview.flagged_printers)}):")
        for name in preview.flagged_printers:
            print(f"      * {name}")
    if preview.unused_drivers:
        print(f"  - Drivers orfaos sem impressora vinculada ({len(preview.unused_drivers)}):")
        for name in preview.unused_drivers:
            print(f"      * {name}")
    else:
        print("  - Nenhum driver orfao elegivel para remocao.")
        return 0

    if args.dry_run:
        return 0

    if not args.yes:
        answer = input("Remover os drivers orfaos listados acima? [s/N]: ").strip().lower()
        if answer not in ("s", "sim", "y", "yes"):
            print("[JaReiniciou?] Remocao cancelada.")
            return 0

    result = clean_orphan_printer_drivers(dry_run=False)
    print(
        f"[JaReiniciou?] Limpeza de drivers concluida | removidos={len(result.removed_drivers)} | "
        f"falhas={len(result.failed_drivers)}"
    )
    if result.failed_drivers:
        print(f"  - Nao foi possivel remover (em uso ou sem elevacao): {', '.join(result.failed_drivers)}")
    return 0


def _menu_run_args() -> argparse.Namespace:
    """Safe defaults equivalent to `jareiniciou run` without optional flags."""
    return argparse.Namespace(
        command="run",
        config=None,
        out_dir="output",
        unit=None,
        sanitize=False,
        upload=False,
        server=None,
        api_key=None,
        allow_conflict=False,
        profile="full",
    )


def _menu_revitalize_args() -> argparse.Namespace:
    """Defaults for the guided-maintenance [x] flow (`revitalize`)."""
    return argparse.Namespace(
        command="revitalize",
        config=None,
        dry_run=False,
        yes_safe=False,
        out_dir="output",
        unit=None,
        sanitize=False,
        min_age_hours=24.0,
        skip_dism=False,
        dism_timeout=MENU_DISM_TIMEOUT_SEC,
        max_review_programs=15,
    )


def _menu_clean_args() -> argparse.Namespace:
    """Defaults equivalent to `jareiniciou clean` (preview + confirmation)."""
    return argparse.Namespace(command="clean", dry_run=False, min_age_hours=24.0, yes=False)


def _menu_fix_dns_args() -> argparse.Namespace:
    return argparse.Namespace(command="fix-dns", config=None)


def _menu_clean_print_drivers_args() -> argparse.Namespace:
    """Defaults equivalent to `jareiniciou clean-print-drivers`."""
    return argparse.Namespace(command="clean-print-drivers", dry_run=False, yes=False)


MENU_LABELS: dict[str, str] = {key: label for key, label, _desc in MENU_OPTIONS}
YES_ANSWERS = ("s", "sim", "y", "yes")


def _confirmation_prompt(choice: str) -> str:
    if choice == "0":
        return "Deseja sair? [s/N]: "
    return f"Deseja executar {MENU_LABELS[choice]}? [s/N]: "


def _is_yes(answer: str) -> bool:
    return answer.strip().lower() in YES_ANSWERS


def _confirm_choice_text(choice: str, input_fn) -> bool:  # noqa: ANN001
    """Text confirmation; Enter/N/Esc cancels, only s/sim/y/yes runs."""
    answer = input_fn(_confirmation_prompt(choice))
    if answer.strip() == "\x1b":
        return False
    return _is_yes(answer)


def _confirm_choice_keys(choice: str, key_reader, output_stream) -> bool:  # noqa: ANN001
    """Raw-key confirmation with echo; Esc cancels immediately."""
    output_stream.write(_confirmation_prompt(choice))
    output_stream.flush()
    chars: list[str] = []
    while True:
        key = key_reader() or ""
        lowered = key.lower()
        if lowered in ("escape", "esc"):
            output_stream.write("\n")
            output_stream.flush()
            return False
        if lowered == "ctrl_c":
            output_stream.write("\n")
            output_stream.flush()
            raise KeyboardInterrupt
        if lowered == "enter":
            output_stream.write("\n")
            output_stream.flush()
            return _is_yes("".join(chars))
        if key in ("\x08", "\x7f", "backspace"):
            if chars:
                chars.pop()
                output_stream.write("\b \b")
                output_stream.flush()
            continue
        if lowered == "space":
            key = " "
        if len(key) == 1 and key.isprintable():
            chars.append(key)
            output_stream.write(key)
            output_stream.flush()


def _dispatch_menu_choice(
    choice: str,
    *,
    activity: ActivityIndicator | None = None,
    output_stream=None,  # noqa: ANN001
) -> int:
    """Run one confirmed menu option with visible running feedback.

    Guided maintenance reports its own phases (collection, approved
    execution, re-measure, reports) and never animates while the
    technician is selecting/confirming items. Other options run under a
    spinner/elapsed indicator whose I/O coordination pauses for internal
    confirmations and keeps handler output off the spinner line.
    """
    label = MENU_LABELS[choice]
    indicator = activity if activity is not None else ActivityIndicator(
        output_stream if output_stream is not None else sys.stdout
    )
    if choice == "2":
        return _handle_revitalize(_menu_revitalize_args(), activity=indicator)

    handlers = {
        "1": lambda: _handle_run(_menu_run_args()),
        "3": lambda: _handle_clean(_menu_clean_args()),
        "4": lambda: _handle_fix_dns(_menu_fix_dns_args()),
        "5": lambda: _handle_fix_spooler(),
        "6": lambda: _handle_clean_print_drivers(_menu_clean_print_drivers_args()),
    }
    indicator.start(label)
    try:
        with indicator.coordinate_io():
            result = handlers[choice]()
    except KeyboardInterrupt:
        indicator.stop(status="interrompido")
        raise
    except BaseException:
        indicator.stop(status="falhou")
        raise
    indicator.stop(status="concluído" if result == 0 else "falhou")
    return result


def _run_text_menu(input_fn, output_stream=None) -> int:  # noqa: ANN001
    """Numeric fallback menu: no ANSI, every choice asks confirmation."""
    out = output_stream if output_stream is not None else sys.stdout
    activity = ActivityIndicator(out, mode="text")
    while True:
        print(file=out)
        print(MENU_TEXT, file=out)
        try:
            choice = input_fn(MENU_PROMPT).strip()
            if choice not in {"0", "1", "2", "3", "4", "5", "6"}:
                print("[JaReiniciou?] Opção inválida. Digite um número de 0 a 6.", file=out)
                continue
            if not _confirm_choice_text(choice, input_fn):
                print(
                    "[JaReiniciou?] Saída cancelada."
                    if choice == "0"
                    else "[JaReiniciou?] Cancelado; nada foi executado.",
                    file=out,
                )
                continue
            if choice == "0":
                print("[JaReiniciou?] Até logo!", file=out)
                return 0
            try:
                _dispatch_menu_choice(choice, activity=activity, output_stream=out)
            except EOFError:
                print("[JaReiniciou?] Entrada encerrada durante a opção.", file=out)
            except KeyboardInterrupt:
                print("[JaReiniciou?] Opção interrompida; voltando ao menu.", file=out)
            except Exception as exc:  # noqa: BLE001 - menu must survive handler errors
                print(f"[JaReiniciou?] Erro ao executar a opção: {exc}", file=out)
        except EOFError:
            print(file=out)
            print("[JaReiniciou?] Entrada encerrada. Saindo.", file=out)
            return 0
        except KeyboardInterrupt:
            print(file=out)
            print("[JaReiniciou?] Interrompido pelo usuário. Saindo.", file=out)
            return 130


def _move_menu_cursor(cursor: int, key: str) -> int:
    if key in ("up", "k"):
        return (cursor - 1) % len(MENU_OPTIONS)
    if key in ("down", "j"):
        return (cursor + 1) % len(MENU_OPTIONS)
    return cursor


def _run_arrow_menu(key_reader, output_stream, *, use_color: bool, terminal_size_fn) -> int:  # noqa: ANN001
    """Arrow-key menu; white/black current line, confirmation, feedback."""
    cursor = 0
    previous_line_count = 0
    activity = ActivityIndicator(
        output_stream, mode="animate" if use_color else "text"
    )
    try:
        width = int(getattr(terminal_size_fn(), "columns", MENU_WIDTH) or MENU_WIDTH)
    except Exception:  # noqa: BLE001
        width = MENU_WIDTH
    width = max(24, min(MENU_WIDTH, width))

    def draw() -> None:
        nonlocal previous_line_count
        lines = render_menu_lines(cursor, width=width, color=use_color)
        if use_color:
            if previous_line_count:
                output_stream.write(f"\x1b[{previous_line_count - 1}A")
            for index, line in enumerate(lines):
                output_stream.write("\r\x1b[2K" + line)
                if index < len(lines) - 1:
                    output_stream.write("\r\n")
            previous_line_count = len(lines)
        else:
            output_stream.write("\n".join(lines) + "\n")
        output_stream.flush()

    def leave_frame() -> None:
        nonlocal previous_line_count
        if use_color and previous_line_count:
            output_stream.write("\r\n")
            output_stream.flush()
        previous_line_count = 0

    try:
        if use_color:
            output_stream.write("\x1b[?25l")  # hide cursor; highlight shows position
        while True:
            draw()
            try:
                key = (key_reader() or "").lower()
            except EOFError:
                leave_frame()
                print("[JaReiniciou?] Entrada encerrada. Saindo.", file=output_stream)
                return 0
            except KeyboardInterrupt:
                leave_frame()
                print("[JaReiniciou?] Interrompido pelo usuário. Saindo.", file=output_stream)
                return 130

            if key in ("up", "down", "j", "k"):
                cursor = _move_menu_cursor(cursor, key)
                continue
            if key in ("escape", "esc", "q"):
                # Direct Esc/Q leaves without confirmation, by design.
                leave_frame()
                print("[JaReiniciou?] Até logo!", file=output_stream)
                return 0
            if key == "ctrl_c":
                leave_frame()
                print("[JaReiniciou?] Interrompido pelo usuário. Saindo.", file=output_stream)
                return 130
            choice: str | None = None
            if key == "enter":
                choice = MENU_OPTIONS[cursor][0]
            elif key in {"0", "1", "2", "3", "4", "5", "6"}:
                choice = key
                cursor = next(i for i, option in enumerate(MENU_OPTIONS) if option[0] == key)
            if choice is None:
                continue  # unknown key: redraw, run nothing
            leave_frame()
            try:
                confirmed = _confirm_choice_keys(choice, key_reader, output_stream)
            except EOFError:
                print("[JaReiniciou?] Entrada encerrada. Saindo.", file=output_stream)
                return 0
            except KeyboardInterrupt:
                print("[JaReiniciou?] Interrompido pelo usuário. Saindo.", file=output_stream)
                return 130
            if not confirmed:
                print(
                    "[JaReiniciou?] Saída cancelada."
                    if choice == "0"
                    else "[JaReiniciou?] Cancelado; nada foi executado.",
                    file=output_stream,
                )
                continue
            if choice == "0":
                print("[JaReiniciou?] Até logo!", file=output_stream)
                return 0
            try:
                _dispatch_menu_choice(
                    choice, activity=activity, output_stream=output_stream
                )
            except EOFError:
                print(
                    "[JaReiniciou?] Entrada encerrada durante a opção.",
                    file=output_stream,
                )
            except KeyboardInterrupt:
                # Spinner already stopped/cleared by the activity layer;
                # return cleanly to the menu instead of dying mid-action.
                print(
                    "[JaReiniciou?] Opção interrompida; voltando ao menu.",
                    file=output_stream,
                )
            except Exception as exc:  # noqa: BLE001 - menu must survive handler errors
                print(
                    f"[JaReiniciou?] Erro ao executar a opção: {exc}",
                    file=output_stream,
                )
    finally:
        activity.stop(status="interrompido") if activity.running else None
        if use_color:
            try:
                output_stream.write("\x1b[?25h")
                output_stream.flush()
            except Exception:  # noqa: BLE001
                pass


def _run_interactive_menu(
    input_fn=None,  # noqa: ANN001 - injectable for tests
    *,
    key_reader=None,  # noqa: ANN001
    output_stream=None,  # noqa: ANN001
    use_color: bool | None = None,
    terminal_size_fn=shutil.get_terminal_size,  # noqa: ANN001
) -> int:
    """Show the PT-BR start menu until the technician chooses to leave.

    Arrows/J/K navigate (current line: white background, black text, ``>``
    marker), Enter or a 0–6 shortcut selects and always asks
    ``Deseja executar <opção>? [s/N]`` (``Deseja sair?`` for Sair); only
    s/sim/y/yes runs it. Esc/Q leaves directly. Confirmed options show
    spinner + elapsed-time feedback while they work. With
    ``NO_COLOR``/``TERM=dumb`` the numeric text menu confirms the same way
    and feedback is textual, with no ANSI codes. After each action (or a
    Ctrl+C during it) the menu returns with the cursor where it was.
    """
    stdout = output_stream or sys.stdout
    if key_reader is not None:
        return _run_arrow_menu(
            key_reader,
            stdout,
            use_color=colors_enabled(stdout) if use_color is None else use_color,
            terminal_size_fn=terminal_size_fn,
        )
    if input_fn is not None:
        return _run_text_menu(input_fn, stdout)
    if colors_enabled(stdout):
        try:
            reader = _default_key_reader(sys.stdin)
        except SelectorUnavailable:
            reader = None
        if reader is not None:
            return _run_arrow_menu(
                reader, stdout, use_color=True, terminal_size_fn=terminal_size_fn
            )
    return _run_text_menu(input, stdout)


def _is_interactive_terminal() -> bool:
    """True only when both stdin and stdout look like an interactive TTY."""
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _handle_run(args: argparse.Namespace) -> int:
    """Run the station diagnostic (`run` subcommand / menu option 1)."""
    out_dir = Path(args.out_dir)

    try:
        config = load_config(args.config)
        server_url = validate_server_url(args.server) if args.server else config.server_url
        unit_code = validate_unit_code(args.unit) if args.unit is not None else config.unit_code
        host = collect_host_info()
        if not args.allow_conflict:
            effective_host = pseudonymize_hostname(host.hostname) if args.sanitize else host.hostname
            check_identity_conflicts(out_dir, host.machine_id, effective_host, unit_code)
        report = collect_report(
            config,
            unit_override=unit_code,
            sanitize=args.sanitize,
            host_override=host,
            profile=args.profile,
        )
    except ConfigError as exc:
        print(f"[JaReiniciou?] Configuration error: {exc}", file=sys.stderr)
        return 2
    except ConflictError as exc:
        print(f"[JaReiniciou?] CONFLITO DE NOMENCLATURA (409 - {exc.code}): {exc}", file=sys.stderr)
        return 4

    target_dir = resolve_report_output_dir(out_dir, report.unit_code)
    base_name = build_report_basename(report.host.hostname, unit_code=report.unit_code)
    json_path = target_dir / f"{base_name}.json"
    html_path = target_dir / f"{base_name}.html"
    remove_previous_reports_for_machine(out_dir, report.host.machine_id, json_path)
    json_path = write_json_report(report, json_path)
    html_path = write_html_report(report, html_path)

    print(
        f"[JaReiniciou?] Host={report.host.hostname} | MachineID={report.host.machine_id} | "
        f"Score={report.summary.health_score}/100 ({report.summary.overall_status.upper()}) | "
        f"Checks: {report.summary.passed} pass, {report.summary.warnings} warn, "
        f"{report.summary.failed} fail, {report.summary.skipped} skip"
    )
    print(f"[JaReiniciou?] JSON: {json_path.resolve()}")
    print(f"[JaReiniciou?] HTML: {html_path.resolve()}")

    if args.upload:
        api_key = args.api_key or os.environ.get("JAREINICIOU_API_KEY", "")
        try:
            res = upload_report(report, server_url=server_url, api_key=api_key)
            print(f"[JaReiniciou?] Uploaded successfully: {res}")
        except ConflictUploadError as exc:
            print(f"[JaReiniciou?] CONFLITO DE NOMENCLATURA (409): {exc}", file=sys.stderr)
            return 4
        except UploadError as exc:
            print(f"[JaReiniciou?] Upload failed: {exc}", file=sys.stderr)
            return 3

    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint.

    With no arguments in an interactive terminal, opens the PT-BR start menu.
    With no arguments and no TTY, prints help/orientation and returns 2
    instead of waiting for input. Subcommands keep their existing behavior.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(errors="replace")
            except Exception:  # noqa: BLE001
                pass

    effective_argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()

    if not effective_argv:
        if _is_interactive_terminal():
            return _run_interactive_menu()
        print(
            "[JaReiniciou?] Menu inicial indisponível sem terminal interativo. "
            "Rode `jareiniciou` em um terminal ou informe um subcomando (ex.: `jareiniciou run`).",
            file=sys.stderr,
        )
        parser.print_help()
        return 2

    args = parser.parse_args(effective_argv)

    if args.command == "revitalize":
        return _handle_revitalize(args)
    if args.command == "sync":
        return _handle_sync(args)
    if args.command == "clean":
        return _handle_clean(args)
    if args.command == "fix-dns":
        return _handle_fix_dns(args)
    if args.command == "fix-spooler":
        return _handle_fix_spooler()
    if args.command == "clean-print-drivers":
        return _handle_clean_print_drivers(args)
    if args.command == "run":
        return _handle_run(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
