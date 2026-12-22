"""Approved-item execution for Revitalização.

Safety rules enforced here, regardless of what the caller selected:
- Windows 7 never executes anything (detect + recommend upgrade only).
- "nao_mexer" items never execute.
- A restore point is attempted before the first action; if it cannot be
  created, approved items may still run (technician-only tool, Luiz's
  decision) but the exception is logged on every item and in the report.
- Uninstalls use the program's official uninstaller, with no silent flags
  added. DISM cleanup never uses /ResetBase (banned in this module).
"""

from __future__ import annotations

import os
import platform
import re
import shlex
import shutil
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jareiniciou.checks.base import run_subprocess_safe
from jareiniciou.cleanup import default_windows_targets, run_cleanup
from jareiniciou.revitalization.collectors import directory_size
from jareiniciou.revitalization.models import (
    ActionLog,
    Recommendation,
    RestoreResult,
    Snapshot,
)
from jareiniciou.revitalization.paths import (
    canonicalize_path,
    expand_env_path,
    structural_delete_reason,
)
from jareiniciou.revitalization.recommendations import is_protected_name

# Manual/review-only DISM cleanup. /ResetBase is banned: it makes installed
# updates permanent and prevents uninstalling them later.
DISM_CLEANUP_COMMAND: list[str] = [
    "dism.exe",
    "/Online",
    "/Cleanup-Image",
    "/StartComponentCleanup",
]

Runner = Callable[..., Any]
Handler = Callable[[Recommendation], "ActionOutcome"]


@dataclass(slots=True)
class ActionOutcome:
    bytes_freed: int = 0
    message: str = ""
    details: dict[str, Any] = field(default_factory=dict)


def select_yes_safe(recommendations: list[Recommendation]) -> list[str]:
    """IDs executed by --yes-safe: only 'seguro' items with an action."""
    return [r.id for r in recommendations if r.risk == "seguro" and r.action_kind]


def actionable(recommendations: list[Recommendation]) -> list[Recommendation]:
    """Items the technician may select (seguro + revisar with an action)."""
    return [r for r in recommendations if r.risk in ("seguro", "revisar") and r.action_kind]


def parse_selection(text: str, recommendations: list[Recommendation]) -> list[str]:
    """Parse interactive selection: numbers, ids, 'seguro', or empty=cancel."""
    cleaned = (text or "").strip().lower()
    if not cleaned:
        return []
    items = actionable(recommendations)
    if cleaned in ("seguro", "safe", "s"):
        return select_yes_safe(recommendations)
    selected: list[str] = []
    for token in re.split(r"[,\s]+", cleaned):
        if not token:
            continue
        if token.isdigit():
            index = int(token) - 1
            if 0 <= index < len(items) and items[index].id not in selected:
                selected.append(items[index].id)
        else:
            for item in items:
                if item.id.lower() == token and item.id not in selected:
                    selected.append(item.id)
    return selected


def create_restore_point(platform_name: str | None = None, runner: Runner = run_subprocess_safe) -> RestoreResult:
    """Attempt a Windows restore point; failure is reported, never hidden."""
    system = platform_name or platform.system()
    if system != "Windows":
        return RestoreResult(attempted=False, created=False, message="Ponto de restauracao: somente Windows")
    command = (
        "Checkpoint-Computer -Description 'JaReiniciou Revitalizacao' "
        "-RestorePointType MODIFY_SETTINGS -ErrorAction Stop"
    )
    try:
        proc = runner(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            timeout_sec=120.0,
        )
    except Exception as exc:  # noqa: BLE001
        return RestoreResult(attempted=True, created=False, message=f"Falha ao criar ponto de restauracao: {exc}")
    if proc.returncode == 0:
        return RestoreResult(attempted=True, created=True, message="Ponto de restauracao criado")
    error = (proc.stderr or proc.stdout or "").strip()
    last_line = error.splitlines()[-1] if error else "erro desconhecido"
    return RestoreResult(
        attempted=True,
        created=False,
        message=f"Nao foi possivel criar ponto de restauracao: {last_line}",
    )


def execute_recommendations(
    snapshot: Snapshot,
    recommendations: list[Recommendation],
    selected_ids: list[str],
    *,
    restore_creator: Callable[[], RestoreResult] | None = None,
    action_handlers: Mapping[str, Handler] | None = None,
) -> tuple[list[ActionLog], RestoreResult]:
    """Execute approved items one by one, logging every outcome."""
    by_id = {r.id: r for r in recommendations}
    selected = [by_id[item_id] for item_id in selected_ids if item_id in by_id]
    handlers: Mapping[str, Handler] = action_handlers or make_default_handlers()
    restore = RestoreResult()
    logs: list[ActionLog] = []

    executable = [r for r in selected if r.risk != "nao_mexer" and r.action_kind]
    if executable and not snapshot.is_windows7:
        creator = restore_creator or (lambda: create_restore_point())
        restore = creator()
        if not restore.created:
            # Luiz's decision: technician-only tool, approved items may run
            # without a restore point - loudly logged, never silent.
            restore.exception_without_restore = True

    for recommendation in selected:
        started = datetime.now(timezone.utc).isoformat()
        log = ActionLog(
            item_id=recommendation.id,
            title=recommendation.title,
            risk=recommendation.risk,
            status="skipped",
            started_at=started,
        )
        if snapshot.is_windows7:
            log.status = "blocked"
            log.message = "Windows 7: execucao bloqueada; apenas deteccao e recomendacao de atualizacao/troca."
        elif recommendation.risk == "nao_mexer":
            log.status = "blocked"
            log.message = "Item protegido (nao mexer): execucao bloqueada."
        elif not recommendation.action_kind:
            log.status = "skipped"
            log.message = "Item sem acao automatica; decisao manual do tecnico."
        else:
            handler = handlers.get(recommendation.action_kind)
            if handler is None:
                log.status = "skipped"
                log.message = f"Sem executor para a acao {recommendation.action_kind}."
            else:
                try:
                    outcome = handler(recommendation)
                    log.status = "success"
                    log.bytes_freed = outcome.bytes_freed
                    log.message = outcome.message
                    log.details.update(outcome.details)
                except Exception as exc:  # noqa: BLE001 - one item never stops the rest
                    log.status = "failed"
                    log.message = str(exc)[:500]
            if restore.exception_without_restore:
                log.details["restore_exception"] = True
                log.details["restore_message"] = restore.message
        log.finished_at = datetime.now(timezone.utc).isoformat()
        logs.append(log)

    return logs, restore


# --- Default action handlers ------------------------------------------------


def _guard_delete_path(
    raw_path: str, env: Mapping[str, str] | None = None
) -> Path:
    """Refuse structural/system paths even if a selection was forged.

    The lexical check understands Windows spelling on any host and expands
    environment variables.  Existing paths are then resolved (without
    following a final symlink into deletion) and checked again, so ``..``,
    junctions and symlinks cannot smuggle a structural root through.
    """

    if not str(raw_path or "").strip():
        raise PermissionError("Caminho vazio, exclusao recusada")
    canonical = canonicalize_path(raw_path, env=env)
    if canonical.unresolved_env:
        raise PermissionError(
            f"Caminho com variavel nao resolvida, exclusao direta recusada: {raw_path}"
        )
    if canonical.kind in {"drive_relative", "root_relative", "unc"}:
        reason = structural_delete_reason(raw_path, is_dir=True, env=env)
        raise PermissionError(
            f"Caminho estrutural/ambiguo ({reason}), exclusao direta recusada: {raw_path}"
        )

    expanded, _ = expand_env_path(raw_path, env=env)
    path = Path(expanded)
    if not path.is_absolute():
        path = Path.cwd() / path

    # A nonexistent known-folder spelling is treated as the folder itself;
    # an existing regular file with that name is not structural.
    lexical_is_dir = path.is_dir() or not path.exists()
    reason = structural_delete_reason(
        str(path), is_dir=lexical_is_dir, env=env
    ) or structural_delete_reason(raw_path, is_dir=lexical_is_dir, env=env)
    if reason:
        raise PermissionError(
            f"Caminho estrutural/protegido ({reason}), exclusao direta recusada: {raw_path}"
        )
    if is_protected_name(path.name) and path.suffix == "":
        raise PermissionError(f"Caminho protegido, exclusao direta recusada: {raw_path}")
    if path.is_symlink():
        raise PermissionError(f"Link simbolico/juncao, exclusao direta recusada: {raw_path}")
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path
    resolved_reason = structural_delete_reason(
        str(resolved), is_dir=resolved.is_dir() or not resolved.exists(), env=env
    )
    if resolved_reason:
        raise PermissionError(
            f"Caminho estrutural/protegido ({resolved_reason}), exclusao direta recusada: {raw_path}"
        )
    # Never delete the current directory, the user profile, or an ancestor
    # of either (relative traversal such as ../.. lands here).
    protected_ancestors = [Path.cwd().resolve(strict=False)]
    values = {str(k).lower(): str(v) for k, v in (env or os.environ).items()}
    for key in ("userprofile", "home"):
        if values.get(key):
            protected_ancestors.append(Path(values[key]).resolve(strict=False))
    if any(
        resolved == ancestor or resolved in ancestor.parents
        for ancestor in protected_ancestors
    ):
        raise PermissionError(
            "Caminho estrutural/protegido (ancestral do perfil/diretorio atual), "
            f"exclusao direta recusada: {raw_path}"
        )
    return resolved


def _clean_process_message(raw: str, fallback: str) -> str:
    """One readable line from PowerShell output (no stack/encoding noise)."""
    text = (raw or "").replace("\ufffd", "a").replace("\x00", " ")
    lines = [" ".join(line.strip(" +~").split()) for line in text.splitlines()]
    lines = [line for line in lines if line and not line.startswith(("CategoryInfo", "FullyQualifiedErrorId"))]
    for line in lines:
        if "Clear-RecycleBin" in line and ":" in line:
            return line[:240]
    return (lines[0] if lines else fallback)[:240]


def _recycle_bin_has_items(root: Path) -> bool:
    """Fast positive check: any non-empty file under $Recycle.Bin."""
    if not root.is_dir():
        return False
    stack = [root]
    seen = 0
    while stack and seen < 200_000:
        current = stack.pop()
        try:
            with os.scandir(current) as iterator:
                for entry in iterator:
                    seen += 1
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False) and entry.stat(follow_symlinks=False).st_size > 0:
                            return True
                    except OSError:
                        continue
        except OSError:
            continue
    return False


def make_default_handlers(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
    runner: Runner = run_subprocess_safe,
    recycle_bin_root: Path | None = None,
) -> dict[str, Handler]:
    system = platform_name or platform.system()
    environ: Mapping[str, str] = env if env is not None else os.environ

    def cleanup_temp(rec: Recommendation) -> ActionOutcome:
        min_age = float(rec.action_payload.get("min_age_hours") or 24.0)
        result = run_cleanup(default_windows_targets(min_age_hours=min_age), dry_run=False)
        return ActionOutcome(
            bytes_freed=result.total_bytes_freed,
            message=(
                f"{result.total_files_removed} arquivo(s) temporario(s)/cache removido(s); "
                f"{result.total_skipped_locked} em uso/ignorados."
            ),
            details={"files_removed": result.total_files_removed, "skipped_locked": result.total_skipped_locked},
        )

    def print_drivers(rec: Recommendation) -> ActionOutcome:
        from jareiniciou.print_fix import clean_orphan_printer_drivers

        result = clean_orphan_printer_drivers(dry_run=False)
        if result.message and not result.removed_drivers:
            raise RuntimeError(result.message)
        return ActionOutcome(
            message=(
                f"Drivers orfaos removidos: {', '.join(result.removed_drivers) or 'nenhum'}"
                + (f"; falhas: {', '.join(result.failed_drivers)}" if result.failed_drivers else "")
            ),
            details={"removed": result.removed_drivers, "failed": result.failed_drivers},
        )

    def spooler_queue(rec: Recommendation) -> ActionOutcome:
        from jareiniciou.print_fix import fix_print_spooler

        result = fix_print_spooler()
        if not (result.stopped_ok and result.started_ok):
            raise RuntimeError(result.message or "Falha ao reiniciar o Spooler")
        return ActionOutcome(bytes_freed=result.bytes_freed, message=result.message)

    def startup_disable(rec: Recommendation) -> ActionOutcome:
        name = str(rec.action_payload.get("name") or "")
        command = str(rec.action_payload.get("command") or "")
        location = str(rec.action_payload.get("location") or "")
        # Startup-folder shortcut: rename to .disabled (reversible).
        candidate = Path(command)
        if candidate.is_file() and "startup" in location.lower():
            disabled = candidate.with_suffix(candidate.suffix + ".disabled")
            candidate.rename(disabled)
            return ActionOutcome(
                message=f"Inicializacao desativada: {name} (renomeado para {disabled.name})",
                details={"original_path": str(candidate), "disabled_path": str(disabled)},
            )
        if system != "Windows":
            raise RuntimeError("Desativar inicializacao via registro: somente Windows")
        import winreg  # type: ignore[import-not-found]

        hive_name, _, subkey = location.partition("\\")
        hive = winreg.HKEY_CURRENT_USER if hive_name.upper() == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_SET_VALUE) as key:
            original, value_type = winreg.QueryValueEx(key, name)
            winreg.DeleteValue(key, name)
        return ActionOutcome(
            message=f"Inicializacao desativada: {name}",
            details={
                "registry_location": location,
                "value_name": name,
                "original_value": str(original),
                "value_type": int(value_type),
                "reversal": f'Recriar o valor "{name}" em {location} com o conteudo original.',
            },
        )

    def empty_recycle_bin(rec: Recommendation) -> ActionOutcome:
        if system != "Windows":
            raise RuntimeError("Esvaziar Lixeira: somente Windows")
        system_drive = str(environ.get("SystemDrive") or "C:").strip().upper()
        drive_letter = system_drive[0] if re.fullmatch(r"[A-Z]:?", system_drive) else "C"
        root = recycle_bin_root or Path(f"{drive_letter}:\\$Recycle.Bin")
        estimated = int(rec.estimated_bytes or 0)
        # Scope to the measured system drive: Clear-RecycleBin without a
        # drive also probes empty/absent bins on other drives and can throw
        # a false error after doing the work (observed in the real pilot).
        if not _recycle_bin_has_items(root):
            return ActionOutcome(
                bytes_freed=0,
                message="Lixeira ja estava vazia; nada a remover.",
                details={"drive": f"{drive_letter}:", "verified_empty": True},
            )
        script = (
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
            f"Clear-RecycleBin -DriveLetter {drive_letter} -Force -ErrorAction Stop"
        )
        try:
            proc = runner(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                timeout_sec=120.0,
            )
        except subprocess.TimeoutExpired:
            if not _recycle_bin_has_items(root):
                return ActionOutcome(
                    bytes_freed=estimated,
                    message="Lixeira esvaziada; verificacao final confirmou vazio apos timeout do PowerShell.",
                    details={"drive": f"{drive_letter}:", "verified_empty": True, "warning": "timeout"},
                )
            raise RuntimeError(
                f"Tempo esgotado ao esvaziar a Lixeira da unidade {drive_letter}:; itens ainda presentes."
            ) from None
        if proc.returncode != 0:
            warning = _clean_process_message(
                proc.stderr or proc.stdout or "", "Falha ao esvaziar a Lixeira"
            )
            if not _recycle_bin_has_items(root):
                return ActionOutcome(
                    bytes_freed=estimated,
                    message=(
                        "Lixeira esvaziada; PowerShell retornou erro, mas a "
                        "verificacao final confirmou que esta vazia."
                    ),
                    details={"drive": f"{drive_letter}:", "verified_empty": True, "warning": warning},
                )
            raise RuntimeError(warning)
        return ActionOutcome(
            bytes_freed=estimated,
            message="Lixeira esvaziada.",
            details={"drive": f"{drive_letter}:", "verified_empty": not _recycle_bin_has_items(root)},
        )

    def windows_update_cache(rec: Recommendation) -> ActionOutcome:
        windir = environ.get("WINDIR", r"C:\Windows")
        download_dir = Path(windir) / "SoftwareDistribution" / "Download"
        if download_dir.name.lower() != "download" or not download_dir.is_dir():
            raise RuntimeError("Cache do Windows Update nao encontrado")
        freed = 0
        removed = 0
        for entry in list(download_dir.iterdir()):
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    freed += directory_size(entry)
                    shutil.rmtree(entry, ignore_errors=True)
                    removed += 1
                elif entry.is_file():
                    freed += entry.stat().st_size
                    entry.unlink()
                    removed += 1
            except OSError:
                continue
        return ActionOutcome(
            bytes_freed=freed,
            message=f"Cache do Windows Update limpo ({removed} item(ns)).",
        )

    def delete_path(rec: Recommendation) -> ActionOutcome:
        raw_path = str(rec.action_payload.get("path") or "")
        path = _guard_delete_path(raw_path, env=environ)
        if not path.exists():
            raise RuntimeError(f"Caminho nao existe mais: {raw_path}")
        if path.is_dir():
            freed = directory_size(path)
            shutil.rmtree(path)
        else:
            freed = path.stat().st_size
            path.unlink()
        return ActionOutcome(
            bytes_freed=freed,
            message=f"Excluido apos aprovacao do tecnico: {raw_path}",
            details={"path": raw_path, "category": rec.action_payload.get("category", "")},
        )

    def uninstall_program(rec: Recommendation) -> ActionOutcome:
        name = str(rec.action_payload.get("name") or "programa")
        uninstall_string = str(rec.action_payload.get("uninstall_string") or "").strip()
        if not uninstall_string:
            raise RuntimeError(f"Sem desinstalador oficial registrado para {name}")
        if is_protected_name(name):
            raise PermissionError(f"Programa protegido, desinstalacao recusada: {name}")
        args = shlex.split(uninstall_string, posix=False)
        args = [arg.strip('"') for arg in args]
        if not args:
            raise RuntimeError(f"Desinstalador invalido para {name}")
        # MSI maintenance mode (/I) becomes uninstall (/X); no silent flags added.
        if Path(args[0]).name.lower() == "msiexec.exe":
            args = [
                re.sub(r"^/I(?=\{)", "/X", arg, flags=re.IGNORECASE) for arg in args
            ]
        proc = runner(args, timeout_sec=600.0)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Desinstalador oficial de {name} retornou codigo {proc.returncode}"
            )
        return ActionOutcome(
            bytes_freed=int(rec.estimated_bytes or 0),
            message=f"Desinstalacao oficial concluida: {name}",
            details={"uninstall_command": args[0]},
        )

    def dism_cleanup(rec: Recommendation) -> ActionOutcome:
        if system != "Windows":
            raise RuntimeError("DISM: somente Windows")
        proc = runner(list(DISM_CLEANUP_COMMAND), timeout_sec=1800.0)
        if proc.returncode != 0:
            raise RuntimeError(
                (proc.stderr or proc.stdout or "DISM StartComponentCleanup falhou").strip()[:300]
            )
        return ActionOutcome(
            bytes_freed=int(rec.estimated_bytes or 0),
            message="Limpeza do Component Store concluida (sem /ResetBase).",
        )

    return {
        "cleanup_temp": cleanup_temp,
        "print_drivers": print_drivers,
        "spooler_queue": spooler_queue,
        "startup_disable": startup_disable,
        "empty_recycle_bin": empty_recycle_bin,
        "windows_update_cache": windows_update_cache,
        "delete_path": delete_path,
        "uninstall_program": uninstall_program,
        "dism_cleanup": dism_cleanup,
    }
