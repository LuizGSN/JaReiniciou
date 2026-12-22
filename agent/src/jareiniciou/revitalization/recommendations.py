"""Risk-tiered recommendations and the protected/approved software policy.

Decisions recorded with Luiz on 2026-12-22:
- Protected (never suggest removing/disabling/cleaning): Bitdefender, GLPI,
  Shift and Protheus (WebAgent), plus runtimes/drivers/security components
  and Windows system components (Edge/WebView2/Copilot, root system files).
- Approved standard list for every sector: Office 2013, TightVNC, Chrome,
  MicroSIP. Anything else falls into "revisar".
- Office 2013 stays approved (current standard) but is flagged as out of
  support, without suggesting removal.
- Windows 7: detect and recommend upgrade/replacement only; no actions.
"""

from __future__ import annotations

import re

from jareiniciou.cleanup import format_bytes
from jareiniciou.revitalization.models import Recommendation, Snapshot
from jareiniciou.revitalization.paths import (
    is_structural_delete_path,
    is_system_file_path,
    paths_overlap,
)
from jareiniciou.revitalization.scoring import KNOWN_HEAVY_STARTUP

GB = 1024**3
MB = 1024**2

# Outside-standard programs shown/actionable one by one (largest first).
# The rest become one informational grouped item; full detail stays in JSON
# (before.programs / outside_standard). 0/None = show all.
MAX_REVIEW_PROGRAMS_DEFAULT = 15

# Substring patterns (normalized lowercase) that are never candidates.
PROTECTED_PATTERNS: tuple[str, ...] = (
    "bitdefender",
    "glpi",
    "protheus",
    "webagent",
    "web agent",
    "shiftapp",
    "shift app",
    "windows defender",
    "microsoft defender",
    "microsoft 365",
    "microsoft visual c++",
    "visual c++ redistributable",
    ".net framework",
    ".net runtime",
    "microsoft .net",
    "java(tm)",
    "openjdk",
    "jre",
    "totvs",
)

# Whole-word patterns (avoid matching unrelated names containing the substring).
PROTECTED_WORD_PATTERNS: tuple[str, ...] = ("shift",)

APPROVED_PATTERNS: tuple[str, ...] = (
    "tightvnc",
    "google chrome",
    "microsip",
)


def _normalize(name: str) -> str:
    return re.sub(r"\s+", " ", name.strip().lower())


_OFFICE_2013_COMPONENT_RE = re.compile(
    r"^(?:(?:security |definition )?update for )?microsoft "
    r"(?:office|outlook|word|excel|powerpoint|access|onenote|publisher|"
    r"project|visio|infopath|lync|sharepoint workspace|skype for business)\b"
    r".*\b2013\b"
)

# Exact-ish Windows component names. Deliberately not broad substrings such as
# "edge" or "copilot", which could protect unrelated third-party programs.
_WINDOWS_SYSTEM_COMPONENT_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"^microsoft edge(?: webview2 runtime| update)?$"),
    re.compile(r"^(?:microsoft )?copilot(?: app)?$"),
)


def _is_office_2013(normalized: str) -> bool:
    """Office 2013 suite/components/updates, incl. Outlook MUI 2013.

    Requires a Microsoft Office-family name plus 2013, so a third-party
    "Outlook Backup 2013" is not silently approved and modern Office is not
    treated as the approved 2013 standard.
    """
    return bool(_OFFICE_2013_COMPONENT_RE.search(normalized))


def is_windows_system_component(name: str) -> bool:
    """Edge/WebView2/Copilot as shipped with Windows (not lookalike apps)."""
    normalized = _normalize(name)
    return any(pattern.fullmatch(normalized) for pattern in _WINDOWS_SYSTEM_COMPONENT_RES)


def is_protected_name(name: str, extra_patterns: tuple[str, ...] = ()) -> bool:
    normalized = _normalize(name)
    if not normalized:
        return True  # unknown = protected, never a candidate
    if _is_office_2013(normalized):
        return False  # approved standard (flagged separately as unsupported)
    if is_windows_system_component(normalized):
        return True
    if "microsoft office" in normalized or normalized.startswith("office "):
        return True  # other Office/Microsoft 365 components stay protected
    if any(pattern in normalized for pattern in PROTECTED_PATTERNS):
        return True
    if any(re.search(rf"\b{re.escape(word)}\b", normalized) for word in PROTECTED_WORD_PATTERNS):
        return True
    return any(_normalize(pattern) in normalized for pattern in extra_patterns if pattern.strip())


def is_approved_name(name: str, extra_patterns: tuple[str, ...] = ()) -> bool:
    normalized = _normalize(name)
    if _is_office_2013(normalized):
        return True
    if any(pattern in normalized for pattern in APPROVED_PATTERNS):
        return True
    return any(_normalize(pattern) in normalized for pattern in extra_patterns if pattern.strip())


def classify_program(
    name: str,
    extra_protected: tuple[str, ...] = (),
    extra_approved: tuple[str, ...] = (),
) -> str:
    """Return 'protegido', 'aprovado' or 'revisar' for an installed program."""
    if is_approved_name(name, extra_approved) and not is_protected_name(name, extra_protected):
        return "aprovado"
    if is_protected_name(name, extra_protected):
        return "protegido"
    if is_approved_name(name, extra_approved):
        return "aprovado"
    return "revisar"


def is_unsupported_approved(name: str) -> bool:
    """Approved by the current standard but out of vendor support (Office 2013)."""
    return _is_office_2013(_normalize(name))


def protected_family(name: str) -> str:
    """Group label for protected components, to keep plan/GLPI readable."""
    normalized = _normalize(name)
    if is_windows_system_component(normalized):
        return "Componentes do sistema Windows (Edge/WebView2/Copilot)"
    if "bitdefender" in normalized or "defender" in normalized:
        return "Seguranca (Bitdefender/Defender)"
    if "glpi" in normalized:
        return "GLPI"
    if "shiftapp" in normalized or "shift app" in normalized or re.search(r"\bshift\b", normalized):
        return "Shift"
    if any(token in normalized for token in ("protheus", "webagent", "web agent", "totvs")):
        return "Protheus/WebAgent"
    if any(token in normalized for token in ("visual c++", ".net", "microsoft .net")):
        return "Runtimes Microsoft (.NET/Visual C++)"
    if any(token in normalized for token in ("java", "openjdk", "jre")):
        return "Runtimes Java"
    if "driver" in normalized:
        return "Drivers"
    if "microsoft office" in normalized or "microsoft 365" in normalized or normalized.startswith("office "):
        return "Office/Microsoft 365"
    return "Outros componentes protegidos"


def _grouped_nao_mexer(snapshot, extra_protected, extra_approved, next_id):
    """One nao_mexer item per protected family + one for Office 2013.

    Grouped items are informational only (action_kind=None); the full
    program list remains in the JSON report.
    """
    from collections import OrderedDict

    families: "OrderedDict[str, list]" = OrderedDict()
    office = []
    for program in snapshot.programs:
        classification = classify_program(program.name, extra_protected, extra_approved)
        if classification == "protegido":
            families.setdefault(protected_family(program.name), []).append(program)
        elif is_unsupported_approved(program.name):
            office.append(program)
    recs = []
    for family, programs in families.items():
        names = [p.name for p in programs]
        shown = "; ".join(names[:6])
        if len(names) > 6:
            shown += f"; +{len(names) - 6} outro(s) (detalhe completo no JSON)"
        recs.append(
            Recommendation(
                id=next_id("protegido"),
                title=f"Nao mexer: {family} ({len(programs)} componente(s))",
                evidence=f"Componente(s) protegido(s), nunca remover/desativar/limpar: {shown}.",
                risk="nao_mexer",
            )
        )
    if office:
        total = sum(p.size_bytes for p in office)
        recs.append(
            Recommendation(
                id=next_id("aprovado"),
                title=f"Aprovado, mas fora de suporte: Office 2013 ({len(office)} componente(s)/atualizacao(oes))",
                evidence=(
                    "Office 2013 esta na lista aprovada atual, porem fora de suporte "
                    "do fabricante; componentes e atualizacoes agrupados"
                    + (f" ({format_bytes(total)} estimados)" if total else "")
                    + ", sem sugerir remocao. Detalhe completo no JSON."
                ),
                risk="nao_mexer",
                impact="medio",
                estimated_bytes=total,
            )
        )
    return recs


def build_recommendations(
    snapshot: Snapshot,
    extra_protected: tuple[str, ...] = (),
    extra_approved: tuple[str, ...] = (),
    min_age_hours: float = 24.0,
    max_review_programs: int | None = MAX_REVIEW_PROGRAMS_DEFAULT,
) -> list[Recommendation]:
    """Build the seguro/revisar/nao_mexer plan from a snapshot (no side effects)."""
    recs: list[Recommendation] = []
    counter = 0

    def next_id(prefix: str) -> str:
        nonlocal counter
        counter += 1
        return f"{prefix}-{counter:02d}"

    if snapshot.is_windows7:
        recs.append(
            Recommendation(
                id=next_id("os"),
                title="Windows 7 detectado - atualizar ou trocar a maquina",
                evidence=(
                    f"{snapshot.windows_label or 'Windows 7'} esta fora de suporte; "
                    "o Revitalizacao apenas detecta e recomenda atualizacao/troca, "
                    "sem executar limpeza nesta maquina."
                ),
                risk="nao_mexer",
                impact="alto",
            )
        )
        # Still surface protected components (grouped), without actions.
        recs.extend(_grouped_nao_mexer(snapshot, extra_protected, extra_approved, next_id))
        return recs

    # --- Seguro -----------------------------------------------------------
    temp_total = snapshot.temp_bytes + snapshot.cache_bytes
    if temp_total > 0:
        recs.append(
            Recommendation(
                id=next_id("temp"),
                title="Limpar temporarios e caches antigos",
                evidence=f"{format_bytes(temp_total)} em temporarios/caches elegiveis.",
                risk="seguro",
                impact="alto" if temp_total > 2 * GB else "medio" if temp_total > 512 * MB else "baixo",
                action_kind="cleanup_temp",
                action_payload={"min_age_hours": min_age_hours},
                estimated_bytes=temp_total,
            )
        )

    if snapshot.recycle_bin_bytes > 0:
        recs.append(
            Recommendation(
                id=next_id("lixeira"),
                title="Esvaziar a Lixeira",
                evidence=f"{format_bytes(snapshot.recycle_bin_bytes)} na Lixeira.",
                risk="seguro",
                impact="medio" if snapshot.recycle_bin_bytes > GB else "baixo",
                action_kind="empty_recycle_bin",
                estimated_bytes=snapshot.recycle_bin_bytes,
            )
        )

    if snapshot.windows_update_cache_bytes > 512 * MB:
        recs.append(
            Recommendation(
                id=next_id("wucache"),
                title="Limpar cache do Windows Update",
                evidence=f"{format_bytes(snapshot.windows_update_cache_bytes)} em SoftwareDistribution/Download.",
                risk="seguro",
                impact="medio",
                action_kind="windows_update_cache",
                requires_admin=True,
                estimated_bytes=snapshot.windows_update_cache_bytes,
            )
        )

    if snapshot.print_queue_files > 0:
        recs.append(
            Recommendation(
                id=next_id("spooler"),
                title="Limpar fila de impressao travada",
                evidence=(
                    f"{snapshot.print_queue_files} arquivo(s) na fila "
                    f"({format_bytes(snapshot.print_queue_bytes)}); spooler: "
                    f"{snapshot.print_spooler_status or 'desconhecido'}."
                ),
                risk="seguro",
                impact="baixo",
                action_kind="spooler_queue",
                requires_admin=True,
                estimated_bytes=snapshot.print_queue_bytes,
            )
        )

    if snapshot.orphan_printer_drivers:
        recs.append(
            Recommendation(
                id=next_id("drivers"),
                title="Remover drivers de impressao orfaos",
                evidence="Sem impressora vinculada: " + ", ".join(snapshot.orphan_printer_drivers),
                risk="seguro",
                impact="baixo",
                action_kind="print_drivers",
                action_payload={"drivers": list(snapshot.orphan_printer_drivers)},
                requires_admin=True,
            )
        )

    for item in snapshot.startup_items:
        if any(known in item.name.lower() for known in KNOWN_HEAVY_STARTUP):
            recs.append(
                Recommendation(
                    id=next_id("startup"),
                    title=f"Desativar inicializacao: {item.name}",
                    evidence=f"Item conhecido e nao essencial na inicializacao ({item.location or 'startup'}).",
                    risk="seguro",
                    impact="medio",
                    action_kind="startup_disable",
                    action_payload={
                        "name": item.name,
                        "command": item.command,
                        "location": item.location,
                    },
                    reversible=True,
                )
            )

    # --- Revisar ----------------------------------------------------------
    review_programs = [
        p
        for p in sorted(snapshot.programs, key=lambda p: p.size_bytes, reverse=True)
        if classify_program(p.name, extra_protected, extra_approved) == "revisar"
    ]
    if max_review_programs and max_review_programs > 0:
        shown_programs = review_programs[:max_review_programs]
        grouped_programs = review_programs[max_review_programs:]
    else:
        shown_programs = review_programs
        grouped_programs = []
    for program in shown_programs:
        if True:
            recs.append(
                Recommendation(
                    id=next_id("programa"),
                    title=f"Revisar programa fora do padrao: {program.name}",
                    evidence=(
                        f"Fora da lista aprovada; tamanho estimado {format_bytes(program.size_bytes)}"
                        + (f", versao {program.version}" if program.version else "")
                        + "."
                    ),
                    risk="revisar",
                    impact="medio" if program.size_bytes > GB else "baixo",
                    action_kind="uninstall_program" if program.uninstall_string else None,
                    action_payload={
                        "name": program.name,
                        "uninstall_string": program.uninstall_string,
                    },
                    requires_admin=True,
                    estimated_bytes=program.size_bytes,
                )
            )

    if grouped_programs:
        grouped_total = sum(p.size_bytes for p in grouped_programs)
        recs.append(
            Recommendation(
                id=next_id("programas"),
                title=f"Revisar demais programas fora do padrao ({len(grouped_programs)} agrupados)",
                evidence=(
                    f"Fora da lista aprovada; {format_bytes(grouped_total)} estimados no total. "
                    "Item informativo agrupado (sem acao automatica); lista completa no JSON "
                    "(outside_standard). Use --max-review-programs 0 para listar todos item a item."
                ),
                risk="revisar",
                impact="medio" if grouped_total > GB else "baixo",
                estimated_bytes=grouped_total,
            )
        )

    if snapshot.profile_bytes > 10 * GB:
        recs.append(
            Recommendation(
                id=next_id("perfil"),
                title="Perfil do usuario muito grande - investigar",
                evidence=f"Perfil com {format_bytes(snapshot.profile_bytes)}; decisao humana, sem exclusao automatica.",
                risk="revisar",
                impact="medio",
                estimated_bytes=snapshot.profile_bytes,
            )
        )

    # Structural roots (profile, known folders, Windows/program areas) are
    # context only, never selectable delete_path items.  Specific files and
    # non-structural subfolders inside them remain reviewable.
    review_usage = [
        u
        for u in snapshot.disk_usage
        if u.risk == "revisar"
        and u.size_bytes >= GB
        and not is_structural_delete_path(u.path, is_dir=u.is_dir)
    ]
    # Parent/child items can represent the same bytes.  Prefer the deeper,
    # more specific item when it accounts for most of the parent; otherwise
    # keep the parent.  Either way, never offer overlapping deletions.
    review_usage.sort(key=lambda u: (len(u.path), u.size_bytes), reverse=True)
    dominated_parents = {
        id(parent)
        for parent in review_usage
        if any(
            child is not parent
            and len(child.path) > len(parent.path)
            and paths_overlap(parent.path, child.path)
            and child.size_bytes >= parent.size_bytes * 0.8
            for child in review_usage
        )
    }
    deduped_usage = []
    for usage in sorted(review_usage, key=lambda u: u.size_bytes, reverse=True):
        if id(usage) in dominated_parents:
            continue
        if any(paths_overlap(usage.path, chosen.path) for chosen in deduped_usage):
            continue
        deduped_usage.append(usage)

    for usage in deduped_usage:
        recs.append(
            Recommendation(
                id=next_id("disco"),
                title=f"Revisar uso de disco: {usage.path}",
                evidence=(
                    f"{format_bytes(usage.size_bytes)} ({usage.category})"
                    + (f", modificado em {usage.modified_at}" if usage.modified_at else "")
                    + "."
                ),
                risk="revisar",
                impact="alto" if usage.size_bytes > 5 * GB else "medio",
                action_kind="delete_path",
                action_payload={"path": usage.path, "category": usage.category},
                estimated_bytes=usage.size_bytes,
            )
        )

    component = snapshot.component_store or {}
    if component.get("cleanup_recommended"):
        reclaimable = int(component.get("reclaimable_bytes") or 0)
        recs.append(
            Recommendation(
                id=next_id("dism"),
                title="Limpeza do Component Store (DISM)",
                evidence=(
                    "DISM AnalyzeComponentStore recomenda limpeza"
                    + (f"; recuperavel estimado {format_bytes(reclaimable)}" if reclaimable else "")
                    + ". Item manual, fora de atendimento critico; /ResetBase proibido."
                ),
                risk="revisar",
                impact="medio",
                action_kind="dism_cleanup",
                requires_admin=True,
                estimated_bytes=reclaimable,
            )
        )

    heavy_services = [
        svc
        for svc in snapshot.services
        if str(svc.get("start_mode", "")).lower() == "auto"
        and classify_program(str(svc.get("display_name") or svc.get("name") or "")) == "revisar"
        and float(svc.get("memory_mb") or 0) > 512
    ]
    for svc in heavy_services[:5]:
        name = str(svc.get("display_name") or svc.get("name") or "servico")
        recs.append(
            Recommendation(
                id=next_id("servico"),
                title=f"Servico automatico pesado: {name}",
                evidence=f"Automatico e consumindo {float(svc.get('memory_mb') or 0):.0f} MB; apenas sinalizado, sem desativar.",
                risk="revisar",
                impact="baixo",
            )
        )

    # --- Nao mexer / notas -------------------------------------------------
    recs.extend(_grouped_nao_mexer(snapshot, extra_protected, extra_approved, next_id))

    system_files = [u for u in snapshot.disk_usage if is_system_file_path(u.path)]
    if system_files:
        total_system = sum(u.size_bytes for u in system_files)
        names = ", ".join(sorted({u.path.replace("/", "\\").rsplit("\\", 1)[-1] for u in system_files}))
        recs.append(
            Recommendation(
                id=next_id("protegido"),
                title=f"Nao mexer: arquivos de sistema na raiz ({len(system_files)} item(ns))",
                evidence=(
                    f"{format_bytes(total_system)} em {names}. Hibernacao e paginacao "
                    "sao decisoes de politica/configuracao do Windows, nunca exclusao direta."
                ),
                risk="nao_mexer",
                impact="medio",
                estimated_bytes=total_system,
            )
        )

    structural_usage = [
        u
        for u in snapshot.disk_usage
        if u.is_dir
        and u.size_bytes >= GB
        and not is_system_file_path(u.path)
        and is_structural_delete_path(u.path, is_dir=True)
        and (u.category == "estrutural" or u.risk == "revisar")
    ]
    structural_roots = []
    for usage in sorted(structural_usage, key=lambda u: len(u.path)):
        if any(paths_overlap(usage.path, chosen.path) for chosen in structural_roots):
            continue
        structural_roots.append(usage)
    if structural_roots:
        total_structural = sum(u.size_bytes for u in structural_roots)
        paths = "; ".join(u.path for u in structural_roots[:5])
        if len(structural_roots) > 5:
            paths += f"; +{len(structural_roots) - 5} outro(s) (detalhe no JSON)"
        recs.append(
            Recommendation(
                id=next_id("protegido"),
                title=f"Nao mexer: pastas estruturais ({len(structural_roots)} item(ns))",
                evidence=(
                    f"{format_bytes(total_structural)} em pasta(s) estrutural(is): {paths}. "
                    "A pasta em si nunca e selecionavel para exclusao; apenas arquivos "
                    "ou subpastas especificas dentro dela podem ser revisados."
                ),
                risk="nao_mexer",
                impact="medio",
                estimated_bytes=total_structural,
            )
        )

    protected_usage = [
        u
        for u in snapshot.disk_usage
        if u.risk == "nao_mexer"
        and u.category != "estrutural"
        and u.size_bytes >= 5 * GB
        and not is_system_file_path(u.path)
    ]
    if protected_usage:
        total_usage = sum(u.size_bytes for u in protected_usage)
        paths = "; ".join(u.path for u in protected_usage[:5])
        if len(protected_usage) > 5:
            paths += f"; +{len(protected_usage) - 5} outro(s) (detalhe no JSON)"
        recs.append(
            Recommendation(
                id=next_id("protegido"),
                title=(f"Nao mexer: {protected_usage[0].path}" if len(protected_usage) == 1 else f"Nao mexer: areas protegidas em disco ({len(protected_usage)} item(ns))"),
                evidence=f"{format_bytes(total_usage)} em area(s) protegida(s): {paths}.",
                risk="nao_mexer",
            )
        )

    # Hardware conclusion (evidence for upgrade, not an action).
    if snapshot.has_only_hdd:
        recs.append(
            Recommendation(
                id=next_id("hardware"),
                title="Recomendacao de hardware: trocar HD por SSD",
                evidence="Somente HD mecanico detectado; maior ganho esperado nesta estacao.",
                risk="revisar",
                impact="alto",
            )
        )
    ram_gb = snapshot.ram_total_bytes / GB if snapshot.ram_total_bytes else 0.0
    if 0 < ram_gb <= 4.5:
        recs.append(
            Recommendation(
                id=next_id("hardware"),
                title="Recomendacao de hardware: ampliar memoria RAM",
                evidence=f"RAM total de {ram_gb:.1f} GB limita o uso diario.",
                risk="revisar",
                impact="alto",
            )
        )

    order = {"seguro": 0, "revisar": 1, "nao_mexer": 2}
    return sorted(recs, key=lambda r: order[r.risk])
