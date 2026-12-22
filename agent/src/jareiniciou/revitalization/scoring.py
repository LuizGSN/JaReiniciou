"""Explainable revitalization score (separate from the health score)."""

from __future__ import annotations

from jareiniciou.cleanup import format_bytes
from jareiniciou.revitalization.models import ScoreResult, Snapshot

GB = 1024**3

# Startup entries known to be heavy and non-essential on workstations.
KNOWN_HEAVY_STARTUP = (
    "spotify",
    "discord",
    "steam",
    "epic games",
    "adobe creative cloud",
    "skype",
    "zoom",
    "webex",
    "gotomeeting",
    "utorrent",
    "bittorrent",
)


def _penalty(factor: str, points: int, evidence: str) -> dict[str, object]:
    return {"factor": factor, "points": points, "evidence": evidence}


def compute_revitalization_score(snapshot: Snapshot) -> ScoreResult:
    """Deterministic 0-100 score; every lost point carries its evidence."""
    penalties: list[dict[str, object]] = []

    # Disco (peso 30)
    disk_points = 0
    if snapshot.has_only_hdd:
        disk_points += 18
        penalties.append(_penalty("disco", 18, "Somente HD mecanico detectado (sem SSD)"))
    free_pct = snapshot.min_free_percent
    if free_pct is not None and free_pct < 10:
        disk_points += 12
        penalties.append(_penalty("disco", 12, f"Volume com apenas {free_pct}% livre"))
    elif free_pct is not None and free_pct < 20:
        disk_points += 6
        penalties.append(_penalty("disco", 6, f"Volume com {free_pct}% livre"))
    if disk_points > 30:
        excess = disk_points - 30
        penalties[-1]["points"] = int(penalties[-1]["points"]) - excess  # type: ignore[arg-type]

    # Memoria (peso 20)
    ram_gb = snapshot.ram_total_bytes / GB if snapshot.ram_total_bytes else 0.0
    if 0 < ram_gb <= 4.5:
        penalties.append(_penalty("memoria", 14, f"RAM total baixa: {ram_gb:.1f} GB"))
    elif 0 < ram_gb <= 8.5 and snapshot.ram_used_percent >= 85:
        penalties.append(
            _penalty(
                "memoria",
                8,
                f"RAM de {ram_gb:.1f} GB com pressao alta ({snapshot.ram_used_percent:.0f}% em uso)",
            )
        )

    # Inicializacao (peso 15)
    startup_count = len(snapshot.startup_items)
    if startup_count > 12:
        penalties.append(_penalty("inicializacao", 10, f"{startup_count} itens na inicializacao"))
    heavy = [
        item.name
        for item in snapshot.startup_items
        if any(known in item.name.lower() for known in KNOWN_HEAVY_STARTUP)
    ]
    if heavy:
        penalties.append(
            _penalty("inicializacao", 5, f"Itens pesados conhecidos na inicializacao: {', '.join(heavy[:5])}")
        )

    # Programas fora do padrao (peso 15) - calculado sem importar recommendations
    # para evitar ciclo; a classificacao detalhada vive em recommendations.py.
    from jareiniciou.revitalization.recommendations import classify_program

    review_bytes = sum(
        p.size_bytes for p in snapshot.programs if classify_program(p.name) == "revisar"
    )
    if review_bytes > 2 * GB:
        penalties.append(
            _penalty("programas", 10, f"Programas fora do padrao somam {format_bytes(review_bytes)}")
        )
    elif review_bytes > 512 * 1024**2:
        penalties.append(
            _penalty("programas", 5, f"Programas fora do padrao somam {format_bytes(review_bytes)}")
        )

    # Perfil/temporarios (peso 10)
    temp_total = snapshot.temp_bytes + snapshot.cache_bytes
    if temp_total > 3 * GB:
        penalties.append(
            _penalty("temporarios", 7, f"Temporarios/caches somam {format_bytes(temp_total)}")
        )
    elif temp_total > GB:
        penalties.append(
            _penalty("temporarios", 4, f"Temporarios/caches somam {format_bytes(temp_total)}")
        )
    if snapshot.profile_bytes > 20 * GB:
        penalties.append(
            _penalty("perfil", 3, f"Perfil do usuario com {format_bytes(snapshot.profile_bytes)}")
        )

    # Servicos/processos (peso 10)
    for proc in snapshot.top_processes[:3]:
        memory_mb = float(proc.get("memory_mb") or 0)
        name = str(proc.get("name") or "")
        if memory_mb > 1536 and classify_program(name) != "protegido":
            penalties.append(
                _penalty("processos", 6, f"Processo {name} consumindo {memory_mb:.0f} MB de RAM")
            )
            break

    total = sum(int(p["points"]) for p in penalties)  # type: ignore[arg-type]
    score = max(0, min(100, 100 - total))
    return ScoreResult(score=score, penalties=penalties)  # type: ignore[arg-type]
