"""Core tests for the Revitalização module: policy, scoring and recommendations."""

from __future__ import annotations

from jareiniciou.revitalization.models import (
    DiskInfo,
    DiskUsageItem,
    ProgramInfo,
    Snapshot,
    StartupItem,
)
from jareiniciou.revitalization.recommendations import (
    build_recommendations,
    classify_program,
    is_unsupported_approved,
)
from jareiniciou.revitalization.scoring import compute_revitalization_score

GB = 1024**3


def make_snapshot(**overrides: object) -> Snapshot:
    base: dict[str, object] = {
        "hostname": "WS-TESTE",
        "os_name": "Windows",
        "os_version": "10.0.22631",
        "windows_label": "Windows 11 (build 22631)",
        "is_windows7": False,
        "ram_total_bytes": 16 * GB,
        "ram_used_percent": 40.0,
        "disks": [DiskInfo(mountpoint="C:\\", total_bytes=500 * GB, free_bytes=250 * GB, media_type="SSD")],
    }
    base.update(overrides)
    return Snapshot(**base)  # type: ignore[arg-type]


def test_protected_programs_are_never_candidates() -> None:
    protected = [
        "Bitdefender Endpoint Security",
        "GLPI Agent",
        "Shift",
        "ShiftApp versão 1.0.49",
        "Protheus WebAgent",
        "Web Agent",
        "Microsoft Visual C++ 2015-2022 Redistributable",
        "Windows Defender",
    ]
    for name in protected:
        assert classify_program(name) == "protegido", name

    snapshot = make_snapshot(
        programs=[ProgramInfo(name=name, size_bytes=3 * GB, uninstall_string="unins.exe") for name in protected]
    )
    recs = build_recommendations(snapshot)
    candidates = [r for r in recs if r.risk in ("seguro", "revisar") and r.action_kind == "uninstall_program"]
    assert candidates == []
    protected_recs = [r for r in recs if r.risk == "nao_mexer"]
    # Grouped by family (security, GLPI, Shift, Protheus/WebAgent, runtimes),
    # informational only - never executable.
    assert len(protected_recs) == 5
    assert all(r.action_kind is None for r in protected_recs)
    titles = " ".join(r.title for r in protected_recs)
    assert "Shift" in titles and "Protheus/WebAgent" in titles


def test_approved_standard_list_and_office2013_unsupported_flag() -> None:
    assert classify_program("Microsoft Office Professional Plus 2013") == "aprovado"
    assert classify_program("TightVNC") == "aprovado"
    assert classify_program("Google Chrome") == "aprovado"
    assert classify_program("MicroSIP") == "aprovado"
    assert classify_program("Programa Desconhecido XYZ") == "revisar"

    assert is_unsupported_approved("Microsoft Office Professional Plus 2013") is True
    assert is_unsupported_approved("Google Chrome") is False

    snapshot = make_snapshot(
        programs=[
            ProgramInfo(name="Microsoft Office Professional Plus 2013", size_bytes=2 * GB),
            ProgramInfo(name="Google Chrome", size_bytes=GB),
            ProgramInfo(name="Programa Desconhecido XYZ", size_bytes=GB, uninstall_string="C:\\Apps\\unins.exe"),
        ]
    )
    recs = build_recommendations(snapshot)
    uninstall_titles = [r.title for r in recs if r.action_kind == "uninstall_program"]
    assert len(uninstall_titles) == 1
    assert "Programa Desconhecido XYZ" in uninstall_titles[0]
    office_notes = [r for r in recs if "Office 2013" in r.title and "fora de suporte" in r.evidence]
    assert office_notes and office_notes[0].action_kind is None


def test_score_is_deterministic_and_explainable() -> None:
    snapshot = make_snapshot(
        ram_total_bytes=4 * GB,
        ram_used_percent=92.0,
        disks=[DiskInfo(mountpoint="C:\\", total_bytes=500 * GB, free_bytes=25 * GB, media_type="HDD")],
        startup_items=[StartupItem(name=f"App{i}") for i in range(14)],
        temp_bytes=4 * GB,
        programs=[ProgramInfo(name="Bloatware", size_bytes=3 * GB)],
    )
    first = compute_revitalization_score(snapshot)
    second = compute_revitalization_score(snapshot)
    assert first.score == second.score
    assert 0 <= first.score < 60
    assert first.penalties
    for penalty in first.penalties:
        assert penalty["points"] > 0
        assert penalty["evidence"]
    factors = {p["factor"] for p in first.penalties}
    assert {"disco", "memoria", "inicializacao", "temporarios"} <= factors


def test_healthy_machine_scores_high() -> None:
    result = compute_revitalization_score(make_snapshot())
    assert result.score == 100
    assert result.penalties == []


def test_tiny_system_partition_does_not_penalize_score() -> None:
    snapshot = make_snapshot(
        disks=[
            DiskInfo(mountpoint="C:\\", total_bytes=500 * GB, free_bytes=250 * GB, media_type="SSD"),
            DiskInfo(mountpoint="/boot/efi", total_bytes=512 * 1024**2, free_bytes=0),
        ]
    )
    assert compute_revitalization_score(snapshot).score == 100


def test_windows7_only_recommends_upgrade_without_actions() -> None:
    snapshot = make_snapshot(
        os_version="6.1.7601",
        windows_label="Windows 7 (build 7601)",
        is_windows7=True,
        temp_bytes=5 * GB,
        programs=[ProgramInfo(name="Bloatware", size_bytes=GB, uninstall_string="unins.exe")],
    )
    recs = build_recommendations(snapshot)
    assert recs
    assert all(r.action_kind is None for r in recs)
    assert any("Windows 7" in r.title and "troca" in r.evidence.lower() for r in recs)


def test_safe_and_review_recommendations_from_snapshot() -> None:
    snapshot = make_snapshot(
        temp_bytes=2 * GB,
        cache_bytes=GB,
        recycle_bin_bytes=GB // 2,
        orphan_printer_drivers=["Driver Orfao X"],
        print_queue_files=3,
        print_queue_bytes=1024,
        profile_bytes=30 * GB,
        component_store={"cleanup_recommended": True, "reclaimable_bytes": 2 * GB},
        disk_usage=[
            DiskUsageItem(
                path="C:\\Users\\alguem\\Downloads\\grande.iso",
                size_bytes=6 * GB,
                category="perfil_usuario",
                risk="revisar",
            ),
            DiskUsageItem(
                path="C:\\Windows\\WinSxS",
                size_bytes=12 * GB,
                category="sistema",
                risk="nao_mexer",
            ),
        ],
    )
    recs = build_recommendations(snapshot)
    by_kind = {r.action_kind: r for r in recs if r.action_kind}
    assert by_kind["cleanup_temp"].risk == "seguro"
    assert by_kind["print_drivers"].risk == "seguro"
    assert by_kind["empty_recycle_bin"].risk == "seguro"
    assert by_kind["dism_cleanup"].risk == "revisar"
    assert by_kind["delete_path"].risk == "revisar"
    assert all("/ResetBase" not in str(r.action_payload) for r in recs)
    assert any(r.risk == "nao_mexer" and "WinSxS" in r.title for r in recs)


def test_plan_groups_office_runtimes_and_outside_standard_noise() -> None:
    programs = (
        [ProgramInfo(name=f"Security Update for Microsoft Office 2013 (KB{1000 + i})", size_bytes=GB // 10) for i in range(50)]
        + [ProgramInfo(name=f"Microsoft Visual C++ Redistributable {i}", size_bytes=GB // 10) for i in range(20)]
        + [ProgramInfo(name="ShiftApp versão 1.0.49", uninstall_string="unins.exe"),
           ProgramInfo(name="Web Agent", uninstall_string="unins.exe")]
        + [ProgramInfo(name=f"Fora do Padrao {i:02d}", size_bytes=(90 - i) * 1024**2, uninstall_string="unins.exe") for i in range(88)]
    )
    recs = build_recommendations(make_snapshot(temp_bytes=GB, recycle_bin_bytes=GB, programs=programs))
    # 2 seguro + 15 revisar individuais + 1 agrupado + familias nao_mexer/Office.
    assert len(recs) <= 25, [(r.risk, r.title) for r in recs]
    office = [r for r in recs if "Office 2013" in r.title]
    assert len(office) == 1 and "50" in office[0].title and office[0].action_kind is None
    grouped = [r for r in recs if "agrupados" in r.title]
    assert len(grouped) == 1 and grouped[0].risk == "revisar" and grouped[0].action_kind is None
    assert "73" in grouped[0].title
    uninstalls = [r for r in recs if r.action_kind == "uninstall_program"]
    assert len(uninstalls) == 15
    assert not any("ShiftApp" in r.title or "Web Agent" in r.title for r in uninstalls)
    # Opt-in full listing restores every outside-standard item.
    full = build_recommendations(make_snapshot(programs=programs), max_review_programs=0)
    assert len([r for r in full if r.action_kind == "uninstall_program"]) == 88


def test_windows_system_components_and_office2013_components_classification() -> None:
    for name in (
        "Copilot",
        "Microsoft Copilot",
        "Microsoft Edge",
        "Microsoft Edge WebView2 Runtime",
        "Microsoft Edge Update",
    ):
        assert classify_program(name) == "protegido", name
    # Lookalike third-party names are not broadly protected.
    for name in ("Edge Tools", "Copilot Helper", "Microsoft Edge Password Manager"):
        assert classify_program(name) == "revisar", name

    for name in (
        "Microsoft Outlook MUI (Portuguese (Brazil)) 2013",
        "Microsoft Word MUI (Portuguese (Brazil)) 2013",
        "Microsoft Office Proofing Tools 2013 - English",
        "Security Update for Microsoft Outlook 2013 (KB1234567)",
    ):
        assert classify_program(name) == "aprovado", name
        assert is_unsupported_approved(name) is True, name
    assert classify_program("Outlook Backup 2013") == "revisar"
    assert classify_program("Microsoft Office 2021") == "protegido"
    assert classify_program("Microsoft Outlook") != "aprovado"

    programs = [
        ProgramInfo(name="Copilot", size_bytes=4 * GB, uninstall_string="unins.exe"),
        ProgramInfo(name="Microsoft Edge", size_bytes=4 * GB, uninstall_string="unins.exe"),
        ProgramInfo(name="Microsoft Edge WebView2 Runtime", size_bytes=2 * GB, uninstall_string="unins.exe"),
        ProgramInfo(name="Microsoft Outlook MUI (Portuguese (Brazil)) 2013", size_bytes=GB // 2, uninstall_string="unins.exe"),
        ProgramInfo(name="Microsoft Office Standard 2013", size_bytes=2 * GB, uninstall_string="unins.exe"),
    ]
    recs = build_recommendations(make_snapshot(programs=programs))
    assert [r for r in recs if r.action_kind == "uninstall_program"] == []
    assert any("Componentes do sistema Windows" in r.title and r.action_kind is None for r in recs)
    office = [r for r in recs if "Office 2013" in r.title]
    assert len(office) == 1 and "2 componente" in office[0].title


def test_root_system_files_are_grouped_nao_mexer_never_delete_candidates() -> None:
    snapshot = make_snapshot(
        disk_usage=[
            DiskUsageItem(path="C:\\hiberfil.sys", size_bytes=6 * GB, category="desconhecido", risk="revisar"),
            DiskUsageItem(path="C:\\pagefile.sys", size_bytes=GB, category="desconhecido", risk="revisar"),
            DiskUsageItem(path="D:\\swapfile.sys", size_bytes=GB // 4, category="desconhecido", risk="revisar"),
            DiskUsageItem(
                path="C:\\Users\\alguem\\Downloads\\pagefile.sys",
                size_bytes=2 * GB,
                category="perfil_usuario",
                risk="revisar",
            ),
        ]
    )
    recs = build_recommendations(snapshot)
    system = [r for r in recs if "arquivos de sistema na raiz" in r.title]
    assert len(system) == 1
    assert system[0].risk == "nao_mexer" and system[0].action_kind is None
    assert "politica/configuracao" in system[0].evidence
    deletes = [r for r in recs if r.action_kind == "delete_path"]
    assert len(deletes) == 1 and "Downloads" in deletes[0].title
