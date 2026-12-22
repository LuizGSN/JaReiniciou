"""Structural-path safety: plan candidates and executor defense in depth."""

from __future__ import annotations

import pytest

from jareiniciou.revitalization.actions import make_default_handlers
from jareiniciou.revitalization.models import DiskUsageItem, Recommendation, Snapshot
from jareiniciou.revitalization.paths import is_structural_delete_path
from jareiniciou.revitalization.recommendations import build_recommendations

GB = 1024**3
ENV = {
    "USERPROFILE": r"C:\Users\alguem",
    "LOCALAPPDATA": r"C:\Users\alguem\AppData\Local",
    "APPDATA": r"C:\Users\alguem\AppData\Roaming",
    "SystemRoot": r"C:\Windows",
    "ProgramFiles": r"C:\Program Files",
    "ProgramData": r"C:\ProgramData",
}

STRUCTURAL_DIRS = [
    "C:\\",
    r"C:\Users",
    r"C:\Users\alguem",
    "c:/users/ALGUEM/",
    r"C:\Users\alguem\Desktop",
    r"C:\Users\alguem\Documents",
    r"C:\Users\alguem\Downloads",
    r"C:\Users\alguem\Pictures",
    r"C:\Users\alguem\Videos",
    r"C:\Users\alguem\Music",
    r"C:\Users\alguem\AppData",
    r"C:\Users\alguem\AppData\Local",
    r"C:\Users\alguem\AppData\Roaming",
    r"C:\Users\alguem\AppData\LocalLow",
    r"C:\Users\alguem\AppData\Local\Microsoft",
    r"C:\Windows",
    r"C:\Windows\System32",
    r"C:\Windows\Temp",
    r"C:\Program Files",
    r"C:\Program Files\Aplicativo",
    r"C:\Program Files (x86)\Aplicativo",
    r"C:\ProgramData",
    r"C:\ProgramData\Aplicativo",
    r"%USERPROFILE%",
    r"%USERPROFILE%\Downloads",
    r"$env:LOCALAPPDATA",
    r"%SystemRoot%\System32",
    r"C:\Users\alguem\Downloads\..\..",
    r"C:\Users\alguem\Downloads\Pasta\..\..",
    r"\\?\C:\Users\alguem",
    r"C:\PROGRA~1\Aplicativo",
    r"C:\Users\alguem\Downloads:fluxo",
    r"C:\Users\alguem\Downloads\CON",
    r"\\servidor\compartilhamento\arquivo.iso",
]


@pytest.mark.parametrize("path", STRUCTURAL_DIRS)
def test_structural_directories_are_never_delete_candidates(path: str) -> None:
    assert is_structural_delete_path(path, is_dir=True, env=ENV)


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Users\alguem\Downloads\grande.iso",
        r"C:\Users\alguem\Downloads\PastaEspecifica",
        r"C:\Users\alguem\Documents\ProjetoAntigo",
        r"C:\Users\alguem\AppData\Local\AplicativoEspecifico",
        r"D:\Backups\Antigos",
    ],
)
def test_specific_files_and_subfolders_remain_reviewable(path: str) -> None:
    assert not is_structural_delete_path(
        path, is_dir=not path.endswith(".iso"), env=ENV
    )


def test_plan_groups_profile_root_and_only_offers_specific_descendants() -> None:
    snapshot = Snapshot(
        os_name="Windows",
        os_version="10.0.22631",
        windows_label="Windows 11",
        disk_usage=[
            DiskUsageItem(
                path=r"C:\Users\alguem",
                size_bytes=2 * GB,
                category="perfil_usuario",
                risk="revisar",
                is_dir=True,
            ),
            DiskUsageItem(
                path=r"C:\Users\alguem\Downloads",
                size_bytes=2 * GB,
                category="perfil_usuario",
                risk="revisar",
                is_dir=True,
            ),
            DiskUsageItem(
                path=r"C:\Users\alguem\AppData",
                size_bytes=2 * GB,
                category="perfil_usuario",
                risk="revisar",
                is_dir=True,
            ),
            DiskUsageItem(
                path=r"C:\Windows",
                size_bytes=20 * GB,
                category="sistema",
                risk="nao_mexer",
                is_dir=True,
            ),
            DiskUsageItem(
                path=r"C:\Program Files\Aplicativo",
                size_bytes=3 * GB,
                category="programas",
                risk="nao_mexer",
                is_dir=True,
            ),
            DiskUsageItem(
                path=r"C:\Users\alguem\Downloads\grande.iso",
                size_bytes=2 * GB,
                category="perfil_usuario",
                risk="revisar",
                is_dir=False,
            ),
            DiskUsageItem(
                path=r"C:\Users\alguem\Downloads\PastaEspecifica",
                size_bytes=2 * GB,
                category="perfil_usuario",
                risk="revisar",
                is_dir=True,
            ),
        ],
    )

    recs = build_recommendations(snapshot)
    deletes = [r for r in recs if r.action_kind == "delete_path"]
    assert {r.action_payload["path"] for r in deletes} == {
        r"C:\Users\alguem\Downloads\grande.iso",
        r"C:\Users\alguem\Downloads\PastaEspecifica",
    }
    structural = [r for r in recs if "pastas estruturais" in r.title]
    assert len(structural) == 1
    assert structural[0].risk == "nao_mexer"
    assert structural[0].action_kind is None
    assert r"C:\Users\alguem" in structural[0].evidence
    # Parent profile/Downloads/AppData represent overlapping bytes and are
    # represented once, by the shallowest structural root.
    assert "1 item" in structural[0].title


@pytest.mark.parametrize("path", STRUCTURAL_DIRS)
def test_executor_refuses_structural_paths_even_if_forged(path: str) -> None:
    handlers = make_default_handlers(platform_name="Windows", env=ENV)
    recommendation = Recommendation(
        id="forjado",
        title="Uso de disco",
        evidence="",
        risk="revisar",
        action_kind="delete_path",
        action_payload={"path": path, "category": "perfil_usuario"},
    )
    with pytest.raises(PermissionError, match="exclusao direta recusada"):
        handlers["delete_path"](recommendation)


def test_executor_refuses_relative_traversal_to_profile(monkeypatch, tmp_path) -> None:
    profile = tmp_path / "Users" / "alguem"
    downloads = profile / "Downloads"
    downloads.mkdir(parents=True)
    monkeypatch.chdir(downloads)
    handlers = make_default_handlers(platform_name="Linux", env={})
    recommendation = Recommendation(
        id="forjado",
        title="Uso de disco",
        evidence="",
        risk="revisar",
        action_kind="delete_path",
        action_payload={"path": "../..", "category": "perfil_usuario"},
    )
    with pytest.raises(PermissionError, match="exclusao direta recusada"):
        handlers["delete_path"](recommendation)
    assert profile.exists()


def test_executor_refuses_symlink_to_structural_area(tmp_path) -> None:
    target = tmp_path / "Users" / "alguem"
    target.mkdir(parents=True)
    link = tmp_path / "atalho"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlink unavailable")
    handlers = make_default_handlers(platform_name="Linux", env={})
    recommendation = Recommendation(
        id="forjado",
        title="Uso de disco",
        evidence="",
        risk="revisar",
        action_kind="delete_path",
        action_payload={"path": str(link), "category": "perfil_usuario"},
    )
    with pytest.raises(PermissionError, match="exclusao direta recusada"):
        handlers["delete_path"](recommendation)
    assert target.exists()
