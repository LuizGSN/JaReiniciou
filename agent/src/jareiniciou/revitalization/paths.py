"""Canonical path safety rules for Revitalização disk-usage actions.

The same predicate is used by the collector, recommendation builder and
executor.  A structural directory (drive/profile/known-folder/system or
program root) may be reported for context, but it must never become a
selectable ``delete_path`` item.  Specific files and non-structural
subfolders inside those areas remain reviewable under the existing rules.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass

SYSTEM_FILE_NAMES: frozenset[str] = frozenset(
    {"hiberfil.sys", "pagefile.sys", "swapfile.sys"}
)

KNOWN_PROFILE_FOLDERS: frozenset[str] = frozenset(
    {
        "3d objects",
        "appdata",
        "application data",
        "area de trabalho",
        "área de trabalho",
        "contacts",
        "contatos",
        "desktop",
        "documents",
        "documentos",
        "downloads",
        "favorites",
        "favoritos",
        "links",
        "local settings",
        "music",
        "musicas",
        "músicas",
        "onedrive",
        "pictures",
        "imagens",
        "saved games",
        "jogos salvos",
        "searches",
        "pesquisas",
        "videos",
        "vídeos",
        ".ssh",
    }
)

# Exact AppData roots whose deletion would remove a whole class of app data.
# A specific application folder below Local/Roaming remains reviewable.
_APPDATA_STRUCTURAL_SUFFIXES: tuple[tuple[str, ...], ...] = (
    ("appdata",),
    ("appdata", "local"),
    ("appdata", "roaming"),
    ("appdata", "locallow"),
    ("appdata", "local", "temp"),
    ("appdata", "local", "packages"),
)

# Descendants of these AppData areas are operating-system/browser-profile
# machinery rather than a specific removable application folder.
_APPDATA_PROTECTED_PREFIXES: tuple[tuple[str, ...], ...] = (
    ("appdata", "local", "microsoft"),
    ("appdata", "roaming", "microsoft"),
    ("appdata", "locallow", "microsoft"),
    ("appdata", "local", "packages"),
)

_WINDOWS_PROTECTED_ROOTS: frozenset[str] = frozenset(
    {
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "system volume information",
        "$recycle.bin",
        "recovery",
        "boot",
        "efi",
    }
)

_POSIX_PROTECTED_PREFIXES: tuple[tuple[str, ...], ...] = (
    ("etc",),
    ("usr",),
    ("bin",),
    ("sbin",),
    ("lib",),
    ("lib64",),
    ("system",),
    ("library",),
    ("private", "etc"),
    ("private", "var"),
)

_ENV_RE = re.compile(r"%([^%]+)%|\$env:([A-Za-z_][A-Za-z0-9_]*)|\$\{([^}]+)\}")


@dataclass(frozen=True, slots=True)
class CanonicalPath:
    """Lexically canonical path, independent of the host operating system."""

    kind: str  # drive, unc, posix, relative, drive_relative, root_relative
    root: str
    parts: tuple[str, ...]
    unresolved_env: bool = False

    @property
    def is_absolute(self) -> bool:
        return self.kind in {"drive", "unc", "posix"}

    @property
    def normalized(self) -> str:
        if self.kind in {"drive", "root_relative"}:
            return self.root + "\\".join(self.parts)
        if self.kind == "unc":
            return self.root + ("\\" + "\\".join(self.parts) if self.parts else "")
        if self.kind == "posix":
            return "/" + "/".join(self.parts)
        return "/".join(self.parts)


def _env_lookup(env: Mapping[str, str] | None) -> dict[str, str]:
    source: Mapping[str, str] = os.environ if env is None else env
    return {str(key).lower(): str(value) for key, value in source.items()}


def expand_env_path(
    raw: str, env: Mapping[str, str] | None = None
) -> tuple[str, bool]:
    """Expand Windows/PowerShell variables and ``~``; report unresolved vars."""
    values = _env_lookup(env)
    unresolved = False

    def replace(match: re.Match[str]) -> str:
        nonlocal unresolved
        name = next(group for group in match.groups() if group is not None)
        value = values.get(name.lower())
        if value is None:
            unresolved = True
            return match.group(0)
        return value

    expanded = _ENV_RE.sub(replace, raw.strip().strip('"'))
    if expanded == "~" or expanded.startswith(("~/", "~\\")):
        home = values.get("userprofile") or values.get("home")
        if home:
            expanded = home + expanded[1:]
        else:
            unresolved = True
    return expanded, unresolved


_SHORT_NAME_ALIASES: dict[str, str] = {
    "progra~1": "program files",
    "progra~2": "program files (x86)",
    "docume~1": "documents",
    "locals~1": "local settings",
    "applic~1": "application data",
}

_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{index}" for index in range(1, 10)}
    | {f"lpt{index}" for index in range(1, 10)}
)


def _clean_part(part: str) -> str:
    stripped = part.strip()
    if stripped in {".", ".."}:
        return stripped
    # Windows ignores trailing spaces/dots in ordinary path components.
    cleaned = stripped.rstrip(". ").lower()
    return _SHORT_NAME_ALIASES.get(cleaned, cleaned)


def _canonical_parts(raw_parts: list[str]) -> tuple[str, ...]:
    parts: list[str] = []
    for raw_part in raw_parts:
        part = _clean_part(raw_part)
        if not part or part == ".":
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return tuple(parts)


def canonicalize_path(
    raw_path: str, env: Mapping[str, str] | None = None
) -> CanonicalPath:
    """Expand variables and lexically resolve ``.``/``..`` without I/O.

    This intentionally understands Windows paths even when tests run on
    Linux.  It does not follow symlinks; the executor additionally checks the
    resolved filesystem path.
    """

    expanded, unresolved = expand_env_path(str(raw_path or ""), env)
    text = expanded.strip()
    lowered = text.lower().replace("/", "\\")

    # Extended-length / NT object-manager spellings of ordinary paths.
    for prefix in ("\\\\?\\unc\\", "\\??\\unc\\"):
        if lowered.startswith(prefix):
            text = "\\\\" + text[len(prefix) :]
            lowered = text.lower().replace("/", "\\")
            break
    else:
        for prefix in ("\\\\?\\", "\\??\\"):
            if lowered.startswith(prefix):
                text = text[len(prefix) :]
                lowered = text.lower().replace("/", "\\")
                break

    # UNC: \\server\share\...
    if lowered.startswith("\\\\"):
        pieces = [piece for piece in re.split(r"[\\/]+", text[2:]) if piece]
        if len(pieces) >= 2:
            server = _clean_part(pieces[0])
            share = _clean_part(pieces[1])
            return CanonicalPath(
                kind="unc",
                root=f"\\\\{server}\\{share}",
                parts=_canonical_parts(pieces[2:]),
                unresolved_env=unresolved,
            )
        return CanonicalPath("unc", "\\\\", _canonical_parts(pieces), unresolved)

    drive_match = re.match(r"^([A-Za-z]):(.*)$", text, flags=re.DOTALL)
    if drive_match:
        drive = drive_match.group(1).lower() + ":"
        rest = drive_match.group(2)
        if rest.startswith(("\\", "/")):
            return CanonicalPath(
                kind="drive",
                root=drive + "\\",
                parts=_canonical_parts(re.split(r"[\\/]+", rest)),
                unresolved_env=unresolved,
            )
        return CanonicalPath(
            kind="drive_relative",
            root=drive,
            parts=_canonical_parts(re.split(r"[\\/]+", rest)),
            unresolved_env=unresolved,
        )

    if text.startswith(("\\", "/")):
        # A single leading slash is root-relative on Windows and absolute on
        # POSIX.  Treat Windows-looking structural paths as root-relative;
        # other slash paths are POSIX so Linux tests/collectors still work.
        pieces = _canonical_parts(re.split(r"[\\/]+", text))
        windows_roots = _WINDOWS_PROTECTED_ROOTS | {"users"}
        if pieces and pieces[0] in windows_roots:
            return CanonicalPath("root_relative", "\\", pieces, unresolved)
        return CanonicalPath("posix", "/", pieces, unresolved)

    return CanonicalPath(
        kind="relative",
        root="",
        parts=_canonical_parts(re.split(r"[\\/]+", text)),
        unresolved_env=unresolved,
    )


def is_system_file_path(
    path: str, env: Mapping[str, str] | None = None
) -> bool:
    """True only for hiberfil/pagefile/swapfile at a drive root."""

    canonical = canonicalize_path(path, env=env)
    return (
        canonical.kind in {"drive", "root_relative"}
        and len(canonical.parts) == 1
        and canonical.parts[0] in SYSTEM_FILE_NAMES
    )


def _profile_structural_reason(parts: tuple[str, ...]) -> str | None:
    """Reason when parts are at/below a profile's structural roots."""

    if len(parts) == 1 and parts[0] in KNOWN_PROFILE_FOLDERS:
        return "pasta conhecida do perfil"
    if len(parts) >= 2:
        suffix = parts
        if suffix in _APPDATA_STRUCTURAL_SUFFIXES:
            return "raiz estrutural do AppData"
        if any(
            suffix[: len(prefix)] == prefix
            for prefix in _APPDATA_PROTECTED_PREFIXES
        ):
            return "area sensivel do AppData"
    return None


def _custom_profile_reason(
    canonical: CanonicalPath, env: Mapping[str, str] | None
) -> str | None:
    values = _env_lookup(env)
    profile_raw = values.get("userprofile")
    if not profile_raw or canonical.kind != "drive":
        return None
    profile = canonicalize_path(profile_raw, env=env)
    if profile.kind != "drive" or profile.root != canonical.root:
        return None
    if canonical.parts == profile.parts:
        return "raiz do perfil do usuario"
    if canonical.parts[: len(profile.parts)] == profile.parts:
        return _profile_structural_reason(canonical.parts[len(profile.parts) :])
    return None


def structural_delete_reason(
    raw_path: str,
    *,
    is_dir: bool = True,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Return why a path must never be a delete_path candidate, if any.

    ``is_dir=False`` still blocks files inside Windows/program areas and root
    system files, but a regular file that merely shares a known-folder name
    (for example ``Downloads`` as a file) is not treated as that folder.
    """

    canonical = canonicalize_path(raw_path, env=env)
    if canonical.unresolved_env:
        return "caminho com variavel nao resolvida"
    if any(
        ":" in part or part.split(".", 1)[0] in _RESERVED_DEVICE_NAMES
        for part in canonical.parts
    ):
        return "nome reservado/fluxo alternativo do Windows"
    if not canonical.parts and canonical.kind in {"drive", "posix", "unc"}:
        return "raiz da unidade/compartilhamento"
    if canonical.kind == "unc":
        return "caminho de rede (UNC)"
    if canonical.kind in {"drive_relative", "root_relative"}:
        # Generated candidates are absolute.  Refusing ambiguous spellings is
        # safer than guessing the current drive/directory in the executor.
        return "caminho nao absoluto"

    # A mounted/simulated Windows volume may prefix the familiar layout
    # (for example /mnt/d/Users/<profile>/Downloads).  The structural
    # sequence is still structural; specific descendants remain reviewable.
    if canonical.kind in {"drive", "posix"}:
        parts = canonical.parts
        if any(part in _WINDOWS_PROTECTED_ROOTS for part in parts):
            return "area de sistema/programas"
        for index, part in enumerate(parts):
            if part != "users":
                continue
            suffix = parts[index + 1 :]
            if not suffix:
                return "raiz de perfis"
            if len(suffix) == 1:
                return "raiz do perfil do usuario"
            reason = _profile_structural_reason(suffix[1:])
            if reason and (is_dir or "sensivel" in reason):
                return reason

    if canonical.kind == "posix":
        parts = canonical.parts
        if parts in {("home",), ("users",)}:
            return "raiz de perfis"
        if len(parts) == 2 and parts[0] in {"home", "users"}:
            return "raiz do perfil do usuario"
        if len(parts) == 3 and parts[0] in {"home", "users"} and is_dir:
            reason = _profile_structural_reason(parts[2:])
            if reason:
                return reason
        if len(parts) > 3 and parts[0] in {"home", "users"}:
            reason = _profile_structural_reason(parts[2:])
            if reason and (is_dir or "sensivel" in reason):
                return reason
        if any(parts[: len(prefix)] == prefix for prefix in _POSIX_PROTECTED_PREFIXES):
            return "area de sistema"
        return None

    if canonical.kind != "drive":
        return None

    parts = canonical.parts
    if is_system_file_path(raw_path, env=env):
        return "arquivo de sistema na raiz"
    if parts and parts[0] in _WINDOWS_PROTECTED_ROOTS:
        return "area de sistema/programas"
    if parts == ("users",):
        return "raiz de perfis"
    if len(parts) >= 2 and parts[0] == "users":
        if len(parts) == 2:
            return "raiz do perfil do usuario"
        reason = _profile_structural_reason(parts[2:])
        if reason and (is_dir or "sensivel" in reason):
            return reason
    custom = _custom_profile_reason(canonical, env)
    if custom and (is_dir or "sensivel" in custom):
        return custom
    return None


def is_structural_delete_path(
    raw_path: str,
    *,
    is_dir: bool = True,
    env: Mapping[str, str] | None = None,
) -> bool:
    return structural_delete_reason(raw_path, is_dir=is_dir, env=env) is not None


def paths_overlap(first: str, second: str) -> bool:
    """True when two absolute paths are equal or ancestor/descendant."""

    a = canonicalize_path(first)
    b = canonicalize_path(second)
    if not a.is_absolute or not b.is_absolute or a.kind != b.kind or a.root != b.root:
        return False
    return a.parts[: len(b.parts)] == b.parts or b.parts[: len(a.parts)] == a.parts
