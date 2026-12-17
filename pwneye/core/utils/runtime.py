from __future__ import annotations

import os

from dataclasses import dataclass
from pathlib import Path

try:
    import pwd
except ImportError:  # pragma: no cover - unavailable on Windows
    pwd = None  # type: ignore[assignment]


@dataclass(frozen=True)
class RuntimeIdentity:
    directory: Path
    home_dir: Path
    owner_uid: int | None = None
    owner_gid: int | None = None


def _parse_id(value: str | None) -> int | None:
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        parsed = int(raw)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


def _resolve_sudo_identity() -> tuple[Path, int, int] | None:
    """
    Resolve the invoking user when running as root through sudo.
    """
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0 or pwd is None:
        return None

    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if not sudo_user:
        return None

    sudo_uid = _parse_id(os.environ.get("SUDO_UID"))
    if sudo_uid is None:
        return None

    try:
        entry = pwd.getpwnam(sudo_user)
    except KeyError:
        return None

    if entry.pw_uid == 0 or entry.pw_uid != sudo_uid:
        return None

    sudo_gid = _parse_id(os.environ.get("SUDO_GID"))
    gid = sudo_gid if sudo_gid is not None else entry.pw_gid

    home_dir = Path(entry.pw_dir)
    if not entry.pw_dir or not home_dir.is_absolute() or not home_dir.is_dir():
        return None

    return home_dir, entry.pw_uid, gid


def resolve_runtime_identity() -> RuntimeIdentity:
    """
    Resolve the pwneye runtime directory and, under sudo, its real owner.

    Normal users keep the exact 1.4.0 behavior (`Path.home()/.pwneye`).
    When running as root via sudo, the invoking user's home is used instead of
    root's home, while still allowing an explicit `PWNEYE_HOME` override.
    """
    sudo_identity = _resolve_sudo_identity()

    if sudo_identity is not None:
        user_home, owner_uid, owner_gid = sudo_identity
    else:
        user_home = Path.home()
        owner_uid = None
        owner_gid = None

    override = os.environ.get("PWNEYE_HOME", "").strip()
    if override:
        runtime_dir = Path(override).expanduser()
        if not runtime_dir.is_absolute():
            runtime_dir = Path.cwd() / runtime_dir
    else:
        runtime_dir = user_home / ".pwneye"

    return RuntimeIdentity(
        directory=runtime_dir,
        home_dir=user_home,
        owner_uid=owner_uid,
        owner_gid=owner_gid,
    )
