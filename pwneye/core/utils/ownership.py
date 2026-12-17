from __future__ import annotations

import os

from pathlib import Path

from pwneye import config


def _can_chown() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return (
        geteuid is not None
        and geteuid() == 0
        and config.RUNTIME_OWNER_UID is not None
        and config.RUNTIME_OWNER_GID is not None
        and hasattr(os, "chown")
    )


def _is_inside_runtime(path: Path) -> bool:
    try:
        runtime_root = config.PWNEYE_DIR.resolve(strict=False)
        candidate = path.resolve(strict=False)
    except OSError:
        return False
    return candidate == runtime_root or candidate.is_relative_to(runtime_root)


def chown_runtime_path(path: Path | str) -> None:
    """
    Give a runtime-created path back to the invoking user when running as root.

    No-op for normal users, when no sudo owner was resolved, for paths outside
    the pwneye runtime directory, and for symlinks.
    """
    if not _can_chown():
        return

    candidate = Path(path)
    if not _is_inside_runtime(candidate):
        return

    try:
        info = candidate.lstat()
    except OSError:
        return

    # Do not follow symlinks while changing ownership as root.
    import stat

    if stat.S_ISLNK(info.st_mode):
        return

    try:
        os.chown(
            candidate,
            int(config.RUNTIME_OWNER_UID),
            int(config.RUNTIME_OWNER_GID),
            follow_symlinks=False,
        )
    except (OSError, NotImplementedError):
        pass


def ensure_runtime_directory(path: Path | str) -> bool:
    """
    Ensure a directory exists inside the runtime tree and is owned correctly.

    Returns True if the directory was created by this call.
    """
    directory = Path(path)
    created = not directory.exists()
    if created:
        missing: list[Path] = []
        current = directory
        while not current.exists():
            missing.append(current)
            if current.parent == current:
                break
            current = current.parent
        directory.mkdir(parents=True, exist_ok=True)
        for item in reversed(missing):
            chown_runtime_path(item)
    else:
        chown_runtime_path(directory)
    return created
