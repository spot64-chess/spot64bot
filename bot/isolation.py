"""The OMP runner crosses a real, separate Unix-user boundary."""

from __future__ import annotations

import os
import pwd
import stat
import subprocess
import time
from pathlib import Path

from .config import Config


def review_identity(config: Config) -> pwd.struct_passwd:
    if not config.review_user or config.workspace is None:
        raise RuntimeError("separate review_user and workspace are required")
    try:
        user = pwd.getpwnam(config.review_user)
    except KeyError as exc:
        raise RuntimeError("configured reviewer account does not exist") from exc
    uid = os.geteuid()
    if uid == 0 or user.pw_uid in (0, uid):
        raise RuntimeError("reviewer must be a separate unprivileged Unix user")
    home = config.agent_home.stat()
    if (
        config.agent_home != Path(user.pw_dir).resolve()
        or home.st_uid != user.pw_uid
        or not stat.S_ISDIR(home.st_mode)
        or home.st_mode & 0o077
    ):
        raise RuntimeError("agent_home must be the review account's private home")
    state = config.state.stat()
    if not stat.S_ISDIR(state.st_mode) or state.st_uid != uid or state.st_mode & 0o077:
        raise RuntimeError("serve state must be owned by serve and private (0700)")
    root = config.workspace
    for private in (config.state, config.agent_home, config.audit_path.parent):
        if private == root or private.is_relative_to(root) or root.is_relative_to(private):
            raise RuntimeError("shared workspace must not overlap any private state or home")
    info = root.stat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != uid
        or info.st_gid != user.pw_gid
        or stat.S_IMODE(info.st_mode) & 0o777 != 0o750
    ):
        raise RuntimeError("workspace must be serve-owned 0750 with the review account's group")
    omp = Path(config.omp)
    if not omp.is_absolute():
        raise RuntimeError("reviewer OMP executable must be absolute")
    real = omp.resolve(strict=True)
    if omp != real:
        raise RuntimeError("configure the resolved OMP executable path")
    if not real.is_file():
        raise RuntimeError("reviewer OMP executable must be a file")
    for item in (real, *real.parents):
        metadata = item.stat()
        if metadata.st_uid not in (0, uid) or metadata.st_mode & 0o022:
            raise RuntimeError("reviewer OMP executable and parents must not be agent-writable")
    return user


def reviewer_command(config: Config, args: list[str]) -> list[str]:
    user = review_identity(config)
    return ["/usr/bin/sudo", "-n", "-H", "-u", user.pw_name, "--", *args]


def agent_command(config: Config, args: list[str]) -> list[str]:
    return reviewer_command(config, args)


def terminate_reviewer(config: Config) -> None:
    """Only one job uses this dedicated UID at a time, including detached children."""
    deadline = time.monotonic() + 10
    while True:
        result = subprocess.run(
            reviewer_command(config, ["/usr/bin/pkill", "-KILL", "-u", config.review_user]),
            timeout=10,
            capture_output=True,
        )
        if result.returncode == 1 and not result.stderr:
            return
        if result.returncode != 0 or result.stderr or time.monotonic() >= deadline:
            raise RuntimeError("review account process cleanup failed")
        time.sleep(0.1)


def remove_checkout(config: Config, path: Path) -> None:
    # The job directory is not reviewer-writable. rm can remove the contents
    # (even private directories), but the controller must unlink the top directory.
    result = subprocess.run(
        reviewer_command(config, ["/bin/rm", "-rf", "--", str(path)]),
        timeout=30,
        capture_output=True,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError("review account worktree cleanup failed")
    if path.exists():
        path.rmdir()  # Raises if the reviewer failed to remove any content.


def shared_directory(path: Path, group: int) -> None:
    path.mkdir(mode=0o750, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or path.is_symlink():
        raise RuntimeError("shared directory is not controller-owned")
    os.chown(path, -1, group)
    path.chmod(0o2750)


def share_worktree(path: Path, group: int) -> None:
    """The reviewer may edit source files, never the controller's Git metadata."""
    for directory, names, files in os.walk(path, followlinks=False):
        root = Path(directory)
        os.chown(root, -1, group)
        root.chmod(0o2770)
        for name in names + files:
            child = root / name
            if child.is_symlink() or child.is_dir():
                continue
            mode = child.stat().st_mode
            os.chown(child, -1, group)
            child.chmod((0o770 if mode & 0o111 else 0o660) if name != ".git" else 0o640)
