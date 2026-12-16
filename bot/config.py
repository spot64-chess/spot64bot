"""Configuration and secret loading (never put secrets in TOML)."""

from __future__ import annotations

import math
import os
import re
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .policy import object_dict


@dataclass(frozen=True)
class Config:
    repositories: frozenset[str]
    trusted: frozenset[str]
    agents: frozenset[str]
    models: tuple[str, ...]
    state: Path
    agent_home: Path
    omp: str
    webhook_port: int
    proxy_port: int
    concurrency: int
    timeout: int
    max_cost: float
    app_id: int
    installation_id: int
    app_login: str
    api: str
    git_origin: str
    fix_enabled: bool
    profile: str
    proxy_state: Path | None = None
    review_user: str = ""
    workspace: Path | None = None
    bound: frozenset[str] = frozenset()
    approvals_enabled: bool = False
    approval_classes: frozenset[str] = frozenset()
    approval_login: str = ""
    max_cost_per_1k_lines_usd: float = 2.0
    max_cost_ceiling_usd: float = 15.0
    timeout_per_1k_lines_seconds: int = 300
    timeout_ceiling_seconds: int = 2700
    prompt_diff_chars: int = 60_000
    prompt_file_diff_chars: int = 8_000

    @property
    def work_root(self) -> Path:
        return self.workspace or self.state

    @property
    def audit_path(self) -> Path:
        return (self.proxy_state or self.state) / "audit.sqlite3"

    @classmethod
    def load(cls, path: Path) -> Config:
        with path.open("rb") as file:
            data = tomllib.load(file)

        def strings(name: str) -> tuple[str, ...]:
            value = data[name]
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ValueError(f"{name} must be a list of strings")
            return tuple(value)

        repos = frozenset(strings("repositories"))
        if not repos or any(not re.fullmatch(r"spot64-chess/[A-Za-z0-9_.-]+", r) for r in repos):
            raise ValueError("explicit spot64-chess repositories required")
        if "spot64-chess/.github" not in repos:
            raise ValueError("procedure repository must be allowlisted")
        binding = object_dict(data.get("binding", {}))
        if any(
            repo not in repos or not isinstance(value, dict) or type(value.get("bound")) is not bool
            for repo, value in binding.items()
        ):
            raise ValueError("binding must specify an allowlisted repository and boolean bound")
        bound = frozenset(
            repo for repo, value in binding.items() if object_dict(value)["bound"] is True
        )
        approvals = object_dict(data.get("approvals", {}))
        enabled = approvals.get("enabled", False)
        classes = approvals.get("allowed_classes", [])
        login = approvals.get("machine_login", "")
        if (
            type(enabled) is not bool
            or not isinstance(classes, list)
            or any(c != "dependency-updates" for c in classes)
            or not isinstance(login, str)
            or (enabled and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login))
        ):
            raise ValueError("invalid approvals configuration")
        models = strings("models")
        if not models:
            raise ValueError("at least one model required")
        concurrency = int(data.get("concurrency", 2))
        timeout = int(data.get("timeout_seconds", 1800))
        cost = float(data.get("max_cost_usd", 3))
        cost_rate = float(data.get("max_cost_per_1k_lines_usd", 2.0))
        cost_ceiling = float(data.get("max_cost_ceiling_usd", max(15.0, cost)))

        def integer(name: str, default: int) -> int:
            value = data.get(name, default)
            if type(value) is not int:
                raise ValueError(f"{name} must be an integer")
            return value

        time_rate = integer("timeout_per_1k_lines_seconds", 300)
        time_ceiling = integer("timeout_ceiling_seconds", max(2700, timeout))
        prompt_chars = integer("prompt_diff_chars", 60_000)
        file_chars = integer("prompt_file_diff_chars", 8_000)
        if min(concurrency, timeout, cost, prompt_chars, file_chars) <= 0:
            raise ValueError("limits must be positive")
        if (
            not all(math.isfinite(v) for v in (cost, cost_rate, cost_ceiling))
            or min(cost_rate, time_rate) < 0
            or cost_ceiling < cost
            or time_ceiling < timeout
        ):
            raise ValueError("budget rates must be non-negative and ceilings at least the bases")
        return cls(
            repos,
            frozenset(s.casefold() for s in strings("trusted_authors")),
            frozenset(s.casefold() for s in strings("agent_authors")),
            models,
            Path(data["state"]).expanduser().resolve(),
            Path(data["agent_home"]).expanduser().resolve(),
            str(data.get("omp", "omp")),
            int(data.get("webhook_port", 8765)),
            int(data.get("proxy_port", 8766)),
            concurrency,
            timeout,
            cost,
            int(data["app_id"]),
            int(data["installation_id"]),
            str(data["app_login"]),
            str(data.get("api", "https://api.github.com")),
            str(data.get("git_origin", "https://github.com")),
            bool(object_dict(data.get("fix_rounds", {})).get("enabled", False)),
            str(data.get("omp_profile", "spot64bot")),
            Path(data["proxy_state"]).expanduser().resolve() if "proxy_state" in data else None,
            str(data.get("review_user", "")),
            Path(data["workspace"]).expanduser().resolve() if "workspace" in data else None,
            bound,
            enabled,
            frozenset(classes),
            login,
            cost_rate,
            cost_ceiling,
            time_rate,
            time_ceiling,
            prompt_chars,
            file_chars,
        )


def secret(name: str, directory: Path) -> str:
    """Load only an owner-private file; no secret in argv, environment or login Keychain."""
    path = directory / name
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077
            ):
                raise RuntimeError(f"{name}: expected an owner-private regular file")
            value = stream.read(16_385).strip()
    except OSError as exc:
        raise RuntimeError(f"missing or unreadable secret {name}") from exc
    if not value or len(value) > 16_384:
        raise RuntimeError(f"invalid secret {name}")
    return value


def scrubbed_env(home: Path) -> dict[str, str]:
    # Allow rather than deny: no GitHub auth, proxy/webhook HMAC, key paths,
    # SSH agent, config injection or inherited agent paths cross this boundary.
    safe = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR")
    env = {key: os.environ[key] for key in safe if key in os.environ}
    env.update(
        HOME=str(home),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_TERMINAL_PROMPT="0",
    )
    return env
