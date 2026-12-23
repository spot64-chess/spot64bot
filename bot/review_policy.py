"""Versioned review policies: how the reviewer works, within limits this code sets.

A policy holds wording and budgets only. The rules that keep pull request text
from acting as instructions, the output format, the models and the ceilings are
not part of it, so a policy cannot change them.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .config import Config

BUNDLED = Path(__file__).parents[1] / "policy"
DEFAULT = "1"
FILES = ("policy.toml", "review.md")
PROMPT_DIFF_LIMIT = 400_000
REVIEW_LIMIT = 20_000
VERSION = re.compile(r"[1-9][0-9]{0,5}")


@dataclass(frozen=True)
class ReviewPolicy:
    version: str
    digest: str
    review: str
    timeout_seconds: int
    timeout_per_1k_lines_seconds: int
    max_cost_usd: float
    max_cost_per_1k_lines_usd: float
    prompt_diff_chars: int
    prompt_file_diff_chars: int

    @property
    def label(self) -> str:
        return f"{self.version} ({self.digest[:12]})"


INTEGERS = (
    "timeout_seconds",
    "timeout_per_1k_lines_seconds",
    "prompt_diff_chars",
    "prompt_file_diff_chars",
)
COSTS = ("max_cost_usd", "max_cost_per_1k_lines_usd")


def load(directory: Path, config: Config) -> ReviewPolicy:
    """Read one policy version; refuse anything but the two known files and budgets."""
    version = directory.name
    if not VERSION.fullmatch(version):
        raise ValueError(f"invalid policy version {version!r}")
    if directory.is_symlink() or sorted(p.name for p in directory.iterdir()) != sorted(FILES):
        raise ValueError(f"policy {version} must hold exactly {' and '.join(FILES)}")
    digest = hashlib.sha256()
    contents = {}
    for name in FILES:
        path = directory / name
        # A link could pull a private file of this account into the prompt.
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"policy {version}: {name} must be a regular file")
        data = path.read_bytes()
        digest.update(f"{name}:{len(data)}:".encode() + data)
        contents[name] = data.decode()
    review = contents["review.md"].strip()
    if not review or len(review) > REVIEW_LIMIT:
        raise ValueError(f"policy {version}: review.md needs 1 to {REVIEW_LIMIT:,} characters")
    values = tomllib.loads(contents["policy.toml"])
    if set(values) != {*INTEGERS, *COSTS}:
        raise ValueError(f"policy {version}: unknown or missing budgets")
    if any(type(values[key]) is not int for key in INTEGERS) or any(
        type(values[key]) not in (int, float) or not math.isfinite(values[key]) for key in COSTS
    ):
        raise ValueError(f"policy {version}: budgets must be finite numbers")
    policy = ReviewPolicy(version, digest.hexdigest(), review, **values)
    if (
        not 0 < policy.timeout_seconds <= config.timeout_ceiling_seconds
        or not 0 < policy.max_cost_usd <= config.max_cost_ceiling_usd
        or min(policy.timeout_per_1k_lines_seconds, policy.max_cost_per_1k_lines_usd) < 0
        or not 0 < policy.prompt_file_diff_chars <= PROMPT_DIFF_LIMIT
        or not 0 < policy.prompt_diff_chars <= PROMPT_DIFF_LIMIT
    ):
        raise ValueError(f"policy {version}: a budget is outside the host's limits")
    return policy


def active(config: Config) -> ReviewPolicy:
    """The policy chosen with `use`, unchanged since then; otherwise the bundled default."""
    store = config.state / "policy"
    try:
        version, digest = (store / "active").read_text().split()
    except FileNotFoundError:
        return load(BUNDLED / DEFAULT, config)
    policy = load(store / version, config)
    if policy.digest != digest:
        raise ValueError(f"policy {version} changed after it was chosen")
    return policy


def write(path: Path, data: bytes) -> None:
    """Write a file that is complete on disk before a rename makes it the live one."""
    with path.open("wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def use(directory: Path, config: Config) -> ReviewPolicy:
    """Copy a policy version into private state and make it the one the service starts with."""
    policy = load(directory, config)
    store = config.state / "policy"
    store.mkdir(mode=0o700, exist_ok=True)
    target = store / policy.version
    if target.exists():
        if load(target, config).digest != policy.digest:
            raise ValueError(
                f"policy {policy.version} differs from the copy in {target}. If its files were "
                "edited, add a new version instead. If the copy was altered, delete it and retry."
            )
    else:
        with tempfile.TemporaryDirectory(dir=store) as temp:
            copy = Path(temp) / policy.version
            copy.mkdir()
            for name in FILES:
                write(copy / name, (directory / name).read_bytes())
            if load(copy, config).digest != policy.digest:
                raise ValueError(f"policy {policy.version} changed while it was copied")
            copy.rename(target)
    pointer = store / "active.new"
    write(pointer, f"{policy.version} {policy.digest}\n".encode())
    os.replace(pointer, store / "active")
    return policy
