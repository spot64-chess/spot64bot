"""Narrow, fail-closed code-owner approval policy; never consumes a model verdict as policy."""

from __future__ import annotations

import difflib
import json
import re
import tomllib
from collections.abc import Callable
from pathlib import PurePosixPath

from .policy import Pull, codeowners

DEPENDENCIES = "dependency-updates"
TEAM = "@spot64-chess/maintainers"
LOCKS = frozenset({"uv.lock", "pnpm-lock.yaml", "package-lock.json", "Cargo.lock"})
MANIFESTS = frozenset({"pyproject.toml", "package.json", "Cargo.toml"})
VERSION = r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
SPEC = re.compile(rf"(?:[~^=]|>=)?{VERSION}")
PY_SPEC = re.compile(rf"[A-Za-z0-9_.-]+(?:>=|==){VERSION}(?:,<\d+(?:\.\d+){{0,2}})?")
TRIPLE = re.compile(rf"(?<![\w.]){VERSION}(?![\w.])")


def excluded(path: str) -> bool:
    parts = PurePosixPath(path).parts
    lowered = path.casefold()
    return (
        not parts
        or any(p in (".", "..", "/", ".github", "bot", "persistence") for p in parts)
        or parts[-1] in ("CONTRIBUTING.md", "review-procedure.md")
        or path.startswith("scripts/release/")
        or parts[-1] in ("auth.py", "middleware.py", "desktop_security.py", "data_lifecycle.py")
        or any(word in lowered for word in ("auth", "secret", "credential", "token"))
    )


def patch_bump(old: str, new: str, pattern: re.Pattern[str]) -> bool:
    before, after = pattern.fullmatch(old), pattern.fullmatch(new)
    return bool(
        before
        and after
        and before.group(1, 2) == after.group(1, 2)
        and int(before[3]) < int(after[3])
        and old[: before.start(3)] == new[: after.start(3)]
        and old[before.end(3) :] == new[after.end(3) :]
    )


def dependency_field(name: str, path: tuple[str | int, ...]) -> re.Pattern[str] | None:
    if name == "package.json":
        if (
            len(path) == 2
            and isinstance(path[1], str)
            and path[0]
            in (
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
            )
        ):
            return SPEC
    elif name == "pyproject.toml":
        if (
            path
            and isinstance(path[-1], int)
            and (
                len(path) == 3
                and path[:2] in (("project", "dependencies"), ("build-system", "requires"))
                or len(path) == 4
                and path[:2] == ("project", "optional-dependencies")
                or len(path) == 3
                and path[0] == "dependency-groups"
            )
        ):
            return PY_SPEC
    elif name == "Cargo.toml" and all(isinstance(p, str) for p in path):
        table = path[2:] if len(path) >= 4 and path[0] == "target" else path
        if table and table[0] in ("dependencies", "dev-dependencies", "build-dependencies"):
            if len(table) == 2 or len(table) == 3 and table[-1] == "version":
                return SPEC
    return None


def unique_object(items: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate manifest key")
    return result


def manifest_patch_only(name: str, before: str, after: str) -> bool:
    def changed(old: object, new: object, path: tuple[str | int, ...] = ()) -> int:
        if type(old) is not type(new):
            raise ValueError("manifest type changed")
        if isinstance(old, dict) and isinstance(new, dict) and old.keys() == new.keys():
            return sum(changed(value, new[key], (*path, key)) for key, value in old.items())
        if isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
            return sum(
                changed(a, b, (*path, i)) for i, (a, b) in enumerate(zip(old, new, strict=True))
            )
        if old == new:
            return 0
        pattern = dependency_field(name, path)
        if (
            isinstance(old, str)
            and isinstance(new, str)
            and pattern
            and patch_bump(old, new, pattern)
        ):
            return 1
        raise ValueError("not a patch-level dependency change")

    try:
        if name == "package.json":
            old = json.loads(before, object_pairs_hook=unique_object)
            new = json.loads(after, object_pairs_hook=unique_object)
        else:
            old, new = tomllib.loads(before), tomllib.loads(after)
        count = changed(old, new)
    except (ValueError, RecursionError):
        return False
    # Semantic comparison alone would permit changed comments/formatting. Every
    # changed physical line must also differ exclusively in one increasing patch.
    previous, current = before.splitlines(keepends=True), after.splitlines(keepends=True)
    lines = 0
    for kind, a, b, c, d in difflib.SequenceMatcher(
        None, previous, current, autojunk=False
    ).get_opcodes():
        if kind == "equal":
            continue
        if kind != "replace" or b - a != d - c:
            return False
        for first, second in zip(previous[a:b], current[c:d], strict=True):
            if not any(
                first[: match.start(3)] == second[: match.start(3)]
                and (next_match := TRIPLE.match(second, match.start())) is not None
                and patch_bump(match[0], next_match[0], SPEC)
                and first[match.end(3) :] == second[next_match.end(3) :]
                for match in TRIPLE.finditer(first)
            ):
                return False
            lines += 1
    return count > 0 and lines == count


def file_reasons(
    files: list[dict[str, object]],
    source: str,
    versions: Callable[[str], tuple[str | None, str | None]],
) -> tuple[str, ...]:
    if not files:
        return ("changed-file inventory empty",)
    reasons = []
    for file in files:
        path = file.get("filename")
        if not isinstance(path, str) or excluded(path):
            reasons.append("excluded or unknown path")
            continue
        if file.get("status") != "modified" or file.get("previous_filename"):
            reasons.append(f"not a modification of an existing file: {path}")
            continue
        if codeowners(source, [path]) != (True, (TEAM,)):
            reasons.append(f"not exclusively maintainers-team owned: {path}")
            continue
        name = PurePosixPath(path).name
        if name in LOCKS:
            continue
        if name not in MANIFESTS:
            reasons.append(f"not an allowed dependency file: {path}")
            continue
        first, second = versions(path)
        if first is None or second is None or not manifest_patch_only(name, first, second):
            reasons.append(f"not exclusively parseable patch dependency bumps: {path}")
    return tuple(reasons)


def model_evidence(
    description: str, models: tuple[str, ...], number: int
) -> tuple[str, str] | None:
    match = re.fullmatch(
        rf"pass \(procedure [0-9a-f]{{7}}\); pr={number}; author=([^;]+); reviewer=([^;]+)",
        description,
    )
    if match and match[1] in models and match[2] in models and match[1] != match[2]:
        return match[1], match[2]
    return None


def approval_reasons(
    pr: Pull,
    *,
    expected: str,
    trusted: frozenset[str],
    enabled: bool,
    bound: bool,
    classes: frozenset[str],
    observations: dict[str, object],
    models: tuple[str, ...],
    machine_login: str,
) -> tuple[str, ...]:
    guards = (
        (enabled, "approvals disabled"),
        (DEPENDENCIES in classes, "dependency-updates class disabled"),
        (bound, "bot status not yet bound"),
        (pr.head == expected, "head changed"),
        (pr.open and not pr.draft, "not an open ready PR"),
        (not pr.outside, "outside contributor or fork"),
        (pr.author.casefold() in trusted, "author not trusted"),
        (pr.author.casefold() != machine_login.casefold(), "machine account cannot approve itself"),
        (
            pr.base == "main" and pr.branch != "main" and not pr.branch.startswith("release/"),
            "not an ordinary PR into main",
        ),
        (observations.get("gate") is True, "Gate not successful on head"),
        (observations.get("review") is True, "bot review not successful on head"),
        (observations.get("should_fix_pending") is False, "Should-fix pending or unknown"),
        (
            observations.get("machine_dismissed") is False,
            "machine review was dismissed on this head or history is unknown",
        ),
        (
            observations.get("changes_requested") is False,
            "changes requested or review state unknown",
        ),
        (
            observations.get("owned") is True and observations.get("owners") == [TEAM],
            "not exclusively maintainers-team CODEOWNERS",
        ),
        (
            model_evidence(str(observations.get("review_description", "")), models, pr.number)
            is not None,
            "distinct known author/reviewer models not recorded",
        ),
    )
    return tuple(reason for ok, reason in guards if not ok)
