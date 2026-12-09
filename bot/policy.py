"""GitHub observations and deterministic auto-merge rules."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Pull:
    repo: str
    number: int
    head: str
    head_repo: str
    branch: str
    base: str
    base_sha: str
    author: str
    association: str
    draft: bool
    open: bool
    body: str
    node_id: str
    auto_merge: bool

    @property
    def outside(self) -> bool:
        return self.head_repo.casefold() != self.repo.casefold() or self.association not in {
            "OWNER",
            "MEMBER",
            "COLLABORATOR",
        }

    @classmethod
    def from_api(cls, repo: str, data: dict[str, object]) -> Pull:
        head = object_dict(data["head"])
        base = object_dict(data["base"])
        head_repo = object_dict(head["repo"] or {})
        return cls(
            repo,
            int(str(data["number"])),
            str(head["sha"]),
            str(head_repo.get("full_name", "")),
            str(head["ref"]),
            str(base["ref"]),
            str(base["sha"]),
            str(object_dict(data["user"])["login"]),
            str(data["author_association"]),
            data["draft"] is not False,
            data["state"] == "open",
            str(data.get("body") or ""),
            str(data["node_id"]),
            data.get("auto_merge") is not None,
        )


def object_dict(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError("expected JSON object")
    return value


def objects(value: object) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise ValueError("expected JSON array")
    return [object_dict(item) for item in value]


def owner_regex(pattern: str) -> re.Pattern[str]:
    # GitHub CODEOWNERS: slashless patterns match any component; a leading or
    # interior slash roots the pattern. A trailing slash owns descendants.
    if any(c in pattern for c in "[]!\\") or pattern == "/":
        raise ValueError("unsupported CODEOWNERS pattern")
    rooted = "/" in pattern.rstrip("/")
    directory = pattern.endswith("/")
    pattern = pattern.strip("/")
    parts = []
    i = 0
    while i < len(pattern):
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    return re.compile(
        ("^" if rooted else r"(?:^|/)") + "".join(parts) + (r"/.*$" if directory else r"(?:$|/.*$)")
    )


def codeowners(source: str, paths: list[str]) -> tuple[bool, tuple[str, ...]]:
    rules: list[tuple[re.Pattern[str], tuple[str, ...]]] = []
    for line in source.splitlines():
        tokens = line.split("#", 1)[0].split()
        if not tokens:
            continue
        if any(not owner.startswith("@") for owner in tokens[1:]):
            raise ValueError("unsupported CODEOWNERS owner")
        rules.append((owner_regex(tokens[0]), tuple(tokens[1:])))
    touched = False
    owners: set[str] = set()
    for path in paths:
        matched: tuple[str, ...] = ()
        for pattern, entries in rules:
            if pattern.search(path):
                touched = True
                matched = entries
        owners.update(matched)
    return touched, tuple(sorted(owners))


@dataclass(frozen=True)
class Decision:
    reasons: tuple[str, ...]
    owners: tuple[str, ...]

    @property
    def enable(self) -> bool:
        return not self.reasons


def decide(
    pr: Pull,
    *,
    expected: str,
    trusted: frozenset[str],
    gate: bool,
    review: bool,
    owned: bool,
    owners: tuple[str, ...],
    changes_requested: bool,
    should_fix_pending: bool = False,
) -> Decision:
    guards = (
        (pr.open and not pr.draft, "not an open ready PR"),
        (pr.head == expected, "head changed"),
        (not pr.outside, "outside contributor or fork"),
        (pr.author.casefold() in trusted, "author not trusted"),
        (
            pr.base == "main" and pr.branch != "main" and not pr.branch.startswith("release/"),
            "not an ordinary PR into main",
        ),
        (gate, "Gate not successful"),
        (review, "bot review not successful"),
        (not owned, "CODEOWNERS path touched"),
        (not changes_requested, "changes requested or review state unknown"),
        (not should_fix_pending, "Should fix items require a maintainer response"),
    )
    return Decision(tuple(reason for ok, reason in guards if not ok), owners)
