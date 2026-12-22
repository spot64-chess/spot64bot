"""Prove an append-only CHANGELOG rebase without checking out PR files."""

from __future__ import annotations

import re
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .config import scrubbed_env
from .policy import Pull

CHANGELOG = b"CHANGELOG.md"
UNRELEASED = b"## [Unreleased]\n"
CATEGORIES = (b"Added", b"Changed", b"Deprecated", b"Removed", b"Fixed", b"Security")
RELEASE = re.compile(rb"## \[\d+\.\d+\.\d+\] - \d{4}-\d{2}-\d{2}\n")
MAX_COMMITS = 20
MAX_CHANGELOG_BYTES = 2_000_000
MAX_COMMIT_BYTES = 64 * 1024


class Refused(Exception):
    """The conflict cannot be proved safe to resolve."""


@dataclass(frozen=True)
class Changelog:
    prefix: tuple[bytes, ...]
    sections: dict[bytes, tuple[bytes, ...]]
    history: tuple[bytes, ...]

    @classmethod
    def parse(cls, data: bytes) -> Changelog:
        if not data.endswith(b"\n") or b"\x00" in data or b"\r" in data:
            raise Refused("unexpected changelog line endings or binary data")
        lines = tuple(data.splitlines(keepends=True))
        versioned = [i for i, line in enumerate(lines) if line.startswith(b"## ")]
        if not versioned or lines[versioned[0]] != UNRELEASED or lines.count(UNRELEASED) != 1:
            raise Refused("missing or ambiguous Unreleased section")
        start = versioned[0] + 1
        end = versioned[1] if len(versioned) > 1 else len(lines)
        first = start
        while first < end and lines[first] == b"\n":
            first += 1
        sections: dict[bytes, tuple[bytes, ...]] = {}
        seen: set[bytes] = set()
        cursor = first
        rank = -1
        while cursor < end:
            heading = lines[cursor]
            label = heading.removeprefix(b"### ").removesuffix(b"\n")
            if not heading.startswith(b"### ") or label not in CATEGORIES:
                raise Refused("invalid Unreleased category")
            next_rank = CATEGORIES.index(label)
            if next_rank <= rank:
                raise Refused("duplicate or unordered Unreleased categories")
            rank = next_rank
            stop = cursor + 1
            while stop < end and not lines[stop].startswith(b"### "):
                line = lines[stop]
                if line != b"\n":
                    if not line.startswith(b"- ") or not line[2:].strip() or line in seen:
                        raise Refused("invalid or duplicate Unreleased bullet")
                    seen.add(line)
                stop += 1
            sections[label] = lines[cursor:stop]
            cursor = stop
        return cls(lines[:first], sections, lines[end:])

    def render(self) -> bytes:
        return b"".join(
            (
                *self.prefix,
                *(line for block in self.sections.values() for line in block),
                *self.history,
            )
        )

    def additions(self, after: Changelog) -> dict[bytes, tuple[bytes, ...]]:
        if self.history != after.history or not self.sections.keys() <= after.sections.keys():
            raise Refused("the changelog history or an Unreleased category changed")
        if self.prefix != after.prefix and not (
            not self.sections and after.sections and self.prefix + (b"\n",) == after.prefix
        ):
            raise Refused("the changelog opening changed")
        added: dict[bytes, tuple[bytes, ...]] = {}
        previous_bullets = {
            line for block in self.sections.values() for line in block if line.startswith(b"- ")
        }
        for label, block in after.sections.items():
            new = tuple(
                line for line in block if line.startswith(b"- ") and line not in previous_bullets
            )
            if label in self.sections:
                prior = self.sections[label]
                new_lines = set(new)
                rest = tuple(line for line in block if line not in new_lines)
                if rest != prior and not (
                    label == next(reversed(self.sections))
                    and label != next(reversed(after.sections))
                    and rest == prior + (b"\n",)
                ):
                    raise Refused("an existing changelog line changed")
            elif not new or block not in ((block[0], b"\n", *new, b"\n"), (block[0], b"\n", *new)):
                raise Refused("new changelog category is not a standard bullet block")
            if new:
                added[label] = new
        return added

    def check_base(self, base: Changelog) -> None:
        """Allow an additive change or one additive, byte-preserving release rollover."""
        if self.history == base.history:
            self.additions(base)
            return
        extra = len(base.history) - len(self.history)
        if extra <= 0 or base.history[extra:] != self.history:
            raise Refused("base changed the changelog history")
        released = base.history[:extra]
        if not RELEASE.fullmatch(released[0]) or any(
            line.startswith(b"## ") for line in released[1:]
        ):
            raise Refused("base history change is not one release rollover")
        opening = self.prefix.index(UNRELEASED)
        if self.prefix[:opening] != base.prefix[: base.prefix.index(UNRELEASED)]:
            raise Refused("base changed the changelog opening")
        version = Changelog.parse(
            b"".join((*self.prefix[:opening], UNRELEASED, *released[1:], *self.history))
        )
        kept, moved = {}, {}
        if {
            line for block in base.sections.values() for line in block if line.startswith(b"- ")
        } & {
            line for block in version.sections.values() for line in block if line.startswith(b"- ")
        }:
            raise Refused("base duplicated a bullet across Unreleased and the release")
        # A release may move some categories and leave others unreleased.
        # An existing category must be retained in one place as a whole.
        for label, block in self.sections.items():
            bullets = {line for line in block if line.startswith(b"- ")}
            destinations = [
                parts
                for log, parts in ((base, kept), (version, moved))
                if label in log.sections and bullets <= set(log.sections[label])
            ]
            if len(destinations) != 1:
                raise Refused("base deleted, edited or duplicated an Unreleased category")
            destinations[0][label] = block
        Changelog(self.prefix, kept, self.history).additions(
            Changelog(base.prefix, base.sections, self.history)
        )
        Changelog(self.prefix, moved, self.history).additions(version)

    def insert(self, additions: dict[bytes, tuple[bytes, ...]]) -> bytes:
        existing = set(self.prefix) | set(self.history)
        existing.update(line for block in self.sections.values() for line in block)
        if any(line in existing for lines in additions.values() for line in lines):
            raise Refused("a PR bullet is already in the base changelog")
        # Append to the parent's bullets so base lines remain a byte-for-byte
        # subsequence. New categories belong in Keep a Changelog order.
        lines = list(self.prefix)
        for label in CATEGORIES:
            block, new = self.sections.get(label), additions.get(label, ())
            if block is None:
                if new:
                    if lines[-1] != b"\n":
                        lines.append(b"\n")
                    lines.extend((b"### " + label + b"\n", b"\n", *new, b"\n"))
            elif new:
                end = len(block)
                while end > 1 and block[end - 1] == b"\n":
                    end -= 1
                if end == 1:
                    lines.extend((block[0], b"\n", *new, *block[1:]))
                else:
                    lines.extend((*block[:end], *new, *block[end:]))
            else:
                lines.extend(block)
        lines.extend(self.history)
        return b"".join(lines)


class RebaseGit:
    """Only use objects and a private index in a template-free bare repository."""

    def __init__(self, path: Path, origin: str, pr: Pull) -> None:
        self.path, self.origin, self.pr = path, origin, pr
        self.env = scrubbed_env(path)
        self.env["GIT_ATTR_NOSYSTEM"] = "1"
        self.deadline = time.monotonic() + 50
        self.base_ref = f"refs/heads/{pr.base}"
        self.head_ref = f"refs/heads/{pr.branch}"
        self.run("init", "--bare", "--template=")
        self.run("check-ref-format", self.base_ref)
        self.run("check-ref-format", self.head_ref)
        self.run(
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-auto-maintenance",
            origin,
            f"{self.base_ref}:refs/spot64/base",
            f"{self.head_ref}:refs/spot64/head",
        )
        if self.run("rev-parse", "refs/spot64/base", "refs/spot64/head").stdout.splitlines() != [
            pr.base_sha.encode(),
            pr.head.encode(),
        ]:
            raise Refused("head or base moved during fetch")

    def run(
        self, *args: str, data: bytes | None = None, check: bool = True, authorization: str = ""
    ) -> subprocess.CompletedProcess[bytes]:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired("changelog rebase", 50)
        env = self.env
        if authorization:
            env = dict(
                env,
                GIT_CONFIG_COUNT="1",
                GIT_CONFIG_KEY_0="http.extraHeader",
                GIT_CONFIG_VALUE_0=authorization,
            )
        return subprocess.run(
            [
                "git",
                "-C",
                str(self.path),
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.attributesFile=/dev/null",
                "-c",
                "http.followRedirects=false",
                "-c",
                "protocol.allow=never",
                "-c",
                "protocol.https.allow=always",
                "-c",
                f"protocol.file.allow={'always' if self.origin.startswith('/') else 'never'}",
                *args,
            ],
            input=data,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=check,
            timeout=remaining,
        )

    def remotes(self, head: str) -> bool:
        expected = {
            f"{self.pr.base_sha}\t{self.base_ref}".encode(),
            f"{head}\t{self.head_ref}".encode(),
        }
        found = self.run("ls-remote", "--refs", self.origin, self.base_ref, self.head_ref)
        return set(found.stdout.splitlines()) == expected

    def push(self, candidate: str, authorization: str) -> None:
        self.run(
            "push",
            "--no-verify",
            "--recurse-submodules=no",
            f"--force-with-lease={self.head_ref}:{self.pr.head}",
            self.origin,
            f"{candidate}:{self.head_ref}",
            authorization=authorization if self.origin.startswith("https://") else "",
        )

    def changes(self, old: str, new: str) -> dict[bytes, tuple[bytes, bytes, bytes, bytes]]:
        raw = self.run(
            "diff-tree", "-r", "--raw", "-z", "--no-abbrev", "--no-renames", old, new
        ).stdout
        fields = raw.split(b"\x00")[:-1]
        changes = {}
        for header, path in zip(fields[::2], fields[1::2], strict=True):
            before_mode, mode, before_oid, oid, _ = header.removeprefix(b":").split(b" ")
            changes[path] = (before_mode, mode, before_oid, oid)
        return changes

    def changelog(self, commit: str) -> Changelog:
        entry = self.run("ls-tree", commit, "--", CHANGELOG.decode()).stdout
        if not re.fullmatch(rb"100644 blob [0-9a-f]{40}\tCHANGELOG\.md\n", entry):
            raise Refused("CHANGELOG.md is not a regular non-executable file")
        oid = entry.split()[2].decode()
        if int(self.run("cat-file", "-s", oid).stdout) > MAX_CHANGELOG_BYTES:
            raise Refused("changelog is too large")
        return Changelog.parse(self.run("cat-file", "blob", oid).stdout)

    def object(self, kind: str, data: bytes) -> str:
        return (
            self.run("hash-object", "-w", "-t", kind, "--stdin", data=data).stdout.decode().strip()
        )

    def merge(self, base: str) -> tuple[int, str, list[bytes]]:
        result = self.run(
            "merge-tree", "--write-tree", "--name-only", "-z", base, self.pr.head, check=False
        )
        tree, *rest = result.stdout.split(b"\0")
        if result.returncode not in (0, 1):
            result.check_returncode()
        if not re.fullmatch(rb"[0-9a-f]{40}", tree):
            raise ValueError("Git returned an invalid merge tree")
        conflicts = rest[: rest.index(b"")] if rest and b"" in rest else rest
        return result.returncode, tree.decode(), conflicts

    def build(self, reviewed_base: str) -> str:
        pr = self.pr
        origin = self.run("merge-base", "--all", pr.base_sha, pr.head).stdout.decode().splitlines()
        reviewed_origin = (
            self.run("merge-base", "--all", reviewed_base, pr.head).stdout.decode().splitlines()
        )
        ancestry = self.run("merge-base", "--is-ancestor", reviewed_base, pr.base_sha, check=False)
        if ancestry.returncode not in (0, 1):
            ancestry.check_returncode()
        if len(origin) != 1 or origin != reviewed_origin or ancestry.returncode:
            raise Refused("base history no longer matches the review")
        start = origin[0]
        commits = (
            self.run(
                "rev-list", "--reverse", f"--max-count={MAX_COMMITS + 1}", f"{start}..{pr.head}"
            )
            .stdout.decode()
            .splitlines()
        )
        if not 0 < len(commits) <= MAX_COMMITS:
            raise Refused("PR commit count exceeds the rebase limit")
        movement = self.changes(reviewed_base, pr.base_sha)
        base_changes = self.changes(start, pr.base_sha)
        if unsafe(movement) or unsafe(base_changes):
            raise Refused("base changed Git attributes or submodules")
        original = start
        snapshots = []
        for sha in commits:
            if int(self.run("cat-file", "-s", sha).stdout) > MAX_COMMIT_BYTES:
                raise Refused("PR commit metadata and message exceed the size limit")
            raw_commit = self.run("cat-file", "commit", sha).stdout
            header, _, message = raw_commit.partition(b"\n\n")
            tree, *headers = header.split(b"\n")
            if (
                not tree.startswith(b"tree ")
                or len(headers) not in (3, 4)
                or headers[0] != b"parent " + original.encode()
                or not headers[1].startswith(b"author ")
                or not headers[2].startswith(b"committer ")
                or (len(headers) == 4 and not headers[3].startswith(b"encoding "))
                or not re.search(rb"(?m)^Signed-off-by: .+ <[^<>\n]+>$", message)
            ):
                raise Refused("PR contains a merge, signed or unsupported commit, or lacks DCO")
            changes = self.changes(original, sha)
            if unsafe(changes):
                raise Refused("PR changes Git attributes or submodules")
            changes.pop(CHANGELOG, None)
            if overlaps(changes, movement):
                raise Refused("base changed a file touched by the PR")
            if overlaps(changes, base_changes):
                raise Refused("PR and base both touch a file outside CHANGELOG.md")
            snapshots.append((sha, header.split(b"\n", 2)[2] + b"\n\n" + message, changes))
            original = sha
        if reviewed_base != start and self.merge(reviewed_base)[0] != 0:
            raise Refused("merge check on the reviewed base did not pass")
        code, merge_tree, conflicts = self.merge(pr.base_sha)
        if code != 1 or conflicts != [CHANGELOG]:
            raise Refused("Git did not find exactly one CHANGELOG.md conflict")
        start_log, base_log = self.changelog(start), self.changelog(pr.base_sha)
        start_log.check_base(base_log)
        previous, parent = start_log, pr.base_sha
        self.run("read-tree", parent)
        for sha, identity, changes in snapshots:
            current = self.changelog(sha)
            previous.additions(current)
            merged = base_log.insert(start_log.additions(current))
            self.apply(changes, self.object("blob", merged))
            tree = self.run("write-tree").stdout.strip()
            commit = b"tree " + tree + b"\nparent " + parent.encode() + b"\n" + identity
            new = self.object("commit", commit)
            actual = self.changes(parent, new)
            actual.pop(CHANGELOG, None)
            if actual != changes or self.run("cat-file", "commit", new).stdout != commit:
                raise Refused("rebased commit differs outside its changelog hunk or metadata")
            previous, parent = current, new
        final = self.changes(merge_tree, parent)
        if (
            final.keys() - {CHANGELOG}
            or self.changelog(parent).render() != base_log.insert(start_log.additions(previous))
            or int(self.run("rev-list", "--count", f"{pr.base_sha}..{parent}").stdout)
            != len(commits)
        ):
            raise Refused("rebased result differs from the verified merge")
        return parent

    def apply(
        self, changes: dict[bytes, tuple[bytes, bytes, bytes, bytes]], changelog: str
    ) -> None:
        deletes, updates = [], [b"100644 " + changelog.encode() + b"\t" + CHANGELOG + b"\0"]
        for path, (_, mode, _, oid) in changes.items():
            if mode == b"000000":
                deletes.append(b"0 " + oid + b"\t" + path + b"\0")
            else:
                updates.append(mode + b" " + oid + b"\t" + path + b"\0")
        self.run("update-index", "-z", "--index-info", data=b"".join((*deletes, *updates)))


def unsafe(changes: dict[bytes, tuple[bytes, bytes, bytes, bytes]]) -> bool:
    return any(
        any(
            part in (b".gitattributes", b".gitmodules", b".git")
            for part in path.lower().split(b"/")
        )
        or b"160000" in data[:2]
        for path, data in changes.items()
    )


def overlaps(paths: Mapping[bytes, object], other: Mapping[bytes, object]) -> bool:
    # Include directory/file collisions and case-only variants, not just exact paths.
    left = {path.lower() for path in paths.keys() - {CHANGELOG}}
    right = {path.lower() for path in other.keys() - {CHANGELOG}}

    def parents(path: bytes) -> set[bytes]:
        parts = path.split(b"/")
        return {b"/".join(parts[:i]) for i in range(1, len(parts))}

    return bool(
        left & right
        or any(parents(path) & left for path in right)
        or any(parents(path) & right for path in left)
    )
