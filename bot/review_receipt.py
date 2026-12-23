#!/usr/bin/env python3
"""Inspect an optional JSON companion to a human-readable review comment.

A receipt binds the reviewer's reported verdict to a repository and full
reviewed head. Version 2 verdicts are pass or changes_required; changes_required
means a Blocker, Critical or Major finding is unresolved, and an unmet or
unverified criterion requires it. Version 1 receipts, recorded before the
severities, use pass or blocking. Each linked issue has an HTTPS GitHub issue
URL and acceptance criteria with an outcome (met, unmet, unverified) and
references to receipt-local evidence IDs. Each evidence entry has a unique ID,
result/description, and a state:

* commands: observed or unavailable (at least one observed result required)
* ci: passed, failed, skipped, delegated, pending or unavailable
* artifacts: available or unavailable (HTTPS references only)

Empty ci/artifacts lists mean none delegated/referenced; empty limitations means
none reported. Delegated CI records checks left to CI without claiming a result;
neither delegated nor skipped CI is acceptance evidence. Failed CI may support
an unmet criterion, not a met one. An unverified criterion may have no evidence
references and does not invalidate the receipt. All fields are required;
strings are printable single lines. See tests/fixtures/review_receipt_pr10.json
for a full receipt transcribed from a public review. Save the JSON separately
from the existing procedure comment (e.g. copy a companion JSON code block into
a file) and pass that file to this command. Exit 1 means the record has issues,
not that the PR failed review; exit 0 means a complete record, not approval.

Supply the expected repository, head and linked issues independently of the
receipt (from the PR). This tool checks structure, completeness and internal
consistency only. It never executes commands, opens URLs, verifies claims,
posts comments, or reads/changes the authoritative spot64/review status.
"""

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

REPOSITORY = r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+"
HEAD = r"[a-f0-9]{40}"
ISSUE = rf"https://github\.com/{REPOSITORY}/issues/[1-9][0-9]*"
IDENTIFIER = r"[A-Za-z0-9][A-Za-z0-9_-]*"
VERDICTS = {1: ("pass", "blocking"), 2: ("pass", "changes_required")}


@dataclass
class Inspection:
    reported_verdict: str | None = None
    schema_version: int | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.problems

    def problem(self, path: str, message: str) -> None:
        self.problems.append(f"{path}: {message}")

    def record(self, value: object, path: str, keys: set[str]) -> dict[str, object]:
        if not isinstance(value, dict):
            self.problem(path, "expected an object")
            return {}
        result = cast(dict[str, object], value)
        if keys - result.keys():
            self.problem(path, f"missing fields: {', '.join(sorted(keys - result.keys()))}")
        if result.keys() - keys:
            self.problem(path, "unknown fields")
        return result

    def entries(self, value: object, path: str) -> list[object]:
        if not isinstance(value, list):
            self.problem(path, "expected an array")
            return []
        return cast(list[object], value)

    def text(self, value: object, path: str, pattern: str | None = None) -> str | None:
        if not isinstance(value, str) or not value.strip() or not value.isprintable():
            self.problem(path, "expected non-empty printable text")
            return None
        if pattern is not None and not re.fullmatch(pattern, value):
            self.problem(path, "invalid format")
            return None
        return value

    def choice(self, value: object, path: str, choices: tuple[str, ...]) -> str | None:
        result = self.text(value, path)
        if result is not None and result not in choices:
            self.problem(path, f"expected one of {', '.join(choices)}")
            return None
        return result

    def artifact_url(self, value: object, path: str) -> None:
        url = self.text(value, path)
        if url is None:
            return
        try:
            parsed = urlsplit(url)
            if (
                parsed.scheme == "https"
                and parsed.hostname
                and parsed.username is None
                and parsed.password is None
                and parsed.port in (None, 443)
                and not any(char.isspace() or char == "\\" for char in url)
            ):
                return
        except ValueError:
            pass
        self.problem(path, "expected an HTTPS reference without credentials")

    def evidence(self, receipt: dict[str, object]) -> dict[str, str | None]:
        available: dict[str, str | None] = {}
        sections = (
            ("commands", "command", ("observed", "unavailable"), ("observed",)),
            (
                "ci",
                "check",
                ("passed", "failed", "skipped", "delegated", "pending", "unavailable"),
                ("passed", "failed", "skipped", "delegated"),
            ),
            ("artifacts", "url", ("available", "unavailable"), ("available",)),
        )
        observed_command = False
        for section, name, states, complete_states in sections:
            for index, item in enumerate(self.entries(receipt.get(section), section)):
                path = f"{section}[{index}]"
                before = len(self.problems)
                record = self.record(item, path, {"id", name, "state", "result"})
                identifier = self.text(record.get("id"), f"{path}.id", IDENTIFIER)
                if section == "artifacts":
                    self.artifact_url(record.get(name), f"{path}.{name}")
                else:
                    self.text(record.get(name), f"{path}.{name}")
                self.text(record.get("result"), f"{path}.result")
                state = self.choice(record.get("state"), f"{path}.state", states)
                if state is not None and state not in complete_states:
                    self.problem(path, "evidence unavailable or not yet observed")
                usable = len(self.problems) == before
                if identifier is not None:
                    if identifier in available:
                        self.problem(f"{path}.id", "duplicate evidence ID")
                        available[identifier] = None
                    else:
                        available[identifier] = (
                            state if usable and state not in ("skipped", "delegated") else None
                        )
                        if section == "commands" and usable:
                            observed_command = True
        if not observed_command:
            self.problem("commands", "no observed command with a result")
        return available

    def issues(self, values: object, expected: set[str], available: dict[str, str | None]) -> None:
        recorded: set[str] = set()
        for index, item in enumerate(self.entries(values, "linked_issues")):
            path = f"linked_issues[{index}]"
            record = self.record(item, path, {"url", "criteria"})
            url = self.text(record.get("url"), f"{path}.url", ISSUE)
            if url is not None:
                if url in recorded:
                    self.problem(f"{path}.url", "duplicate linked issue")
                recorded.add(url)
            criteria = self.entries(record.get("criteria"), f"{path}.criteria")
            if not criteria:
                self.problem(f"{path}.criteria", "no acceptance criteria recorded")
            for number, item in enumerate(criteria):
                self.criterion(item, f"{path}.criteria[{number}]", available)
        if recorded != expected:
            self.problem("linked_issues", "does not match independently supplied linked issues")

    def criterion(self, value: object, path: str, available: dict[str, str | None]) -> None:
        record = self.record(value, path, {"criterion", "outcome", "evidence"})
        self.text(record.get("criterion"), f"{path}.criterion")
        outcome = self.choice(
            record.get("outcome"), f"{path}.outcome", ("met", "unmet", "unverified")
        )
        refs = self.entries(record.get("evidence"), f"{path}.evidence")
        if not refs and outcome != "unverified":
            self.problem(f"{path}.evidence", "no evidence references")
        for index, ref in enumerate(refs):
            ref_path = f"{path}.evidence[{index}]"
            ref_id = self.text(ref, ref_path, IDENTIFIER)
            if ref_id is not None:
                state = available.get(ref_id)
                if state is None:
                    self.problem(ref_path, "evidence reference missing or unavailable")
                elif state == "failed" and outcome == "met":
                    self.problem(ref_path, "failed check cannot support a met acceptance criterion")
        if outcome == "unmet" and self.reported_verdict == "pass":
            self.problem(path, "pass verdict conflicts with unmet acceptance criterion")
        if outcome == "unverified" and self.reported_verdict == "pass" and self.schema_version == 2:
            self.problem(path, "pass verdict conflicts with unverified acceptance criterion")


def inspect_receipt(
    value: object, *, repository: str, head: str, linked_issues: set[str]
) -> Inspection:
    inspection = Inspection()
    receipt = inspection.record(
        value,
        "receipt",
        {
            "schema_version",
            "repository",
            "reviewed_head",
            "verdict",
            "linked_issues",
            "commands",
            "ci",
            "artifacts",
            "limitations",
        },
    )
    version = receipt.get("schema_version")
    if type(version) is int and version in VERDICTS:
        inspection.schema_version = version
    else:
        inspection.problem("schema_version", "expected integer version 1 or 2")
    if not re.fullmatch(REPOSITORY, repository) or not re.fullmatch(HEAD, head):
        inspection.problem("expected identity", "invalid repository or full head")
    if any(not re.fullmatch(ISSUE, issue) for issue in linked_issues):
        inspection.problem("expected linked issues", "invalid GitHub issue URL")
    if inspection.text(receipt.get("repository"), "repository", REPOSITORY) != repository:
        inspection.problem("repository", "does not match expected repository")
    if inspection.text(receipt.get("reviewed_head"), "reviewed_head", HEAD) != head:
        inspection.problem("reviewed_head", "does not match expected head")
    inspection.reported_verdict = inspection.choice(
        receipt.get("verdict"), "verdict", VERDICTS[inspection.schema_version or 2]
    )
    available = inspection.evidence(receipt)
    inspection.issues(receipt.get("linked_issues"), linked_issues, available)
    for index, item in enumerate(inspection.entries(receipt.get("limitations"), "limitations")):
        inspection.text(item, f"limitations[{index}]")
    if inspection.reported_verdict == "pass" and inspection.problems:
        inspection.problem("verdict", "reported pass is incomplete or inconsistent; not verified")
    return inspection


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path, help="JSON companion file (read only)")
    parser.add_argument("--repository", required=True, help="expected owner/repository from PR")
    parser.add_argument("--head", required=True, help="expected full head SHA from PR")
    issues = parser.add_mutually_exclusive_group(required=True)
    issues.add_argument("--issue", action="append", help="expected issue URL (repeatable)")
    issues.add_argument("--no-linked-issues", action="store_true")
    arguments = parser.parse_args(argv)
    try:
        value: object = json.loads(
            arguments.receipt.read_text(encoding="utf-8"), object_pairs_hook=unique_object
        )
    except (OSError, ValueError, RecursionError):
        inspection = Inspection(problems=["receipt: unreadable or invalid JSON"])
    else:
        inspection = inspect_receipt(
            value,
            repository=arguments.repository,
            head=arguments.head,
            linked_issues=set(arguments.issue or []),
        )
    json.dump(
        {
            "reported_verdict": inspection.reported_verdict,
            "complete": inspection.complete,
            "problems": inspection.problems,
            "notice": "Advisory only; claims not verified. spot64/review remains authoritative.",
        },
        sys.stdout,
        indent=2,
    )
    print()
    return 0 if inspection.complete else 1


if __name__ == "__main__":
    sys.exit(main())
