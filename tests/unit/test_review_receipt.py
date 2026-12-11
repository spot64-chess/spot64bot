import json
from pathlib import Path
from typing import Any, cast

import pytest

from scripts.review_receipt import Inspection, inspect_receipt, main

FIXTURE = Path(__file__).parents[1] / "fixtures" / "review_receipt_pr10.json"
REPOSITORY = "spot64-chess/.github"
HEAD = "72af246a7ca7f9976889465c225ac764b2f1f4c9"
ISSUE = "https://github.com/spot64-chess/.github/issues/9"


@pytest.fixture
def receipt() -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(FIXTURE.read_text(encoding="utf-8")))


def inspect(receipt: object, *, head: str = HEAD, repository: str = REPOSITORY) -> Inspection:
    return inspect_receipt(receipt, repository=repository, head=head, linked_issues={ISSUE})


def test_public_review_transcription(receipt: dict[str, Any]) -> None:
    result = inspect(receipt)
    assert result.complete, result.problems
    assert result.reported_verdict == "pass"


def test_stale_head_is_not_a_valid_current_receipt(receipt: dict[str, Any]) -> None:
    result = inspect(receipt, head="f" * 40)
    assert result.reported_verdict == "pass"
    assert not result.complete
    assert "reviewed_head: does not match expected head" in result.problems


def test_wrong_repository_and_missing_issue_visible(receipt: dict[str, Any]) -> None:
    receipt["linked_issues"] = []
    result = inspect(receipt, repository="spot64-chess/website")
    assert "repository: does not match expected repository" in result.problems
    assert "linked_issues: does not match independently supplied linked issues" in result.problems
    assert not result.complete


@pytest.mark.parametrize("field", ["commands", "ci", "artifacts", "limitations", "linked_issues"])
def test_missing_required_evidence_section(receipt: dict[str, Any], field: str) -> None:
    del receipt[field]
    result = inspect(receipt)
    assert not result.complete
    assert f"receipt: missing fields: {field}" in result.problems


@pytest.mark.parametrize("value", [[], None, "", "   ", False, {}])
def test_empty_or_malformed_command_results(receipt: dict[str, Any], value: object) -> None:
    receipt["commands"][0]["result"] = value
    result = inspect(receipt)
    assert not result.complete
    assert "commands[0].result: expected non-empty printable text" in result.problems


def test_no_observed_commands_is_incomplete(receipt: dict[str, Any]) -> None:
    receipt["commands"] = []
    result = inspect(receipt)
    assert "commands: no observed command with a result" in result.problems
    assert not result.complete


@pytest.mark.parametrize("verdict", ["success", "PASS", "failure", None, "pass\x1b[2J", True])
def test_invalid_verdict_not_reported(receipt: dict[str, Any], verdict: object) -> None:
    receipt["verdict"] = verdict
    result = inspect(receipt)
    assert result.reported_verdict is None
    assert not result.complete
    assert any(problem.startswith("verdict:") for problem in result.problems)


def test_unmet_acceptance_cannot_support_pass_but_can_support_blocking(
    receipt: dict[str, Any],
) -> None:
    receipt["linked_issues"][0]["criteria"][0]["outcome"] = "unmet"
    assert not inspect(receipt).complete
    receipt["verdict"] = "blocking"
    assert inspect(receipt).complete
    assert inspect(receipt).reported_verdict == "blocking"


def test_version_2_requires_changes_for_unmet_or_unverified_criteria(
    receipt: dict[str, Any],
) -> None:
    receipt["schema_version"] = 2
    assert inspect(receipt).complete
    receipt["verdict"] = "blocking"
    assert "verdict: expected one of pass, changes_required" in inspect(receipt).problems
    criterion = receipt["linked_issues"][0]["criteria"][0]
    for outcome in ("unmet", "unverified"):
        criterion["outcome"] = outcome
        receipt["verdict"] = "pass"
        problems = inspect(receipt).problems
        assert f"pass verdict conflicts with {outcome} acceptance criterion" in " ".join(problems)
        receipt["verdict"] = "changes_required"
        result = inspect(receipt)
        assert result.complete, result.problems
        assert result.reported_verdict == "changes_required"


@pytest.mark.parametrize("version", [0, 3, "2", None])
def test_unknown_schema_version(receipt: dict[str, Any], version: object) -> None:
    receipt["schema_version"] = version
    assert "schema_version: expected integer version 1 or 2" in inspect(receipt).problems


@pytest.mark.parametrize(
    "section,index,state",
    [
        ("commands", 3, "unavailable"),
        ("ci", 0, "pending"),
        ("ci", 0, "unavailable"),
        ("artifacts", 0, "unavailable"),
    ],
)
def test_unavailable_evidence_visible_even_for_blocking(
    receipt: dict[str, Any], section: str, index: int, state: str
) -> None:
    receipt["verdict"] = "blocking"
    receipt[section][index]["state"] = state
    result = inspect(receipt)
    assert not result.complete
    assert f"{section}[{index}]: evidence unavailable or not yet observed" in result.problems
    if section != "ci":
        assert any("evidence reference missing or unavailable" in p for p in result.problems)


@pytest.mark.parametrize("state", ["skipped", "delegated"])
def test_unrun_ci_is_documented_but_cannot_supply_acceptance_evidence(
    receipt: dict[str, Any], state: str
) -> None:
    receipt["ci"][0]["state"] = state
    receipt["ci"][0]["result"] = "Not run in this review."
    assert inspect(receipt).complete
    receipt["linked_issues"][0]["criteria"][0]["evidence"] = ["gate"]
    result = inspect(receipt)
    assert not result.complete
    assert any("evidence reference missing or unavailable" in p for p in result.problems)


@pytest.mark.parametrize("state", ["pending", "unavailable"])
def test_unobserved_ci_cannot_supply_acceptance_evidence(
    receipt: dict[str, Any], state: str
) -> None:
    receipt["ci"][0]["state"] = state
    receipt["linked_issues"][0]["criteria"][0]["evidence"] = ["gate"]
    result = inspect(receipt)
    assert not result.complete
    assert any("evidence reference missing or unavailable" in p for p in result.problems)


@pytest.mark.parametrize("references", [["gate"], ["hook-probes", "gate"]])
def test_failed_check_can_support_unmet_but_not_met(
    receipt: dict[str, Any], references: list[str]
) -> None:
    receipt["ci"][0]["state"] = "failed"
    receipt["ci"][0]["result"] = "Gate failed."
    criterion = receipt["linked_issues"][0]["criteria"][0]
    criterion["evidence"] = references
    result = inspect(receipt)
    assert result.reported_verdict == "pass"
    assert not result.complete
    assert any(
        "failed check cannot support a met acceptance criterion" in p for p in result.problems
    )
    criterion["outcome"] = "unmet"
    assert not inspect(receipt).complete  # A pass still conflicts with an unmet criterion.
    receipt["verdict"] = "blocking"
    assert inspect(receipt).complete
    assert inspect(receipt).reported_verdict == "blocking"


@pytest.mark.parametrize("reference", ["no-such-probe", "", None])
def test_invalid_acceptance_evidence_reference(receipt: dict[str, Any], reference: object) -> None:
    receipt["linked_issues"][0]["criteria"][0]["evidence"] = [reference]
    assert not inspect(receipt).complete


def test_unverified_criteria_are_valid_without_evidence_but_empty_criteria_are_not(
    receipt: dict[str, Any],
) -> None:
    criterion = receipt["linked_issues"][0]["criteria"][0]
    criterion["outcome"] = "unverified"
    assert inspect(receipt).complete
    criterion["evidence"] = []
    assert inspect(receipt).complete
    receipt["linked_issues"][0]["criteria"] = []
    assert not inspect(receipt).complete


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://github.com",
        "https://user:pass@github.com",
        "https://",
        "https://[broken",
    ],
)
def test_unsafe_artifact_reference(receipt: dict[str, Any], url: str) -> None:
    receipt["artifacts"][0]["url"] = url
    assert (
        "artifacts[0].url: expected an HTTPS reference without credentials"
        in inspect(receipt).problems
    )


def test_duplicate_evidence_ids_are_ambiguous(receipt: dict[str, Any]) -> None:
    receipt["ci"][0]["id"] = "hook-probes"
    result = inspect(receipt)
    assert "ci[0].id: duplicate evidence ID" in result.problems
    assert not result.complete


def test_no_linked_issue_when_independently_expected(receipt: dict[str, Any]) -> None:
    receipt["linked_issues"] = []
    assert inspect_receipt(receipt, repository=REPOSITORY, head=HEAD, linked_issues=set()).complete


def test_parse_cli_rejects_duplicate_keys_and_keeps_status_advisory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"verdict":"blocking", "verdict":"pass"}', encoding="utf-8")
    args = ["--repository", REPOSITORY, "--head", HEAD, "--issue", ISSUE]
    assert main([str(bad), *args]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["reported_verdict"] is None
    assert result["problems"] == ["receipt: unreadable or invalid JSON"]
    assert "spot64/review remains authoritative" in result["notice"]
    assert main([str(FIXTURE), *args]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["complete"] is True
    assert result["reported_verdict"] == "pass"
    assert "claims not verified" in result["notice"]
