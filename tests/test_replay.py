from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bot.outcomes import Outcomes
from bot.replay import Replay, comparison, match, plain, replay_policy, targets
from bot.review import RateLimited, ReviewError

from .test_bot import HEAD, ORG, REPO, event, limits, verdict
from .test_outcomes import Fixture

ISSUE = f"https://github.com/{REPO}/issues/7"
PULL = f"{REPO}#1"


def priced(output: str, cost: float | None) -> str:
    """A session's output whose final message reports this cost."""
    first, *rest = output.splitlines()
    message = json.loads(first)
    if cost is not None:
        message["message"]["usage"] = {"cost": {"total": cost}}
    return "\n".join([json.dumps(message), *rest])


class Merged:
    """A pull request with a finding, a fix and a merge; its first review can be replayed."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.fixture = fixture = Fixture(tmp_path, monkeypatch)
        rules = tmp_path / "origin" / (ORG + ".git")
        fixture.git("init", "-q", "--bare", str(rules))
        self.procedures = [
            fixture.commit(**{"review-procedure.md": text}) for text in ("Old rules.", "New rules.")
        ]
        fixture.git("push", "-q", str(rules), "HEAD:refs/heads/main")
        fixture.git("reset", "-q", "--hard", fixture.base)
        self.first = fixture.commit(sample="1\ntwo\n3\n4\n5\n")
        fixture.review(
            self.first, verdict("changes_required", blocker=["sample:2: wrong"]), "opened"
        )
        self.fixed = fixture.commit(sample="1\n2\n3\n4\n5\n", other="fixed\n")
        fixture.review(self.fixed, verdict())
        fixture.close(self.fixed)
        with fixture.queue.connect() as db:
            db.execute("UPDATE reviews SET procedure=?", (self.procedures[0],))
        # GitHub names the final head in several places.
        statuses = f"https://api.github.com/repos/{REPO}/statuses/{self.fixed}"
        fixture.gh.pr.update(
            merged_at="2026-12-23",
            merged_by={"login": "spot64bot[bot]"},
            statuses_url=statuses,
            _links={"statuses": {"href": statuses}},
            base={"ref": "main", "sha": fixture.base, "repo": {"full_name": REPO}},
            commits=2,
        )
        fixture.gh.obs.update(review_description="pass", carried_current=True)
        monkeypatch.setattr(
            fixture.gh,
            "closing_issues",
            lambda repo, number: [{"number": 7, "repository": {"nameWithOwner": REPO}}],
        )
        monkeypatch.setattr(
            fixture.gh,
            "get",
            lambda repo, suffix: {
                "number": 7,
                "state": "closed",
                "closed_by": {"login": "spot64bot[bot]"},
            },
        )
        fixture.gh.writes.clear()
        self.prompts: list[str] = []
        self.sessions: list[Callable[[], str]] = []
        self.policy = replace(limits(max_cost_usd=3.0, max_cost_per_1k_lines_usd=0.0), version="2")
        monkeypatch.setattr("bot.replay.invoke", self.invoke)

    def invoke(self, *args: Any, record: Callable[[str, str], None], **kwargs: Any) -> str:
        self.prompts.append(args[3])
        output = self.sessions.pop(0)()
        record(output, "")
        return output

    def session(self, output: str, cost: float | None = 0.5) -> None:
        self.sessions.append(lambda: priced(output, cost))

    def replay(self, limit: float = 10, *names: str) -> str:
        return replay_policy(
            self.fixture.cfg,
            self.fixture.queue,
            self.fixture.worker.client.call,
            self.policy,
            list(names) or [PULL],
            limit,
        )


@pytest.fixture
def merged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Merged:
    return Merged(tmp_path, monkeypatch)


def receipt(outcome: str = "met") -> dict[str, object]:
    criterion = {"criterion": "It works", "outcome": outcome, "evidence": ["check-1"]}
    return {"linked_issues": [{"index": 1, "criteria": [criterion]}]}


def test_replay_shows_the_reviewer_the_first_review_and_not_how_it_ended(merged: Merged) -> None:
    before = Outcomes(merged.fixture.queue).report()
    merged.session(
        verdict(
            "changes_required",
            blocker=["sample:1-3: still wrong", "other:1: a new one"],
            receipt=receipt(),
        )
    )
    report = merged.replay()
    (prompt,) = merged.prompts
    evidence = json.loads(next(line for line in prompt.splitlines() if line.startswith("{")))
    assert (evidence["head"], evidence["base"]) == (merged.first, merged.fixture.base)
    assert evidence["procedure"] == {"commit": merged.procedures[0], "text": "Old rules."}
    assert "+two" in prompt and "+fixed" not in prompt
    context = evidence["context"]
    assert context["pr"]["state"] == "open" and context["pr"]["head"]["sha"] == merged.first
    assert not {"merged", "merged_at", "merged_by", "commits"} & set(context["pr"])
    assert [c["sha"] for c in context["commits"]] == [merged.first]
    assert context["linked_issues"] == [{"number": 7, "state": "open"}]
    assert context["observations"]["review"] is False
    assert "carried_current" not in context["observations"]
    assert merged.fixed not in prompt and "spot64bot[bot]" not in prompt
    assert (
        "| Findings whose lines the next push changed | 1 | 1 found on the same lines |" in report
    )
    assert "Recorded blocker 1 (same lines; next push: lines): sample:2: wrong" in report
    # Both sides' texts are shown, because the same place can hold another finding.
    assert "Replay blocker 1 (same lines): sample:1-3: still wrong" in report
    assert "Replay blocker 2 (**only in the replay**): other:1: a new one" in report
    assert "This run spent $0.50 of $10.00." in report
    # It posts nothing and leaves the recorded outcomes alone.
    assert not merged.fixture.gh.writes
    assert Outcomes(merged.fixture.queue).report() == before


def test_an_unmet_criterion_counts_as_in_a_live_review(merged: Merged) -> None:
    merged.session(verdict(receipt=receipt("unmet")))
    assert "Replay: changes_required" in merged.replay()


def second_pull(merged: Merged) -> str:
    """Record the same review for a second pull request."""
    with merged.fixture.queue.connect() as db:
        db.execute(
            "INSERT INTO reviews(repo,number,head,base,procedure,policy,model,verdict,url,created) "
            "SELECT repo,2,head,base,procedure,policy,model,verdict,url,created "
            "FROM reviews ORDER BY id LIMIT 1"
        )
    return f"{REPO}#2"


def test_no_review_starts_that_could_pass_the_limit_and_a_rerun_continues(merged: Merged) -> None:
    names = [PULL, second_pull(merged)]
    merged.session(verdict(receipt=receipt()), 0.5)
    report = merged.replay(3.4, *names)
    assert len(merged.prompts) == 1
    assert "1 of 2 reviews replayed. This run spent $0.50 of $3.40." in report
    assert "Stopped early: $0.50 of $3.40 is spent, and the next review may cost up to $3.00" in (
        report
    )
    # The finished review is not paid for twice.
    merged.session(verdict(receipt=receipt()), 0.7)
    report = merged.replay(3.0, *names)
    assert len(merged.prompts) == 2
    assert "2 of 2 reviews replayed. This run spent $0.70 of $3.00." in report


def test_a_limit_below_one_review_spends_nothing(merged: Merged) -> None:
    assert "0 of 1 reviews replayed. This run spent $0.00 of $2.99." in merged.replay(2.99)
    assert not merged.prompts


@pytest.mark.parametrize("cost", [None, 0, 0.2])
def test_a_stopped_or_unpriced_session_counts_as_its_whole_budget(
    merged: Merged, monkeypatch: pytest.MonkeyPatch, cost: float | None
) -> None:
    names = [PULL, second_pull(merged)]

    def stopped(*args: Any, record: Callable[[str, str], None], **kwargs: Any) -> str:
        merged.prompts.append(args[3])
        record(priced(verdict(), cost), "")
        if not cost:
            return priced(verdict(receipt=receipt()), cost)
        raise ReviewError("review stopped at the 1,800 s time limit")

    monkeypatch.setattr("bot.replay.invoke", stopped)
    report = merged.replay(5, *names)
    assert len(merged.prompts) == 1 and "This run spent $3.00 of $5.00." in report
    if cost:
        assert "The replay failed: review stopped at the 1,800 s time limit" in report
        # A failure is tried again on the next run.
        merged.replay(3)
        assert len(merged.prompts) == 2


def test_a_rate_limit_ends_the_run(merged: Merged) -> None:
    def limited() -> str:
        raise RateLimited

    merged.sessions.append(limited)
    report = merged.replay(10, PULL, second_pull(merged))
    assert len(merged.prompts) == 1 and "rate limit was reached" in report


def replace_sleep(monkeypatch: pytest.MonkeyPatch, sleep: Callable[[float], None]) -> None:
    """Only for the replay: `subprocess` also sleeps while it waits for Git."""
    monkeypatch.setattr("bot.replay.time", SimpleNamespace(sleep=sleep, monotonic=time.monotonic))


def test_live_reviews_go_first(merged: Merged, monkeypatch: pytest.MonkeyPatch) -> None:
    queue = merged.fixture.queue
    queue.ingest("live", "pull_request", event(HEAD), merged.fixture.cfg.repositories)
    job = queue.claim()
    assert job
    waited = threading.Event()

    def sleep(seconds: float) -> None:
        assert not merged.prompts
        waited.set()
        queue.finish(job, "done")

    replace_sleep(monkeypatch, sleep)
    merged.session(verdict(receipt=receipt()))
    merged.replay()
    assert waited.is_set() and len(merged.prompts) == 1


def test_a_live_review_that_arrives_while_the_replay_prepares_goes_first(
    merged: Merged, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue = merged.fixture.queue
    answers = iter([False, True, True, False, False])
    monkeypatch.setattr(queue, "reviews_waiting", lambda: next(answers))
    slept: list[float] = []
    replace_sleep(monkeypatch, slept.append)
    merged.session(verdict(receipt=receipt()))
    assert "1 of 1 reviews replayed" in merged.replay()
    assert slept and len(merged.prompts) == 1


def test_a_failed_cleanup_ends_the_run_with_a_report(merged: Merged) -> None:
    def broken() -> str:
        raise RuntimeError("review account process cleanup failed")

    merged.sessions.append(broken)
    report = merged.replay(10, PULL, second_pull(merged))
    assert len(merged.prompts) == 1 and "Stopped early: review account process cleanup" in report


def test_an_author_name_that_is_not_utf8_is_replayed(merged: Merged) -> None:
    fixture = merged.fixture
    fixture.git("reset", "-q", "--hard", merged.first)
    name = b"Jos\xe9"
    subprocess.run(
        [b"git", b"-C", str(fixture.work).encode(), b"-c", b"i18n.commitEncoding=binary"]
        + [b"-c", b"user.name=" + name, b"commit", b"-q", b"--allow-empty", b"-m", b"change"],
        check=True,
    )
    head = fixture.git("rev-parse", "HEAD")
    fixture.git("push", "-q", str(fixture.remote), f"{head}:refs/heads/old")
    with fixture.queue.connect() as db:
        db.execute("UPDATE reviews SET head=? WHERE id=1", (head,))
    merged.session(verdict(receipt=receipt()))
    assert "1 of 1 reviews replayed" in merged.replay()
    assert "Jos\ufffd" in merged.prompts[0]


@pytest.mark.parametrize(
    "name,message",
    [
        ("spot64#1", "expected"),
        ("elsewhere/spot64#1", "expected"),
        (f"{REPO}#9", "no finished review"),
    ],
)
def test_unusable_targets_are_refused_before_anything_runs(
    merged: Merged, name: str, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        merged.replay(10, PULL, name)
    assert not merged.prompts


def test_a_review_by_a_model_that_is_gone_is_refused(merged: Merged) -> None:
    merged.fixture.cfg = replace(merged.fixture.cfg, models=("other/model",))
    with pytest.raises(ValueError, match="no longer configured"):
        merged.replay()


def test_a_commit_that_is_gone_fails_that_review_only(merged: Merged) -> None:
    names = [PULL, second_pull(merged)]
    with merged.fixture.queue.connect() as db:
        db.execute("UPDATE reviews SET head=? WHERE number=1", (HEAD,))
    merged.session(verdict(receipt=receipt()))
    report = merged.replay(10, *names)
    assert "1 of 2 reviews replayed. This run spent $0.50" in report
    assert "The replay failed: CalledProcessError" in report


def test_the_first_finished_review_is_compared() -> None:
    reviews = [
        {"id": key, "repo": REPO, "number": 1, "verdict": state}
        for key, state in ((1, "error"), (2, "changes_required"), (3, "pass"))
    ]
    assert [r["id"] for r in targets([PULL, PULL], reviews)] == [2]


def place(path: str | None, line: int | None = None, end: int | None = None) -> dict[str, object]:
    return {"path": path, "line": line, "line_end": end or line}


@pytest.mark.parametrize(
    "one,other,expected",
    [
        (place("a", 5), place("a", 3, 5), "same lines"),
        (place("a", 5), place("a", 6), "same file"),
        (place("a"), place("a", 6), "same file"),
        (place("a", 5), place("b", 5), "not found"),
        (place(None), place(None), "not found"),
    ],
)
def test_findings_match_by_place(
    one: dict[str, object], other: dict[str, object], expected: str
) -> None:
    assert match(one, [other]) == expected == match(other, [one])


def test_finding_text_cannot_control_the_terminal_or_the_page() -> None:
    assert plain("a\x1b[2J\n# <b>@tom\u202e") == r"a\[2J # ＜b>＠tom"
    assert plain(r"![x](https://e.invalid) \[y](z)") == r"!\[x\](https://e.invalid) \\\[y\](z)"


def test_the_command_needs_a_limit(tmp_path: Path) -> None:
    command = ["replay-policy", str(tmp_path), PULL]
    for extra, message in (([], "--limit-usd"), (["--limit-usd", "nan"], "positive")):
        path = tmp_path / "bot.toml"
        path.write_text(Path("bot/config.example.toml").read_text())
        result = subprocess.run(
            [
                "uv",
                "run",
                "--frozen",
                "python",
                "-m",
                "bot",
                "--config",
                str(path),
                *command,
                *extra,
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 2 and message in result.stderr


def test_an_empty_comparison_still_reports(merged: Merged) -> None:
    run = Replay(merged.fixture.cfg, merged.fixture.queue, lambda *a: None, merged.policy, 1)
    text = comparison(merged.policy, [], [], {}, spent=run.spent, limit=1, stopped="interrupted")
    assert "Stopped early: interrupted." in text
