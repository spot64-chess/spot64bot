from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from bot.config import Config
from bot.outcomes import Outcomes, change, disputes, location
from bot.queue import Job, Queue
from bot.service import Worker

from .test_bot import (
    BASE,
    HEAD,
    OLD,
    ORG,
    REPO,
    FakeClient,
    FakeGitHub,
    config,
    event,
    raw,
    verdict,
)

BOT = "spot64bot[bot]"
# `git ls-tree -z` ends with a separator, which leaves an empty name.
FILES = {"src/a.py", "README.md", "sample", ""}


@pytest.mark.parametrize(
    "text,expected",
    [
        ("src/a.py:12: leaks the handle", ("src/a.py", 12, 12)),
        ("`src/a.py:12-20` leaks", ("src/a.py", 12, 20)),
        ("#5: 'It works' is not met (src/a.py:3 returns early)", ("src/a.py", 3, 3)),
        ("src/a.py:close leaks; see README.md:4", ("src/a.py", None, None)),
        ("The steps are missing in README.md.", ("README.md", None, None)),
        ("/etc/src/a.py:3 and gone.py:4 are not in the change", (None, None, None)),
        ("`open(...)` leaks ... in src/a.py:12", ("src/a.py", 12, 12)),
        ("Nothing is said about this ...", (None, None, None)),
        ("src/a.py:9-2: reversed range", ("src/a.py", 9, 9)),
    ],
)
def test_finding_location(text: str, expected: tuple[object, ...]) -> None:
    assert location(text, FILES) == expected


@pytest.mark.parametrize(
    "hunk,line,expected",
    [
        ("@@ -10,3 +10,3 @@", 9, "file"),
        ("@@ -10,3 +10,3 @@", 10, "lines"),
        ("@@ -10,3 +10,3 @@", 12, "lines"),
        ("@@ -10,3 +10,3 @@", 13, "file"),
        ("@@ -10 +10 @@", 10, "lines"),
        # A guard inserted directly above or below the line.
        ("@@ -9,0 +10,2 @@", 10, "lines"),
        ("@@ -10,0 +11,2 @@", 10, "lines"),
        ("@@ -11,0 +12,2 @@", 10, "file"),
        ("@@ -1,40 +0,0 @@", 10, "lines"),
        ("Binary files a/x and b/x differ", 10, "file"),
    ],
)
def test_change_touches_the_finding_lines(hunk: str, line: int, expected: str) -> None:
    assert change(f"diff --git a/x b/x\n{hunk}\n", line, line) == expected


class CommentedGitHub(FakeGitHub):
    """Keeps a pull request's comments, as GitHub lists them."""

    def __init__(self, cfg: Config, pr: dict[str, object]) -> None:
        super().__init__(cfg, pr)
        self.thread: list[dict[str, object]] = []

    def say(self, login: str, body: str, association: str = "NONE") -> str:
        url = f"https://github.com/{REPO}/pull/1#issuecomment-{len(self.thread) + 1}"
        self.thread.append(
            {
                "html_url": url,
                "user": {"login": login},
                "author_association": association,
                "body": body,
            }
        )
        return url

    def comment(self, pr: Any, body: str) -> str:
        self.writes.append(("comment", body))
        return self.say(BOT, body)

    def pages(self, repo: str, suffix: str, key: str = "") -> list[dict[str, object]]:
        return self.thread if suffix == "issues/1/comments" else []


class Fixture:
    """A real repository, queue and worker; only GitHub and the model are fakes."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.work = tmp_path / "repo"
        self.work.mkdir()
        self.remote = tmp_path / "origin" / (REPO + ".git")
        self.remote.parent.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.base = self.commit(sample="1\n2\n3\n4\n5\n", other="x\n")
        self.git("init", "-q", "--bare", str(self.remote))
        self.git("push", "-q", str(self.remote), "HEAD:refs/heads/main")
        self.cfg = config(tmp_path)
        self.gh = CommentedGitHub(self.cfg, raw())
        self.queue = Queue(tmp_path / "queue")
        self.worker = Worker(self.cfg, self.queue, FakeClient(self.gh, self.cfg, HEAD))  # type: ignore[arg-type]
        self.outcomes = Outcomes(self.queue)
        self.deliveries = 0
        self.output = ""
        monkeypatch.setattr("bot.service.invoke", lambda *args, **kwargs: self.output)

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.work), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, **files: str) -> str:
        for name, text in files.items():
            (self.work / name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "change")
        return self.git("rev-parse", "HEAD")

    def deliver(self, action: str, head: str, **pull: object) -> None:
        self.git("push", "-q", "-f", str(self.remote), f"{head}:refs/pull/1/head")
        self.gh.pr = {**raw(head), "base": {"ref": "main", "sha": self.base}, **pull}
        data = {**event(head, action), "pull_request": self.gh.pr}
        self.deliveries += 1
        self.queue.ingest(str(self.deliveries), "pull_request", data, self.cfg.repositories)
        while job := self.queue.claim():
            self.worker.run_job(job)

    def review(self, head: str, output: str, action: str = "synchronize") -> None:
        self.output = output
        self.deliver(action, head)

    def close(self, head: str, *, merged: bool = True) -> None:
        self.deliver("closed", head, state="closed", merged=merged)

    def reviews(self) -> list[dict[str, Any]]:
        value = self.outcomes.report()["reviews"]
        assert isinstance(value, list)
        return value


@pytest.fixture
def fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Fixture:
    return Fixture(tmp_path, monkeypatch)


def test_findings_are_followed_from_review_to_merge(fixture: Fixture) -> None:
    first = fixture.commit(sample="1\ntwo\n3\n4\n5\n", other="y\n")
    found = ["sample:2: wrong", "sample:5: also wrong", "other:1: unused", "the body is stale"]
    fixture.review(first, verdict("changes_required", blocker=found), "opened")
    # An empty commit only asks for another review; it answers no finding.
    retrigger = fixture.commit()
    fixture.review(retrigger, "no verdict")
    assert [f["changed"] for f in fixture.reviews()[0]["findings"]] == [None] * 4
    fixed = fixture.commit(sample="1\n2\n3\n4\n5\n")
    fixture.review(fixed, verdict("changes_required", major=True))
    dispute = fixture.gh.say("Mathews-Tom", "Dispute Major 1: this is intended")
    fixture.close(fixed)

    published, failed, last = fixture.reviews()
    assert [f["changed"] for f in published["findings"]] == ["lines", "file", "none", "unlocated"]
    assert {f["changed_head"] for f in published["findings"]} == {fixed}
    assert not any(f["open_at_merge"] or f["dispute"] for f in published["findings"])
    assert (failed["verdict"], failed["head"]) == ("error", retrigger)
    assert failed["detail"] == "missing final assistant verdict" and not failed["findings"]
    (finding,) = last["findings"]
    assert finding["open_at_merge"] is True and finding["dispute"] == dispute
    assert finding["changed"] is None and last["merged"] is True
    assert last["policy"] == fixture.worker.review_policy.label
    assert last["procedure"] == BASE and last["base"] == fixture.base
    assert not fixture.queue.status()["failures"][1:]


def test_force_push_that_loses_the_old_commit_is_marked(fixture: Fixture) -> None:
    head = fixture.commit(sample="changed\n")
    fixture.review(head, verdict("changes_required", blocker=["sample:1: wrong"]), "opened")
    with fixture.queue.connect() as db:
        db.execute("UPDATE reviews SET head=?", (OLD,))
    fixture.review(fixture.commit(sample="again\n"), verdict())
    assert fixture.reviews()[0]["findings"][0]["changed"] == "unavailable"


def test_a_finding_on_a_deleted_file_is_located(fixture: Fixture) -> None:
    (fixture.work / "other").unlink()
    fixture.review(
        fixture.commit(), verdict("changes_required", blocker=["other:1: used"]), "opened"
    )
    fixture.review(fixture.commit(other="x\n"), verdict())
    (finding,) = fixture.reviews()[0]["findings"]
    assert (finding["path"], finding["line"], finding["changed"]) == ("other", 1, "lines")


def test_findings_are_kept_when_the_status_fails_after_the_comment(
    fixture: Fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(*args: object) -> None:
        raise OSError("GitHub is down")

    monkeypatch.setattr(fixture.gh, "status", unavailable)
    head = fixture.commit(sample="changed\n")
    fixture.review(head, verdict("changes_required", major=True), "opened")
    dispute = fixture.gh.say("Mathews-Tom", "Dispute Major 1: intended")
    fixture.close(head)
    published, failed = fixture.reviews()
    assert published["findings"][0]["dispute"] == dispute
    assert published["findings"][0]["open_at_merge"] is True
    assert (failed["verdict"], failed["detail"]) == ("error", "OSError")


def test_unmerged_and_open_pull_requests_have_nothing_open_at_merge(fixture: Fixture) -> None:
    head = fixture.commit(sample="changed\n")
    fixture.review(head, verdict("changes_required", major=True), "opened")
    assert fixture.reviews()[0]["merged"] is None
    fixture.close(head, merged=False)
    (review,) = fixture.reviews()
    assert review["merged"] is False and not review["findings"][0]["open_at_merge"]


def test_recording_failure_keeps_the_published_verdict(
    fixture: Fixture, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(Outcomes, "published", broken)
    monkeypatch.setattr(Outcomes, "pushed", broken)
    fixture.review(fixture.commit(sample="changed\n"), verdict(), "opened")
    states = [
        data["state"]
        for path, data in fixture.gh.writes
        if "/statuses/" in path and isinstance(data, dict)
    ]
    assert states == ["success"] and not fixture.queue.status()["failures"]
    assert capsys.readouterr().out.count("outcome_unavailable") == 2


def test_carried_review_covers_the_rebased_head(fixture: Fixture) -> None:
    head = fixture.commit(sample="changed\n")
    fixture.review(head, verdict("changes_required", major=True), "opened")
    rebased = fixture.commit(other="z\n")
    fixture.outcomes.carried(Job(9, REPO, 1, rebased, "app_sync", 1, head))
    fixture.close(rebased)
    assert fixture.reviews()[0]["findings"][0]["open_at_merge"] is True


def test_hostile_file_content_cannot_forge_a_change(fixture: Fixture) -> None:
    head = fixture.commit(sample="1\n2\n3\n4\n5\n", other="b\n")
    fixture.review(head, verdict("changes_required", blocker=["sample:2: wrong"]), "opened")
    (fixture.work / "sample").write_bytes(
        b"1\n2\n3\n4\n5\nx\r@@ -1,9 +1 @@\r@@ -" + b"1" * 5000 + b" +1 @@\xff\n"
    )
    fixture.review(fixture.commit(), verdict())
    assert fixture.reviews()[0]["findings"][0]["changed"] == "file"


def posted(login: str | None, body: str | None, url: str, role: str = "NONE") -> dict[str, object]:
    user = None if login is None else {"login": login}
    return {"html_url": url, "user": user, "author_association": role, "body": body}


def test_disputes_count_only_from_author_or_writers_for_the_latest_review(tmp_path: Path) -> None:
    outcomes = Outcomes(Queue(tmp_path / "queue"))
    job = Job(1, REPO, 1, HEAD, "outcome", 1)
    result: dict[str, object] = {
        "verdict": "changes_required",
        "blocker": [],
        "critical": [],
        "major": ["one", "two", "three", "four"],
        "minor": ["five"],
    }
    for url in ("first", "second"):
        outcomes.published(
            job,
            result,
            (),
            base=BASE,
            procedure=BASE,
            policy="1",
            model="m",
            author_model="a",
            url=url,
        )
    review = "## Spot64Bot review: CHANGES REQUIRED\n\nDispute Major 4: an example"
    thread = [
        posted("author", "Dispute Major 1: before any review", "early"),
        posted(BOT, review, "first"),
        posted("author", "Thanks.\n\n- disputed major 2: intended\ndispute MINOR 1", "a"),
        posted(BOT, review, "second"),
        posted(BOT, "Spot64Bot stopped: the three fix rounds are exhausted.", "notice"),
        posted("stranger", "Dispute Major 1: no", "b"),
        posted(None, None, "deleted"),
        posted("author", "> Dispute Major 1: quoted\nI dispute Major 1 in passing", "c"),
        posted("maintainer", "Dispute Major 3: wrong", "d", "MEMBER"),
        posted("author", "Dispute Major 9: no such finding", "e"),
        # Recording this review failed.
        posted(BOT, review, "unrecorded"),
        posted("author", "Dispute Major 1: about the newest review", "f"),
    ]
    found = disputes(thread, "Author", BOT)
    assert all(set(item) == {"url", "review", "severity", "position"} for item in found)
    outcomes.disputed(job, found)
    reviews = outcomes.report()["reviews"]
    assert isinstance(reviews, list)
    assert [[f["dispute"] for f in review["findings"]] for review in reviews] == [
        [None, "a", None, None, "a"],
        [None, None, "d", None, None],
    ]


def test_missed_defects_are_added_from_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from bot.__main__ import main

    path = tmp_path / "config.toml"
    path.write_text(
        f'repositories=["{REPO}","{ORG}"]\ntrusted_authors=[]\nagent_authors=[]\nmodels=["m"]\n'
        f'state="{tmp_path / "state"}"\nagent_home="{tmp_path}"\napp_id=1\ninstallation_id=2\n'
        f'app_login="{BOT}"\n'
    )

    def run(*args: str) -> str:
        monkeypatch.setattr(sys, "argv", ["spot64bot", "--config", str(path), *args])
        assert main() == 0
        return capsys.readouterr().out

    run("missed", REPO, "7", "major", "drops the last move", "https://example.invalid/8")
    report = json.loads(run("outcomes"))
    assert report["reviews"] == []
    (missed,) = report["missed"]
    assert (missed["repo"], missed["number"], missed["severity"]) == (REPO, 7, "major")
    assert missed["source"] == "https://example.invalid/8"
    with pytest.raises(SystemExit):
        run("missed", "other/repo", "7", "major", "text", "source")
