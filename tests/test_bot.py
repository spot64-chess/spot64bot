from __future__ import annotations

import hashlib
import hmac
import json
import os
import pwd
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import replace
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from bot.config import Config, scrubbed_env, secret
from bot.github import GitHub
from bot.isolation import (
    agent_command,
    remove_checkout,
    review_identity,
    share_worktree,
    terminate_reviewer,
)
from bot.policy import Pull, codeowners, decide
from bot.proxy import Audit, Proxy, signature
from bot.queue import Job, Queue, route
from bot.review import (
    Cancelled,
    RateLimited,
    ReviewError,
    Worktrees,
    build_receipt,
    invoke,
    model_order,
    parse_verdict,
)
from bot.service import Worker, webhook_handler, webhook_valid

REPO = "spot64-chess/spot64"
ORG = "spot64-chess/.github"
HEAD, OLD, BASE = "a" * 40, "b" * 40, "c" * 40


def config(tmp_path: Path) -> Config:
    return Config(
        frozenset({REPO, ORG}),
        frozenset({"mathews-tom"}),
        frozenset({"mathews-tom"}),
        ("anthropic/claude-opus-5-5", "openai-codex/gpt-6.2-sol"),
        tmp_path,
        tmp_path,
        "omp",
        0,
        0,
        2,
        10,
        1,
        1,
        2,
        "spot64bot[bot]",
        "https://fake.invalid",
        str(tmp_path / "origin"),
        False,
        "test",
        bound=frozenset({REPO, ORG}),
    )


def raw(head: str = HEAD, *, fork: bool = False, association: str = "OWNER") -> dict[str, object]:
    return {
        "number": 1,
        "head": {
            "sha": head,
            "ref": "feat/1-test",
            "repo": {"full_name": "fork/spot64" if fork else REPO},
        },
        "base": {"ref": "main", "sha": BASE},
        "user": {"login": "Mathews-Tom"},
        "author_association": association,
        "draft": False,
        "state": "open",
        "body": "",
        "node_id": "PR1",
        "auto_merge": None,
        "changed_files": 1,
    }


def event(head: str, action: str = "opened", **extra: object) -> dict[str, object]:
    return {"action": action, "repository": {"full_name": REPO}, "pull_request": raw(head), **extra}


def test_webhook_signature_dedupe_and_supersession(tmp_path: Path) -> None:
    payload = json.dumps(event(OLD)).encode()
    sig = "sha256=" + hmac.new(b"key", payload, hashlib.sha256).hexdigest()
    assert webhook_valid("key", payload, sig)
    assert not webhook_valid("key", payload, sig + "0")
    assert not webhook_valid("key", payload, "")
    q = Queue(tmp_path / "q")
    allow = frozenset({REPO})
    assert q.ingest("old", "pull_request", event(OLD), allow)
    assert not q.ingest("old", "pull_request", event(OLD), allow)
    first = q.claim()
    assert first and first.head == OLD
    assert q.ingest("new", "pull_request", event(HEAD, "synchronize", before=OLD), allow)
    assert q.cancelled(first)
    new = q.claim()
    assert new and new.head == HEAD
    assert q.ingest(
        "other", "pull_request", {**event(HEAD), "repository": {"full_name": "elsewhere/x"}}, allow
    )
    assert q.claim() is None


def test_routes() -> None:
    assert route("pull_request", event(HEAD)) == [(1, HEAD, "review")]
    assert route("pull_request", event(HEAD, "edited")) == []
    draft = raw()
    draft["draft"] = True
    assert route("pull_request", {"action": "opened", "pull_request": draft}) == []
    assert route("pull_request", {"action": "converted_to_draft", "pull_request": draft}) == [
        (1, HEAD, "cancel")
    ]
    assert route("pull_request_review", {"action": "submitted", "pull_request": raw()}) == [
        (1, HEAD, "policy")
    ]
    for name in ("check_run", "check_suite", "workflow_run"):
        value: dict[str, object] = {"action": "completed", name: {"pull_requests": [raw()]}}
        assert route(name, value) == [(1, HEAD, "policy")]
        assert route(name, {**value, "action": "requested"}) == []


def verdict(
    state: str = "pass",
    *,
    outside: bool = False,
    should_fix: bool = False,
    receipt: object | None = None,
    blocking: list[str] | None = None,
    issues_unmet: list[str] | None = None,
) -> str:
    value: dict[str, object] = {
        "verdict": state,
        "blocking": (["a defect"] if state == "blocking" else []) if blocking is None else blocking,
        "should_fix": ["answer this"] if should_fix else [],
        "issues_unmet": issues_unmet or [],
        "suggestions": [],
        "checked_fine": [],
        "checks_run": [] if outside else ["git diff: inspected"],
        "limitations": [],
        "receipt": {"linked_issues": []} if receipt is None else receipt,
    }
    text = "```json\n" + json.dumps(value) + "\n```"
    return "\n".join(
        json.dumps(e)
        for e in [
            {
                "type": "message_end",
                "message": {"role": "assistant", "content": [{"type": "text", "text": text}]},
            },
            {"type": "agent_end"},
        ]
    )


def test_verdict_final_message_only() -> None:
    assert parse_verdict(verdict())["verdict"] == "pass"
    assert parse_verdict(verdict("blocking"))["verdict"] == "blocking"
    for bad in (
        "garbage",
        verdict().replace('"agent_end"', '"agent_start"'),
        verdict().replace("assistant", "toolResult"),
        verdict().replace("pass", "accept"),
        verdict("blocking").replace("a defect", ""),
        verdict(blocking=["unexpected"]),
        verdict("blocking", blocking=[]),
        verdict(issues_unmet=["not met"]),
    ):
        with pytest.raises(ReviewError):
            parse_verdict(bad)


def test_merge_policy_all_independent_guards() -> None:
    pr = Pull.from_api(REPO, raw())
    args: dict[str, Any] = dict(
        expected=HEAD,
        trusted=frozenset({"mathews-tom"}),
        gate=True,
        review=True,
        owned=False,
        owners=(),
        changes_requested=False,
    )
    assert decide(pr, **args).enable
    changes: tuple[dict[str, Any], ...] = (
        {"expected": OLD},
        {"trusted": frozenset()},
        {"gate": False},
        {"review": False},
        {"owned": True},
        {"changes_requested": True},
        {"should_fix_pending": True},
    )
    for change in changes:
        assert not decide(pr, **(args | change)).enable
    for variant in (
        replace(pr, draft=True),
        replace(pr, open=False),
        replace(pr, head_repo="fork/repo"),
        replace(pr, association="CONTRIBUTOR"),
        replace(pr, base="release/1.0"),
        replace(pr, base="stacked"),
        replace(pr, branch="main"),
        replace(pr, branch="release/1.0"),
    ):
        assert not decide(variant, **args).enable


def test_codeowners_anchored_and_globs() -> None:
    source = (
        "/scripts/ @Tom\n*.py @team\n/docs/**/special?.md @owner\n/scripts/private.py @specific"
    )
    assert codeowners(source, ["scripts/sub/a.md"]) == (True, ("@Tom",))
    assert codeowners(source, ["sub/scripts/a.md"]) == (False, ())
    assert codeowners(source, ["nested/test.py"]) == (True, ("@team",))
    assert codeowners(source, ["scripts/private.py"]) == (True, ("@specific",))
    assert codeowners(source, ["docs/special1.md", "docs/a/b/special2.md"]) == (True, ("@owner",))
    assert codeowners(source, ["docs/special12.md"]) == (False, ())
    assert codeowners("/foo @a\n/foo/bar @b", ["foo/bar"]) == (True, ("@b",))
    assert codeowners("/scripts/ @A\n", ["Scripts/a"]) == (False, ())
    assert codeowners("/scripts/ @A\n/scripts/free", "scripts/free".split()) == (True, ())


def test_proxy_authentication_and_audit(tmp_path: Path) -> None:
    audit = Audit(tmp_path / "audit")
    now = str(int(time.time()))
    nonce = "1" * 32
    body = b"example"
    signed = signature("fake", now, nonce, body)
    assert not audit.authenticate("fake", now, nonce, "bad", body)
    assert not audit.authenticate("wrong", now, nonce, signed, body)
    assert not audit.authenticate("fake", now, nonce, signed, b"changed")
    for offset in (-31, 31):
        skew = str(int(now) + offset)
        assert not audit.authenticate(
            "fake", skew, nonce, signature("fake", skew, nonce, body), body
        )
    malformed = "bad-nonce"
    assert not audit.authenticate(
        "fake", now, malformed, signature("fake", now, malformed, body), body
    )
    near = str(int(now) - 29)
    near_nonce = "2" * 32
    assert audit.authenticate(
        "fake", near, near_nonce, signature("fake", near, near_nonce, body), body
    )
    assert audit.authenticate("fake", now, nonce, signed, body)
    assert not audit.authenticate("fake", now, nonce, signed, body)
    audit.record("comment", REPO, 1, HEAD, "success")
    assert set(audit.tail()[0]) == {"id", "ts", "operation", "repo", "number", "head", "outcome"}


class FakeGitHub(GitHub):
    def __init__(self, cfg: Config, pr: dict[str, object]) -> None:
        self.config = cfg
        self.pr = pr
        self.writes: list[tuple[str, object]] = []
        self.obs: dict[str, object] = {
            "gate": True,
            "review": True,
            "owned": False,
            "owners": [],
            "changes_requested": False,
            "should_fix_pending": False,
        }

    def pull(self, repo: str, number: int) -> dict[str, object]:
        return self.pr

    def observations(self, pr: Pull, data: dict[str, object]) -> dict[str, object]:
        return self.obs

    def contents(self, repo: str, path: str, ref: str) -> str | None:
        return None

    def token(self) -> str:
        return "synthetic-test-only"

    def comment(self, pr: Pull, body: str) -> str:
        self.writes.append(("comment", body))
        return "https://fake.invalid/comment"

    def request(self, method: str, path: str, data: object = None, *, token: str = "") -> object:
        if "/statuses/" in path:
            assert isinstance(data, dict)
            self.obs.update(
                review=data["state"] == "success",
                review_state=data["state"],
                should_fix_pending="; should-fix" in str(data["description"]),
            )
        self.writes.append((path, data))
        return {"data": {"mutation": {}}}


def rpc(op: str, **args: object) -> dict[str, object]:
    return {"op": op, "repo": REPO, "number": 1, "head": HEAD, "args": args}


def test_proxy_exact_status_and_merge_guards(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    gh = FakeGitHub(cfg, raw())
    audit = Audit(tmp_path / "audit")
    proxy = Proxy(cfg, gh, audit)
    secret = "sensitive-body-example"
    proxy.execute(rpc("comment", body=secret))
    proxy.execute(
        rpc("status", state="success", description="pass", url="https://fake.invalid/comment")
    )
    assert gh.writes[1][0].endswith("/statuses/" + HEAD)
    assert gh.writes[1][1] == {
        "context": "spot64/review",
        "state": "success",
        "description": "pass",
        "target_url": "https://fake.invalid/comment",
    }
    assert secret not in json.dumps(audit.tail())
    proxy.execute(rpc("enable"))
    mutation = gh.writes[-1][1]
    assert isinstance(mutation, dict)
    assert "expectedHeadOid" in mutation["query"] and "SQUASH" in mutation["query"]
    assert mutation["variables"] == {"id": "PR1", "head": HEAD}
    for key, value in [
        ("gate", False),
        ("review", False),
        ("owned", True),
        ("changes_requested", True),
        ("should_fix_pending", True),
    ]:
        before = len(gh.writes)
        gh.obs[key] = value
        with pytest.raises(PermissionError):
            proxy.execute(rpc("enable"))
        assert len(gh.writes) == before
        gh.obs[key] = not value
    for data in (
        rpc("arbitrary"),
        rpc("push", commit=OLD),
        {**rpc("status"), "head": OLD},
        {**rpc("comment", body="test"), "repo": "elsewhere/repo"},
    ):
        with pytest.raises(PermissionError):
            proxy.execute(data)


@pytest.mark.parametrize("fork,association", [(True, "OWNER"), (False, "CONTRIBUTOR")])
def test_outsider_read_only_status_at_proxy(tmp_path: Path, fork: bool, association: str) -> None:
    cfg = config(tmp_path)
    gh = FakeGitHub(cfg, raw(fork=fork, association=association))
    proxy = Proxy(cfg, gh, Audit(tmp_path / "audit"))
    proxy.execute(rpc("comment", body="review"))
    proxy.execute(rpc("status", state="success", description="pass", url=""))
    for op in ("enable", "owners", "push"):
        with pytest.raises(PermissionError):
            proxy.execute(rpc(op))
    assert [op for op, _ in gh.writes] == ["comment", f"/repos/{REPO}/statuses/{HEAD}"]


def test_fix_cap_and_model_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    q = Queue(tmp_path / "queue")
    assert [q.fix_round(REPO, 1) for _ in range(5)] == [1, 2, 3, None, None]
    models = config(tmp_path).models
    assert model_order(models, "Authored by claude-opus-5-5") == (models[1], models[0])
    assert model_order(models, "Authored by Claude Opus 5.5") == (models[1], models[0])
    for key in (
        "SPOT64_BOT_KEY_PATH",
        "SPOT64_BOT_PROXY_SECRET",
        "SPOT64_BOT_WEBHOOK_SECRET",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "SSH_AUTH_SOCK",
        "PI_CODING_AGENT_DIR",
    ):
        monkeypatch.setenv(key, "secret")
        assert key not in scrubbed_env(tmp_path)


class FakeClient:
    def __init__(self, gh: FakeGitHub, cfg: Config, head: str) -> None:
        self.proxy = Proxy(cfg, gh, Audit(cfg.state / "audit"))
        self.head = head

    def call(
        self, operation: str, repo: str, number: int = 0, head: str = "", **args: object
    ) -> object:
        if operation == "procedure":
            return {"commit": BASE, "text": "Review carefully."}
        if operation == "commits":
            return [{"commit": {"message": "test"}}]
        if operation == "issue":
            return {
                "html_url": f"https://github.com/{repo}/issues/{number}",
                "body": "Acceptance: sample contains two.",
            }
        return self.proxy.execute(
            {"op": operation, "repo": repo, "number": number, "head": head, "args": args}
        )


def local_fixture(tmp_path: Path) -> tuple[str, str]:
    work = tmp_path / "repo"
    work.mkdir()

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(work), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-b", "main")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    (work / "sample").write_text("one\n")
    git("add", "sample")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")
    git("checkout", "-b", "feat/1-test")
    (work / "sample").write_text("two\n")
    git("commit", "-am", "head")
    head = git("rev-parse", "HEAD")
    git("update-ref", "refs/pull/1/head", head)
    destination = tmp_path / "origin" / REPO
    destination.parent.mkdir(parents=True)
    git("clone", "--mirror", str(work), str(destination) + ".git")
    return base, head


@pytest.mark.parametrize("bound", [True, False])
def test_offline_worker_rate_limit_fallback_and_exact_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bound: bool
) -> None:
    monkeypatch.setattr("bot.review.agent_command", lambda cfg, args: args)
    base, head = local_fixture(tmp_path)
    exe = tmp_path / "fake-omp"
    exe.write_text(
        '#!/usr/bin/env python3\nimport sys\nif "anthropic/claude-opus-5-5" in sys.argv:\n'
        ' print("429 quota exceeded",file=sys.stderr); sys.exit(1)\nprint('
        + repr(verdict())
        + ")\n"
    )
    exe.chmod(0o700)
    cfg = replace(
        config(tmp_path), omp=str(exe), bound=frozenset({REPO, ORG}) if bound else frozenset()
    )
    item = raw(head)
    item["base"] = {"ref": "main", "sha": base}
    if not bound:
        item["auto_merge"] = {"enabled": True}
    gh = FakeGitHub(cfg, item)
    client = FakeClient(gh, cfg, head)
    queue = Queue(tmp_path / "queue")
    queue.ingest("delivery", "pull_request", event(head), cfg.repositories)
    job = queue.claim()
    assert job
    worker = Worker(cfg, queue, client)  # type: ignore[arg-type]
    worker.run_job(job)
    assert not queue.status()["failures"]
    assert any("openai-codex/gpt-6.2-sol" in str(data) for op, data in gh.writes if op == "comment")
    assert any(op.endswith("/statuses/" + head) for op, _ in gh.writes)
    assert not any((tmp_path / "worktrees").iterdir())
    if not bound:
        assert not any(op == "/graphql" for op, _ in gh.writes)


def test_outside_worker_runs_without_tools_and_posts_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bot.review.agent_command", lambda cfg, args: args)
    base, head = local_fixture(tmp_path)
    exe = tmp_path / "fake-omp"
    exe.write_text(
        "#!/usr/bin/env python3\nimport sys\nassert '--tools' not in sys.argv\n"
        + "print("
        + repr(verdict(outside=True))
        + ")\n"
    )
    exe.chmod(0o700)
    cfg = replace(config(tmp_path), omp=str(exe))
    item = raw(head, fork=True)
    item["base"] = {"ref": "main", "sha": base}
    gh = FakeGitHub(cfg, item)
    queue = Queue(tmp_path / "queue")
    queue.ingest("delivery", "pull_request", event(head), cfg.repositories)
    job = queue.claim()
    assert job
    Worker(cfg, queue, FakeClient(gh, cfg, head)).run_job(job)  # type: ignore[arg-type]
    assert not queue.status()["failures"]
    assert [op for op, _ in gh.writes] == ["comment", f"/repos/{REPO}/statuses/{head}"]
    assert "Read-only" in str(gh.writes[0][1])
    assert isinstance(gh.writes[1][1], dict) and gh.writes[1][1]["state"] == "success"


def test_http_webhook_rejects_unsigned_and_deduplicates(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    queue = Queue(tmp_path / "queue")
    server = ThreadingHTTPServer(("127.0.0.1", 0), webhook_handler(queue, cfg, "fake-key"))
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        payload = json.dumps(event(HEAD)).encode()
        valid = "sha256=" + hmac.new(b"fake-key", payload, hashlib.sha256).hexdigest()

        def send(sig: str | None) -> int:
            headers = {"X-GitHub-Delivery": "fake-delivery", "X-GitHub-Event": "pull_request"}
            if sig is not None:
                headers["X-Hub-Signature-256"] = sig
            request = Request(
                f"http://127.0.0.1:{server.server_port}/webhook/github",
                data=payload,
                headers=headers,
            )
            try:
                with urlopen(request, timeout=2) as response:
                    return int(response.status)
            except HTTPError as exc:
                return exc.code

        assert send(None) == 401
        assert send("sha256=bad") == 401
        assert send(valid) == 202
        assert send(valid) == 200
        first = queue.claim()
        assert first is not None and first.head == HEAD
        assert queue.claim() is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_enabled_fix_push_imports_only_signed_child_commit(tmp_path: Path) -> None:
    base, head = local_fixture(tmp_path)
    cfg = replace(config(tmp_path), fix_enabled=True)
    item = raw(head)
    item["base"] = {"ref": "main", "sha": base}
    gh = FakeGitHub(cfg, item)
    gh.obs.update(review=False, review_state="failure")
    proxy = Proxy(cfg, gh, Audit(tmp_path / "audit"))
    pr = Pull.from_api(REPO, item)
    trees = Worktrees(cfg)
    with trees.checkout(pr) as work:
        (work / "sample").write_text("fixed\n")
        commit = trees.fix_commit(work, pr)
        assert commit
        proxy.execute({**rpc("push", commit=commit), "head": head})
    origin = tmp_path / "origin" / (REPO + ".git")
    observed = subprocess.run(
        ["git", "-C", str(origin), "rev-parse", "refs/heads/feat/1-test"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert observed == commit
    assert (
        subprocess.run(
            ["git", "-C", str(origin), "rev-parse", f"{commit}^"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        == head
    )
    assert (
        "Signed-off-by: Spot64Bot"
        in subprocess.run(
            ["git", "-C", str(origin), "show", "-s", "--format=%B", commit],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert not (tmp_path / "worktrees" / f"spot64-1-{head}").exists()
    proxy.audit.record("push", REPO, 1, head, "attempt")
    proxy.audit.record("push", REPO, 1, head, "attempt")
    with pytest.raises(PermissionError, match="proxy fix-round limit reached"):
        proxy.execute({**rpc("push", commit=commit), "head": head})


def test_github_observations_bind_gate_review_and_codeowners_to_head(tmp_path: Path) -> None:
    class Observations(GitHub):
        def __init__(self) -> None:
            self.config = config(tmp_path)
            self.check_head = HEAD
            self.creator = self.config.app_login
            self.description = "pass"
            self.filename = "src/module.py"
            self.previous = "docs/old.md"

        def get(self, repo: str, suffix: str) -> object:
            if suffix.startswith("pulls/1/files"):
                return [{"filename": self.filename, "previous_filename": self.previous}]
            if suffix.startswith(f"commits/{HEAD}/check-runs"):
                return {
                    "check_runs": [
                        {"name": "Gate", "head_sha": self.check_head, "conclusion": "success"}
                    ]
                }
            if suffix.startswith(f"commits/{HEAD}/statuses"):
                return [
                    {
                        "context": "spot64/review",
                        "state": "success",
                        "creator": {"login": self.creator},
                        "description": self.description,
                    }
                ]
            if suffix.startswith("pulls/1/reviews"):
                return []
            raise AssertionError(suffix)

        def contents(self, repo: str, path: str, ref: str) -> str | None:
            assert ref == BASE
            return "/protected/ @Tom" if path == ".github/CODEOWNERS" else None

    gh = Observations()
    pr = Pull.from_api(REPO, raw())
    good = gh.observations(pr, raw())
    assert good["gate"] and good["review"] and not good["owned"]
    gh.check_head = OLD
    assert not gh.observations(pr, raw())["gate"]
    gh.check_head = HEAD
    gh.creator = "Mathews-Tom"
    assert not gh.observations(pr, raw())["review"]
    gh.creator = gh.config.app_login
    gh.description = "pass; should-fix (procedure abc1234)"
    assert gh.observations(pr, raw())["should_fix_pending"]
    gh.filename = "protected/test.py"
    owned = gh.observations(pr, raw())
    assert owned["owned"] and owned["owners"] == ["@Tom"]
    gh.filename = "src/module.py"
    gh.previous = "protected/old.py"
    assert gh.observations(pr, raw())["owned"]
    with pytest.raises(ValueError, match="incomplete changed-file inventory"):
        gh.observations(pr, {**raw(), "changed_files": 2})


def test_reviewer_identity_and_private_secret_fail_closed(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    with pytest.raises(RuntimeError, match="separate review_user"):
        agent_command(cfg, ["omp"])
    same = pwd.getpwuid(os.geteuid())
    with pytest.raises(RuntimeError, match="separate unprivileged"):
        review_identity(replace(cfg, review_user=same.pw_name, workspace=tmp_path))
    path = tmp_path / "SYNTHETIC_SECRET"
    path.write_text("fixture-only")
    path.chmod(0o600)
    assert secret(path.name, tmp_path) == "fixture-only"
    path.chmod(0o644)
    with pytest.raises(RuntimeError, match="owner-private"):
        secret(path.name, tmp_path)
    path.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(RuntimeError):
        secret(link.name, tmp_path)


def test_rate_limit_ignores_diff_and_tool_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bot.review.agent_command", lambda cfg, args: args)
    exe = tmp_path / "fake-omp"

    def output(event: dict[str, object]) -> None:
        exe.write_text("#!/usr/bin/env python3\nprint(" + repr(json.dumps(event)) + ")\n")
        exe.chmod(0o700)

    cfg = replace(config(tmp_path), omp=str(exe))
    output(
        {
            "type": "message_end",
            "message": {
                "role": "toolResult",
                "content": [{"type": "text", "text": "PR diff mentions 429 rate limit"}],
            },
        }
    )
    with pytest.raises(ReviewError, match="missing final assistant verdict"):
        invoke(cfg, cfg.models[0], tmp_path, "fake diff: 429", lambda: False, outside=False)
    output(
        {
            "type": "message_end",
            "message": {
                "role": "assistant",
                "stopReason": "error",
                "errorMessage": "429 quota exceeded",
            },
        }
    )
    with pytest.raises(RateLimited):
        invoke(cfg, cfg.models[0], tmp_path, "fixture", lambda: False, outside=False)


def test_proxy_rejects_invalid_write_fields_and_closed_or_draft(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    gh = FakeGitHub(cfg, raw())
    proxy = Proxy(cfg, gh, Audit(tmp_path / "audit"))
    with pytest.raises(PermissionError, match="invalid status state"):
        proxy.execute(rpc("status", state="arbitrary", description="test", url=""))
    with pytest.raises(PermissionError, match="no CODEOWNERS paths"):
        proxy.execute(rpc("owners"))
    for change in ({"draft": True}, {"state": "closed"}):
        gh.pr = {**raw(), **change}
        with pytest.raises(PermissionError, match="not open and ready"):
            proxy.execute(rpc("comment", body="must not post"))
    gh.pr = raw("x" * 40)
    with pytest.raises(PermissionError, match="invalid reviewed head"):
        proxy.execute({**rpc("comment", body="must not post"), "head": "x" * 40})
    assert not gh.writes


@pytest.mark.parametrize("bound", [True, False])
def test_synchronize_disables_before_review_can_be_claimed(tmp_path: Path, bound: bool) -> None:
    cfg = replace(config(tmp_path), bound=frozenset({REPO}) if bound else frozenset())
    queue = Queue(tmp_path / "queue")
    queue.ingest("old", "pull_request", event(OLD), cfg.repositories)
    old_job = queue.claim()
    assert old_job and old_job.head == OLD
    gh = FakeGitHub(cfg, {**raw(), "auto_merge": {"enabled": True}})

    class ImmediateClient(FakeClient):
        fail = False

        def call(
            self, operation: str, repo: str, number: int = 0, head: str = "", **args: object
        ) -> object:
            if operation == "disable":
                assert queue.claim() is None
                if self.fail:
                    raise OSError("fixture proxy unavailable")
            return super().call(operation, repo, number, head, **args)

    client = ImmediateClient(gh, cfg, HEAD)
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        webhook_handler(queue, cfg, "key", client),  # type: ignore[arg-type]
    )
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        payload = json.dumps(event(HEAD, "synchronize", before=OLD)).encode()
        sig = "sha256=" + hmac.new(b"key", payload, hashlib.sha256).hexdigest()

        def send() -> int:
            request = Request(
                f"http://127.0.0.1:{server.server_port}/webhook/github",
                data=payload,
                headers={
                    "X-GitHub-Delivery": "sync",
                    "X-GitHub-Event": "pull_request",
                    "X-Hub-Signature-256": sig,
                },
            )
            try:
                with urlopen(request, timeout=3) as response:
                    return int(response.status)
            except HTTPError as exc:
                return exc.code

        client.fail = True
        if bound:
            assert send() == 503 and not queue.delivery_seen("sync")
            client.fail = False
            assert send() == 202
            assert len(gh.writes) == 1 and gh.writes[0][0] == "/graphql"
            assert "disablePullRequestAutoMerge" in str(gh.writes[0][1])
        else:
            assert send() == 202 and not gh.writes
        assert queue.cancelled(old_job)
        assert send() == 200 and len(gh.writes) == int(bound)
        new = queue.claim()
        assert new and new.head == HEAD
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("valid", [True, False])
def test_worker_receipt_diagnostics_and_should_fix_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, valid: bool
) -> None:
    monkeypatch.setattr("bot.review.agent_command", lambda cfg, args: args)
    base, head = local_fixture(tmp_path)
    mapping: dict[str, object] = {
        "linked_issues": [
            {
                "index": 1,
                "criteria": [
                    {
                        "criterion": "sample contains two",
                        "outcome": "met",
                        "evidence": ["check-1" if valid else "missing"],
                    }
                ],
            }
        ]
    }
    transcript = verdict(should_fix=True, receipt=mapping)
    exe = tmp_path / "fake-omp"
    exe.write_text("#!/usr/bin/env python3\nprint(" + repr(transcript) + ")\n")
    exe.chmod(0o700)
    cfg = replace(config(tmp_path), omp=str(exe))
    item = raw(head)
    item["base"] = {"ref": "main", "sha": base}
    item["body"] = "Closes #1"
    gh = FakeGitHub(cfg, item)
    queue = Queue(tmp_path / "queue")
    queue.ingest("delivery", "pull_request", event(head), cfg.repositories)
    job = queue.claim()
    assert job
    Worker(cfg, queue, FakeClient(gh, cfg, head)).run_job(job)  # type: ignore[arg-type]
    report = queue.status()
    attempts = report["transcripts"]
    assert isinstance(attempts, list) and len(attempts) == 1
    assert Path(attempts[0]["stdout_path"]).read_text().strip() == transcript
    statuses = [data for path, data in gh.writes if path.endswith("/statuses/" + head)]
    assert len(statuses) == 1 and isinstance(statuses[0], dict)
    if valid:
        assert statuses[0]["state"] == "success"
        assert "; should-fix" in statuses[0]["description"]
        assert not attempts[0]["receipt_problems"] and not report["failures"]
        assert any("Review receipt" in str(data) for op, data in gh.writes if op == "comment")
    else:
        assert statuses[0]["state"] == "error"
        assert "evidence reference missing" in statuses[0]["description"]
        assert any("evidence reference missing" in p for p in attempts[0]["receipt_problems"])
        assert report["failures"]
    assert not any(op == "/graphql" for op, _ in gh.writes)


def test_receipt_controller_binds_identity_and_linked_url() -> None:
    job = Job(1, REPO, 1, HEAD, "review", 1)
    result = parse_verdict(
        verdict(
            receipt={
                "linked_issues": [
                    {
                        "index": 1,
                        "criteria": [
                            {"criterion": "test", "outcome": "met", "evidence": ["check-1"]}
                        ],
                    }
                ]
            }
        )
    )
    url = f"https://github.com/{REPO}/issues/8"
    receipt, problems = build_receipt(job, result, {url}, outside=False, diff_chars=20)
    assert not problems and receipt["repository"] == REPO and receipt["reviewed_head"] == HEAD
    assert receipt["linked_issues"] == [
        {"url": url, "criteria": [{"criterion": "test", "outcome": "met", "evidence": ["check-1"]}]}
    ]


def test_push_guard_variants_and_bad_commit_evidence(tmp_path: Path) -> None:
    base, head = local_fixture(tmp_path)
    cfg = replace(config(tmp_path), fix_enabled=True)
    item = raw(head)
    item["base"] = {"ref": "main", "sha": base}
    gh = FakeGitHub(cfg, item)
    obs: dict[str, object] = {"owned": False, "review_state": "failure"}
    pr = Pull.from_api(REPO, item)
    proxy = Proxy(cfg, gh, Audit(tmp_path / "audit"))
    for variant in (
        replace(pr, head_repo="fork/x"),
        replace(pr, author="not-trusted"),
        replace(pr, base="release/1"),
        replace(pr, branch="main"),
        replace(pr, branch="release/1"),
        replace(pr, branch="bad branch"),
    ):
        with pytest.raises(PermissionError, match="fix push not allowed"):
            proxy.push(variant, OLD, obs)
    for observations in ({**obs, "owned": True}, {**obs, "review_state": "success"}):
        with pytest.raises(PermissionError, match="fix push not allowed"):
            proxy.push(pr, OLD, observations)
    with pytest.raises(PermissionError, match="fix push not allowed"):
        Proxy(replace(cfg, fix_enabled=False), gh, proxy.audit).push(pr, OLD, obs)
    with pytest.raises(PermissionError, match="fix push not allowed"):
        Proxy(replace(cfg, agents=frozenset()), gh, proxy.audit).push(pr, OLD, obs)
    trees = Worktrees(cfg)
    with trees.checkout(pr) as work:
        bundle = work.parent.parent / f"spot64-1-{head}.bundle"
        (work / "sample").write_text("fix\n")
        trees.git(work, "add", "sample")
        tree = trees.git(work, "write-tree").strip()
        for parent, message, expected in (
            (head, "unsigned", "fix missing DCO sign-off"),
            (
                base,
                "wrong parent\n\nSigned-off-by: Fixture <fixture@example.invalid>",
                "fix must be one commit directly on reviewed head",
            ),
        ):
            commit = trees.git(
                work,
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit-tree",
                tree,
                "-p",
                parent,
                "-m",
                message,
            ).strip()
            trees.git(work, "update-ref", "refs/heads/candidate", commit)
            bundle.unlink(missing_ok=True)
            trees.git(work, "bundle", "create", str(bundle), f"{parent}..refs/heads/candidate")
            # The proxy fetches the named HEAD from a thin bundle.
            trees.git(work, "update-ref", "HEAD", commit)
            bundle.unlink()
            trees.git(work, "bundle", "create", str(bundle), f"{parent}..HEAD")
            with pytest.raises(PermissionError, match=expected):
                proxy.push(pr, commit, obs)


def test_repair_rechecks_bundle_paths_and_preserves_moved_branch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base, head = local_fixture(tmp_path)
    cfg = replace(config(tmp_path), fix_enabled=True)
    item = raw(head)
    item["base"] = {"ref": "main", "sha": base}
    pr = Pull.from_api(REPO, item)
    gh = FakeGitHub(cfg, item)
    proxy = Proxy(cfg, gh, Audit(tmp_path / "audit"))
    trees = Worktrees(cfg)
    observations: dict[str, object] = {"owned": False, "review_state": "failure"}
    with trees.checkout(pr) as work:
        (work / "sample").write_text("repair\n")
        commit = trees.fix_commit(work, pr)
        assert commit
        monkeypatch.setattr(gh, "contents", lambda *args: "/sample @Tom")
        with pytest.raises(PermissionError, match="fix touches CODEOWNERS"):
            proxy.push(pr, commit, observations)
        monkeypatch.setattr(gh, "contents", lambda *args: None)
        origin = tmp_path / "origin" / (REPO + ".git")
        trees.git(origin, "update-ref", f"refs/heads/{pr.branch}", base)
        with pytest.raises(subprocess.CalledProcessError):
            proxy.push(pr, commit, observations)
        assert trees.git(origin, "rev-parse", f"refs/heads/{pr.branch}").strip() == base


def test_unbound_preserves_manual_auto_merge(tmp_path: Path) -> None:
    cfg = replace(config(tmp_path), bound=frozenset({ORG}))
    gh = FakeGitHub(cfg, {**raw(), "auto_merge": {"enabled": True}})
    queue = Queue(tmp_path / "queue")
    client = FakeClient(gh, cfg, HEAD)
    worker = Worker(cfg, queue, client)  # type: ignore[arg-type]
    worker.policy(Job(1, REPO, 1, HEAD, "policy", 1))
    client.call("status", REPO, 1, HEAD, state="success", description="pass", url="")
    assert [path for path, _ in gh.writes] == [f"/repos/{REPO}/statuses/{HEAD}"]
    for op in ("enable", "disable", "push"):
        with pytest.raises(PermissionError, match="not yet bound"):
            client.call(op, REPO, 1, HEAD)


def test_stale_synchronize_is_noop_at_proxy(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    gh = FakeGitHub(cfg, {**raw(), "auto_merge": {"enabled": True}})
    client = FakeClient(gh, cfg, HEAD)
    assert client.call("disable", REPO, 1, OLD) is None
    assert not gh.writes
    assert client.proxy.audit.tail()[0]["outcome"] == "stale"


def test_controller_git_ignores_reviewer_attributes_and_pointer(tmp_path: Path) -> None:
    base, head = local_fixture(tmp_path)
    home = tmp_path / "review-home"
    attributes = home / ".config/git/attributes"
    attributes.parent.mkdir(parents=True)
    attributes.write_text("* -diff\n")
    cfg = replace(config(tmp_path), agent_home=home)
    item = raw(head)
    item["base"] = {"ref": "main", "sha": base}
    pr = Pull.from_api(REPO, item)
    trees = Worktrees(cfg)
    with trees.checkout(pr) as work:
        assert "-one\n+two" in trees.diff(pr, work)
        pointer = work / ".git"
        original = pointer.read_text()
        pointer.write_text("gitdir: /not-a-git-directory\n")
        assert trees.git(work, "rev-parse", "HEAD").strip() == head
        pointer.write_text(original)


@pytest.mark.parametrize("outcome", ["pass", "error", "rate", "cancel"])
def test_cleanup_failure_preserves_review_outcome_and_retries_leftover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    monkeypatch.setattr("bot.review.agent_command", lambda cfg, args: args)
    base, head = local_fixture(tmp_path)
    exe = tmp_path / "omp"
    body = {
        "pass": "print(" + repr(verdict()) + ")",
        "error": "sys.exit(1)",
        "rate": 'print("429 quota exceeded", file=sys.stderr); sys.exit(1)',
        "cancel": "",
    }[outcome]
    exe.write_text(
        "#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\n"
        "Path('private').mkdir(mode=0o700, exist_ok=True)\n"
        "Path('private/output').write_text('fixture')\n" + body + "\n"
    )
    if outcome == "cancel":

        def cancel(cfg: Config, model: str, work: Path, *args: object, **kwargs: object) -> str:
            (work / "private").mkdir(mode=0o700)
            (work / "private/output").write_text("fixture")
            raise Cancelled

        monkeypatch.setattr("bot.service.invoke", cancel)
    exe.chmod(0o700)
    cfg = replace(config(tmp_path), omp=str(exe))
    item = raw(head)
    item["base"] = {"ref": "main", "sha": base}
    gh = FakeGitHub(cfg, item)
    queue = Queue(tmp_path / "queue")
    queue.ingest("delivery", "pull_request", event(head), cfg.repositories)
    job = queue.claim()
    assert job
    worker = Worker(cfg, queue, FakeClient(gh, cfg, head))  # type: ignore[arg-type]
    original = worker.worktrees.git
    failed: list[str] = []

    def git(cwd: Path, *args: str) -> str:
        if args[:2] == ("worktree", "remove") and not failed:
            failed.append(args[-1])
            raise OSError("fixture cleanup failure")
        return original(cwd, *args)

    monkeypatch.setattr(worker.worktrees, "git", git)
    worker.run_job(job)
    statuses = [data for path, data in gh.writes if "/statuses/" in path]
    state, expected_status, reason = {
        "pass": ("done", "success", ""),
        "error": ("error", "error", "OMP returned nonzero"),
        "rate": ("queued", None, "provider rate limited"),
        "cancel": ("cancelled", None, ""),
    }[outcome]
    report = queue.status()
    runs = report["last_runs"]
    assert isinstance(runs, list) and runs[0]["state"] == state and runs[0]["detail"] == reason
    if expected_status is None:
        assert not statuses
    else:
        assert len(statuses) == 1 and isinstance(statuses[0], dict)
        assert statuses[0]["state"] == expected_status
        if outcome == "error":
            assert statuses[0]["description"] == reason
    errors = report["cleanup_errors"]
    assert isinstance(errors, list) and len(errors) == 1 and errors[0]["job_id"] == job.id
    assert "OSError" in errors[0]["detail"]
    assert failed and (Path(failed[0]) / "private/output").is_file()
    with worker.worktrees.checkout(Pull.from_api(REPO, item)) as work:
        assert str(work) != failed[0] and not Path(failed[0]).parent.exists()


def test_outside_receipt_cannot_claim_executable_checks() -> None:
    job = Job(1, REPO, 1, HEAD, "review", 1)
    _, problems = build_receipt(job, parse_verdict(verdict()), set(), outside=True, diff_chars=10)
    assert any("outside" in problem for problem in problems)


def test_private_config_cli_refuses_world_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from bot.__main__ import main

    path = tmp_path / "config.toml"
    path.write_text("")
    path.chmod(0o644)
    monkeypatch.setattr(sys, "argv", ["spot64bot", "--config", str(path), "serve"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2 and "owner-private" in capsys.readouterr().err


def test_review_identity_checks_real_paths_and_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = config(tmp_path)
    uid, gid = os.geteuid(), os.getegid()
    home, state, workspace, audit = (
        tmp_path / name for name in ("home", "state", "workspace", "audit")
    )
    for directory in (home, state, workspace, audit):
        directory.mkdir(mode=0o700)
    workspace.chmod(0o750)
    review_uid = uid + 1
    user = pwd.struct_passwd(("_fixture", "", review_uid, gid, "", str(home), "/bin/false"))
    monkeypatch.setattr(pwd, "getpwnam", lambda name: user)
    real_stat = Path.stat
    wrong_group = False
    wrong_home_owner = False

    def stat_path(path: Path, **kwargs: Any) -> os.stat_result:
        info = real_stat(path, **kwargs)
        if path == home or (path == workspace and wrong_group):
            fields = list(info)
            if path == home and not wrong_home_owner:
                fields[4] = review_uid
            if path == workspace and wrong_group:
                fields[5] = gid + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(Path, "stat", stat_path)
    cfg = replace(
        cfg,
        review_user=user.pw_name,
        agent_home=home,
        state=state,
        workspace=workspace,
        proxy_state=audit,
        omp=str(Path("/usr/bin/true").resolve()),
    )
    assert review_identity(cfg) == user
    assert agent_command(cfg, [cfg.omp]) == [
        "/usr/bin/sudo",
        "-n",
        "-H",
        "-u",
        user.pw_name,
        "--",
        cfg.omp,
    ]
    workspace.chmod(0o770)
    with pytest.raises(RuntimeError, match="workspace must"):
        review_identity(cfg)
    workspace.chmod(0o750)
    wrong_group = True
    with pytest.raises(RuntimeError, match="workspace must"):
        review_identity(cfg)
    wrong_group = False
    state.chmod(0o755)
    with pytest.raises(RuntimeError, match="serve state"):
        review_identity(cfg)
    state.chmod(0o700)
    with pytest.raises(RuntimeError, match="overlap"):
        review_identity(replace(cfg, workspace=state))
    wrong_home_owner = True
    with pytest.raises(RuntimeError, match="agent_home"):
        review_identity(cfg)
    wrong_home_owner = False
    exe = tmp_path / "unsafe-omp"
    exe.write_text("fixture")
    exe.chmod(0o777)
    with pytest.raises(RuntimeError, match="agent-writable"):
        review_identity(replace(cfg, omp=str(exe)))


def test_share_worktree_protects_git_pointer(tmp_path: Path) -> None:
    pointer = tmp_path / ".git"
    pointer.write_text("gitdir: elsewhere")
    source = tmp_path / "sample"
    source.write_text("fixture")
    share_worktree(tmp_path, os.getegid())
    assert pointer.stat().st_mode & 0o777 == 0o640
    assert source.stat().st_mode & 0o777 == 0o660


def test_shared_checkout_removes_private_output_after_terminating_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from shutil import rmtree

    base, head = local_fixture(tmp_path)
    workspace = tmp_path / "shared"
    workspace.mkdir(mode=0o750)
    cfg = replace(config(tmp_path), workspace=workspace)
    user = pwd.getpwuid(os.geteuid())
    monkeypatch.setattr("bot.review.review_identity", lambda cfg: user)
    events: list[str] = []
    monkeypatch.setattr("bot.review.terminate_reviewer", lambda cfg: events.append("terminate"))

    def remove(cfg: Config, work: Path) -> None:
        assert events[-1] == "terminate"
        assert (work / "private/output").read_text() == "fixture"
        events.append("remove")
        rmtree(work)

    monkeypatch.setattr("bot.review.remove_checkout", remove)
    item = raw(head)
    item["base"] = {"ref": "main", "sha": base}
    with Worktrees(cfg).checkout(Pull.from_api(REPO, item)) as work:
        (work / "private").mkdir(mode=0o700)
        (work / "private/output").write_text("fixture")
    assert events == ["terminate", "terminate", "remove"]
    assert not work.parent.exists()


def test_binding_config_defaults_false_and_only_enables_named_repository(tmp_path: Path) -> None:
    source = (Path(__file__).parents[1] / "bot/config.example.toml").read_text()
    path = tmp_path / "config.toml"
    path.write_text(source.split("[binding.", 1)[0])
    assert not Config.load(path).bound
    path.write_text(
        source.replace(f'[binding."{REPO}"]\nbound = false', f'[binding."{REPO}"]\nbound = true')
    )
    assert Config.load(path).bound == frozenset({REPO})
    path.write_text(source.replace("bound = false", 'bound = "true"', 1))
    with pytest.raises(ValueError, match="boolean bound"):
        Config.load(path)
    path.write_text(source + '\n[binding."spot64-chess/unlisted"]\nbound = true\n')
    with pytest.raises(ValueError, match="allowlisted repository"):
        Config.load(path)


def test_cleanup_commands_wait_for_empty_uid_and_remove_only_own_job_contents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_fixture = replace(config(tmp_path), review_user="_fixture")
    user = pwd.struct_passwd(
        ("_fixture", "", os.geteuid() + 1, os.getegid(), "", str(tmp_path), "/bin/false")
    )
    monkeypatch.setattr("bot.isolation.review_identity", lambda cfg: user)
    work = tmp_path / "checkout"
    work.mkdir()
    child = work / "private-output"
    child.write_text("fixture")
    calls: list[list[str]] = []

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(args)
        if args[6] == "/usr/bin/pkill":
            return subprocess.CompletedProcess(args, 0 if len(calls) == 1 else 1, b"", b"")
        assert args[6:] == ["/bin/rm", "-rf", "--", str(work)]
        child.unlink()
        # Reviewer deleted its content but may not unlink the workspace root.
        return subprocess.CompletedProcess(args, 1, b"", b"Permission denied")

    monkeypatch.setattr("bot.isolation.subprocess.run", run)
    terminate_reviewer(config_fixture)
    remove_checkout(config_fixture, work)
    assert len(calls) == 3 and not work.exists()
    assert all(call[:6] == ["/usr/bin/sudo", "-n", "-H", "-u", "_fixture", "--"] for call in calls)
    assert calls[0][6:] == calls[1][6:] == ["/usr/bin/pkill", "-KILL", "-u", "_fixture"]


def test_terminate_reviewer_rejects_sudo_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = config(tmp_path)
    monkeypatch.setattr("bot.isolation.reviewer_command", lambda cfg, args: args)
    monkeypatch.setattr(
        "bot.isolation.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 1, b"", b"a password is required"
        ),
    )
    with pytest.raises(RuntimeError, match="process cleanup failed"):
        terminate_reviewer(cfg)


def test_invoke_stops_account_before_and_after_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "shared"
    root.mkdir()
    work = tmp_path / "fixture"
    work.mkdir()
    marker = work / "agent-ran"
    exe = tmp_path / "fake-omp"
    exe.write_text(
        "#!/usr/bin/env python3\nfrom pathlib import Path\n"
        "Path('agent-ran').touch()\nprint(" + repr(verdict()) + ")\n"
    )
    exe.chmod(0o700)
    cfg = replace(config(tmp_path), workspace=root, omp=str(exe))
    user = pwd.getpwuid(os.geteuid())
    monkeypatch.setattr("bot.review.review_identity", lambda cfg: user)
    monkeypatch.setattr("bot.review.agent_command", lambda cfg, args: args)
    observed: list[bool] = []
    monkeypatch.setattr(
        "bot.review.terminate_reviewer", lambda cfg: observed.append(marker.exists())
    )
    assert (
        parse_verdict(invoke(cfg, cfg.models[0], work, "fixture", lambda: False, outside=False))[
            "verdict"
        ]
        == "pass"
    )
    assert observed == [False, True]


def test_reviewer_checkout_serializes_two_jobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trees = Worktrees(config(tmp_path))
    a_entered, b_attempted, b_entered, release = (threading.Event() for _ in range(4))

    def checkout(pr: Pull, report: object) -> Iterator[Path]:
        if pr.number == 1:
            a_entered.set()
            release.wait(5)
        else:
            b_entered.set()
        yield tmp_path

    monkeypatch.setattr(trees, "_checkout", checkout)
    pr = Pull.from_api(REPO, raw())

    def run(number: int) -> None:
        if number == 2:
            b_attempted.set()
        with trees.checkout(replace(pr, number=number)):
            pass

    first = threading.Thread(target=run, args=(1,))
    second = threading.Thread(target=run, args=(2,))
    first.start()
    assert a_entered.wait(2)
    second.start()
    try:
        assert b_attempted.wait(2)
        assert not b_entered.wait(0.3)
    finally:
        release.set()
        first.join(timeout=2)
        second.join(timeout=2)
    assert b_entered.is_set() and not first.is_alive() and not second.is_alive()


def test_cancelled_fetch_does_not_allocate_worktree(tmp_path: Path) -> None:
    base, _ = local_fixture(tmp_path)
    item = raw(OLD)
    item["base"] = {"ref": "main", "sha": base}
    trees = Worktrees(config(tmp_path))
    with pytest.raises(Cancelled), trees.checkout(Pull.from_api(REPO, item)):
        pytest.fail("stale head was checked out")
    assert not any((tmp_path / "worktrees").iterdir())


def test_unbound_owner_requests_remain_independent_of_auto_merge(tmp_path: Path) -> None:
    cfg = replace(config(tmp_path), bound=frozenset())
    gh = FakeGitHub(cfg, {**raw(), "auto_merge": {"enabled": True}})
    gh.obs.update(owned=True, owners=["Tom"])
    queue = Queue(tmp_path / "queue")
    worker = Worker(cfg, queue, FakeClient(gh, cfg, HEAD))  # type: ignore[arg-type]
    job = Job(1, REPO, 1, HEAD, "review", 1)
    worker.policy(job, request_owners=True)
    worker.policy(job, request_owners=True)
    assert [path for path, _ in gh.writes] == [
        "comment",
        f"/repos/{REPO}/pulls/1/requested_reviewers",
    ]
