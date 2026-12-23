"""Authenticated, capability-shaped localhost transport; no arbitrary API paths."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from _thread import LockType
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.request import ProxyHandler, Request, build_opener
from weakref import WeakValueDictionary

from .approvals import approval_reasons, model_evidence
from .changelog import RebaseGit, Refused
from .config import Config, scrubbed_env
from .github import GitHub, NoRedirect
from .outcomes import disputes
from .policy import Pull, decide, object_dict

SHA = re.compile(r"[0-9a-f]{40}")
STALE_CARRY = "Carried review is stale; review pending"
WRITES = frozenset(
    {
        "comment",
        "status",
        "enable",
        "disable",
        "owners",
        "push",
        "approve",
        "rebase",
        "land_carried",
        "invalidate_carry",
    }
)
READS = frozenset(
    {
        "pull",
        "observations",
        "procedure",
        "files",
        "commits",
        "disputes",
        "issue",
        "closing_issues",
        "audit_tail",
        "rebased",
        "landing_candidates",
    }
)


def signature(secret: str, timestamp: str, nonce: str, body: bytes) -> str:
    return hmac.new(
        secret.encode(), timestamp.encode() + b"\n" + nonce.encode() + b"\n" + body, hashlib.sha256
    ).hexdigest()


class Audit:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(path) as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS nonces(id TEXT PRIMARY KEY, ts REAL);
                CREATE TABLE IF NOT EXISTS writes(id INTEGER PRIMARY KEY, ts REAL, operation TEXT,
                repo TEXT, number INTEGER, head TEXT, outcome TEXT);
                CREATE TABLE IF NOT EXISTS review_passes(repo TEXT, number INTEGER, head TEXT,
                    base TEXT, procedure TEXT, evidence TEXT, PRIMARY KEY(repo,number,head));
                CREATE TABLE IF NOT EXISTS changelog_rebases(repo TEXT, number INTEGER,
                    old_head TEXT, new_head TEXT, base TEXT, procedure TEXT,
                    published INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(repo,number));
                CREATE TABLE IF NOT EXISTS changelog_refusals(repo TEXT, number INTEGER,
                    head TEXT, base TEXT, procedure TEXT, reviewed_base TEXT, reason TEXT,
                    PRIMARY KEY(repo,number));""")

    def authenticate(
        self, key: str, timestamp: str, nonce: str, supplied: str, body: bytes
    ) -> bool:
        try:
            ts = int(timestamp)
        except ValueError:
            return False
        if abs(time.time() - ts) > 30 or not re.fullmatch(r"[a-f0-9]{32}", nonce):
            return False
        if not re.fullmatch(r"[a-f0-9]{64}", supplied) or not hmac.compare_digest(
            signature(key, timestamp, nonce, body), supplied
        ):
            return False
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM nonces WHERE ts < ?", (time.time() - 61,))
            return bool(
                db.execute("INSERT OR IGNORE INTO nonces VALUES(?,?)", (nonce, ts)).rowcount
            )

    def record(self, operation: str, repo: str, number: int, head: str, outcome: str) -> None:
        # Never store comment text, auth, request bodies, response or command args.
        with sqlite3.connect(self.path) as db:
            db.execute(
                "INSERT INTO writes(ts,operation,repo,number,head,outcome) VALUES(?,?,?,?,?,?)",
                (time.time(), operation, repo, number, head, outcome),
            )

    def push_attempts(self, repo: str, number: int) -> int:
        with sqlite3.connect(self.path) as db:
            return int(
                db.execute(
                    "SELECT count(*) FROM writes WHERE operation='push' AND outcome='attempt' "
                    "AND repo=? AND number=?",
                    (repo, number),
                ).fetchone()[0]
            )

    @staticmethod
    def evidence(description: object, url: object) -> str:
        return hashlib.sha256(json.dumps([description, url]).encode()).hexdigest()

    def record_pass(self, pr: Pull, base: str, procedure: str, description: str, url: str) -> None:
        with sqlite3.connect(self.path) as db:
            key = (pr.repo, pr.number, pr.head)
            if base:
                db.execute(
                    "INSERT OR REPLACE INTO review_passes VALUES(?,?,?,?,?,?)",
                    (*key, base, procedure, self.evidence(description, url)),
                )
            else:
                db.execute("DELETE FROM review_passes WHERE repo=? AND number=? AND head=?", key)

    def reviewed_base(self, pr: Pull, obs: dict[str, object]) -> tuple[str, str] | None:
        with sqlite3.connect(self.path) as db:
            return db.execute(
                "SELECT base,procedure FROM review_passes "
                "WHERE repo=? AND number=? AND head=? AND evidence=?",
                (
                    pr.repo,
                    pr.number,
                    pr.head,
                    self.evidence(obs.get("review_description"), obs.get("review_url")),
                ),
            ).fetchone()

    def rebase_refusal(self, pr: Pull, procedure: str, reviewed_base: str) -> str | None:
        with sqlite3.connect(self.path) as db:
            row = db.execute(
                "SELECT reason FROM changelog_refusals WHERE repo=? AND number=? "
                "AND head=? AND base=? AND procedure=? AND reviewed_base=?",
                (pr.repo, pr.number, pr.head, pr.base_sha, procedure, reviewed_base),
            ).fetchone()
        return str(row[0]) if row is not None else None

    def remember_rebase_refusal(
        self, pr: Pull, procedure: str, reviewed_base: str, reason: str
    ) -> None:
        with sqlite3.connect(self.path) as db:
            db.execute(
                "INSERT OR REPLACE INTO changelog_refusals VALUES(?,?,?,?,?,?,?)",
                (pr.repo, pr.number, pr.head, pr.base_sha, procedure, reviewed_base, reason),
            )

    def reserve_rebase(self, pr: Pull, candidate: str, procedure: str) -> bool:
        # One push attempt per PR, including uncertain/failed pushes. Reserve
        # durably before opening a network connection to mutate its branch.
        with sqlite3.connect(self.path) as db:
            return bool(
                db.execute(
                    "INSERT OR IGNORE INTO changelog_rebases VALUES(?,?,?,?,?,?,0)",
                    (pr.repo, pr.number, pr.head, candidate, pr.base_sha, procedure),
                ).rowcount
            )

    def rebase_attempted(self, pr: Pull) -> bool:
        with sqlite3.connect(self.path) as db:
            return (
                db.execute(
                    "SELECT 1 FROM changelog_rebases WHERE repo=? AND number=?",
                    (pr.repo, pr.number),
                ).fetchone()
                is not None
            )

    def publish_rebase(self, pr: Pull) -> None:
        with sqlite3.connect(self.path) as db:
            db.execute(
                "UPDATE changelog_rebases SET published=1 WHERE repo=? AND number=? AND new_head=?",
                (pr.repo, pr.number, pr.head),
            )

    def carried(self, pr: Pull) -> tuple[str, str, str] | None:
        with sqlite3.connect(self.path) as db:
            return db.execute(
                "SELECT old_head,base,procedure FROM changelog_rebases "
                "WHERE repo=? AND number=? AND new_head=? AND published=1",
                (pr.repo, pr.number, pr.head),
            ).fetchone()

    def tail(self) -> list[dict[str, object]]:
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            return [
                dict(row) for row in db.execute("SELECT * FROM writes ORDER BY id DESC LIMIT 20")
            ]


class Client:
    def __init__(self, port: int, key: str) -> None:
        self.port, self.key = port, key

    def call(
        self, operation: str, repo: str, number: int = 0, head: str = "", **args: object
    ) -> object:
        body = json.dumps(
            {"op": operation, "repo": repo, "number": number, "head": head, "args": args}
        ).encode()
        ts, nonce = str(int(time.time())), uuid.uuid4().hex
        request = Request(
            f"http://127.0.0.1:{self.port}/rpc",
            data=body,
            headers={
                "X-Timestamp": ts,
                "X-Nonce": nonce,
                "X-Signature": signature(self.key, ts, nonce, body),
            },
        )
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=90) as response:
            return json.loads(response.read(20_000_000))


class Proxy:
    def __init__(
        self, config: Config, github: GitHub, audit: Audit, approval_token: str = ""
    ) -> None:
        self.config, self.github, self.audit = config, github, audit
        self._approval_token = approval_token
        self._approval_lock = threading.Lock()
        self._rebase_locks: WeakValueDictionary[tuple[str, int], LockType] = WeakValueDictionary()
        self._rebase_locks_guard = threading.Lock()

    def rebase_lock(self, repo: str, number: int) -> LockType:
        key = (repo, number)
        with self._rebase_locks_guard:
            lock = self._rebase_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._rebase_locks[key] = lock
            return lock

    def live_base(self, pr: Pull) -> Pull:
        return replace(pr, base_sha=self.github.branch_tip(pr.repo, pr.base))

    def execute(self, data: dict[str, object]) -> object:
        op, repo = str(data["op"]), str(data["repo"])
        number, head = int(str(data["number"])), str(data["head"])
        args = object_dict(data["args"])
        if op not in READS | WRITES or repo not in self.config.repositories:
            raise PermissionError("operation or repository not allowed")
        if op == "audit_tail":
            return self.audit.tail()
        if op == "procedure":
            if repo != "spot64-chess/.github":
                raise PermissionError("procedure repository mismatch")
            tip = self.procedure_tip()
            return {
                "commit": tip,
                "text": self.github.contents(repo, "review-procedure.md", str(tip)),
            }
        if op == "landing_candidates":
            if repo not in self.config.bound:
                raise PermissionError("bot status not yet bound")
            return [
                [p.number, p.head]
                for row in self.github.pages(repo, "pulls?state=open&base=main")
                if not (p := Pull.from_api(repo, row)).outside
                and not p.draft
                and p.open
                and p.author.casefold() in self.config.trusted
                and p.base == "main"
                and p.branch != "main"
                and not p.branch.startswith("release/")
            ]
        if number <= 0:
            raise PermissionError("invalid number")
        if op == "issue":
            return self.github.get(repo, f"issues/{number}")
        if op == "closing_issues":
            return self.github.closing_issues(repo, number)
        if op == "rebased":
            if repo not in self.config.bound:
                return False
            # The webhook can arrive before the push command returns. This is
            # a queued job, not the synchronous webhook response.
            with self.rebase_lock(repo, number):
                raw = self.github.pull(repo, number)
                current = Pull.from_api(repo, raw)
                evidence = self.audit.carried(current) if current.head == head else None
                if evidence is None or evidence[0] != args.get("before") or current.base != "main":
                    return False
                current = self.live_base(current)
                obs = self.github.observations(current, raw)
                if obs["review"] is not True or self.find_carried(current, obs) != evidence:
                    return False
                if evidence[1] != current.base_sha or evidence[2] != self.procedure_tip():
                    return "stale"
                return True
        if op == "rebase":
            if repo not in self.config.bound:
                raise PermissionError("bot status not yet bound")
            if not SHA.fullmatch(head):
                raise PermissionError("invalid reviewed head")
            with self.rebase_lock(repo, number):
                try:
                    return self.rebase(repo, number, head, str(args["base"]))
                except (OSError, KeyError, TypeError, ValueError) as exc:
                    reason = f"could not establish rebase eligibility: {type(exc).__name__}"
                    self.audit.record("rebase", repo, number, head, f"refused: {reason}")
                    return {"outcome": "refused", "reason": reason, "head": head}
        raw = self.github.pull(repo, number)
        if op == "pull":
            return raw
        pr = Pull.from_api(repo, raw)
        if op == "observations":
            state = raw.get("mergeable_state")
            consider_rebase = (
                repo in self.config.bound
                and pr.head == head
                and pr.base == "main"
                and not pr.outside
                and pr.open
                and not pr.draft
                and pr.author.casefold() in self.config.trusted
            )
            if consider_rebase and (
                state in ("dirty", "unknown") or self.audit.carried(pr) is not None
            ):
                pr = self.live_base(pr)
            obs = self.github.observations(pr, raw)
            rebase_ready = (
                state == "unknown"
                and consider_rebase
                and self.eligible(pr, head, obs)
                and self.audit.reviewed_base(pr, obs) is not None
            )
            if state == "unknown" and rebase_ready and args.get("defer_mergeability") is not True:
                # A merge can invalidate GitHub's result before its close
                # webhook reaches us. Give GitHub a bounded recomputation.
                for delay in (0.5, 1, 2):
                    time.sleep(delay)
                    updated = self.github.pull(repo, number)
                    fresh = self.live_base(Pull.from_api(repo, updated))
                    if (fresh.head, fresh.base, fresh.base_sha) != (pr.head, pr.base, pr.base_sha):
                        break
                    state = updated.get("mergeable_state")
                    if state != "unknown":
                        break
            if consider_rebase and state == "dirty":
                obs["rebase_base"] = pr.base_sha
            if rebase_ready and state == "unknown":
                obs["rebase_pending"] = True
            carried = self.find_carried(pr, obs) if consider_rebase else None
            if carried is not None:
                obs["carried_current"] = (
                    carried[1] == pr.base_sha and carried[2] == self.procedure_tip()
                )
            elif (
                consider_rebase
                and obs.get("review_state") == "pending"
                and obs.get("review_description") == STALE_CARRY
                and self.audit.carried(pr) is not None
            ):
                # A restart between the pending status and the queue write must
                # not leave this head waiting with no review scheduled.
                obs["carried_current"] = False
            return obs
        if op in ("files", "commits"):
            return self.github.pages(repo, f"pulls/{number}/{op}")
        if op == "disputes":
            return disputes(
                self.github.pages(repo, f"issues/{number}/comments"),
                pr.author,
                self.config.app_login,
            )
        if not SHA.fullmatch(head):
            raise PermissionError("invalid reviewed head")
        self.audit.record(op, repo, number, head, "attempt")
        try:
            if op == "approve":
                with self._approval_lock:
                    outcome = self.approve(repo, number, head)
                self.audit.record(op, repo, number, head, str(outcome["outcome"]))
                return outcome
            if pr.head != head:
                if op == "disable":
                    # A late synchronize event must not disable the newer head.
                    self.audit.record(op, repo, number, head, "stale")
                    return None
                raise PermissionError("head changed")
            if (
                op in ("enable", "disable", "push", "land_carried", "invalidate_carry")
                and repo not in self.config.bound
            ):
                raise PermissionError("bot status not yet bound")
            if pr.outside and op not in ("comment", "status", "disable"):
                raise PermissionError("outside contributor: read-only review; no merge or fix")
            if op == "disable":
                if pr.auto_merge:
                    self.github.auto_merge(pr, False)
            elif not pr.open or pr.draft:
                raise PermissionError("PR is not open and ready")
            elif op == "comment":
                body = str(args["body"])
                if not body or len(body) > 60000:
                    raise PermissionError("invalid comment length")
                url = self.github.comment(pr, body)
                self.audit.record(op, repo, number, head, "success")
                return url
            elif op == "status":
                state = str(args["state"])
                if state not in ("success", "failure", "error", "pending"):
                    raise PermissionError("invalid status state")
                description, url = str(args["description"])[:140], str(args["url"])
                base, procedure = str(args.get("review_base", "")), str(args.get("procedure", ""))
                pinned_pass = (
                    state == "success"
                    and repo in self.config.bound
                    and not pr.outside
                    and SHA.fullmatch(base)
                    and SHA.fullmatch(procedure)
                    and description.startswith(f"pass (procedure {procedure[:7]}); pr={number};")
                    and url
                )
                # A stale carry must not overwrite a fresh status on this SHA.
                with self.rebase_lock(repo, number):
                    if pr.auto_merge and repo in self.config.bound:
                        current = Pull.from_api(repo, self.github.pull(repo, number))
                        if current.head != head:
                            raise PermissionError("head changed")
                        if current.auto_merge:
                            self.disable_auto(current)
                    self.github.status(pr, state, description, url)
                    self.audit.record_pass(
                        pr, base if pinned_pass else "", procedure, description, url
                    )
            elif op == "land_carried":
                self.land_carried(pr)
            elif op == "invalidate_carry":
                with self.rebase_lock(repo, number):
                    self.invalidate_carry(pr)
            elif op in ("enable", "owners", "push"):
                obs = self.github.observations(pr, raw)
                owners = tuple(str(o) for o in _array(obs["owners"]))
                decision = decide(
                    pr,
                    expected=head,
                    trusted=self.config.trusted,
                    gate=obs["gate"] is True,
                    review=obs["review"] is True,
                    owned=obs["owned"] is True,
                    owners=owners,
                    changes_requested=obs["changes_requested"] is not False,
                )
                if op == "enable":
                    if not decision.enable:
                        raise PermissionError("merge policy refused")
                    if str(obs.get("review_description")).startswith("Rebase of reviewed "):
                        self.land_carried(pr)
                    elif not pr.auto_merge:
                        try:
                            self.github.auto_merge(pr, True)
                        except ValueError:
                            if not self.github.mergeable_now(pr):
                                raise
                            self.merge(pr)
                elif op == "owners":
                    if not obs["owned"]:
                        raise PermissionError("no CODEOWNERS paths")
                    self.github.reviewers(pr, owners)
                else:
                    if self.audit.push_attempts(pr.repo, pr.number) > 3:
                        raise PermissionError("proxy fix-round limit reached")
                    self.push(pr, str(args["commit"]), obs)
            self.audit.record(op, repo, number, head, "success")
            return None
        except Exception:
            self.audit.record(op, repo, number, head, "failure")
            raise

    def procedure_tip(self) -> str:
        tip = str(object_dict(self.github.get("spot64-chess/.github", "commits/main"))["sha"])
        if not SHA.fullmatch(tip):
            raise ValueError("invalid review procedure commit")
        return tip

    def find_carried(
        self, pr: Pull, observations: dict[str, object]
    ) -> tuple[str, str, str] | None:
        receipt = self.audit.carried(pr)
        if (
            receipt
            and observations.get("review_description") == f"Rebase of reviewed {receipt[0][:7]}"
        ):
            return receipt
        return None

    def merge(self, pr: Pull) -> None:
        self.audit.record("merge", pr.repo, pr.number, pr.head, "attempt")
        try:
            self.github.merge(pr)
        except Exception:
            self.audit.record("merge", pr.repo, pr.number, pr.head, "failure")
            raise
        self.audit.record("merge", pr.repo, pr.number, pr.head, "success")

    def disable_auto(self, pr: Pull) -> None:
        self.audit.record("disable", pr.repo, pr.number, pr.head, "attempt")
        try:
            self.github.auto_merge(pr, False)
        except Exception:
            self.audit.record("disable", pr.repo, pr.number, pr.head, "failure")
            raise
        self.audit.record("disable", pr.repo, pr.number, pr.head, "success")

    def invalidate_carry(self, pr: Pull) -> None:
        raw = self.github.pull(pr.repo, pr.number)
        current = Pull.from_api(pr.repo, raw)
        if current.head != pr.head or current.outside or not current.open or current.draft:
            return
        current = self.live_base(current)
        obs = self.github.observations(current, raw)
        receipt = self.find_carried(current, obs)
        if receipt is None or obs["review"] is not True:
            return
        if (
            current.base == "main"
            and receipt[1] == current.base_sha
            and receipt[2] == self.procedure_tip()
        ):
            return
        if current.auto_merge:
            self.disable_auto(current)
        self.github.status(current, "pending", STALE_CARRY, "")

    def land_carried(self, pr: Pull) -> None:
        # The background landing RPC must not touch a normally reviewed PR.
        receipt = self.audit.carried(pr)
        if receipt is None or pr.base != "main":
            return
        pr = self.live_base(pr)
        if receipt[1] != pr.base_sha:
            return
        raw = self.github.pull(pr.repo, pr.number)
        current = self.live_base(Pull.from_api(pr.repo, raw))
        if current != pr:
            return
        obs = self.github.observations(current, raw)
        if self.find_carried(current, obs) != receipt or receipt[2] != self.procedure_tip():
            return
        # A carried review may never leave GitHub auto-merge armed.
        if current.auto_merge:
            self.disable_auto(current)
            current = replace(current, auto_merge=False)
        if (
            self.eligible(current, pr.head, obs, require_gate=True)
            and self.github.mergeable_now(current)
            and self.live_base(Pull.from_api(pr.repo, self.github.pull(pr.repo, pr.number)))
            == current
            and receipt[2] == self.procedure_tip()
        ):
            self.merge(current)

    def eligible(
        self, pr: Pull, expected: str, obs: dict[str, object], *, require_gate: bool = False
    ) -> bool:
        return decide(
            pr,
            expected=expected,
            trusted=self.config.trusted,
            gate=not require_gate or obs["gate"] is True,
            review=obs["review"] is True,
            owned=obs["owned"] is not False,
            owners=(),
            changes_requested=obs["changes_requested"] is not False,
        ).enable

    def rebase(self, repo: str, number: int, head: str, base: str) -> dict[str, object]:
        def outcome(result: str, reason: str, *, new_head: str = head) -> dict[str, object]:
            self.audit.record("rebase", repo, number, head, f"{result}: {reason}")
            return {"outcome": result, "reason": reason, "head": new_head}

        raw = self.github.pull(repo, number)
        pr = self.live_base(Pull.from_api(repo, raw))

        def default_branch(data: dict[str, object]) -> object:
            return object_dict(object_dict(data["base"]).get("repo") or {}).get("default_branch")

        def approved() -> bool:
            return (
                self.procedure_tip() == procedure and self.audit.reviewed_base(pr, obs) == evidence
            )

        if (
            pr.head != head
            or pr.base_sha != base
            or not SHA.fullmatch(base)
            or raw.get("mergeable_state") != "dirty"
            or not isinstance(default_branch(raw), str)
            or pr.branch == default_branch(raw)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./-]*", pr.branch)
        ):
            return outcome("refused", "not an eligible pinned conflict")
        obs = self.github.observations(pr, raw)
        if not self.eligible(pr, head, obs):
            return outcome("refused", "merge policy refused")
        evidence = self.audit.reviewed_base(pr, obs)
        if evidence is None:
            # Before redeploy, passing reviews did not retain their pinned base.
            return outcome("refused", "no pinned review evidence")
        reviewed_base, procedure = evidence
        if not approved():
            return outcome("refused", "review procedure changed")
        if self.audit.rebase_attempted(pr):
            return outcome("refused", "one rebase push attempt already used")
        if self.github.has_stacked_children(pr):
            return outcome("refused", "an open PR is stacked on this branch")
        known_refusal = self.audit.rebase_refusal(pr, procedure, reviewed_base)
        if known_refusal is not None:
            return outcome("refused", known_refusal)

        origin = self.config.git_origin.rstrip("/") + "/" + repo + ".git"
        candidate = ""
        pushed = False
        try:
            with tempfile.TemporaryDirectory(dir=self.config.audit_path.parent) as temp:
                git = RebaseGit(Path(temp), origin, pr)
                try:
                    candidate = git.build(reviewed_base)
                except Refused as exc:
                    self.audit.remember_rebase_refusal(pr, procedure, reviewed_base, str(exc))
                    return outcome("refused", str(exc))
                raw = self.github.pull(repo, number)
                current = self.live_base(Pull.from_api(repo, raw))
                if current != pr:
                    return outcome("refused", "PR changed before rebase push")
                if current.auto_merge:
                    self.disable_auto(current)
                    raw = self.github.pull(repo, number)
                    current = self.live_base(Pull.from_api(repo, raw))
                if (
                    current != replace(pr, auto_merge=False)
                    or current.branch == default_branch(raw)
                    or default_branch(raw) is None
                    or raw.get("mergeable_state") != "dirty"
                ):
                    return outcome("refused", "PR changed before rebase push")
                obs = self.github.observations(current, raw)
                if not self.eligible(current, head, obs):
                    return outcome("refused", "merge policy changed before rebase push")
                if not approved():
                    return outcome("refused", "review evidence changed before rebase push")
                if self.github.has_stacked_children(current):
                    return outcome("refused", "an open PR is stacked on this branch")
                token = self.github.token()
                value = base64.b64encode(f"x-access-token:{token}".encode()).decode()
                if not self.audit.reserve_rebase(pr, candidate, procedure):
                    return outcome("refused", "one rebase push attempt already used")
                self.audit.record("rebase", repo, number, head, "attempt")
                if not git.remotes(head):
                    return outcome("refused", "head or base moved before rebase push")
                git.push(candidate, "Authorization: Basic " + value)
                pushed = True
                self.audit.record("rebase_push", repo, number, candidate, "success")
                # The lease protects only the rewritten branch. Do not carry
                # success if GitHub or the remote shows the base moved anyway.
                for delay in (0, 0.5, 1, 2):
                    if delay:
                        time.sleep(delay)
                    raw = self.github.pull(repo, number)
                    rebased = self.live_base(Pull.from_api(repo, raw))
                    if rebased != current:
                        break
                if rebased != replace(current, head=candidate) or not git.remotes(candidate):
                    return outcome(
                        "review", "PR or base moved after rebase push", new_head=candidate
                    )
                fresh_obs = self.github.observations(rebased, raw)
                if not self.eligible(rebased, candidate, {**fresh_obs, "review": True}):
                    return outcome(
                        "review", "merge policy changed after rebase push", new_head=candidate
                    )
                url = self.github.comment(
                    rebased,
                    f"Spot64Bot rebased the reviewed commit `{head}` onto `{base}`. "
                    "Only `CHANGELOG.md` conflicted. The bot preserved the base's lines "
                    "and checked every commit's other file changes, author, and message, "
                    f"under procedure `{procedure[:7]}`. The new head still needs CI.",
                )
                if (
                    self.live_base(Pull.from_api(repo, self.github.pull(repo, number))) != rebased
                    or self.procedure_tip() != procedure
                    or not git.remotes(candidate)
                ):
                    return outcome(
                        "review", "PR, base or procedure changed before status", new_head=candidate
                    )
                self.github.status(rebased, "success", f"Rebase of reviewed {head[:7]}", url)
                self.audit.publish_rebase(rebased)
                return outcome("success", "proved changelog-only rebase", new_head=candidate)
        except Refused as exc:
            return outcome("refused", str(exc))
        except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as exc:
            if pushed:
                return outcome(
                    "review", f"could not confirm rebase: {type(exc).__name__}", new_head=candidate
                )
            return outcome("refused", f"could not prove rebase: {type(exc).__name__}")

    def approve(self, repo: str, number: int, head: str) -> dict[str, object]:
        config = self.config

        def refused(reasons: tuple[str, ...]) -> dict[str, object]:
            return {"outcome": "refused", "reasons": list(reasons)}

        if not config.approvals_enabled:
            return refused(("approvals disabled",))
        if not self._approval_token:
            return refused(("missing machine account token",))
        if not config.approval_login:
            return refused(("machine account login not configured",))

        def inspect(pr: Pull, raw: dict[str, object]) -> tuple[dict[str, object], tuple[str, ...]]:
            try:
                obs = self.github.observations(pr, raw)
            except (ValueError, KeyError, TypeError, OSError):
                return {}, ("GitHub approval observations unavailable or incomplete",)
            reasons = approval_reasons(
                pr,
                expected=head,
                trusted=config.trusted,
                enabled=config.approvals_enabled,
                bound=repo in config.bound,
                classes=config.approval_classes,
                observations=obs,
                models=config.models,
                machine_login=config.approval_login,
            )
            return obs, reasons

        raw = self.github.pull(repo, number)
        pr = Pull.from_api(repo, raw)
        if pr.head != head:
            return refused(("head changed",))
        obs, reasons = inspect(pr, raw)
        if reasons:
            return refused(reasons)
        if obs.get("machine_approved") is True:
            return {"outcome": "already approved"}
        try:
            reasons = self.github.approval_files(pr, raw)
        except (ValueError, KeyError, TypeError, OSError):
            return refused(("changed-file classification or CODEOWNERS unavailable",))
        if reasons:
            return refused(reasons)
        # Author/body/base and head can move during classification. Re-read
        # the mutable facts and checks; never use the service's observations.
        fresh = self.github.pull(repo, number)
        current = Pull.from_api(repo, fresh)
        if current != pr or fresh["changed_files"] != raw["changed_files"]:
            return refused(("PR changed during approval check",))
        obs, reasons = inspect(current, fresh)
        if reasons:
            return refused(reasons)
        if obs.get("machine_approved") is True:
            return {"outcome": "already approved"}
        evidence = model_evidence(str(obs["review_description"]), config.models, number)
        assert evidence is not None
        from .review import attributed_model

        commits = self.github.pages(repo, f"pulls/{number}/commits")
        if len(commits) != int(str(fresh.get("commits", -1))):
            return refused(("author model commit inventory incomplete",))
        author_text = (
            current.body
            + "\n"
            + "\n".join(str(object_dict(c["commit"]).get("message", "")) for c in commits)
        )
        if attributed_model(config.models, author_text) != evidence[0]:
            return refused(("author model unknown, ambiguous or changed",))
        if not self.github.machine_member():
            return refused(("machine account is not an active maintainers-team member",))
        final = Pull.from_api(repo, self.github.pull(repo, number))
        if final != current:
            return refused(("PR changed during approval check",))
        body = (
            "Spot64Bot code-owner approval (dependency-updates class).\n\n"
            "- Bound repository; trusted author; open, non-draft, same-repository PR into main.\n"
            f"- Gate and Spot64Bot review passed on `{head}`.\n"
            f"- Recorded author model: `{evidence[0]}`; "
            f"fresh reviewer: `{evidence[1]}` (different).\n"
            "- No required review findings or requested changes outstanding.\n"
            "- Every changed file is a lock refresh or patch-level dependency bump.\n"
            "- All paths are exclusively maintainers-team owned; no excluded paths.\n"
            "- Approval account is an active maintainers-team member."
        )
        self.github.approve(final, body, self._approval_token)
        return {"outcome": "success"}

    def push(self, pr: Pull, commit: str, observations: dict[str, object]) -> None:
        if (
            not self.config.fix_enabled
            or pr.outside
            or pr.author.casefold() not in self.config.trusted
            or not (
                pr.author.casefold() in self.config.agents or "<!-- spot64-agent -->" in pr.body
            )
            or pr.base != "main"
            or pr.branch in ("main",)
            or pr.branch.startswith("release/")
            or observations["owned"]
            or observations.get("review_state") != "failure"
            or not SHA.fullmatch(commit)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./-]*", pr.branch)
        ):
            raise PermissionError("fix push not allowed")
        work = (
            self.config.work_root / "worktrees" / f"{pr.repo.split('/')[1]}-{pr.number}-{pr.head}"
        )
        # Import objects into a fresh trusted bare repository. Never pass credentials
        # to a worktree's local Git config, hooks or remote definitions.
        # Copy the thin bundle into proxy-owned storage; never execute upload-pack
        # in an agent-controlled repository (its config is not trusted).
        with tempfile.TemporaryDirectory(dir=self.config.audit_path.parent) as temp:
            origin = self.config.git_origin.rstrip("/") + "/" + pr.repo + ".git"
            bundle = Path(temp) / "fix.bundle"
            fd = os.open(str(work) + ".bundle", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as bundle_stream, bundle.open("wb") as dest:
                if not stat.S_ISREG(os.fstat(bundle_stream.fileno()).st_mode):
                    raise PermissionError("expected regular fix bundle")
                remaining = 100_000_000
                while chunk := bundle_stream.read(64 * 1024):
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise PermissionError("fix bundle exceeds size limit")
                    dest.write(chunk)
            env = scrubbed_env(self.config.audit_path.parent)

            def git(*argv: str, authenticated: bool = False) -> str:
                run_env = env.copy()
                if authenticated:
                    token = self.github.token()
                    value = base64.b64encode(f"x-access-token:{token}".encode()).decode()
                    run_env.update(
                        GIT_CONFIG_COUNT="1",
                        GIT_CONFIG_KEY_0="http.extraHeader",
                        GIT_CONFIG_VALUE_0="Authorization: Basic " + value,
                    )
                res = subprocess.run(
                    ["git", "-C", temp, *argv],
                    env=run_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    timeout=60,
                    text=True,
                )
                return res.stdout.strip()

            git("init", "--bare")
            git("fetch", "--no-tags", origin, f"refs/pull/{pr.number}/head")
            if git("rev-parse", "FETCH_HEAD") != pr.head:
                raise PermissionError("fix head moved")
            git("bundle", "verify", str(bundle))
            git("fetch", "--no-tags", str(bundle), "HEAD")
            if git("rev-parse", "FETCH_HEAD") != commit:
                raise PermissionError("fix bundle does not contain requested commit")
            if (
                git("rev-list", "--count", f"{pr.head}..{commit}") != "1"
                or git("rev-parse", f"{commit}^") != pr.head
            ):
                raise PermissionError("fix must be one commit directly on reviewed head")
            if not re.search(
                r"^Signed-off-by: .+ <[^<>]+>$", git("show", "-s", "--format=%B", commit), re.M
            ):
                raise PermissionError("fix missing DCO sign-off")
            from .policy import codeowners

            source = None
            for path in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
                source = self.github.contents(pr.repo, path, pr.base_sha)
                if source is not None:
                    break
            paths = git("diff", "-z", "--name-only", "--no-renames", pr.head, commit).split("\0")
            if codeowners(source or "", paths)[0]:
                raise PermissionError("fix touches CODEOWNERS path")
            git(
                "push",
                f"--force-with-lease=refs/heads/{pr.branch}:{pr.head}",
                self.config.git_origin.rstrip("/") + "/" + pr.repo + ".git",
                f"{commit}:refs/heads/{pr.branch}",
                authenticated=True,
            )


def _array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise ValueError("expected array")
    return value


def handler(proxy: Proxy, key: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            if self.path != "/rpc":
                self.send_error(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 1_000_000:
                    self.send_error(413)
                    return
                body = self.rfile.read(length)
                if not proxy.audit.authenticate(
                    key,
                    self.headers.get("X-Timestamp", ""),
                    self.headers.get("X-Nonce", ""),
                    self.headers.get("X-Signature", ""),
                    body,
                ):
                    self.send_error(401)
                    return
                response = json.dumps(proxy.execute(object_dict(json.loads(body)))).encode()
            except PermissionError:
                self.send_error(403)
                return
            except Exception:
                self.send_error(502)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    return Handler


def run_proxy(config: Config, key: str, private_key: Path, approval_token: str = "") -> None:
    proxy = Proxy(config, GitHub(config, private_key), Audit(config.audit_path), approval_token)
    with ThreadingHTTPServer(("127.0.0.1", config.proxy_port), handler(proxy, key)) as server:
        server.serve_forever()
