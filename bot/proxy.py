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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.request import ProxyHandler, Request, build_opener

from .approvals import approval_reasons, model_evidence
from .config import Config, scrubbed_env
from .github import GitHub, NoRedirect
from .policy import Pull, decide, object_dict

SHA = re.compile(r"[0-9a-f]{40}")
WRITES = frozenset({"comment", "status", "enable", "disable", "owners", "push", "approve"})
READS = frozenset(
    {
        "pull",
        "observations",
        "procedure",
        "files",
        "commits",
        "issue",
        "closing_issues",
        "audit_tail",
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
                repo TEXT, number INTEGER, head TEXT, outcome TEXT);""")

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
            tip = object_dict(self.github.get(repo, "commits/main"))["sha"]
            return {
                "commit": tip,
                "text": self.github.contents(repo, "review-procedure.md", str(tip)),
            }
        if number <= 0:
            raise PermissionError("invalid number")
        if op == "issue":
            return self.github.get(repo, f"issues/{number}")
        if op == "closing_issues":
            return self.github.closing_issues(repo, number)
        raw = self.github.pull(repo, number)
        if op == "pull":
            return raw
        pr = Pull.from_api(repo, raw)
        if op == "observations":
            return self.github.observations(pr, raw)
        if op in ("files", "commits"):
            return self.github.pages(repo, f"pulls/{number}/{op}")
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
            if op in ("enable", "disable", "push") and repo not in self.config.bound:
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
                # Before success, disable any lingering auto-merge from an old head.
                if pr.auto_merge and repo in self.config.bound:
                    # Record this distinct write as well as the status update.
                    self.audit.record("disable", repo, number, head, "attempt")
                    try:
                        self.github.auto_merge(pr, False)
                    except Exception:
                        self.audit.record("disable", repo, number, head, "failure")
                        raise
                    self.audit.record("disable", repo, number, head, "success")
                self.github.status(pr, state, str(args["description"])[:140], str(args["url"]))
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
                    if not pr.auto_merge:
                        try:
                            self.github.auto_merge(pr, True)
                        except ValueError:
                            if not self.github.mergeable_now(pr):
                                raise
                            # Already mergeable: merge now, audited as its own write.
                            self.audit.record("merge", repo, number, head, "attempt")
                            try:
                                self.github.merge(pr)
                            except Exception:
                                self.audit.record("merge", repo, number, head, "failure")
                                raise
                            self.audit.record("merge", repo, number, head, "success")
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
