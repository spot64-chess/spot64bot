"""Pinned Git worktrees and fresh, bounded OMP sessions."""

from __future__ import annotations

import json
import logging
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from scripts.review_receipt import inspect_receipt, unique_object

from .config import Config, scrubbed_env
from .isolation import (
    agent_command,
    remove_checkout,
    review_identity,
    share_worktree,
    shared_directory,
    terminate_reviewer,
)
from .policy import Pull, object_dict, objects
from .queue import Job

PROMPTS = Path(__file__).parent / "prompts"
SECTIONS = (
    "blocking",
    "should_fix",
    "suggestions",
    "checked_fine",
    "checks_run",
    "limitations",
)
RATE_LIMIT = re.compile(r"\b429\b|rate.limit|quota exceeded|usage limit|resource_exhausted", re.I)


class RateLimited(Exception):
    pass


class Cancelled(Exception):
    pass


class ReviewError(Exception):
    pass


def parse_verdict(output: str) -> dict[str, object]:
    # Use only the final assistant message, never tool results or partial deltas.
    text = ""
    completed = False
    for line in output.splitlines():
        try:
            event = object_dict(json.loads(line))
        except (ValueError, TypeError):
            continue
        if event.get("type") == "message_end" and isinstance(event.get("message"), dict):
            message = object_dict(event["message"])
            if message.get("role") == "assistant":
                text = "".join(
                    str(item["text"])
                    for item in objects(message.get("content", []))
                    if item.get("type") == "text"
                )
                completed = False
        if event.get("type") == "agent_end":
            if event.get("error") or event.get("errorMessage"):
                raise ReviewError("agent ended with an error")
            completed = True
    match = re.search(r"```json\s*\n(.*?)\n```\s*$", text, re.S)
    if not completed or not match:
        raise ReviewError("missing final assistant verdict")
    try:
        result = object_dict(json.loads(match[1], object_pairs_hook=unique_object))
    except ValueError as error:
        raise ReviewError("malformed verdict") from error
    if set(result) != {"verdict", "receipt", *SECTIONS} or result["verdict"] not in (
        "pass",
        "blocking",
    ):
        raise ReviewError("wrong verdict shape")
    for section in SECTIONS:
        item = result[section]
        if not isinstance(item, list) or not all(isinstance(s, str) and s.strip() for s in item):
            raise ReviewError("invalid verdict section")
    if (result["verdict"] == "blocking") != bool(result["blocking"]):
        raise ReviewError("inconsistent blocking verdict")
    if result["receipt"] is not None:
        object_dict(result["receipt"])
    return result


def named_models(models: tuple[str, ...], author_text: str) -> tuple[str, ...]:
    def normalize(text: str) -> str:
        return re.sub(r"[^a-z0-9]+", "-", text.casefold())

    author = normalize(author_text)
    return tuple(m for m in models if normalize(m.split("/")[-1]) in author)


def attributed_model(models: tuple[str, ...], author_text: str) -> str:
    """Require explicit, unambiguous author attribution, not a model mentioned in prose."""
    mentioned = named_models(models, author_text)
    if len(mentioned) != 1:
        return "unknown"
    candidate = mentioned[0]
    declarations = re.findall(
        r"^(?:Author model:|Authored by|Written by)[ \t]+(.+?)[ \t]*$",
        author_text,
        flags=re.I | re.M,
    )
    aliases = {
        re.sub(r"[^a-z0-9]+", "-", name.casefold()).strip("-")
        for name in (candidate, candidate.split("/")[-1])
    }
    if declarations and all(
        re.sub(r"[^a-z0-9]+", "-", name.casefold()).strip("-") in aliases for name in declarations
    ):
        return candidate
    return "unknown"


def model_order(models: tuple[str, ...], author_text: str) -> tuple[str, ...]:
    used = named_models(models, author_text)
    return tuple(sorted(models, key=lambda model: model in used))


def provider_limited(output: str, stderr: str) -> bool:
    if RATE_LIMIT.search(stderr):
        return True
    for line in output.splitlines():
        try:
            event = object_dict(json.loads(line))
        except (ValueError, TypeError):
            continue
        if event.get("type") in ("agent_end", "agent_error", "error"):
            details = event
        elif event.get("type") == "message_end" and isinstance(event.get("message"), dict):
            details = object_dict(event["message"])
            if details.get("role") != "assistant" or details.get("stopReason") != "error":
                continue
        else:
            continue
        if any(
            RATE_LIMIT.search(str(details.get(key, "")))
            for key in ("error", "errorMessage", "errorStatus", "statusCode")
        ):
            return True
    return False


def invoke(
    config: Config,
    model: str,
    work: Path,
    prompt: str,
    cancelled: Callable[[], bool],
    *,
    outside: bool,
    fix: bool = False,
    record: Callable[[str, str], None] | None = None,
) -> str:
    if cancelled():
        raise Cancelled
    tools = "read,grep,glob,edit,write,bash" if fix else "read,grep,glob,bash"
    args = [
        config.omp,
        "-p",
        "--model",
        model,
        "--mode",
        "json",
        "--no-tools",
        "--no-skills",
        "--no-rules",
        "--no-context-files",
        "--no-session",
        "--no-judge",
        "--no-spotlight",
        "--no-prewalk",
        "--no-pty",
        "--offline",
        "--profile",
        config.profile,
        "--max-cost",
        str(config.max_cost),
        "--max-time",
        str(config.timeout),
    ]
    if not outside:
        args += ["--tools", tools, "--auto-approve"]
    # Feed a file outside the worktree rather than putting untrusted text in argv.
    # The prompt is public evidence in the shared workspace, never private state.
    request_root = config.work_root
    group = None
    if config.workspace is not None:
        group = review_identity(config).pw_gid
        request_root = config.work_root / "requests"
        shared_directory(request_root, group)
    with tempfile.TemporaryDirectory(dir=request_root) as temp:
        directory = Path(temp)
        file = directory / "request.md"
        file.write_text(prompt)
        if group is not None:
            os.chown(directory, -1, group)
            directory.chmod(0o750)
            os.chown(file, -1, group)
            file.chmod(0o640)
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            if config.workspace is not None:
                terminate_reviewer(config)
            proc = subprocess.Popen(
                agent_command(config, [*args, "@" + str(file)]),
                cwd=work,
                env=scrubbed_env(config.agent_home),
                stdout=out,
                stderr=err,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + config.timeout
                while proc.poll() is None:
                    if cancelled():
                        raise Cancelled
                    if time.monotonic() >= deadline or out.tell() > 20_000_000:
                        raise ReviewError("session timeout/output limit")
                    time.sleep(0.2)
            finally:
                if config.workspace is not None:
                    terminate_reviewer(config)
                    proc.wait(timeout=10)
                elif proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait()
                else:
                    # A successful agent exit must not leave its background
                    # tool descendants in the service's process group.
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                out.seek(0)
                err.seek(0)
                raw_output = out.read(20_000_001)
                errors = err.read(1_000_001).decode(errors="replace")
                output = raw_output.decode(errors="replace")
                if record is not None:
                    record(output, errors)
            if len(raw_output) > 20_000_000 or len(errors) > 1_000_000:
                raise ReviewError("session output limit")
            if proc.returncode:
                if provider_limited(output, errors):
                    raise RateLimited
                raise ReviewError("OMP returned nonzero")
            if not fix:
                try:
                    parse_verdict(output)
                except ReviewError:
                    if provider_limited(output, errors):
                        raise RateLimited from None
                    raise
            return output


class Worktrees:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.locks: dict[str, threading.Lock] = {
            repo: threading.Lock() for repo in config.repositories
        }
        self.gitdirs: dict[Path, Path] = {}
        self.review_lock = threading.Lock()
        self.git_home = config.state / "controller-git"
        self.git_home.mkdir(mode=0o700, exist_ok=True)

    def git(self, cwd: Path, *args: str) -> str:
        gitdir = self.gitdirs.get(cwd)
        metadata = [] if gitdir is None else [f"--git-dir={gitdir}", f"--work-tree={cwd}"]
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.attributesFile=/dev/null",
                "-c",
                "core.excludesFile=/dev/null",
                "-C",
                str(cwd),
                *metadata,
                *args,
            ],
            env={**scrubbed_env(self.git_home), "XDG_CONFIG_HOME": str(self.git_home)},
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=90,
            check=True,
            text=True,
            umask=0o027 if self.config.workspace is not None else 0o077,
        )
        return result.stdout

    @contextmanager
    def checkout(
        self, pr: Pull, cleanup_error: Callable[[str], None] | None = None
    ) -> Iterator[Path]:
        report = cleanup_error or logging.getLogger(__name__).warning
        with self.review_lock:
            yield from self._checkout(pr, report)

    def _remove_job(
        self, mirror: Path, job_dir: Path, group: int | None, report: Callable[[str], None]
    ) -> None:
        work = job_dir / "checkout"
        try:
            self.gitdirs.pop(work, None)
            if group is not None and work.exists():
                remove_checkout(self.config, work)
            registered = self.git(mirror, "worktree", "list", "--porcelain", "-z").split("\0")
            if f"worktree {work}" in registered:
                self.git(mirror, "worktree", "remove", "--force", str(work))
            elif work.exists():
                work.rmdir()
            job_dir.rmdir()
        except Exception as exc:
            report(f"{work}: {type(exc).__name__}")

    def _checkout(self, pr: Pull, report: Callable[[str], None]) -> Iterator[Path]:
        name = pr.repo.split("/")[1]
        root = self.config.work_root
        group = None
        if self.config.workspace is not None:
            group = review_identity(self.config).pw_gid
            for name_part in ("mirrors", "worktrees"):
                shared_directory(root / name_part, group)
        mirror = root / "mirrors" / f"{name}.git"
        work_parent = root / "worktrees"
        work_parent.mkdir(parents=True, exist_ok=True)
        bundle = work_parent / f"{name}-{pr.number}-{pr.head}.bundle"
        with self.locks[pr.repo]:
            mirror.mkdir(parents=True, exist_ok=True)
            if group is not None:
                shared_directory(mirror, group)
            if not (mirror / "HEAD").exists():
                self.git(mirror, "init", "--bare")
            url = self.config.git_origin.rstrip("/") + "/" + pr.repo + ".git"
            self.git(mirror, "fetch", "--no-tags", url, f"refs/pull/{pr.number}/head", pr.base_sha)
            if self.git(mirror, "rev-parse", "FETCH_HEAD").strip() != pr.head:
                raise Cancelled
            # Retrying cleanup is safe only while this UID has no active job.
            if group is not None:
                terminate_reviewer(self.config)
            prefix = re.compile(rf"{re.escape(name)}-[1-9][0-9]*-[a-f0-9]{{40}}-[a-z0-9_]+")
            for old in work_parent.iterdir():
                if prefix.fullmatch(old.name) and old.is_dir() and not old.is_symlink():
                    self._remove_job(mirror, old, group, report)
            bundle.unlink(missing_ok=True)
            # Allocate only after the fetched head is confirmed; cancelled fetches
            # must not leave empty job directories.
            job_dir = Path(
                tempfile.mkdtemp(prefix=f"{name}-{pr.number}-{pr.head}-", dir=work_parent)
            )
        work = job_dir / "checkout"
        try:
            if group is not None:
                os.chown(job_dir, -1, group)
                job_dir.chmod(0o2750)
            with self.locks[pr.repo]:
                self.git(mirror, "worktree", "add", "--detach", str(work), pr.head)
                self.gitdirs[work] = Path(self.git(work, "rev-parse", "--absolute-git-dir").strip())
                if group is not None:
                    share_worktree(work, group)
            yield work
        finally:
            self.gitdirs.pop(work, None)
            try:
                bundle.unlink(missing_ok=True)
                if group is not None:
                    terminate_reviewer(self.config)
            except Exception as exc:
                report(f"{work}: {type(exc).__name__}")
            else:
                with self.locks[pr.repo]:
                    self._remove_job(mirror, job_dir, group, report)

    def diff(self, pr: Pull, work: Path) -> str:
        diff = self.git(
            work, "diff", "--no-ext-diff", "--no-textconv", f"{pr.base_sha}...{pr.head}"
        )
        if len(diff) > 400_000:
            raise ReviewError("diff exceeds review size limit")
        return diff

    def fix_commit(self, work: Path, pr: Pull) -> str | None:
        if self.git(work, "rev-parse", "HEAD").strip() != pr.head:
            raise ReviewError("fix agent committed unexpectedly")
        if not self.git(work, "status", "--porcelain").strip():
            return None
        self.git(work, "add", "-A")
        self.git(
            work,
            "-c",
            "user.name=Spot64Bot",
            "-c",
            "user.email=spot64bot@users.noreply.github.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--signoff",
            "-m",
            "fix: address independent review",
        )
        commit = self.git(work, "rev-parse", "HEAD").strip()
        bundle = (
            self.config.work_root
            / "worktrees"
            / (f"{pr.repo.split('/')[1]}-{pr.number}-{pr.head}.bundle")
        )
        bundle.unlink(missing_ok=True)
        self.git(work, "bundle", "create", str(bundle), f"{pr.head}..HEAD")
        return commit


def review_prompt(
    pr: Pull, procedure: dict[str, object], diff: str, context: dict[str, object]
) -> str:
    return (
        (PROMPTS / "review.md").read_text()
        + "\n\n"
        + json.dumps(
            {
                "repository": pr.repo,
                "number": pr.number,
                "head": pr.head,
                "base": pr.base_sha,
                "outside_read_only": pr.outside,
                "procedure": procedure,
                "context": context,
            },
            ensure_ascii=False,
        )
        + "\n\n"
        + diff
    )


def issue_ref(url: str, repository: str) -> str:
    repo, _, number = url.removeprefix("https://github.com/").rpartition("/issues/")
    return f"#{number}" if repo.casefold() == repository.casefold() else f"{repo}#{number}"


def build_receipt(
    job: Job, result: dict[str, object], linked: set[str], *, outside: bool, diff_chars: int
) -> tuple[dict[str, object], list[str]]:
    """Bind identity and evidence, deriving required findings from receipt criteria."""
    problems: list[str] = []
    commands = [
        {
            "id": "controller-diff",
            "command": "git diff --no-ext-diff --no-textconv base...head",
            "state": "observed",
            "result": f"Controller captured {diff_chars} characters of pinned diff.",
        }
    ]
    checks = result["checks_run"]
    assert isinstance(checks, list)
    if outside and checks:
        problems.append("checks_run: outside review cannot claim executable checks")
    if not outside:
        for index, check in enumerate(checks):
            command, separator, outcome = str(check).partition(": ")
            if not separator or not command.strip() or not outcome.strip():
                problems.append(f"checks_run[{index}]: expected command: observed result")
                continue
            commands.append(
                {
                    "id": f"check-{index + 1}",
                    "command": " ".join(command.split()),
                    "state": "observed",
                    "result": " ".join(outcome.split()),
                }
            )
    issues: list[dict[str, object]] = []
    urls = sorted(linked)
    payload = result["receipt"]
    if not isinstance(payload, dict) or set(payload) != {"linked_issues"}:
        problems.append("receipt: expected only linked_issues")
    elif not isinstance(payload["linked_issues"], list):
        problems.append("receipt.linked_issues: expected array")
    else:
        for index, item in enumerate(payload["linked_issues"]):
            if not isinstance(item, dict) or set(item) != {"index", "criteria"}:
                problems.append(f"receipt.linked_issues[{index}]: expected index and criteria")
                continue
            position = item["index"]
            if type(position) is not int or not 1 <= position <= len(urls):
                problems.append(f"receipt.linked_issues[{index}]: invalid issue index")
                continue
            issues.append({"url": urls[position - 1], "criteria": item["criteria"]})
    blocking = result["blocking"]
    should_fix = result["should_fix"]
    assert isinstance(blocking, list) and isinstance(should_fix, list)
    for issue in issues:
        ref = issue_ref(str(issue["url"]), job.repo)
        criteria = issue["criteria"]
        # The receipt validator below still rejects malformed criteria and evidence.
        if not isinstance(criteria, list):
            continue
        for criterion in criteria:
            if not isinstance(criterion, dict) or not isinstance(criterion.get("criterion"), str):
                continue
            prefix = f"{ref}: '{criterion['criterion']}'"
            if criterion.get("outcome") == "unmet":
                result["verdict"] = "blocking"
                scope = f"{prefix} is not met"
                if not any(str(item).startswith((scope + ".", scope + " (")) for item in blocking):
                    blocking.append(
                        f"{scope}. Finish it, or change the closing keyword to Refs "
                        "and narrow the issue."
                    )
            elif criterion.get("outcome") == "unverified":
                should_fix.append(
                    f"{prefix} is unverified. "
                    "Provide evidence, or change the closing keyword to Refs and narrow the issue."
                )
    limitations = result["limitations"]
    assert isinstance(limitations, list)
    receipt: dict[str, object] = {
        "schema_version": 1,
        "repository": job.repo,
        "reviewed_head": job.head,
        "verdict": result["verdict"],
        "linked_issues": issues,
        "commands": commands,
        "ci": [],
        "artifacts": [],
        "limitations": [" ".join(str(s).split()) for s in limitations],
    }
    inspection = inspect_receipt(receipt, repository=job.repo, head=job.head, linked_issues=linked)
    return receipt, problems + inspection.problems


def item_text(text: str) -> str:
    """One review item as safe Markdown.

    "@" becomes "＠" so no user or team is pinged, "<" becomes "＜" so no item can
    open or close the comment's collapsed sections, and line breaks become spaces
    so no item can start a code block. Inside and outside code spans alike.
    """
    return " ".join(text.split()).replace("@", "＠").replace("<", "＜")


def comment(
    job: Job,
    model: str,
    author_model: str,
    procedure: str,
    result: dict[str, object],
    receipt: dict[str, object],
    outside: bool,
    *,
    owned: bool,
) -> str:
    def items(key: str) -> list[str]:
        entries = result[key]
        assert isinstance(entries, list)
        return ["- " + item_text(str(s)) for s in entries]

    def collapsed(title: str, body: str) -> list[str]:
        return [f"<details><summary>{title}</summary>", body, "</details>"]

    titles = dict(
        zip(
            SECTIONS,
            (
                "Blocking",
                "Should fix",
                "Suggestions",
                "Checked and fine",
                "Checks run",
                "Limitations",
            ),
            strict=True,
        )
    )
    counted = SECTIONS[:3]
    link = f"https://github.com/spot64-chess/.github/blob/{procedure}/review-procedure.md"
    parts = [
        f"## Spot64Bot review: {'PASS' if result['verdict'] == 'pass' else 'FAIL'}",
        f"Reviewed `{job.head[:7]}` under the [organisation review procedure]({link}) "
        f"(`{procedure[:7]}`) · {model} · author model: {author_model}",
    ]
    for issue in objects(receipt["linked_issues"]):
        ref = issue_ref(str(issue["url"]), job.repo)
        criteria = objects(issue["criteria"])
        met = sum(c["outcome"] == "met" for c in criteria)
        unverified = sum(c["outcome"] == "unverified" for c in criteria)
        parts.append(
            f"**Issue {ref}:** {met} of {len(criteria)} acceptance criteria met, "
            f"{unverified} unverified."
        )
    if outside:
        parts.append("Read-only outside-contributor review: no code execution or auto-merge.")
    if owned:
        parts.append(
            "**Touches code-owner paths:** a code owner's approval is required, and "
            "Spot64Bot will not merge this pull request."
        )
    parts.append(
        "| " + " | ".join(titles[k] for k in counted) + " |\n"
        "|" + "---|" * len(counted) + "\n"
        "| " + " | ".join(str(len(items(k))) for k in counted) + " |"
    )
    # Findings that need action stay open, and only when there are any.
    for key in SECTIONS[:2]:
        if entries := items(key):
            parts += [f"### {titles[key]}", "\n".join(entries)]
    for key in SECTIONS[2:]:
        if entries := items(key):
            parts += collapsed(f"{titles[key]} ({len(entries)})", "\n".join(entries))
    # The receipt is long, and nothing reads it back from the comment.
    parts += collapsed(
        "Review receipt (JSON)",
        "```json\n"
        + json.dumps(receipt, ensure_ascii=True, indent=2).replace("@", "\\u0040")
        + "\n```",
    )
    parts += collapsed(
        "Audit record",
        "\n".join(
            (
                "```text",
                f"Spot64-Review: {procedure}",
                f"Reviewed-head: {job.head}",
                f"Verdict: {result['verdict']}",
                f"Reviewer: Spot64Bot, {model}; author model: {author_model}; fresh session: yes",
                "```",
            )
        ),
    )
    return "\n\n".join(parts)
