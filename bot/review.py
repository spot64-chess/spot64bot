"""Pinned Git worktrees and fresh, bounded OMP sessions."""

from __future__ import annotations

import fcntl
import json
import logging
import math
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO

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
from .review_policy import ReviewPolicy
from .review_receipt import inspect_receipt, unique_object

PROMPTS = Path(__file__).parent / "prompts"
OUTSIDE_DIFF_LIMIT = 400_000
SECTIONS = (
    "blocker",
    "critical",
    "major",
    "minor",
    "checked_fine",
    "checks_run",
    "limitations",
)
# Findings that must be resolved before a review can pass.
REQUIRED = SECTIONS[:3]
VERDICTS = ("pass", "changes_required")
RATE_LIMIT = re.compile(r"\b429\b|rate.limit|quota exceeded|usage limit|resource_exhausted", re.I)


TOOL_PROGRESS = b'{"type":"tool_execution_update",'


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
    if set(result) != {"verdict", "receipt", *SECTIONS} or result["verdict"] not in VERDICTS:
        raise ReviewError("wrong verdict shape")
    for section in SECTIONS:
        item = result[section]
        if not isinstance(item, list) or not all(isinstance(s, str) and s.strip() for s in item):
            raise ReviewError("invalid verdict section")
    if (result["verdict"] == "changes_required") != required_findings(result):
        raise ReviewError("verdict inconsistent with required findings")
    if result["receipt"] is not None:
        object_dict(result["receipt"])
    return result


def required_findings(result: dict[str, object]) -> bool:
    """Whether any Blocker, Critical or Major finding is unresolved."""
    return any(result[key] for key in REQUIRED)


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


@dataclass(frozen=True)
class ReviewBudget:
    cost: float
    timeout: int
    changed_lines: int


def review_budget(config: Config, policy: ReviewPolicy, changed_lines: int) -> ReviewBudget:
    return ReviewBudget(
        min(
            config.max_cost_ceiling_usd,
            policy.max_cost_usd + policy.max_cost_per_1k_lines_usd * changed_lines / 1000,
        ),
        min(
            config.timeout_ceiling_seconds,
            policy.timeout_seconds
            + (policy.timeout_per_1k_lines_seconds * changed_lines + 999) // 1000,
        ),
        changed_lines,
    )


def response_spend(output: str) -> float | None:
    """Sum final assistant usage only, not cumulative streaming deltas."""
    spend = None
    for line in output.splitlines():
        try:
            event = object_dict(json.loads(line))
            if event.get("type") != "message_end":
                continue
            message = object_dict(event.get("message"))
            if message.get("role") != "assistant":
                continue
            usage = object_dict(message.get("usage"))
            total = object_dict(usage.get("cost")).get("total")
        except ValueError:
            continue
        if type(total) in (int, float) and math.isfinite(total) and total >= 0:
            spend = (spend or 0) + total
    return spend


def copy_session(source: IO[bytes], out: IO[bytes]) -> None:
    """Copy a session's JSON lines, without the progress of running tools.

    Each progress line repeats the tool's whole output so far, so one command that
    prints a lot would reach the output limit. Its result follows in one later line.
    """
    # Closing the pipe on an error ends the session instead of blocking it.
    with source:
        starts_line = keep = True
        while piece := source.readline(65_536):
            if starts_line:
                keep = not piece.startswith(TOOL_PROGRESS)
            if keep:
                out.write(piece)
            starts_line = piece.endswith(b"\n")


def invoke(
    config: Config,
    model: str,
    work: Path,
    prompt: str,
    cancelled: Callable[[], bool],
    *,
    budget: ReviewBudget,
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
        str(budget.cost),
        "--max-time",
        str(budget.timeout),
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
            kind = "fix" if fix else "review"
            time_stop = f"{kind} stopped at the {budget.timeout:,} s time limit"
            if config.workspace is not None:
                terminate_reviewer(config)
            proc = subprocess.Popen(
                agent_command(config, [*args, "@" + str(file)]),
                cwd=work,
                env=scrubbed_env(config.agent_home),
                stdout=subprocess.PIPE,
                stderr=err,
                start_new_session=True,
            )
            assert proc.stdout is not None
            reader = threading.Thread(target=copy_session, args=(proc.stdout, out), daemon=True)
            reader.start()
            try:
                deadline = time.monotonic() + budget.timeout
                while proc.poll() is None:
                    if cancelled():
                        raise Cancelled
                    if time.monotonic() >= deadline:
                        if proc.poll() is None:
                            raise ReviewError(time_stop)
                        break
                    if out.tell() > 20_000_000:
                        raise ReviewError("session output limit")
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
                # Every process that can write to the pipe has been stopped.
                reader.join(timeout=10)
                if reader.is_alive():
                    raise RuntimeError("session output did not end")
                out.seek(0)
                err.seek(0)
                raw_output = out.read(20_000_001)
                errors = err.read(1_000_001).decode(errors="replace")
                output = raw_output.decode(errors="replace")
                if record is not None:
                    record(output, errors)
            if len(raw_output) > 20_000_000 or len(errors) > 1_000_000:
                raise ReviewError("session output limit")
            if proc.returncode == 3:
                spend = response_spend(output)
                spent = f"${spend:.2f} spent" if spend is not None else "spend unavailable"
                raise ReviewError(
                    f"{kind} stopped at the ${budget.cost:.2f} cost cap "
                    f"({spent}; budget for {budget.changed_lines:,} changed lines)"
                )
            if any(line.startswith("Error: --max-time reached") for line in errors.splitlines()):
                raise ReviewError(time_stop)
            if proc.returncode:
                if provider_limited(output, errors):
                    raise RateLimited
                raise ReviewError(f"OMP exited with code {proc.returncode}")
            if not fix:
                try:
                    parse_verdict(output)
                except ReviewError:
                    if provider_limited(output, errors):
                        raise RateLimited from None
                    raise
            return output


@dataclass(frozen=True)
class ReviewDiff:
    prompt: str
    full_chars: int
    changed_lines: int


def diff_inventory(numstat: str) -> dict[tuple[str, ...], int]:
    """Key NUL-separated numstat counts by paths, including renames/copies."""
    counts: dict[tuple[str, ...], int] = {}
    entries = iter(numstat.split("\0"))
    for entry in entries:
        if not entry:
            continue
        added, deleted, path = entry.split("\t", 2)
        paths = (path,) if path else (next(entries), next(entries))
        lines = 0 if "-" in (added, deleted) else int(added) + int(deleted)
        counts[paths] = counts.get(paths, 0) + lines
    return counts


def git_patch_path(path: str) -> str:
    """Match Git's quoted patch-header paths (core.quotePath=true)."""
    escapes = {
        7: r"\a",
        8: r"\b",
        9: r"\t",
        10: r"\n",
        11: r"\v",
        12: r"\f",
        13: r"\r",
        34: r"\"",
        92: r"\\",
    }
    raw = path.encode("utf-8")
    if all(32 <= byte < 127 and byte not in escapes for byte in raw):
        return path
    return (
        '"'
        + "".join(
            escapes.get(byte, chr(byte) if 32 <= byte < 127 else f"\\{byte:03o}") for byte in raw
        )
        + '"'
    )


def grouped_patches(diff: str) -> dict[str, str]:
    """A type change can emit multiple patch sections with the same path header."""
    groups: dict[str, list[str]] = {}
    for patch in re.split(r"(?m)(?=^diff --git )", diff):
        if patch:
            groups.setdefault(patch.partition("\n")[0], []).append(patch)
    return {header: "".join(sections) for header, sections in groups.items()}


@dataclass(frozen=True)
class FileDiff:
    stat: str
    patch: str
    is_data: bool = False

    @property
    def lines(self) -> int:
        return self.patch.count("\n") + bool(self.patch and not self.patch.endswith("\n"))


def data_file(paths: tuple[str, ...]) -> bool:
    return any(
        path.casefold().endswith((".json", ".jsonl", ".csv", ".svg", ".lock"))
        or path.rsplit("/", 1)[-1] == "pnpm-lock.yaml"
        for path in paths
    )


def file_diffs(
    patches: dict[str, str], counts: dict[tuple[str, ...], int], stat: str
) -> list[FileDiff]:
    rows = stat.splitlines()[:-1]
    files = []
    for index, (paths, lines) in enumerate(counts.items()):
        header = f"diff --git {git_patch_path('a/' + paths[0])} {git_patch_path('b/' + paths[-1])}"
        patch = patches.pop(header, "")
        # Git's stat and numstat rows have matching path order. If a row is
        # missing, retain the identities and counts rather than losing evidence.
        if len(rows) == len(counts):
            name, separator, graph = rows[index].rpartition(" | ")
            label = f"{name.strip()} | {graph.strip()}" if separator else rows[index].strip()
        else:
            label = f"{' -> '.join(paths)} | {lines} changed lines"
        files.append(FileDiff(label + "\n", patch, data_file(paths)))
    # Retain even patch headers not matched to numstat; count lines only from numstat.
    files.extend(
        FileDiff(f"{header} | stat unavailable\n", patch) for header, patch in patches.items()
    )
    return files


def diff_note(omitted: int) -> str:
    return (
        f"[Diff shortened; {omitted} diff lines omitted or shortened; "
        "read/grep the full file in the worktree if permitted.]\n"
    )


def hunk_excerpt(file: FileDiff, limit: int, *, include_note: bool = True) -> tuple[str, int]:
    line_count = file.lines
    remaining = limit - len(file.stat)
    if include_note:
        remaining -= len(diff_note(line_count))
    if remaining <= 0:
        note = diff_note(line_count) if include_note else ""
        return file.stat + note, line_count
    lines = file.patch.split("\n")
    selected: dict[int, str] = {}

    def hunk_rows(prefixes: tuple[str, ...]) -> Iterator[tuple[int, int]]:
        header = None
        for index, line in enumerate(lines):
            if line.startswith("@@"):
                header = index
            elif line.startswith("diff --git "):
                header = None
            elif header is not None and line.startswith(prefixes):
                yield header, index

    def add(header: int, index: int, *, partial: bool = False) -> None:
        nonlocal remaining
        if index in selected:
            return
        title = lines[header]
        if len(title) > 240:
            title = title[:237] + "..."
        header_cost = len(title) + 1 if header not in selected else 0
        room = remaining - header_cost
        text = lines[index]
        if len(text) + 1 > room:
            if not partial or room <= 4:
                return
            text = text[: room - 4] + "..."
        if header_cost:
            selected[header] = title
        selected[index] = text
        remaining -= header_cost + len(text) + 1

    # Retain at least one changed line per hunk where possible, then spend
    # the rest of the allowance on changes before considering context.
    changed = ("+", "-")
    for header, index in hunk_rows(changed):
        if remaining <= 0:
            break
        if header not in selected:
            add(header, index)
    for prefixes in (changed, (" ",)):
        for partial in (False, True):
            for header, index in hunk_rows(prefixes):
                if remaining <= 0:
                    break
                add(header, index, partial=partial)
    kept = sum(text == lines[index] for index, text in selected.items())
    omitted = line_count - kept
    note = diff_note(omitted) if include_note else ""
    excerpt = "".join(selected[index] + "\n" for index in sorted(selected))
    return file.stat + note + excerpt, omitted


def trim_diff(files: list[FileDiff], total: int, per_file: int) -> str:
    # Preserve full patches until the overall cap requires trimming. Prefer
    # large/data files and stop as soon as the prompt fits.
    candidates = [file.patch or file.stat for file in files]
    minima = [len(file.stat) + len(diff_note(file.lines)) for file in files]
    remaining = total - sum(map(len, candidates))
    shortened = []
    for index in sorted(range(len(files)), key=lambda i: len(files[i].patch), reverse=True):
        if remaining >= 0:
            break
        file = files[index]
        if not file.is_data and len(file.patch) <= per_file:
            continue
        saved = len(candidates[index]) - minima[index]
        if saved > 0:
            shortened.append(index)
            remaining += saved
    if remaining >= 0:
        # Choose the files to shorten before allocating the remaining chars,
        # so an early large file cannot leave other shortened files starved.
        for position, index in enumerate(shortened):
            minimum = minima[index]
            allowance = minimum + remaining // (len(shortened) - position)
            excerpt, _ = hunk_excerpt(files[index], min(per_file, allowance))
            candidates[index] = excerpt
            remaining += minimum - len(excerpt)
        return "".join(candidates)
    total_lines = sum(file.lines for file in files)
    remaining = total - sum(minima)
    shared_note = remaining < 0
    if shared_note:
        # When repeating the note would crowd out file identities, share it.
        minima = [len(file.stat) for file in files]
        remaining = total - len(diff_note(total_lines)) - sum(minima)
        if remaining < 0:
            raise ReviewError("prompt diff cap too small for all changed-file stats")
    selected = []
    omitted = 0
    for index, (file, minimum) in enumerate(zip(files, minima, strict=True)):
        allowance = minimum + remaining // (len(files) - index)
        if file.patch and len(file.patch) <= min(per_file, allowance):
            text = file.patch
        else:
            text, missing = hunk_excerpt(
                file, min(per_file, allowance), include_note=not shared_note
            )
            omitted += missing
        selected.append(text)
        remaining += minimum - len(text)
    prefix = diff_note(omitted) if shared_note else ""
    return prefix + "".join(selected)


def linked_issues(
    call: Callable[..., object], repo: str, number: int
) -> dict[str, dict[str, object]]:
    """The organisation's issues that a pull request closes, by URL."""
    owner = repo.partition("/")[0].casefold()
    issues: dict[str, dict[str, object]] = {}
    for issue in objects(call("closing_issues", repo, number)):
        issue_repo = str(object_dict(issue["repository"])["nameWithOwner"])
        if issue_repo.partition("/")[0].casefold() != owner:
            continue
        issue_number = int(str(issue["number"]))
        url = f"https://github.com/{issue_repo}/issues/{issue_number}"
        if url not in issues:
            issues[url] = object_dict(call("issue", issue_repo, issue_number))
    return issues


class Worktrees:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.locks: dict[str, threading.Lock] = {
            repo: threading.Lock() for repo in config.repositories
        }
        self.gitdirs: dict[Path, Path] = {}
        self.git_home = config.state / "controller-git"
        self.git_home.mkdir(mode=0o700, exist_ok=True)

    def git(self, cwd: Path, *args: str) -> str:
        text = self.output(cwd, *args).decode()
        return text.replace("\r\n", "\n").replace("\r", "\n")

    def output(self, cwd: Path, *args: str) -> bytes:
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
            umask=0o027 if self.config.workspace is not None else 0o077,
        )
        return result.stdout

    @contextmanager
    def checkout(
        self,
        pr: Pull,
        cleanup_error: Callable[[str], None] | None = None,
        *,
        fetch: str | None = None,
    ) -> Iterator[Path]:
        """Check out the pull request; `fetch` names an old head instead of its live one."""
        report = cleanup_error or logging.getLogger(__name__).warning
        # Cleanup kills every process of the reviewer account, so jobs of serve and
        # of a replay, which is another process, must take turns.
        with (self.config.state / "reviewer.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield from self._checkout(pr, report, fetch or f"refs/pull/{pr.number}/head")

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

    def _group(self) -> int | None:
        return None if self.config.workspace is None else review_identity(self.config).pw_gid

    def _mirror(self, repo: str, group: int | None) -> tuple[Path, str]:
        """The repository's local mirror and the URL to fetch it from; hold its lock."""
        root = self.config.work_root / "mirrors"
        mirror = root / f"{repo.split('/')[1]}.git"
        if group is not None:
            shared_directory(root, group)
        mirror.mkdir(parents=True, exist_ok=True)
        if group is not None:
            shared_directory(mirror, group)
        if not (mirror / "HEAD").exists():
            self.git(mirror, "init", "--bare")
        return mirror, self.config.git_origin.rstrip("/") + "/" + repo + ".git"

    def published(self, repo: str, commit: str, path: str) -> str:
        """A file of an allowlisted public repository at a commit."""
        with self.locks[repo]:
            mirror, url = self._mirror(repo, self._group())
            self.git(mirror, "fetch", "--no-tags", url, commit)
            return self.git(mirror, "show", f"{commit}:{path}")

    def _checkout(self, pr: Pull, report: Callable[[str], None], fetch: str) -> Iterator[Path]:
        name = pr.repo.split("/")[1]
        root = self.config.work_root
        group = self._group()
        work_parent = root / "worktrees"
        if group is not None:
            shared_directory(work_parent, group)
        work_parent.mkdir(parents=True, exist_ok=True)
        bundle = work_parent / f"{name}-{pr.number}-{pr.head}.bundle"
        with self.locks[pr.repo]:
            mirror, url = self._mirror(pr.repo, group)
            self.git(mirror, "fetch", "--no-tags", url, fetch, pr.base_sha)
            if self.git(mirror, "rev-parse", "FETCH_HEAD").strip() != pr.head:
                raise Cancelled
            # A fetch offers only refs as known history, so without one every
            # review downloads the whole repository again.
            self.git(mirror, "update-ref", "refs/bot/base", pr.base_sha)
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

    def diff(self, pr: Pull, work: Path, policy: ReviewPolicy) -> ReviewDiff:
        args = (
            "-c",
            "core.quotePath=true",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--submodule=short",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        )
        pinned = f"{pr.base_sha}...{pr.head}"
        full = self.git(work, *args, "--patch", pinned)
        limit = OUTSIDE_DIFF_LIMIT if pr.outside else policy.prompt_diff_chars
        if pr.outside and len(full) > limit:
            raise ReviewError(f"diff too large for a read-only review: {len(full):,} characters")
        counts = diff_inventory(self.git(work, *args, "--numstat", "-z", pinned))
        lines = sum(counts.values())
        if len(full) <= limit:
            return ReviewDiff(full, len(full), lines)
        stat = self.git(
            work,
            *args,
            "--stat",
            "--stat-width=8192",
            "--stat-name-width=8192",
            "--stat-graph-width=10",
            pinned,
        )
        shortened = trim_diff(
            file_diffs(grouped_patches(full), counts, stat),
            policy.prompt_diff_chars,
            policy.prompt_file_diff_chars,
        )
        return ReviewDiff(shortened, len(full), lines)

    def files(self, work: Path, *commits: str) -> set[str]:
        """The names of all files in these commits."""
        names = (self.output(work, "ls-tree", "-r", "-z", "--name-only", sha) for sha in commits)
        return {name for output in names for name in output.decode(errors="replace").split("\0")}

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
    pr: Pull,
    procedure: dict[str, object],
    policy: ReviewPolicy,
    diff: str,
    context: dict[str, object],
) -> str:
    return (
        (PROMPTS / "review.md").read_text().replace("{{REVIEW_POLICY}}", policy.review)
        + "\n"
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
    job: Job,
    result: dict[str, object],
    linked: set[str],
    *,
    outside: bool,
    diff_chars: int,
    prompt_diff_chars: int,
) -> tuple[dict[str, object], list[str]]:
    """Bind identity and evidence, deriving required findings from receipt criteria."""
    problems: list[str] = []
    commands = [
        {
            "id": "controller-diff",
            "command": "git diff --no-ext-diff --no-textconv base...head",
            "state": "observed",
            "result": f"Controller captured {diff_chars} characters of pinned diff; "
            f"{prompt_diff_chars} characters went into the prompt.",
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
    blocker = result["blocker"]
    major = result["major"]
    assert isinstance(blocker, list) and isinstance(major, list)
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
                scope = f"{prefix} is not met"
                if not any(str(item).startswith((scope + ".", scope + " (")) for item in blocker):
                    blocker.append(
                        f"{scope}. Finish it, or change the closing keyword to Refs "
                        "and narrow the issue."
                    )
            elif criterion.get("outcome") == "unverified":
                major.append(
                    f"{prefix} is unverified. "
                    "Provide evidence, or change the closing keyword to Refs and narrow the issue."
                )
    # Criteria the controller added above can turn a pass into changes required.
    if required_findings(result):
        result["verdict"] = "changes_required"
    limitations = result["limitations"]
    assert isinstance(limitations, list)
    receipt: dict[str, object] = {
        "schema_version": 2,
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
    policy: ReviewPolicy,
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
                "Blocker",
                "Critical",
                "Major",
                "Minor",
                "Checked and fine",
                "Checks run",
                "Limitations",
            ),
            strict=True,
        )
    )
    counted = SECTIONS[:4]
    link = f"https://github.com/spot64-chess/.github/blob/{procedure}/review-procedure.md"
    parts = [
        f"## Spot64Bot review: {'PASS' if result['verdict'] == 'pass' else 'CHANGES REQUIRED'}",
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
    # Findings that must be resolved stay open, and only when there are any.
    for key in REQUIRED:
        if entries := items(key):
            parts += [f"### {titles[key]}", "\n".join(entries)]
    if disputable := next((titles[key] for key in REQUIRED if items(key)), None):
        parts.append(
            f"To dispute a finding, comment `Dispute {disputable} 1: your reason`, naming its "
            "severity and its place in that list. The verdict stays; a maintainer decides."
        )
    for key in SECTIONS[len(REQUIRED) :]:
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
                f"Review-policy: {policy.label}",
                f"Reviewed-head: {job.head}",
                f"Verdict: {result['verdict']}",
                f"Reviewer: Spot64Bot, {model}; author model: {author_model}; fresh session: yes",
                "```",
            )
        ),
    )
    return "\n\n".join(parts)
