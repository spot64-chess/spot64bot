"""Run a review policy again on pull requests that Spot64Bot has already reviewed.

A replay compares policies before a switch. It only reads GitHub, records no
outcome and changes neither the live policy nor any pull request.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from .config import Config
from .outcomes import SEVERITIES, Outcomes, location
from .policy import Pull, object_dict, objects
from .queue import Job, Queue
from .review import (
    PROMPTS,
    RateLimited,
    ReviewError,
    Worktrees,
    build_receipt,
    invoke,
    item_text,
    linked_issues,
    parse_verdict,
    response_spend,
    review_budget,
    review_prompt,
)
from .review_policy import ReviewPolicy

TARGET = re.compile(r"(spot64-chess/[A-Za-z0-9_.-]+)#([1-9][0-9]{0,8})")
PROCEDURE_REPO = "spot64-chess/.github"


class Stopped(Exception):
    """No further review may start in this run."""


class LiveReview(Exception):
    """A live review arrived before this one could start."""


def targets(names: list[str], reviews: list[dict[str, object]]) -> list[dict[str, object]]:
    """The first recorded review of each named pull request.

    Later reviews follow a push that already answered the first one's findings.
    """
    first: dict[tuple[object, object], dict[str, object]] = {}
    for review in reviews:
        if review["verdict"] != "error":
            first.setdefault((review["repo"], review["number"]), review)
    found = []
    for name in dict.fromkeys(names):
        match = TARGET.fullmatch(name)
        if match is None:
            raise ValueError(f"{name}: expected spot64-chess/REPOSITORY#NUMBER")
        review_of = first.get((match[1], int(match[2])))
        if review_of is None:
            raise ValueError(f"{name}: no finished review is recorded, so there is no comparison")
        found.append(review_of)
    return found


def as_reviewed(raw: dict[str, object], review: dict[str, object]) -> dict[str, object]:
    """The pull request as it was: open, at the reviewed head and base.

    GitHub's other fields describe the final head: its commit is in several URLs,
    and the counts cover the fixes that followed the review.
    """

    def side(name: str) -> dict[str, object]:
        value = object_dict(raw[name])
        repo = object_dict(value["repo"] or {})
        return {
            "ref": value["ref"],
            "sha": review[name],
            "repo": {"full_name": repo.get("full_name", "")},
        }

    kept = ("number", "html_url", "node_id", "title", "body", "author_association", "created_at")
    return {
        **{key: raw.get(key) for key in kept},
        "user": {"login": object_dict(raw["user"])["login"]},
        "state": "open",
        "draft": False,
        "auto_merge": None,
        "head": side("head"),
        "base": side("base"),
    }


def as_open(issue: dict[str, object]) -> dict[str, object]:
    """An issue without the sign that this pull request closed it."""
    after = ("closed_at", "closed_by", "state_reason", "updated_at")
    return {**{k: v for k, v in issue.items() if k not in after}, "state": "open"}


def commits(trees: Worktrees, work: Path, pr: Pull) -> list[dict[str, object]]:
    """The commits under review; GitHub lists only those of the final head."""
    log = trees.output(
        work, "log", "-z", "--reverse", "--format=%H%n%an%n%ae%n%B", f"{pr.base_sha}..{pr.head}"
    )
    found: list[dict[str, object]] = []
    for entry in filter(None, log.decode(errors="replace").split("\0")):
        sha, name, email, message = entry.split("\n", 3)
        found.append(
            {
                "sha": sha,
                "commit": {"author": {"name": name, "email": email}, "message": message.strip()},
            }
        )
    return found


class Replay:
    def __init__(
        self,
        config: Config,
        queue: Queue,
        call: Callable[..., object],
        policy: ReviewPolicy,
        limit: float,
    ) -> None:
        self.config, self.queue, self.call = config, queue, call
        self.policy, self.limit = policy, limit
        self.trees = Worktrees(config)
        self.spent = 0.0
        # The fixed prompt is part of what was tried: results from another are not reused.
        prompt = hashlib.sha256((PROMPTS / "review.md").read_bytes()).hexdigest()[:12]
        self.store = config.state / "replays" / f"{policy.version}-{policy.digest[:12]}-{prompt}"
        self.store.mkdir(mode=0o700, parents=True, exist_ok=True)

    def wait_for_live_reviews(self) -> None:
        waiting = False
        while self.queue.reviews_waiting():
            if not waiting:
                print("Waiting: live reviews go first.", file=sys.stderr, flush=True)
                waiting = True
            time.sleep(5)

    def review(self, recorded: dict[str, object]) -> dict[str, object]:
        """One fresh review session; what it cost counts even when it fails."""
        repo, number = str(recorded["repo"]), int(str(recorded["number"]))
        model, stem = str(recorded["model"]), str(recorded["id"])
        raw = as_reviewed(object_dict(self.call("pull", repo, number)), recorded)
        pr = Pull.from_api(repo, raw)
        job = Job(int(stem), repo, number, pr.head, "review", 1)
        issues = {
            url: as_open(issue) for url, issue in linked_issues(self.call, repo, number).items()
        }
        current = object_dict(self.call("observations", repo, number, pr.head))
        observations = {
            "owned": current["owned"],
            "owners": current["owners"],
            # As when a review starts. The current values show how it ended.
            "gate": False,
            "review": False,
            "review_state": None,
            "review_description": None,
            "review_url": None,
            "machine_approved": False,
            "machine_dismissed": False,
            "changes_requested": False,
        }
        transcript = ""

        def record(output: str, errors: str) -> None:
            nonlocal transcript
            transcript = output
            (self.store / f"{stem}.jsonl").write_text(output)
            (self.store / f"{stem}.stderr").write_text(errors)

        def report(reason: str) -> None:
            print(f"cleanup: {reason}", file=sys.stderr)

        with self.trees.checkout(pr, report, fetch=pr.head) as work:
            procedure = str(recorded["procedure"])
            text = self.trees.published(PROCEDURE_REPO, procedure, "review-procedure.md")
            diff = self.trees.diff(pr, work, self.policy)
            budget = review_budget(self.config, self.policy, diff.changed_lines)
            if self.spent + budget.cost > self.limit:
                raise Stopped(
                    f"${self.spent:.2f} of ${self.limit:.2f} is spent, and the next review "
                    f"may cost up to ${budget.cost:.2f}"
                )
            context: dict[str, object] = {
                "pr": raw,
                "commits": commits(self.trees, work, pr),
                "linked_issues": list(issues.values()),
                "receipt_issue_urls": sorted(issues),
                "observations": observations,
            }
            prompt = review_prompt(
                pr, {"commit": procedure, "text": text}, self.policy, diff.prompt, context
            )
            # A live review may have come in and now wait for the reviewer account.
            if self.queue.reviews_waiting():
                raise LiveReview
            print(
                f"{repo}#{number}: started, up to ${budget.cost:.2f} "
                f"and {budget.timeout // 60} minutes",
                file=sys.stderr,
                flush=True,
            )
            started = time.monotonic()
            finished = False
            try:
                output = invoke(
                    self.config,
                    model,
                    work,
                    prompt,
                    lambda: False,
                    budget=budget,
                    outside=pr.outside,
                    record=record,
                )
                finished = True
            finally:
                known = response_spend(transcript)
                # A stopped session can have a request in flight that it never
                # reported, and a model without a price reports nothing or zero.
                # Both count as the whole budget, or the limit would not hold.
                cost = known if finished and known else max(known or 0.0, budget.cost)
                self.spent += cost
            result = parse_verdict(output)
            if not pr.outside and not result["checks_run"]:
                raise ReviewError("trusted review missing probe results")
            _, problems = build_receipt(
                job,
                result,
                set(issues),
                outside=pr.outside,
                diff_chars=diff.full_chars,
                prompt_diff_chars=len(diff.prompt),
            )
            if problems:
                raise ReviewError("Invalid receipt: " + "; ".join(problems))
            files = self.trees.files(work, pr.head, pr.base_sha)
            findings = []
            for severity in SEVERITIES:
                items = result[severity]
                assert isinstance(items, list)
                for position, item in enumerate(items, 1):
                    path, line, end = location(str(item), files)
                    findings.append(
                        {
                            "severity": severity,
                            "position": position,
                            "text": str(item),
                            "path": path,
                            "line": line,
                            "line_end": end,
                        }
                    )
            return {
                "review": recorded["id"],
                "policy": self.policy.label,
                "model": model,
                "verdict": result["verdict"],
                "findings": findings,
                "cost_usd": cost,
                "seconds": round(time.monotonic() - started),
            }

    def review_after_live(self, recorded: dict[str, object]) -> dict[str, object]:
        while True:
            self.wait_for_live_reviews()
            try:
                return self.review(recorded)
            except LiveReview:
                continue

    def run(self, reviews: list[dict[str, object]]) -> tuple[dict[object, dict[str, object]], str]:
        """Results by review ID, and why the run stopped early, if it did."""
        unknown = {str(r["model"]) for r in reviews} - set(self.config.models)
        if unknown:
            raise ValueError(f"model no longer configured: {', '.join(sorted(unknown))}")
        results: dict[object, dict[str, object]] = {}
        for recorded in reviews:
            path = self.store / f"{recorded['id']}.json"
            if path.exists():
                results[recorded["id"]] = object_dict(json.loads(path.read_text()))
        try:
            for recorded in reviews:
                if recorded["id"] in results:
                    continue
                name = f"{recorded['repo']}#{recorded['number']}"
                before = self.spent
                try:
                    result = self.review_after_live(recorded)
                except (ReviewError, OSError, ValueError, subprocess.SubprocessError) as exc:
                    reason = str(exc) if isinstance(exc, ReviewError) else type(exc).__name__
                    result = {"error": reason, "cost_usd": self.spent - before}
                else:
                    path = self.store / f"{recorded['id']}.json"
                    path.with_suffix(".new").write_text(json.dumps(result, indent=2))
                    os.replace(path.with_suffix(".new"), path)
                results[recorded["id"]] = result
                print(
                    f"{name}: {result.get('verdict', 'error')}, "
                    f"${self.spent:.2f} of ${self.limit:.2f} spent",
                    file=sys.stderr,
                    flush=True,
                )
        except Stopped as exc:
            return results, str(exc)
        except RateLimited:
            return results, "the model provider's rate limit was reached"
        except RuntimeError as exc:
            # The reviewer account could not be cleaned up.
            return results, plain(exc)
        except KeyboardInterrupt:
            return results, "interrupted"
        return results, ""


def match(one: dict[str, object], others: list[dict[str, object]]) -> str:
    """How close the nearest of the other findings is, by place and not by meaning."""
    found = "not found"
    for other in others:
        if one["path"] is None or one["path"] != other["path"]:
            continue
        found = "same file"
        if one["line"] is None or other["line"] is None:
            continue
        if int(str(one["line"])) <= int(str(other["line_end"])) and int(str(other["line"])) <= int(
            str(one["line_end"])
        ):
            return "same lines"
    return found


def plain(text: object) -> str:
    """Untrusted text as one line, without terminal codes, HTML, links or images."""
    line = "".join(c for c in item_text(str(text)) if c.isprintable())
    return re.sub(r"([\\\[\]])", r"\\\1", line)


def comparison(
    policy: ReviewPolicy,
    reviews: list[dict[str, object]],
    missed: list[dict[str, object]],
    results: dict[object, dict[str, object]],
    *,
    spent: float,
    limit: float,
    stopped: str,
) -> str:
    done = [r for r in reviews if "verdict" in results.get(r["id"], {})]
    old = {r["id"]: objects(r["findings"]) for r in done}
    new = {r["id"]: objects(results[r["id"]]["findings"]) for r in done}

    def again(wanted: Callable[[dict[str, object]], bool]) -> tuple[int, int]:
        """How many recorded findings qualify, and how many the replay found on the same lines."""
        hits = [match(f, new[key]) for key in old for f in old[key] if wanted(f)]
        return len(hits), hits.count("same lines")

    changed, changed_again = again(lambda f: f["changed"] == "lines")
    disputed, disputed_again = again(lambda f: f["dispute"] is not None)

    def required(verdicts: list[object]) -> str:
        return f"{verdicts.count('changes_required')} of {len(verdicts)}"

    lines = [
        f"# Replay of review policy {policy.label}",
        "",
        f"{len(done)} of {len(reviews)} reviews replayed. "
        f"This run spent ${spent:.2f} of ${limit:.2f}.",
    ]
    if stopped:
        lines += ["", f"Stopped early: {stopped}. Run it again to continue with the rest."]
    lines += [
        "",
        "| | Recorded | Replay |",
        "|---|---|---|",
        f"| Changes required | {required([r['verdict'] for r in done])} "
        f"| {required([results[r['id']]['verdict'] for r in done])} |",
    ]
    for severity in SEVERITIES:
        counts = [
            sum(f["severity"] == severity for found in side.values() for f in found)
            for side in (old, new)
        ]
        lines.append(f"| {severity.capitalize()} | {counts[0]} | {counts[1]} |")
    lines += [
        f"| Findings whose lines the next push changed | {changed} "
        f"| {changed_again} found on the same lines |",
        f"| Disputed findings | {disputed} | {disputed_again} found on the same lines |",
        "",
        "Findings are matched by file and lines, not by meaning: read them before you decide.",
    ]
    for review in reviews:
        lines += ["", f"## {review['repo']}#{review['number']} at `{str(review['head'])[:7]}`", ""]
        result = results.get(review["id"])
        if result is None:
            lines.append("Not replayed.")
            continue
        if "error" in result:
            lines.append(f"The replay failed: {plain(result['error'])}")
            continue
        lines += [
            f"[Recorded]({review['url']}) with policy {review['policy'] or 'unknown'}: "
            f"{review['verdict']}. Replay: {result['verdict']}, "
            f"${float(str(result['cost_usd'])):.2f}, {result['seconds']} s, {result['model']}.",
            "",
        ]
        ours, theirs = new[review["id"]], old[review["id"]]
        for finding in theirs:
            notes = [match(finding, ours)]
            if finding["changed"] is not None:
                notes.append(f"next push: {finding['changed']}")
            if finding["dispute"] is not None:
                notes.append("disputed")
            if finding["open_at_merge"]:
                notes.append("open at merge")
            lines.append(
                f"- Recorded {finding['severity']} {finding['position']} "
                f"({'; '.join(notes)}): {plain(finding['text'])}"
            )
        for finding in ours:
            place = match(finding, theirs)
            if place != "same lines":
                place = "**only in the replay**"
            lines.append(
                f"- Replay {finding['severity']} {finding['position']} ({place}): "
                f"{plain(finding['text'])}"
            )
        lines += [
            f"- Missed by the recorded review, {item['severity']}: {plain(item['text'])} "
            f"({plain(item['source'])})"
            for item in missed
            if (item["repo"], item["number"]) == (review["repo"], review["number"])
        ]
        if not (ours or theirs):
            lines.append("No findings in either review.")
    return "\n".join(lines) + "\n"


def replay_policy(
    config: Config,
    queue: Queue,
    call: Callable[..., object],
    policy: ReviewPolicy,
    names: list[str],
    limit: float,
) -> str:
    data = Outcomes(queue).report()
    reviews = targets(names, objects(data["reviews"]))
    run = Replay(config, queue, call, policy, limit)
    results, stopped = run.run(reviews)
    return comparison(
        policy,
        reviews,
        objects(data["missed"]),
        results,
        spent=run.spent,
        limit=limit,
        stopped=stopped,
    )
