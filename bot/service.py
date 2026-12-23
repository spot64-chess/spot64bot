"""Webhook ingress, review jobs and deterministic policy reconciliation."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import signal
import sqlite3
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import FrameType
from typing import Any

from .approvals import approval_reasons
from .config import Config
from .isolation import review_identity
from .outcomes import Outcomes
from .policy import Pull, decide, object_dict, objects
from .proxy import SHA, Client
from .queue import Job, Queue, base_changed
from .review import (
    PROMPTS,
    REQUIRED,
    Cancelled,
    RateLimited,
    ReviewError,
    Worktrees,
    attributed_model,
    build_receipt,
    comment,
    invoke,
    model_order,
    parse_verdict,
    review_budget,
    review_prompt,
)
from .review_policy import active


def webhook_valid(key: str, body: bytes, supplied: str) -> bool:
    return bool(re.fullmatch(r"sha256=[a-f0-9]{64}", supplied)) and hmac.compare_digest(
        "sha256=" + hmac.new(key.encode(), body, hashlib.sha256).hexdigest(), supplied
    )


def log(event: str, **fields: object) -> None:
    print(json.dumps({"event": event, "time": time.time(), **fields}), flush=True)


class PublishedReviewError(Exception):
    """A review status was recorded; a subsequent operation failed."""


class LandingNotReady(Exception):
    """GitHub is still computing whether this PR conflicts."""


class Worker:
    def __init__(self, config: Config, queue: Queue, client: Client) -> None:
        self.config, self.queue, self.client = config, queue, client
        self.worktrees = Worktrees(config)
        self.outcomes = Outcomes(queue)
        self.review_policy = active(config)
        self.stop = threading.Event()

    def cancelled(self, job: Job) -> bool:
        return self.stop.is_set() or self.queue.cancelled(job)

    def pull(self, job: Job) -> Pull:
        return Pull.from_api(job.repo, object_dict(self.client.call("pull", job.repo, job.number)))

    def call(self, job: Job, op: str, **args: object) -> object:
        return self.client.call(op, job.repo, job.number, job.head, **args)

    def policy(self, job: Job, *, request_owners: bool = False) -> None:
        bound = job.repo in self.config.bound
        narrow = job.kind in ("landing", "app_sync")
        if not bound and not request_owners:
            self.queue.decision(job, ("bot status not yet bound",))
            return
        raw = object_dict(self.call(job, "pull"))
        current = Pull.from_api(job.repo, raw)
        if current.head != job.head:
            self.queue.decision(job, ("head changed",))
            return
        if current.outside or not current.open or current.draft:
            self.queue.decision(job, ("outside, closed or draft",))
            if (
                not narrow
                and bound
                and raw.get("merged") is True
                and not current.open
                and current.base == "main"
            ):
                candidates = self.call(job, "landing_candidates")
                if not isinstance(candidates, list):
                    raise ReviewError("invalid landing candidates")
                self.queue.landing_candidates(
                    job.repo, [(int(number), str(head)) for number, head in candidates]
                )
            if not narrow and bound and current.auto_merge:
                self.call(job, "disable")
            return
        if self.queue.review_pending(job):
            # The head's spot64/review status may come from a review on an
            # earlier base; wait for the review that is coming.
            self.queue.decision(job, ("review of this head pending",))
            if not narrow and bound and current.auto_merge:
                self.call(job, "disable")
            return
        obs = object_dict(self.call(job, "observations", defer_mergeability=job.kind == "landing"))
        raw_owners = obs["owners"]
        if not isinstance(raw_owners, list):
            raise ReviewError("invalid owner observation")
        owners = tuple(str(o) for o in raw_owners)
        result = decide(
            current,
            expected=job.head,
            trusted=self.config.trusted,
            gate=obs["gate"] is True,
            review=obs["review"] is True,
            owned=obs["owned"] is True,
            owners=owners,
            changes_requested=obs["changes_requested"] is not False,
        )
        self.queue.decision(job, result.reasons if bound else ("bot status not yet bound",))
        if bound:
            carried = obs.get("carried_current")
            if carried is not None:
                if carried is False:
                    self.call(job, "invalidate_carry")
                    self.queue.ensure_review(job.repo, job.number, job.head)
                elif result.enable or current.auto_merge:
                    self.call(job, "land_carried")
                return
            # A conflicted PR may have no Gate yet: GitHub cannot run a merge
            # check on that head. Every other landing guard still applies.
            if obs.get("rebase_base") and (
                not result.reasons or result.reasons == ("Gate not successful",)
            ):
                rebase = object_dict(self.call(job, "rebase", base=obs["rebase_base"]))
                new_head = str(rebase["head"])
                if not SHA.fullmatch(new_head):
                    raise ReviewError("invalid rebase head")
                self.queue.decision(job, (str(rebase["reason"]),))
                if rebase["outcome"] == "success":
                    self.queue.landing_candidates(job.repo, [(job.number, new_head)])
                    return
                if rebase["outcome"] == "review" and new_head != job.head:
                    self.queue.ensure_review(job.repo, job.number, new_head)
                    return
                if rebase["outcome"] != "refused":
                    raise ReviewError("invalid rebase outcome")
            if narrow:
                if job.kind == "landing" and obs.get("rebase_pending") is True and job.attempts < 4:
                    raise LandingNotReady
                return
            if result.enable:
                self.call(job, "enable")
            elif current.auto_merge:
                self.call(job, "disable")
        if bound and self.config.approvals_enabled and obs["owned"] is True:
            reasons = approval_reasons(
                current,
                expected=job.head,
                trusted=self.config.trusted,
                enabled=self.config.approvals_enabled,
                bound=bound,
                classes=self.config.approval_classes,
                observations=obs,
                models=self.config.models,
                machine_login=self.config.approval_login,
            )
            if not reasons:
                approval = object_dict(self.call(job, "approve"))
                if approval["outcome"] in ("success", "already approved"):
                    self.queue.decision(job, ("code-owner approved; maintainer merges manually",))
                    return
                denied = approval.get("reasons")
                if not isinstance(denied, list) or not denied:
                    raise ReviewError("invalid approval refusal")
                reasons = tuple(str(r) for r in denied)
            self.queue.decision(job, reasons)
        # The review comment itself says that owner approval is required.
        if request_owners and obs["owned"] and self.queue.owners_once(job):
            self.call(job, "owners")

    def cleanup_error(self, job: Job, reason: str) -> None:
        log("cleanup_error", job=job.id, reason=reason)
        try:
            self.queue.record_cleanup_error(job, reason)
        except sqlite3.Error as exc:
            log("cleanup_error_record_failed", job=job.id, reason=type(exc).__name__)

    def observe(self, job: Job, record: Callable[[], None]) -> None:
        """Outcome data never decides a review, so a failure to record it is only logged."""
        try:
            record()
        except Exception as exc:
            log("outcome_unavailable", job=job.id, reason=type(exc).__name__)

    def require_current(self, job: Job, base: str | None = None) -> Pull:
        """Cancel unless the PR is still open at this head and, when given, on this base."""
        if self.cancelled(job):
            raise Cancelled
        pr = self.pull(job)
        if pr.head != job.head or pr.draft or not pr.open or base not in (None, pr.base):
            raise Cancelled
        return pr

    def review(self, job: Job) -> None:
        policy = self.review_policy
        pr = self.require_current(job)
        self.queue.supersede(job.repo, job.number, job.head)
        if pr.auto_merge and job.repo in self.config.bound:
            self.call(job, "disable")
        procedure = object_dict(self.client.call("procedure", "spot64-chess/.github"))
        if not procedure.get("text") or not re.fullmatch("[a-f0-9]{40}", str(procedure["commit"])):
            raise ReviewError("procedure could not be pinned")
        raw = object_dict(self.call(job, "pull"))
        commits = objects(self.call(job, "commits"))
        author_text = (
            pr.body
            + "\n"
            + "\n".join(str(object_dict(c["commit"]).get("message", "")) for c in commits)
        )
        models = model_order(self.config.models, author_text)
        author_model = attributed_model(self.config.models, author_text)
        issues = []
        linked = set()
        owner = job.repo.partition("/")[0].casefold()
        for issue in objects(self.call(job, "closing_issues")):
            repo = str(object_dict(issue["repository"])["nameWithOwner"])
            if repo.partition("/")[0].casefold() != owner:
                continue
            number = int(str(issue["number"]))
            url = f"https://github.com/{repo}/issues/{number}"
            if url in linked:
                continue
            linked.add(url)
            issues.append(self.client.call("issue", repo, number))
        obs = object_dict(self.call(job, "observations"))
        with self.worktrees.checkout(pr, lambda reason: self.cleanup_error(job, reason)) as work:
            self.observe(
                job,
                lambda: self.outcomes.pushed(job, lambda *args: self.worktrees.output(work, *args)),
            )
            diff = self.worktrees.diff(pr, work, policy)
            budget = review_budget(self.config, policy, diff.changed_lines)
            context: dict[str, object] = {
                "pr": raw,
                "commits": commits,
                "linked_issues": issues,
                "receipt_issue_urls": sorted(linked),
                "observations": obs,
            }
            prompt = review_prompt(pr, procedure, policy, diff.prompt, context)
            for model in models:
                try:
                    output = invoke(
                        self.config,
                        model,
                        work,
                        prompt,
                        lambda: self.cancelled(job),
                        budget=budget,
                        outside=pr.outside,
                        record=lambda out, err: self.queue.record_output(
                            job, model, "review", out, err
                        ),
                    )
                    result = parse_verdict(output)
                    break
                except RateLimited:
                    continue
            else:
                raise RateLimited
            if not pr.outside and not result["checks_run"]:
                raise ReviewError("trusted review missing probe results")
            receipt, problems = build_receipt(
                job,
                result,
                linked,
                outside=pr.outside,
                diff_chars=diff.full_chars,
                prompt_diff_chars=len(diff.prompt),
            )
            self.queue.receipt_problems(job, model, problems)
            if problems:
                raise ReviewError("Invalid receipt: " + "; ".join(problems))
            # A retarget during the review leaves a verdict on the old base.
            self.require_current(job, pr.base)
            body = comment(
                job,
                model,
                author_model,
                str(procedure["commit"]),
                result,
                receipt,
                pr.outside,
                owned=obs["owned"] is True,
                policy=policy,
            )
            url = str(self.call(job, "comment", body=body))
            # Before the status: if that fails, the findings are public all the same.
            self.observe(
                job,
                lambda: self.outcomes.published(
                    job,
                    result,
                    # A finding can name a file that the pull request deletes.
                    self.worktrees.files(work, job.head, pr.base_sha),
                    base=pr.base_sha,
                    procedure=str(procedure["commit"]),
                    policy=policy.label,
                    model=model,
                    author_model=author_model,
                    url=url,
                ),
            )
            state = "success" if result["verdict"] == "pass" else "failure"
            description = (
                f"{result['verdict']} (procedure {str(procedure['commit'])[:7]}); "
                f"pr={job.number}; author={author_model}; reviewer={model}"
            )
            self.call(
                job,
                "status",
                state=state,
                description=description,
                url=url,
                review_base=pr.base_sha,
                procedure=procedure["commit"],
            )
            try:
                self.policy(job, request_owners=True)
                if (
                    state == "failure"
                    and job.repo in self.config.bound
                    and self.config.fix_enabled
                    and pr.author.casefold() in self.config.trusted
                    and (
                        pr.author.casefold() in self.config.agents
                        or "<!-- spot64-agent -->" in pr.body
                    )
                    and pr.base == "main"
                    and not obs["owned"]
                ):
                    round_number = self.queue.fix_round(job.repo, job.number)
                    if round_number is None:
                        self.call(
                            job,
                            "comment",
                            body="Spot64Bot stopped: the three fix rounds are exhausted.",
                        )
                        return
                    self.require_current(job, pr.base)
                    required = {key: result[key] for key in REQUIRED}
                    fix_prompt = (PROMPTS / "fix.md").read_text() + "\n" + json.dumps(required)
                    invoke(
                        self.config,
                        models[-1],
                        work,
                        fix_prompt,
                        lambda: self.cancelled(job),
                        budget=budget,
                        outside=False,
                        fix=True,
                        record=lambda out, err: self.queue.record_output(
                            job, models[-1], "fix", out, err
                        ),
                    )
                    commit = self.worktrees.fix_commit(work, pr)
                    if commit:
                        self.call(job, "push", commit=commit)
            except Cancelled:
                raise
            except Exception as exc:
                # A failed auto-merge or repair must not overwrite an observed
                # review verdict with error.
                detail = str(exc)[:140] if isinstance(exc, ReviewError) else type(exc).__name__
                raise PublishedReviewError(detail) from exc

    def run_job(self, job: Job) -> None:
        try:
            if job.kind == "review":
                self.review(job)
            elif job.kind == "app_sync":
                try:
                    carried = self.call(job, "rebased", before=job.before)
                    if carried == "stale":
                        self.call(job, "invalidate_carry")
                except OSError:
                    if job.attempts < 5:
                        self.queue.finish(job, "queued", job.before, 5 * 2 ** (job.attempts - 1))
                        return
                    carried = False
                if carried is True:
                    self.observe(job, lambda: self.outcomes.carried(job))
                    self.policy(job)
                else:
                    self.queue.restart_review(job.repo, job.number, job.head)
            elif job.kind == "outcome":
                self.outcomes.disputed(job, objects(self.call(job, "disputes")))
            else:
                self.policy(job)
            self.queue.finish(job, "done")
        except LandingNotReady:
            self.queue.finish(
                job, "queued", "GitHub is computing mergeability", 5 * 2 ** (job.attempts - 1)
            )
        except Cancelled:
            self.queue.finish(job, "queued" if self.stop.is_set() else "cancelled")
        except PublishedReviewError as exc:
            self.queue.finish(job, "error", f"post-review: {exc}")
            log("post_review_error", job=job.id, reason=str(exc))
        except RateLimited:
            limited = self.queue.rate_limited(job)
            if limited < 5:
                self.queue.finish(
                    job, "queued", "provider rate limited", min(1800, 60 * 2 ** (limited - 1))
                )
                return
            self.fail(job, "provider retry limit")
        except ReviewError as exc:
            self.fail(job, str(exc))
        except Exception as exc:
            self.fail(job, type(exc).__name__)

    def fail(self, job: Job, reason: str) -> None:
        if self.cancelled(job):
            # A review restarted, superseded or stopped while it ran: the error
            # is not the pull request's, and its row is already handled.
            self.queue.finish(job, "queued" if self.stop.is_set() else "cancelled", reason)
            log("job_cancelled", job=job.id, reason=reason)
            return
        if job.kind == "review":
            self.observe(job, lambda: self.outcomes.failed(job, reason))
            try:
                self.require_current(job)
                self.call(job, "status", state="error", description=reason[:140], url="")
            except Exception:
                log("error_status_unavailable", job=job.id)
        self.queue.finish(job, "error", reason)
        log("job_error", job=job.id, reason=reason)

    def loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            job = self.queue.claim()
            if job is None:
                stop.wait(0.5)
            else:
                log(
                    "job_started",
                    job=job.id,
                    repo=job.repo,
                    number=job.number,
                    head=job.head,
                    kind=job.kind,
                )
                self.run_job(job)
                log("job_finished", job=job.id)


def webhook_handler(
    queue: Queue, config: Config, key: str, client: Client | None = None
) -> type[BaseHTTPRequestHandler]:
    sync_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            if self.path != "/webhook/github":
                self.send_error(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 5_000_000:
                    self.send_error(413)
                    return
                body = self.rfile.read(length)
                if not webhook_valid(key, body, self.headers.get("X-Hub-Signature-256", "")):
                    self.send_error(401)
                    return
                delivery = self.headers.get("X-GitHub-Delivery", "")
                event = self.headers.get("X-GitHub-Event", "")
                if not re.fullmatch(r"[A-Za-z0-9-]{1,128}", delivery) or not event:
                    self.send_error(400)
                    return
                data = object_dict(json.loads(body))
                repo = str(object_dict(data.get("repository", {})).get("full_name", ""))
                if (
                    event == "pull_request"
                    and (data.get("action") == "synchronize" or base_changed(event, data))
                    and repo in config.bound
                ):
                    # Do not enqueue a review until the exact new head, or the head
                    # on its new base, has had its existing auto-merge disabled.
                    # This path does not wait for a worker and duplicate deliveries
                    # do not undo later reviews.
                    with sync_lock:
                        if queue.delivery_seen(delivery):
                            accepted = False
                        else:
                            pr = object_dict(data["pull_request"])
                            number = int(str(pr["number"]))
                            head = str(object_dict(pr["head"])["sha"])
                            app_sync = (
                                data.get("action") == "synchronize"
                                and object_dict(data.get("sender") or {}).get("login")
                                == config.app_login
                            )
                            try:
                                if client is None:
                                    raise RuntimeError("proxy client unavailable")
                                client.call("disable", repo, number, head)
                            except (OSError, RuntimeError):
                                log("review_disable_unavailable", delivery=delivery, repo=repo)
                                self.send_error(503)
                                return
                            accepted = queue.ingest(
                                delivery, event, data, config.repositories, app_sync=app_sync
                            )
                else:
                    accepted = queue.ingest(delivery, event, data, config.repositories)
            except (ValueError, KeyError, TypeError):
                self.send_error(400)
                return
            log("webhook", delivery=delivery, event_type=event, accepted=accepted)
            self.send_response(202 if accepted else 200)
            self.end_headers()

    return Handler


def serve(config: Config, webhook_secret: str, proxy_secret: str) -> None:
    queue = Queue(config.state / "queue.sqlite3")
    review_identity(config)
    queue.recover()
    worker = Worker(config, queue, Client(config.proxy_port, proxy_secret))
    log("review_policy", policy=worker.review_policy.label)
    if config.retired:
        # The review policy sets these now; the values in bot.toml do nothing.
        log("config_ignored", keys=config.retired)
    stop = worker.stop
    threads = [
        threading.Thread(target=worker.loop, args=(stop,), daemon=True)
        for _ in range(config.concurrency)
    ]
    for thread in threads:
        thread.start()

    def shutdown(_signum: int, _frame: FrameType | None) -> None:
        raise KeyboardInterrupt

    previous = (
        signal.signal(signal.SIGTERM, shutdown)
        if threading.current_thread() is threading.main_thread()
        else None
    )
    with ThreadingHTTPServer(
        ("127.0.0.1", config.webhook_port),
        webhook_handler(queue, config, webhook_secret, worker.client),
    ) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            for thread in threads:
                thread.join(timeout=5)
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)
