"""Durable, per-head review scheduling and webhook ingestion."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .policy import object_dict, objects


@dataclass(frozen=True)
class Job:
    id: int
    repo: str
    number: int
    head: str
    kind: str
    attempts: int
    before: str = ""


def base_changed(event: str, data: dict[str, object]) -> bool:
    """A pull request was retargeted; its review and merge check used the old base."""
    return (
        event == "pull_request"
        and data.get("action") == "edited"
        and "base" in object_dict(data.get("changes") or {})
    )


def route(event: str, data: dict[str, object]) -> list[tuple[int, str, str]]:
    action = data.get("action")
    if event == "pull_request" and (
        action
        in (
            "opened",
            "synchronize",
            "reopened",
            "ready_for_review",
            "converted_to_draft",
            "closed",
        )
        or base_changed(event, data)
    ):
        pr = object_dict(data["pull_request"])
        head = str(object_dict(pr["head"])["sha"])
        if pr.get("draft") and action not in ("converted_to_draft", "closed"):
            return []
        kind = "cancel" if action in ("converted_to_draft", "closed") else "review"
        return [(int(str(pr["number"])), head, kind)]
    if event == "pull_request_review" and action in ("submitted", "dismissed"):
        pr = object_dict(data["pull_request"])
        return [(int(str(pr["number"])), str(object_dict(pr["head"])["sha"]), "policy")]
    if event in ("check_suite", "check_run", "workflow_run") and action == "completed":
        check = object_dict(data[event])
        return [
            (int(str(pr["number"])), str(object_dict(pr["head"])["sha"]), "policy")
            for pr in objects(check.get("pull_requests", []))
        ]
    return []


class Queue:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS deliveries(
                    id TEXT PRIMARY KEY, event TEXT NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS jobs(
                    id INTEGER PRIMARY KEY, repo TEXT NOT NULL, number INTEGER NOT NULL,
                    head TEXT NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'queued',
                    attempts INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL DEFAULT 0,
                    detail TEXT NOT NULL DEFAULT '');
                CREATE UNIQUE INDEX IF NOT EXISTS unique_review ON jobs(repo,number,head)
                    WHERE kind='review';
                CREATE TABLE IF NOT EXISTS fixes(repo TEXT, number INTEGER, rounds INTEGER,
                    PRIMARY KEY(repo,number));
                CREATE TABLE IF NOT EXISTS owner_requests(repo TEXT, number INTEGER, head TEXT,
                    PRIMARY KEY(repo,number,head));
                CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY, repo TEXT,
                    number INTEGER, head TEXT, reasons TEXT, created REAL);
                CREATE TABLE IF NOT EXISTS transcripts(
                    job_id INTEGER, attempt INTEGER, model TEXT, phase TEXT,
                    stdout_path TEXT, stderr_path TEXT, receipt_problems TEXT NOT NULL DEFAULT '[]',
                    PRIMARY KEY(job_id,attempt,model,phase));
                CREATE TABLE IF NOT EXISTS rate_limits(
                    job_id INTEGER PRIMARY KEY, count INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS cleanup_errors(
                    id INTEGER PRIMARY KEY, job_id INTEGER, attempt INTEGER,
                    detail TEXT, created REAL);
                CREATE TABLE IF NOT EXISTS reviews(
                    id INTEGER PRIMARY KEY, repo TEXT NOT NULL, number INTEGER NOT NULL,
                    head TEXT NOT NULL, carried_head TEXT, base TEXT, procedure TEXT,
                    model TEXT, author_model TEXT, verdict TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '', url TEXT, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS findings(
                    id INTEGER PRIMARY KEY, review_id INTEGER NOT NULL, severity TEXT NOT NULL,
                    position INTEGER NOT NULL, text TEXT NOT NULL, path TEXT, line INTEGER,
                    line_end INTEGER, changed TEXT, changed_head TEXT, dispute TEXT);
                CREATE TABLE IF NOT EXISTS closures(
                    repo TEXT, number INTEGER, head TEXT NOT NULL, merged INTEGER NOT NULL,
                    created REAL NOT NULL, PRIMARY KEY(repo,number));
                CREATE TABLE IF NOT EXISTS missed(
                    id INTEGER PRIMARY KEY, repo TEXT NOT NULL, number INTEGER NOT NULL,
                    severity TEXT NOT NULL, text TEXT NOT NULL, source TEXT NOT NULL,
                    created REAL NOT NULL);
            """)
            db.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(reviews)")}
            if "policy" not in columns:
                db.execute("ALTER TABLE reviews ADD COLUMN policy TEXT")

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.row_factory = sqlite3.Row
            with db:
                yield db
        finally:
            db.close()

    def recover(self) -> None:
        with self.connect() as db:
            db.execute("UPDATE jobs SET state='queued' WHERE state IN ('running','restart')")

    def delivery_seen(self, delivery: str) -> bool:
        with self.connect() as db:
            return (
                db.execute("SELECT 1 FROM deliveries WHERE id=?", (delivery,)).fetchone()
                is not None
            )

    def record_output(self, job: Job, model: str, phase: str, stdout: str, stderr: str) -> None:
        root = self.path.parent / "transcripts"
        root.mkdir(mode=0o700, exist_ok=True)
        key = hashlib.sha256(model.encode()).hexdigest()[:12]
        stem = f"{job.id}-{job.attempts}-{phase}-{key}"
        output, error = root / f"{stem}.jsonl", root / f"{stem}.stderr"
        for path, text in ((output, stdout), (error, stderr)):
            path.write_text(text)
            path.chmod(0o600)
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO transcripts"
                "(job_id,attempt,model,phase,stdout_path,stderr_path)"
                " VALUES(?,?,?,?,?,?)",
                (job.id, job.attempts, model, phase, str(output), str(error)),
            )

    def receipt_problems(self, job: Job, model: str, problems: list[str]) -> None:
        with self.connect() as db:
            db.execute(
                "UPDATE transcripts SET receipt_problems=? "
                "WHERE job_id=? AND attempt=? AND model=? AND phase='review'",
                (json.dumps(problems), job.id, job.attempts, model),
            )

    def ingest(
        self,
        delivery: str,
        event: str,
        data: dict[str, object],
        allowed: frozenset[str],
        *,
        replay: bool = False,
        app_sync: bool = False,
    ) -> bool:
        repo = str(object_dict(data.get("repository", {})).get("full_name", ""))
        tasks = route(event, data) if repo in allowed else []
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if (
                not replay
                and not db.execute(
                    "INSERT OR IGNORE INTO deliveries VALUES(?,?,?)",
                    (delivery, event, json.dumps(data if repo in allowed else {})),
                ).rowcount
            ):
                return False
            if not replay and repo in allowed and base_changed(event, data):
                pr = object_dict(data["pull_request"])
                if pr.get("draft"):
                    # A draft is not reviewed. Cancel this head's earlier review
                    # so ready_for_review reviews it again on the new base.
                    db.execute(
                        "UPDATE jobs SET state='cancelled' WHERE repo=? AND number=? "
                        "AND head=? AND kind='review'",
                        (repo, int(str(pr["number"])), str(object_dict(pr["head"])["sha"])),
                    )
            for number, head, kind in tasks:
                if kind == "review" and not replay and data.get("action") == "synchronize":
                    # Use GitHub's causal previous head, not delivery ordering.
                    # Delayed webhooks cannot cancel a newer unrelated head.
                    db.execute(
                        "UPDATE jobs SET state='cancelled' WHERE repo=? AND number=? "
                        "AND head=? AND state IN ('queued','running','restart')",
                        (repo, number, data.get("before")),
                    )
                    if app_sync:
                        db.execute(
                            "INSERT INTO jobs(repo,number,head,kind,detail) "
                            "VALUES(?,?,?,'app_sync',?)",
                            (repo, number, head, str(data.get("before") or "")),
                        )
                        continue
                    if data.get("before") != head:
                        # A human may return to a SHA we have already reviewed.
                        # Its new push still needs an independent review.
                        self._restart_review(db, repo, number, head)
                if kind == "cancel":
                    db.execute(
                        "UPDATE jobs SET state='cancelled' WHERE repo=? AND number=? "
                        "AND state IN ('queued','running','restart')",
                        (repo, number),
                    )
                    kind = "policy"
                if kind == "review" and not replay and base_changed(event, data):
                    # Review this head again against the new base, whatever the
                    # earlier review's state. A running review is cancelled and
                    # queued again when its worker finishes, so one head never
                    # has two reviews running at once.
                    db.execute(
                        "UPDATE jobs SET state=CASE WHEN state IN ('running','restart') "
                        "THEN 'restart' ELSE 'queued' END, due=0, detail='' "
                        "WHERE repo=? AND number=? AND head=? AND kind='review'",
                        (repo, number, head),
                    )
                if kind == "review" and (
                    replay or data.get("action") in ("reopened", "ready_for_review")
                ):
                    states = "('error','cancelled')" if replay else "('cancelled')"
                    db.execute(
                        "UPDATE jobs SET state='queued', due=0 WHERE repo=? AND number=? "
                        f"AND head=? AND kind='review' AND state IN {states}",
                        (repo, number, head),
                    )
                if kind == "review" and (
                    replay
                    or data.get("action") in ("reopened", "ready_for_review")
                    or base_changed(event, data)
                ):
                    # A review queued again starts with its full rate-limit retries;
                    # attempts keeps counting claims, so it cannot be the budget.
                    db.execute(
                        "DELETE FROM rate_limits WHERE job_id IN (SELECT id FROM jobs "
                        "WHERE repo=? AND number=? AND head=? AND kind='review')",
                        (repo, number, head),
                    )
                # Many check-run, suite and workflow events refer to the same
                # head; one queued policy reconciliation covers them.
                if (
                    kind == "policy"
                    and db.execute(
                        "SELECT 1 FROM jobs WHERE repo=? AND number=? AND head=? "
                        "AND kind='policy' AND state='queued'",
                        (repo, number, head),
                    ).fetchone()
                ):
                    continue
                db.execute(
                    "INSERT OR IGNORE INTO jobs(repo,number,head,kind) VALUES(?,?,?,?)",
                    (repo, number, head, kind),
                )
                if event == "pull_request" and data.get("action") == "closed":
                    if not replay:
                        merged = object_dict(data["pull_request"]).get("merged") is True
                        db.execute(
                            "INSERT OR REPLACE INTO closures VALUES(?,?,?,?,?)",
                            (repo, number, head, merged, time.time()),
                        )
                    db.execute(
                        "INSERT INTO jobs(repo,number,head,kind) VALUES(?,?,?,'outcome')",
                        (repo, number, head),
                    )
        return True

    @staticmethod
    def _restart_review(db: sqlite3.Connection, repo: str, number: int, head: str) -> None:
        restarted = db.execute(
            "UPDATE jobs SET state='queued',due=0,detail='' "
            "WHERE repo=? AND number=? AND head=? AND kind='review' "
            "AND state IN ('done','error','cancelled') RETURNING id",
            (repo, number, head),
        ).fetchone()
        if restarted is not None:
            db.execute("DELETE FROM rate_limits WHERE job_id=?", (restarted[0],))
        Queue._insert_review(db, repo, number, head)

    @staticmethod
    def _insert_review(db: sqlite3.Connection, repo: str, number: int, head: str) -> None:
        db.execute(
            "INSERT OR IGNORE INTO jobs(repo,number,head,kind) VALUES(?,?,?,'review')",
            (repo, number, head),
        )

    def restart_review(self, repo: str, number: int, head: str) -> None:
        with self.connect() as db:
            self._restart_review(db, repo, number, head)

    def ensure_review(self, repo: str, number: int, head: str) -> None:
        """Schedule one review of a bot-written head without reopening failed reviews."""
        with self.connect() as db:
            self._insert_review(db, repo, number, head)

    def landing_candidates(self, repo: str, candidates: list[tuple[int, str]]) -> None:
        with self.connect() as db:
            db.executemany(
                "INSERT INTO jobs(repo,number,head,kind) SELECT ?,?,?,'landing' WHERE NOT EXISTS "
                "(SELECT 1 FROM jobs WHERE repo=? AND number=? AND head=? AND kind='landing' "
                "AND state='queued')",
                ((repo, number, head, repo, number, head) for number, head in candidates),
            )

    def supersede(self, repo: str, number: int, current: str) -> None:
        with self.connect() as db:
            db.execute(
                "UPDATE jobs SET state='cancelled' WHERE repo=? AND number=? AND head<>? "
                "AND state IN ('queued','running','restart')",
                (repo, number, current),
            )

    def rate_limited(self, job: Job) -> int:
        """Count a provider rate limit for this review; return the count so far."""
        with self.connect() as db:
            row = db.execute(
                "INSERT INTO rate_limits VALUES(?,1) ON CONFLICT(job_id) "
                "DO UPDATE SET count=count+1 RETURNING count",
                (job.id,),
            ).fetchone()
            return int(row[0])

    def review_pending(self, job: Job) -> bool:
        """Another review or an unclassified App push is pending for this head."""
        with self.connect() as db:
            return (
                db.execute(
                    "SELECT 1 FROM jobs WHERE repo=? AND number=? AND head=? "
                    "AND kind IN ('review','app_sync') "
                    "AND (state IN ('queued','restart') OR (state='running' AND id<>?))",
                    (job.repo, job.number, job.head, job.id),
                ).fetchone()
                is not None
            )

    def replay(self, delivery: str, allowed: frozenset[str]) -> bool:
        with self.connect() as db:
            row = db.execute(
                "SELECT event,payload FROM deliveries WHERE id=?", (delivery,)
            ).fetchone()
        return bool(
            row
            and self.ingest(
                delivery, row["event"], json.loads(row["payload"]), allowed, replay=True
            )
        )

    def reviews_waiting(self) -> bool:
        """Whether any live review is queued or running."""
        with self.connect() as db:
            return (
                db.execute(
                    "SELECT 1 FROM jobs WHERE kind='review' "
                    "AND state IN ('queued','running','restart')"
                ).fetchone()
                is not None
            )

    def claim(self) -> Job | None:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM jobs j WHERE state='queued' AND due<=? AND NOT EXISTS "
                "(SELECT 1 FROM jobs k WHERE k.repo=j.repo AND k.number=j.number "
                "AND k.state='running' AND k.kind=j.kind AND k.head=j.head) "
                # Recording outcomes never holds up a review or a merge.
                "ORDER BY kind='outcome', id LIMIT 1",
                (time.time(),),
            ).fetchone()
            if row is None:
                return None
            db.execute(
                "UPDATE jobs SET state='running', attempts=attempts+1 WHERE id=?", (row["id"],)
            )
            return Job(
                row["id"],
                row["repo"],
                row["number"],
                row["head"],
                row["kind"],
                row["attempts"] + 1,
                row["detail"] if row["kind"] == "app_sync" else "",
            )

    def cancelled(self, job: Job) -> bool:
        with self.connect() as db:
            state = str(db.execute("SELECT state FROM jobs WHERE id=?", (job.id,)).fetchone()[0])
            return state != "running"

    def finish(self, job: Job, state: str, detail: str = "", delay: float = 0) -> None:
        with self.connect() as db:
            db.execute(
                "UPDATE jobs SET state=?,detail=?,due=? WHERE id=? AND state='running'",
                (state, detail, time.time() + delay, job.id),
            )
            db.execute(
                "UPDATE jobs SET state='queued', due=0 WHERE id=? AND state='restart'", (job.id,)
            )

    def fix_round(self, repo: str, number: int) -> int | None:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "INSERT INTO fixes VALUES(?,?,1) ON CONFLICT(repo,number) DO UPDATE "
                "SET rounds=rounds+1 WHERE rounds<3 RETURNING rounds",
                (repo, number),
            ).fetchone()
            return None if row is None else int(row[0])

    def owners_once(self, job: Job) -> bool:
        with self.connect() as db:
            return bool(
                db.execute(
                    "INSERT OR IGNORE INTO owner_requests VALUES(?,?,?)",
                    (job.repo, job.number, job.head),
                ).rowcount
            )

    def decision(self, job: Job, reasons: tuple[str, ...]) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO decisions(repo,number,head,reasons,created) VALUES(?,?,?,?,?)",
                (job.repo, job.number, job.head, json.dumps(reasons), time.time()),
            )

    def record_cleanup_error(self, job: Job, detail: str) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO cleanup_errors(job_id,attempt,detail,created) VALUES(?,?,?,?)",
                (job.id, job.attempts, detail, time.time()),
            )

    def status(self) -> dict[str, object]:
        with self.connect() as db:
            return {
                "queue": [
                    dict(row)
                    for row in db.execute("SELECT state,count(*) AS count FROM jobs GROUP BY state")
                ],
                "pending_rebases": {
                    row["kind"]: row["count"]
                    for row in db.execute(
                        "SELECT kind,count(*) AS count FROM jobs "
                        "WHERE kind IN ('app_sync','landing') "
                        "AND state IN ('queued','running','restart') GROUP BY kind"
                    )
                },
                "last_runs": [
                    dict(row) for row in db.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 20")
                ],
                "failures": [
                    dict(row)
                    for row in db.execute(
                        "SELECT * FROM jobs WHERE state='error' ORDER BY id DESC LIMIT 20"
                    )
                ],
                "cleanup_errors": [
                    dict(row)
                    for row in db.execute("SELECT * FROM cleanup_errors ORDER BY id DESC LIMIT 20")
                ],
                "transcripts": [
                    {**dict(row), "receipt_problems": json.loads(row["receipt_problems"])}
                    for row in db.execute(
                        "SELECT * FROM transcripts WHERE job_id IN "
                        "(SELECT id FROM jobs ORDER BY id DESC LIMIT 20) "
                        "ORDER BY job_id DESC,attempt DESC"
                    )
                ],
                "decisions": [
                    dict(row)
                    for row in db.execute("SELECT * FROM decisions ORDER BY id DESC LIMIT 20")
                ],
            }
