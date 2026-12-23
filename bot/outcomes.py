"""What happened to each review finding, recorded to improve the reviewer later.

Nothing here decides a review or a merge. Finding text and comments are untrusted
evidence for a person to read; they never reach a prompt.
"""

from __future__ import annotations

import re
import sqlite3
import subprocess
import time
from collections.abc import Callable, Collection

from .policy import object_dict
from .queue import Job, Queue
from .review import SECTIONS, grouped_patches

SEVERITIES = SECTIONS[:4]
LOCATION = re.compile(r"(?<![\w/.+-])([\w.][\w./+-]*)(?::(\d{1,7})(?:-(\d{1,7}))?)?", re.A)
HUNK = re.compile(r"^@@ -(\d{1,9})(?:,(\d{1,9}))? ", re.M | re.A)
DISPUTE = re.compile(
    rf"^[ \t]*(?:[-*][ \t]+)?dispute[ds]?[ \t]+({'|'.join(SEVERITIES)})[ \t]+(\d{{1,3}})\b",
    re.I | re.M | re.A,
)
WRITERS = ("OWNER", "MEMBER", "COLLABORATOR")


def location(text: str, files: Collection[str]) -> tuple[str | None, int | None, int | None]:
    """The first file that a finding names, and its lines."""
    for match in LOCATION.finditer(text):
        path = match[1].rstrip(".")
        if path and path in files:
            if match[2] is None:
                return path, None, None
            first = int(match[2])
            return path, first, max(first, int(match[3] or first))
    return None, None, None


def change(patch: str, first: int | None, last: int | None) -> str:
    """Whether a zero-context patch of one file touches the lines `first` to `last`."""
    if not patch:
        return "none"
    if first is None or last is None:
        return "file"
    for match in HUNK.finditer(patch):
        start, count = int(match[1]), int(match[2] or 1)
        # "-N,0" inserts between lines N and N+1, so it touches both.
        end = start + count - 1 if count else start + 1
        if start <= last and end >= first:
            return "lines"
    return "file"


def disputes(comments: list[dict[str, object]], author: str, bot: str) -> list[dict[str, object]]:
    """The findings disputed in a pull request's comments, without any comment text.

    Each names the bot review last posted before it, whether or not that review
    was recorded, so a dispute never lands on an older review.
    """
    found: list[dict[str, object]] = []
    review = None
    for comment in comments:
        # A deleted account has no user.
        login = str(object_dict(comment.get("user") or {}).get("login", ""))
        body = str(comment.get("body") or "")
        if login == bot:
            if body.startswith("## Spot64Bot review: "):
                review = comment["html_url"]
        elif login.casefold() == author.casefold() or comment["author_association"] in WRITERS:
            found.extend(
                {
                    "url": comment["html_url"],
                    "review": review,
                    "severity": severity.casefold(),
                    "position": int(position),
                }
                for severity, position in DISPUTE.findall(body)
            )
    return found


class Outcomes:
    def __init__(self, queue: Queue) -> None:
        self.connect = queue.connect

    def published(
        self,
        job: Job,
        result: dict[str, object],
        files: Collection[str],
        *,
        base: str,
        procedure: str,
        policy: str,
        model: str,
        author_model: str,
        url: str,
    ) -> None:
        names = frozenset(files)
        with self.connect() as db:
            review = db.execute(
                "INSERT INTO reviews(repo,number,head,base,procedure,policy,model,author_model,"
                "verdict,url,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    job.repo,
                    job.number,
                    job.head,
                    base,
                    procedure,
                    policy,
                    model,
                    author_model,
                    result["verdict"],
                    url,
                    time.time(),
                ),
            ).lastrowid
            for severity in SEVERITIES:
                items = result[severity]
                assert isinstance(items, list)
                db.executemany(
                    "INSERT INTO findings(review_id,severity,position,text,path,line,line_end) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (
                        (review, severity, position, str(text), *location(str(text), names))
                        for position, text in enumerate(items, 1)
                    ),
                )

    def failed(self, job: Job, reason: str) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO reviews(repo,number,head,verdict,detail,created) "
                "VALUES(?,?,?,'error',?,?)",
                (job.repo, job.number, job.head, reason, time.time()),
            )

    def carried(self, job: Job) -> None:
        """The bot rebased a reviewed head; that review also covers the new head."""
        with self.connect() as db:
            db.execute(
                "UPDATE reviews SET carried_head=? WHERE repo=? AND number=? AND head=?",
                (job.head, job.repo, job.number, job.before),
            )

    def pushed(self, job: Job, git: Callable[..., bytes]) -> None:
        """Compare the open findings of earlier heads with the head now under review."""
        with self.connect() as db:
            heads: dict[str, list[sqlite3.Row]] = {}
            for row in db.execute(
                "SELECT f.id,f.path,f.line,f.line_end,r.head FROM findings f "
                "JOIN reviews r ON r.id=f.review_id "
                "WHERE r.repo=? AND r.number=? AND r.head<>? AND f.changed IS NULL",
                (job.repo, job.number, job.head),
            ):
                heads.setdefault(row["head"], []).append(row)
        results = []
        for head, rows in heads.items():
            paths = sorted({row["path"] for row in rows if row["path"] is not None})
            patches: dict[str, str] | None = {}
            try:
                # An empty commit only asks for another review.
                if git("rev-parse", f"{head}^{{tree}}") == git("rev-parse", f"{job.head}^{{tree}}"):
                    continue
                if paths:
                    diff = git(
                        "diff",
                        "--no-ext-diff",
                        "--no-textconv",
                        "--no-color",
                        "--no-renames",
                        "--src-prefix=a/",
                        "--dst-prefix=b/",
                        "--unified=0",
                        head,
                        job.head,
                        "--",
                        *paths,
                    )
                    patches = grouped_patches(diff.decode(errors="replace"))
            except subprocess.SubprocessError:
                # The old commit may be gone after a force push.
                patches = None
            for row in rows:
                path = row["path"]
                if path is None:
                    changed = "unlocated"
                elif patches is None:
                    changed = "unavailable"
                else:
                    patch = patches.get(f"diff --git a/{path} b/{path}", "")
                    changed = change(patch, row["line"], row["line_end"])
                results.append((changed, job.head, row["id"]))
        with self.connect() as db:
            db.executemany("UPDATE findings SET changed=?,changed_head=? WHERE id=?", results)

    def disputed(self, job: Job, thread: list[dict[str, object]]) -> None:
        """Record the disputes that `disputes` found in a pull request's comments."""
        with self.connect() as db:
            reviews = {
                row["url"]: row["id"]
                for row in db.execute(
                    "SELECT id,url FROM reviews WHERE repo=? AND number=? AND url IS NOT NULL",
                    (job.repo, job.number),
                )
            }
            db.executemany(
                "UPDATE findings SET dispute=? WHERE review_id=? AND severity=? AND position=?",
                (
                    (item["url"], reviews.get(item["review"]), item["severity"], item["position"])
                    for item in thread
                ),
            )

    def missed(self, repo: str, number: int, severity: str, text: str, source: str) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO missed(repo,number,severity,text,source,created) VALUES(?,?,?,?,?,?)",
                (repo, number, severity, text, source, time.time()),
            )

    def report(self) -> dict[str, object]:
        with self.connect() as db:
            findings: dict[int, list[dict[str, object]]] = {}
            for row in db.execute("SELECT * FROM findings ORDER BY id"):
                finding = dict(row)
                findings.setdefault(finding.pop("review_id"), []).append(finding)
            reviews = []
            for row in db.execute(
                "SELECT r.*, c.merged, "
                "c.merged=1 AND c.head IN (r.head,r.carried_head) AND r.id="
                "(SELECT max(id) FROM reviews l WHERE l.repo=r.repo AND l.number=r.number "
                "AND l.verdict<>'error') AS open_at_merge "
                "FROM reviews r LEFT JOIN closures c ON c.repo=r.repo AND c.number=r.number "
                "ORDER BY r.id"
            ):
                review = dict(row)
                merged, at_merge = review.pop("merged"), bool(review.pop("open_at_merge"))
                review["merged"] = None if merged is None else bool(merged)
                review["findings"] = [
                    {**finding, "open_at_merge": at_merge}
                    for finding in findings.get(row["id"], [])
                ]
                reviews.append(review)
            return {
                "reviews": reviews,
                "missed": [dict(row) for row in db.execute("SELECT * FROM missed ORDER BY id")],
            }
