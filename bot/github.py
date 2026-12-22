"""Fixed GitHub API surface, used only within the credential process."""

from __future__ import annotations

import base64
import json
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, cast
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .config import Config
from .policy import Pull, codeowners, object_dict, objects


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


class GitHub:
    def __init__(self, config: Config, key: Path) -> None:
        self.config = config
        self.key = key
        self._token = ""
        self._expires = 0.0
        self._lock = threading.Lock()

    def token(self) -> str:
        with self._lock:
            if self._expires > time.time():
                return self._token
            now = int(time.time())
            header = b64url(b'{"alg":"RS256","typ":"JWT"}')
            payload = b64url(
                json.dumps({"iat": now - 60, "exp": now + 540, "iss": self.config.app_id}).encode()
            )
            message = f"{header}.{payload}"
            signature = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(self.key)],
                input=message.encode(),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=10,
            ).stdout
            jwt = f"{message}.{b64url(signature)}"
            data = object_dict(
                self.request(
                    "POST",
                    f"/app/installations/{self.config.installation_id}/access_tokens",
                    {},
                    token=jwt,
                )
            )
            self._token = str(data["token"])
            self._expires = time.time() + 3000
            return self._token

    def request(self, method: str, path: str, data: object = None, *, token: str = "") -> object:
        req = Request(
            self.config.api.rstrip("/") + path,
            data=None if data is None else json.dumps(data).encode(),
            method=method,
            headers={
                "Authorization": "Bearer " + (token or self.token()),
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "Spot64Bot",
            },
        )
        with build_opener(NoRedirect()).open(req, timeout=20) as response:
            return json.loads(response.read(20_000_000))

    def get(self, repo: str, suffix: str) -> object:
        return self.request("GET", f"/repos/{repo}/{suffix}")

    def pages(self, repo: str, suffix: str, key: str = "") -> list[dict[str, object]]:
        result = []
        for page in range(1, 32):
            data = self.get(
                repo, f"{suffix}{'&' if '?' in suffix else '?'}per_page=100&page={page}"
            )
            rows = objects(object_dict(data)[key] if key else data)
            result.extend(rows)
            if len(rows) < 100:
                return result
        raise ValueError("GitHub pagination limit reached")

    def pull(self, repo: str, number: int) -> dict[str, object]:
        return object_dict(self.get(repo, f"pulls/{number}"))

    def branch_tip(self, repo: str, branch: str) -> str:
        item = object_dict(self.get(repo, f"git/ref/heads/{quote(branch, safe='/')}"))
        target = object_dict(item["object"])
        sha = str(target.get("sha"))
        if (
            item.get("ref") != f"refs/heads/{branch}"
            or target.get("type") != "commit"
            or not re.fullmatch(r"[0-9a-f]{40}", sha)
        ):
            raise ValueError("unexpected GitHub branch tip")
        return sha

    def has_stacked_children(self, pr: Pull) -> bool:
        branch = quote(pr.branch, safe="")
        return bool(objects(self.get(pr.repo, f"pulls?state=open&base={branch}&per_page=1")))

    def contents(self, repo: str, path: str, ref: str) -> str | None:
        try:
            item = object_dict(
                self.get(repo, f"contents/{quote(path, safe='/')}?ref={quote(ref, safe='')}")
            )
        except HTTPError as exc:
            if exc.code == 404:
                return None
            raise
        if item.get("encoding") != "base64" or item.get("type") != "file":
            raise ValueError("unexpected GitHub contents representation")
        return base64.b64decode(str(item["content"])).decode()

    def observations(self, pr: Pull, data: dict[str, object]) -> dict[str, object]:
        files = self.pages(pr.repo, f"pulls/{pr.number}/files")
        if len(files) != int(str(data["changed_files"])):
            raise ValueError("incomplete changed-file inventory")
        paths = [str(f["filename"]) for f in files]
        paths.extend(str(f["previous_filename"]) for f in files if f.get("previous_filename"))
        source = None
        for path in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
            source = self.contents(pr.repo, path, pr.base_sha)
            if source is not None:
                break
        owned, owners = codeowners(source or "", paths)
        checks = self.pages(pr.repo, f"commits/{pr.head}/check-runs?filter=latest", "check_runs")
        gate = [c for c in checks if c["name"] == "Gate" and c.get("head_sha") == pr.head]
        statuses = self.pages(pr.repo, f"commits/{pr.head}/statuses")
        review = next((s for s in statuses if s["context"] == "spot64/review"), {})
        own_review = bool(review.get("creator")) and (
            object_dict(review["creator"]).get("login") == self.config.app_login
        )
        reviews = self.pages(pr.repo, f"pulls/{pr.number}/reviews")
        latest: dict[str, str] = {}
        machine_states: set[str] = set()
        for item in reviews:
            state = str(item["state"])
            if state not in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
                continue
            login = str(object_dict(item["user"])["login"]).casefold()
            latest[login] = state
            # Dismissal is a maintainer veto for this exact head. An older
            # approval or dismissal cannot be erased by a later review.
            if login == self.config.approval_login.casefold() and item.get("commit_id") == pr.head:
                machine_states.add(state)
        return {
            "gate": bool(gate) and all(c["conclusion"] == "success" for c in gate),
            # A head passed before Major findings failed reviews (`pass; should-fix`)
            # still has required work, so it does not count as a passing review.
            "review": own_review
            and review.get("state") == "success"
            and "; should-fix" not in str(review.get("description")),
            "review_state": review.get("state") if own_review else None,
            "review_description": review.get("description") if own_review else None,
            "review_url": review.get("target_url") if own_review else None,
            "machine_approved": "APPROVED" in machine_states,
            "machine_dismissed": "DISMISSED" in machine_states,
            "owned": owned,
            "owners": list(owners),
            "changes_requested": "CHANGES_REQUESTED" in latest.values(),
        }

    def approval_files(self, pr: Pull, data: dict[str, object]) -> tuple[str, ...]:
        from .approvals import file_reasons

        files = self.pages(pr.repo, f"pulls/{pr.number}/files")
        if len(files) != int(str(data["changed_files"])):
            return ("incomplete changed-file inventory",)
        comparison = object_dict(self.get(pr.repo, f"compare/{pr.base_sha}...{pr.head}?per_page=1"))
        merged = str(object_dict(comparison["merge_base_commit"])["sha"])
        if not re.fullmatch(r"[0-9a-f]{40}", merged):
            return ("unknown merge base",)
        # The PR files endpoint is mutable. Cross-check it with the pinned
        # comparison (GitHub caps its file list at 300; refuse incomplete data).
        pinned = objects(comparison["files"])
        identity = ("filename", "status", "sha", "previous_filename")
        if {tuple(f.get(k) for k in identity) for f in pinned} != {
            tuple(f.get(k) for k in identity) for f in files
        } or len(pinned) != len(files):
            return ("changed-file inventory differs from pinned comparison",)
        source = None
        for path in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
            source = self.contents(pr.repo, path, pr.base_sha)
            if source is not None:
                break

        def versions(path: str) -> tuple[str | None, str | None]:
            return self.contents(pr.repo, path, merged), self.contents(pr.repo, path, pr.head)

        reasons = file_reasons(files, source or "", versions)
        if reasons:
            return reasons
        # A mode change can turn an apparently allowable lock file into a
        # symlink or executable. Verify both pinned Git trees, not contents API
        # symlink dereferencing.
        paths = {str(f["filename"]) for f in files}
        for sha in (merged, pr.head):
            commit = object_dict(self.get(pr.repo, f"git/commits/{sha}"))
            tree_sha = str(object_dict(commit["tree"])["sha"])
            if not re.fullmatch(r"[0-9a-f]{40}", tree_sha):
                return ("unknown file tree",)
            tree = object_dict(self.get(pr.repo, f"git/trees/{tree_sha}?recursive=1"))
            if tree.get("truncated") is not False:
                return ("incomplete file modes",)
            regular = {
                item["path"]
                for item in objects(tree["tree"])
                if item.get("type") == "blob" and item.get("mode") == "100644"
            }
            if not paths <= regular:
                return ("changed paths not regular non-executable files",)
        return ()

    def machine_member(self) -> bool:
        login = quote(self.config.approval_login, safe="")
        try:
            membership = object_dict(
                self.request("GET", f"/orgs/spot64-chess/teams/maintainers/memberships/{login}")
            )
        except HTTPError as exc:
            if exc.code == 404:
                return False
            raise
        return membership.get("state") == "active"

    def approve(self, pr: Pull, body: str, token: str) -> None:
        if not token:
            raise PermissionError("missing machine account token")
        result = object_dict(
            self.request(
                "POST",
                f"/repos/{pr.repo}/pulls/{pr.number}/reviews",
                {"event": "APPROVE", "commit_id": pr.head, "body": body},
                token=token,
            )
        )
        if (
            str(object_dict(result["user"])["login"]).casefold()
            != self.config.approval_login.casefold()
            or result.get("commit_id") != pr.head
            or result.get("state") != "APPROVED"
        ):
            raise ValueError("unexpected approval identity, head or state")

    def graphql(self, query: str, variables: dict[str, object]) -> dict[str, object]:
        result = object_dict(
            self.request("POST", "/graphql", {"query": query, "variables": variables})
        )
        if result.get("errors") or not result.get("data"):
            raise ValueError("GitHub GraphQL rejected request")
        return object_dict(result["data"])

    def closing_issues(self, repo: str, number: int) -> list[dict[str, object]]:
        owner, name = repo.split("/", 1)
        data = self.graphql(
            """
            query ClosingIssues($owner: String!, $name: String!, $number: Int!) {
              repository(owner: $owner, name: $name) {
                pullRequest(number: $number) {
                  closingIssuesReferences(first: 100) {
                    nodes { number repository { nameWithOwner } }
                    pageInfo { hasNextPage }
                  }
                }
              }
            }
            """,
            {"owner": owner, "name": name, "number": number},
        )
        pull = object_dict(object_dict(data["repository"])["pullRequest"])
        connection = object_dict(pull["closingIssuesReferences"])
        if object_dict(connection["pageInfo"])["hasNextPage"] is not False:
            raise ValueError("GitHub closing issues pagination limit reached")
        return objects(connection["nodes"])

    def comment(self, pr: Pull, body: str) -> str:
        result = object_dict(
            self.request("POST", f"/repos/{pr.repo}/issues/{pr.number}/comments", {"body": body})
        )
        return cast(str, result["html_url"])

    def status(self, pr: Pull, state: str, description: str, target_url: str) -> None:
        data = {"context": "spot64/review", "state": state, "description": description}
        if target_url:
            data["target_url"] = target_url
        self.request("POST", f"/repos/{pr.repo}/statuses/{pr.head}", data)

    def auto_merge(self, pr: Pull, enable: bool) -> None:
        if enable:
            self.graphql(
                "mutation($id:ID!, $head:GitObjectID!){enablePullRequestAutoMerge(input:"
                "{pullRequestId:$id,mergeMethod:SQUASH,expectedHeadOid:$head}){clientMutationId}}",
                {"id": pr.node_id, "head": pr.head},
            )
        else:
            self.graphql(
                "mutation($id:ID!){disablePullRequestAutoMerge(input:"
                "{pullRequestId:$id}){clientMutationId}}",
                {"id": pr.node_id},
            )

    def mergeable_now(self, pr: Pull) -> bool:
        """True when GitHub reports the pull request mergeable at this exact head.

        GitHub refuses auto-merge for such a pull request ("clean status"), as
        when Gate finished before the review. GitHub reports "unknown" for a few
        seconds while it recomputes, so wait that out first. Pull requests with
        failing optional checks ("unstable") are left for a maintainer.
        """
        for delay in (0, 2, 4):
            time.sleep(delay)
            current = object_dict(self.request("GET", f"/repos/{pr.repo}/pulls/{pr.number}"))
            if current.get("mergeable_state") != "unknown":
                break
        return (
            current.get("mergeable_state") in ("clean", "has_hooks")
            and object_dict(current["head"]).get("sha") == pr.head
        )

    def merge(self, pr: Pull) -> None:
        self.request(
            "PUT",
            f"/repos/{pr.repo}/pulls/{pr.number}/merge",
            {"merge_method": "squash", "sha": pr.head},
        )

    def reviewers(self, pr: Pull, owners: tuple[str, ...]) -> None:
        users = [o[1:] for o in owners if "/" not in o and o[1:].casefold() != pr.author.casefold()]
        teams = [o.split("/", 1)[1] for o in owners if o.startswith("@spot64-chess/")]
        if users or teams:
            self.request(
                "POST",
                f"/repos/{pr.repo}/pulls/{pr.number}/requested_reviewers",
                {"reviewers": users, "team_reviewers": teams},
            )
