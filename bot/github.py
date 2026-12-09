"""Fixed GitHub API surface, used only within the credential process."""

from __future__ import annotations

import base64
import json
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
        for item in reviews:
            state = str(item["state"])
            if state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
                latest[str(object_dict(item["user"])["login"])] = state
        return {
            "gate": bool(gate) and all(c["conclusion"] == "success" for c in gate),
            "review": own_review and review.get("state") == "success",
            "review_state": review.get("state") if own_review else None,
            "should_fix_pending": own_review and "; should-fix" in str(review.get("description")),
            "owned": owned,
            "owners": list(owners),
            "changes_requested": "CHANGES_REQUESTED" in latest.values(),
        }

    def graphql(self, query: str, variables: dict[str, object]) -> None:
        result = object_dict(
            self.request("POST", "/graphql", {"query": query, "variables": variables})
        )
        if result.get("errors") or not result.get("data"):
            raise ValueError("GitHub GraphQL rejected mutation")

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

    def reviewers(self, pr: Pull, owners: tuple[str, ...]) -> None:
        users = [o[1:] for o in owners if "/" not in o and o[1:].casefold() != pr.author.casefold()]
        teams = [o.split("/", 1)[1] for o in owners if o.startswith("@spot64-chess/")]
        if users or teams:
            self.request(
                "POST",
                f"/repos/{pr.repo}/pulls/{pr.number}/requested_reviewers",
                {"reviewers": users, "team_reviewers": teams},
            )
