"""Spot64Bot command line."""

from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path

from .config import Config, secret
from .outcomes import SEVERITIES, Outcomes
from .proxy import Client, run_proxy
from .queue import Queue
from .review_policy import active, use
from .service import serve


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(os.environ.get("SPOT64_BOT_CONFIG", "~/.config/spot64/bot.toml")).expanduser(),
    )
    parser.add_argument(
        "--secrets-dir",
        type=Path,
        default=Path("~/.config/spot64bot/secrets").expanduser(),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("serve", "proxy", "status", "outcomes", "policy"):
        commands.add_parser(name)
    commands.add_parser("replay").add_argument("delivery")
    missed = commands.add_parser("missed", help="record a defect that a review did not find")
    missed.add_argument("repository")
    missed.add_argument("number", type=int)
    missed.add_argument("severity", choices=SEVERITIES)
    missed.add_argument("text")
    missed.add_argument("source", help="link to the later review, issue or fix")
    commands.add_parser(
        "use-policy", help="copy a review policy into private state and make it the live one"
    ).add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command in ("serve", "proxy"):
        info = args.config.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            parser.error("service config must be owner-private (0600)")
    config = Config.load(args.config)
    if args.command == "serve":
        github_credentials = (
            "SPOT64_BOT_KEY_PATH",
            "SPOT64_BOT_APPROVAL_TOKEN",
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "GITHUB_ENTERPRISE_TOKEN",
            "GITHUB_APP_PRIVATE_KEY",
        )
        if any(os.environ.get(name) for name in github_credentials):
            parser.error("serve must not receive GitHub credentials or the App key path")
        serve(
            config,
            secret("SPOT64_BOT_WEBHOOK_SECRET", args.secrets_dir),
            secret("SPOT64_BOT_PROXY_SECRET", args.secrets_dir),
        )
    elif args.command == "proxy":
        run_proxy(
            config,
            secret("SPOT64_BOT_PROXY_SECRET", args.secrets_dir),
            Path(secret("SPOT64_BOT_KEY_PATH", args.secrets_dir)).expanduser(),
            secret("SPOT64_BOT_APPROVAL_TOKEN", args.secrets_dir)
            if config.approvals_enabled
            else "",
        )
    elif args.command == "status":
        status = Queue(config.state / "queue.sqlite3").status()
        try:
            status["audit_tail"] = Client(
                config.proxy_port, secret("SPOT64_BOT_PROXY_SECRET", args.secrets_dir)
            ).call("audit_tail", "spot64-chess/.github")
        except (OSError, RuntimeError):
            status["audit_tail"] = "proxy unavailable; inspect its local audit database"
        print(json.dumps(status, indent=2))
    elif args.command in ("policy", "use-policy"):
        try:
            policy = active(config) if args.command == "policy" else use(args.directory, config)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        print(f"review policy {policy.label}")
        if config.retired:
            print(f"ignored in {args.config.name}, set by the policy: {', '.join(config.retired)}")
    elif args.command == "outcomes":
        print(json.dumps(Outcomes(Queue(config.state / "queue.sqlite3")).report(), indent=2))
    elif args.command == "missed":
        if args.repository not in config.repositories or args.number <= 0:
            parser.error("unknown repository or pull request")
        Outcomes(Queue(config.state / "queue.sqlite3")).missed(
            args.repository, args.number, args.severity, args.text, args.source
        )
    elif not Queue(config.state / "queue.sqlite3").replay(args.delivery, config.repositories):
        parser.error("delivery not found")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
