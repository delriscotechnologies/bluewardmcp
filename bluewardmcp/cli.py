from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from bluewardmcp import __version__
from bluewardmcp.collectors import LIMITS
from bluewardmcp.guard import RULES, GuardError, Ledger, resolve_ledger_path, resolve_root, strict_loads, verify_ledger
from bluewardmcp.server import TOOLS, dispatch_tool, serve_stdio


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bluewardmcp",
        description="Read-only Windows Blue Team MCP server for local evidence and host triage.",
    )
    parser.add_argument("--version", action="version", version=f"bluewardmcp {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--root", metavar="DIR", help="read-only evidence directory")
    shared.add_argument("--ledger", metavar="FILE", help="optional hash-chained JSONL custody ledger path")

    sub.add_parser("serve", parents=[shared], help="start the MCP server over stdio (requires --root)")
    run = sub.add_parser("run", parents=[shared], help="run one read-only triage tool offline and print JSON")
    run.add_argument("tool", choices=TOOLS, metavar="TOOL", help=f"one of: {', '.join(TOOLS)}")
    run.add_argument("--args", default="{}", metavar="JSON", help="JSON object of tool arguments")

    verify = sub.add_parser("verify", help="verify the SHA-256 hash chain of a ledger file")
    verify.add_argument("ledger", metavar="LEDGER", help="path to ledger.jsonl")
    verify.add_argument(
        "--anchor", metavar="SHA256", type=str.lower, help="head_sha256 saved earlier; fails if that entry is gone"
    )

    sub.add_parser("rules", help="list tools, taint rules and resource limits as JSON")
    return parser


def _print(value: object) -> None:
    print(json.dumps(value, indent=2))


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "rules":
            _print(
                {
                    "tools": {name: tool["description"] for name, tool in TOOLS.items()},
                    "taint_rules": RULES,
                    "limits": LIMITS,
                }
            )
            return 0
        if args.command == "verify":
            result = verify_ledger(args.ledger, anchor=args.anchor)
            _print(result)
            return 0 if result["valid"] else 1

        if args.command == "serve" and not args.root:
            parser.error("serve requires --root")
        root = resolve_root(args.root) if args.root else None
        ledger = Ledger(resolve_ledger_path(args.ledger, root)) if args.ledger else None
        if args.command == "serve":
            return serve_stdio(root, ledger)

        tool_args = strict_loads(args.args)
        if not isinstance(tool_args, dict):
            raise ValueError("--args must be a JSON object")
        envelope = dispatch_tool(args.tool, tool_args, root=root, ledger=ledger)
        _print(envelope)
        if envelope["status"] == "failed":
            return 2
        return 1 if envelope["status"] == "blocked" or envelope["taint"]["flagged"] else 0
    except (ValueError, OSError) as exc:
        print(f"bluewardmcp: {exc}", file=sys.stderr)
        return 1 if isinstance(exc, GuardError) and exc.status == "blocked" else 2
