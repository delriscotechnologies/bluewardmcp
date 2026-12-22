from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from bluewardmcp import __version__
from bluewardmcp.collectors import LIMITS
from bluewardmcp.guard import (
    RULES,
    GuardError,
    Ledger,
    resolve_ledger_path,
    resolve_root,
    strict_loads,
    verify_ledger,
)
from bluewardmcp.server import TOOL_DEFINITIONS, TOOL_NAMES, dispatch_tool, serve_stdio


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bluewardmcp",
        description="Read-only Windows Blue Team MCP server for local evidence and host triage.",
    )
    parser.add_argument("--version", action="version", version=f"bluewardmcp {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    srv = sub.add_parser("serve", help="start the MCP server over stdio")
    srv.add_argument("--root", required=True, metavar="DIR", help="read-only evidence directory")
    srv.add_argument("--ledger", metavar="FILE", help="optional hash-chained JSONL custody ledger path")

    run = sub.add_parser("run", help="run one read-only triage tool offline and print JSON")
    run.add_argument("tool", choices=TOOL_NAMES, metavar="TOOL", help=f"one of: {', '.join(TOOL_NAMES)}")
    run.add_argument("--root", metavar="DIR", help="read-only evidence directory (required for file tools)")
    run.add_argument("--args", default="{}", metavar="JSON", help="JSON object of tool arguments")
    run.add_argument("--ledger", metavar="FILE", help="optional hash-chained JSONL custody ledger path")
    run.add_argument("--output", metavar="FILE", help="write JSON output to FILE instead of stdout")

    ver = sub.add_parser("verify", help="verify the SHA-256 hash chain of a ledger file")
    ver.add_argument("ledger", metavar="LEDGER", help="path to ledger.jsonl")
    ver.add_argument("--anchor", metavar="SHA256", help="head_sha256 saved earlier; fails if that entry is gone")

    sub.add_parser("rules", help="list tools, taint rules and resource limits as JSON")
    return parser


def _render_rules() -> str:
    return json.dumps(
        {
            "tool": "bluewardmcp",
            "version": __version__,
            "mcp_tools": [{"name": t["name"], "description": t["description"]} for t in TOOL_DEFINITIONS],
            "taint_rules": [{"rule": code, "severity": sev, "title": title} for code, (sev, title) in RULES.items()],
            "limits": LIMITS,
        },
        indent=2,
        ensure_ascii=True,
    )


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "rules":
            sys.stdout.write(_render_rules() + "\n")
            return 0

        if args.command == "verify":
            result = verify_ledger(args.ledger, anchor=args.anchor.lower() if args.anchor else None)
            sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=True) + "\n")
            return 0 if result["valid"] else 1

        if args.command == "serve":
            root = resolve_root(args.root)
            ledger_path = resolve_ledger_path(args.ledger, root) if args.ledger else None
            return serve_stdio(root, ledger_path)

        out = Path(args.output) if args.output else None
        if out and (out.is_symlink() or out.is_dir() or not out.parent.is_dir()):
            print(f"bluewardmcp: --output must name a regular file in an existing directory: {out}", file=sys.stderr)
            return 2

        try:
            tool_args = strict_loads(args.args)
        except ValueError as exc:
            print(f"bluewardmcp: invalid --args JSON: {exc}", file=sys.stderr)
            return 2
        if not isinstance(tool_args, dict):
            print("bluewardmcp: --args must be a JSON object", file=sys.stderr)
            return 2

        root = resolve_root(args.root) if args.root else None
        ledger = Ledger(resolve_ledger_path(args.ledger, root)) if args.ledger else None
        envelope = dispatch_tool(args.tool, tool_args, root=root, ledger=ledger)
        text = json.dumps(envelope, indent=2, ensure_ascii=True) + "\n"

        if out:
            try:
                out.write_text(text, encoding="utf-8")
            except OSError as exc:
                print(f"bluewardmcp: could not write --output {out}: {exc.strerror}", file=sys.stderr)
                return 2
        else:
            sys.stdout.write(text)

        if envelope["status"] == "blocked":
            return 1
        if envelope["status"] != "succeeded":
            return 2
        if envelope["taint"]["flagged"]:
            return 1
        return 0
    except GuardError as exc:
        print(f"bluewardmcp: {exc.code}: {exc.message}", file=sys.stderr)
        return 1 if exc.status == "blocked" else 2
    except OSError as exc:
        print(f"bluewardmcp: {exc}", file=sys.stderr)
        return 2
