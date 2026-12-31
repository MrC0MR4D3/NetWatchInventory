"""Command-line entry point. Reads only the specified snapshots."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import InputError, compare, load_allowlist, load_snapshot, summary_only


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare authorized network inventory CSV snapshots offline.")
    parser.add_argument("before", type=Path, help="earlier CSV snapshot")
    parser.add_argument("current", type=Path, help="current CSV snapshot")
    parser.add_argument("--allowlist", type=Path, help="optional reviewed MAC CSV")
    parser.add_argument("--summary-only", action="store_true",
                        help="omit MAC, IP, and hostname values from the JSON report")
    args = parser.parse_args(argv)
    try:
        before = load_snapshot(args.before)
    except InputError as exc:
        print(f"error in before snapshot: {exc}", file=sys.stderr)
        return 2
    try:
        after = load_snapshot(args.current)
    except InputError as exc:
        print(f"error in current snapshot: {exc}", file=sys.stderr)
        return 2
    try:
        allowlist = load_allowlist(args.allowlist) if args.allowlist else None
    except InputError as exc:
        print(f"error in allowlist: {exc}", file=sys.stderr)
        return 2
    report = compare(before, after, allowlist)
    print(json.dumps(summary_only(report) if args.summary_only else report,
                     indent=2, ensure_ascii=True))
    return int(report["needs_review"])


if __name__ == "__main__":
    raise SystemExit(main())
