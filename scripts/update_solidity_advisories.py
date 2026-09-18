#!/usr/bin/env python3
"""Refresh the offline Solidity advisory snapshot from an explicitly pinned release.

Run deliberately, review the data diff, rebuild, then run the accuracy benchmark.
Normal scanner execution never invokes this script or contacts the network.
"""

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import urllib.request


def make_snapshot(raw: bytes, version: str, checked_at: str) -> dict:
    if not re.fullmatch(r"0\.\d+\.\d+", version):
        raise ValueError("version must be a released Solidity version, e.g. 0.8.37")
    datetime.date.fromisoformat(checked_at)
    bugs = json.loads(raw)
    if not isinstance(bugs, list) or not bugs:
        raise ValueError("upstream must contain a nonempty array of advisories")
    fields = ("uid", "name", "introduced", "fixed", "severity", "conditions", "link")
    records = []
    for bug in bugs:
        for required in ("uid", "name", "fixed", "severity"):
            if not isinstance(bug.get(required), str) or not bug[required]:
                raise ValueError(f"advisory lacks {required}")
        for key in ("introduced", "fixed"):
            if key in bug and not re.fullmatch(r"\d+\.\d+\.\d+", bug[key]):
                raise ValueError(f"invalid {key} version in {bug['uid']}")
        # Multiple ranges with the same UID are intentional upstream.
        records.append({key: bug[key] for key in fields if key in bug})
    return {
        "schema_version": 1,
        "checked_at": checked_at,
        "latest_solidity": version,
        "source": f"https://raw.githubusercontent.com/argotorg/solidity/v{version}/docs/bugs.json",
        "upstream_sha256": hashlib.sha256(raw).hexdigest(),
        "bugs": records,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="verified stable release, without v")
    parser.add_argument("--checked-at", required=True, help="verification date: YYYY-MM-DD")
    parser.add_argument("--input", type=Path, help="previously downloaded upstream JSON (offline)")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[1] / "data" / "solidity-bugs.json")
    args = parser.parse_args()
    if not re.fullmatch(r"0\.\d+\.\d+", args.version):
        parser.error("--version must name an explicit release, e.g. 0.8.37")
    if args.input:
        raw = args.input.read_bytes()
    else:
        url = f"https://raw.githubusercontent.com/argotorg/solidity/v{args.version}/docs/bugs.json"
        with urllib.request.urlopen(url, timeout=30) as response:
            raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError("upstream advisory file exceeds 2 MB")
    snapshot = make_snapshot(raw, args.version, args.checked_at)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(snapshot['bugs'])} advisory ranges to {args.output}")


if __name__ == "__main__":
    main()
