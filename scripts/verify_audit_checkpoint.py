#!/usr/bin/env python3
"""Offline cryptographic audit checkpoint verifier (zero external network calls).

Verifies an exported SkillGraph audit checkpoint JSON (and optional raw events JSON)
against the HMAC signing key to confirm tamper-evidence off-host.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.store import verify_audit_checkpoint  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify exported SkillGraph audit checkpoint JSON")
    parser.add_argument("--checkpoint", required=True, help="Path to exported checkpoint JSON file")
    parser.add_argument("--events", help="Optional path to exported audit events JSON array")
    parser.add_argument(
        "--signing-key",
        default=os.environ.get("SKILLGRAPH_SIGNING_KEY", ""),
        help="HMAC signing key (or set SKILLGRAPH_SIGNING_KEY)",
    )
    args = parser.parse_args()

    if not args.signing_key:
        print(json.dumps({"valid": False, "error": "Missing --signing-key or SKILLGRAPH_SIGNING_KEY"}))
        return 1

    cp = json.loads(Path(args.checkpoint).read_text(encoding="utf-8"))
    events = json.loads(Path(args.events).read_text(encoding="utf-8")) if args.events else None
    result = verify_audit_checkpoint(cp, args.signing_key, events=events)
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
