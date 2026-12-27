#!/usr/bin/env python3
"""Generate or verify CycloneDX 1.5 JSON SBOM and pinned requirements.lock."""
from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE_PACKAGES = ROOT / ".venv/lib/python3.14/site-packages"


def collect_installed() -> tuple[list[str], list[dict]]:
    paths = [str(SITE_PACKAGES)] if SITE_PACKAGES.is_dir() else None
    dists = sorted(
        md.distributions(path=paths),
        key=lambda d: (d.metadata["Name"] or "").lower(),
    )
    lock_lines: list[str] = []
    components: list[dict] = []
    for d in dists:
        name = d.metadata["Name"]
        version = d.version
        if not name or name.lower() == "pip":
            continue
        lock_lines.append(f"{name}=={version}")
        lic_expr = (d.metadata.get("License-Expression") or d.metadata.get("License") or "").splitlines()
        lic_str = lic_expr[0].strip()[:120] if lic_expr and lic_expr[0].strip() else "UNKNOWN"
        licenses = [{"expression": lic_str}] if lic_str != "UNKNOWN" else []
        comp: dict = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:pypi/{name.lower().replace('_', '-')}@{version}",
        }
        if licenses:
            comp["licenses"] = licenses
        components.append(comp)
    return lock_lines, components


def check_parity(lock_path: Path, sbom_path: Path, check_installed: bool = True) -> dict:
    if not lock_path.is_file():
        raise RuntimeError(f"Missing lockfile: {lock_path}")
    if not sbom_path.is_file():
        raise RuntimeError(f"Missing SBOM file: {sbom_path}")

    lock_lines = [
        ln.strip()
        for ln in lock_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    if sbom.get("bomFormat") != "CycloneDX":
        raise RuntimeError(f"Unexpected SBOM format: {sbom.get('bomFormat')!r}")
    components = sbom.get("components") or []
    sbom_lines = [f"{c['name']}=={c['version']}" for c in components]
    if lock_lines != sbom_lines:
        raise RuntimeError(
            f"Lockfile vs SBOM component mismatch: lock={len(lock_lines)} sbom={len(sbom_lines)}"
        )

    installed_checked = False
    if check_installed:
        installed_lines, installed_components = collect_installed()
        if installed_lines != lock_lines:
            raise RuntimeError(
                f"Installed packages vs requirements.lock mismatch: "
                f"installed={len(installed_lines)} lock={len(lock_lines)}"
            )
        if installed_components != components:
            raise RuntimeError("Installed package metadata differs from sbom/cyclonedx-sbom.json")
        installed_checked = True

    return {
        "ok": True,
        "component_count": len(components),
        "lock_sbom_match": True,
        "installed_match": installed_checked,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify SkillGraph SBOM and requirements.lock")
    parser.add_argument("--check", action="store_true", help="Verify lockfile & SBOM without modifying files")
    parser.add_argument(
        "--skip-installed",
        action="store_true",
        help="With --check, compare lockfile and SBOM without scanning local site-packages",
    )
    args = parser.parse_args(argv)

    lock_path = ROOT / "requirements.lock"
    sbom_path = ROOT / "sbom" / "cyclonedx-sbom.json"

    if args.check:
        try:
            res = check_parity(lock_path, sbom_path, check_installed=not args.skip_installed)
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    lock_lines, components = collect_installed()
    full_lock = ["# Generated from installed environment (pinned exact versions)."] + lock_lines
    lock_path.write_text("\n".join(full_lock) + "\n", encoding="utf-8")

    sbom_path.parent.mkdir(parents=True, exist_ok=True)
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": {
                "type": "application",
                "name": "skillgraph",
                "version": "0.2.0",
            },
        },
        "components": components,
    }
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Generated requirements.lock and sbom/cyclonedx-sbom.json ({len(components)} components)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
