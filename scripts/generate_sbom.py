#!/usr/bin/env python3
"""Generate or verify CycloneDX 1.5 JSON SBOM and pinned requirements.lock."""
from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import os
import re
import site
import sys
import sysconfig
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE_PACKAGES = ROOT / ".venv/lib/python3.14/site-packages"


def _norm_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _dedupe_existing_dirs(candidates: list[str | Path | None]) -> list[str]:
    result: list[str] = []
    seen_real: set[str] = set()
    for raw in candidates:
        if not raw:
            continue
        p = Path(raw)
        if not p.is_dir():
            continue
        real = os.path.realpath(p)
        if real not in seen_real:
            seen_real.add(real)
            result.append(str(p))
    return result


def resolve_distribution_paths(
    *,
    root: Path = ROOT,
    site_packages: Path | None = None,
) -> tuple[list[str], str]:
    """Resolve explicit site-packages directories cleanly; never returns None."""
    if site_packages is not None:
        if not site_packages.is_dir():
            raise RuntimeError(f"Configured site-packages directory not found: {site_packages}")
        return [str(site_packages)], "explicit_site_packages"

    venv_candidates: list[str | Path | None] = []
    if root == ROOT and SITE_PACKAGES.is_dir():
        venv_candidates.append(SITE_PACKAGES)
    venv_dir = root / ".venv"
    if venv_dir.is_dir():
        venv_candidates.extend(sorted(venv_dir.glob("lib/python*/site-packages")))
        venv_candidates.append(venv_dir / "Lib" / "site-packages")
    venv_paths = _dedupe_existing_dirs(venv_candidates)
    if venv_paths:
        return venv_paths, "project_venv"

    active_candidates: list[str | Path | None] = []
    get_site = getattr(site, "getsitepackages", None)
    if callable(get_site):
        try:
            active_candidates.extend(get_site())
        except Exception:
            pass
    for key in ("purelib", "platlib"):
        active_candidates.append(sysconfig.get_path(key))

    active_paths = _dedupe_existing_dirs(active_candidates)
    if active_paths:
        return active_paths, "active_python_env"

    sys_site_paths = _dedupe_existing_dirs(
        [
            p
            for p in sys.path
            if p and Path(p).is_dir() and Path(p).name in {"site-packages", "dist-packages"}
        ]
    )
    if sys_site_paths:
        return sys_site_paths, "sys_path_site_packages"

    raise RuntimeError("Unable to locate any site-packages directory for installed package verification")


def collect_installed(
    *,
    root: Path = ROOT,
    site_packages: Path | None = None,
    dist_paths: list[str] | None = None,
) -> tuple[list[str], list[dict], str]:
    if dist_paths is not None:
        paths = _dedupe_existing_dirs(list(dist_paths))
        env_mode = "explicit_paths"
    else:
        paths, env_mode = resolve_distribution_paths(root=root, site_packages=site_packages)

    if not paths:
        raise RuntimeError("Resolved distribution search paths are empty; refusing unfiltered scan")

    raw_dists = list(md.distributions(path=paths))
    seen_norm: set[str] = set()
    unique_dists = []
    for d in raw_dists:
        name = d.metadata["Name"]
        if not name:
            continue
        norm = _norm_name(name)
        if norm == "pip" or norm in seen_norm:
            continue
        seen_norm.add(norm)
        unique_dists.append(d)

    dists = sorted(unique_dists, key=lambda d: (d.metadata["Name"] or "").lower())
    lock_lines: list[str] = []
    components: list[dict] = []
    for d in dists:
        name = d.metadata["Name"]
        version = d.version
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
    return lock_lines, components, env_mode


def _parse_lock_lines(lock_path: Path) -> tuple[list[str], dict[str, tuple[str, str]]]:
    lock_lines = [
        ln.strip()
        for ln in lock_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    lock_map: dict[str, tuple[str, str]] = {}
    for ln in lock_lines:
        if "==" not in ln:
            raise RuntimeError(f"Malformed lockfile requirement (expected name==version): {ln!r}")
        name, version = ln.split("==", 1)
        name, version = name.strip(), version.strip()
        if not name or not version:
            raise RuntimeError(f"Malformed lockfile requirement: {ln!r}")
        norm = _norm_name(name)
        if norm in lock_map:
            raise RuntimeError(f"Duplicate package in lockfile: {name}")
        lock_map[norm] = (name, version)
    return lock_lines, lock_map


def _parse_sbom(sbom_path: Path) -> tuple[list[dict], list[str], dict[str, tuple[str, str]]]:
    try:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Malformed SBOM JSON in {sbom_path}: {exc}") from exc

    if not isinstance(sbom, dict):
        raise RuntimeError("Malformed SBOM: root JSON value must be an object")
    if sbom.get("bomFormat") != "CycloneDX":
        raise RuntimeError(f"Unexpected SBOM format: {sbom.get('bomFormat')!r}")

    components = sbom.get("components")
    if not isinstance(components, list):
        raise RuntimeError("Malformed SBOM: 'components' must be a list")

    sbom_lines: list[str] = []
    sbom_map: dict[str, tuple[str, str]] = {}
    for idx, c in enumerate(components):
        if not isinstance(c, dict):
            raise RuntimeError(f"Malformed SBOM component at index {idx}: expected object")
        name = c.get("name")
        version = c.get("version")
        if not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip():
            raise RuntimeError(f"Malformed SBOM component at index {idx}: missing name or version")
        norm = _norm_name(name)
        if norm in sbom_map:
            raise RuntimeError(f"Duplicate SBOM component: {name}")
        sbom_lines.append(f"{name}=={version}")
        sbom_map[norm] = (name, version)
    return components, sbom_lines, sbom_map


def _diff_package_maps(
    expected: dict[str, tuple[str, str]],
    actual: dict[str, tuple[str, str]],
) -> list[str]:
    issues: list[str] = []
    missing = [expected[k][0] for k in sorted(expected) if k not in actual]
    extra = [f"{actual[k][0]}=={actual[k][1]}" for k in sorted(actual) if k not in expected]
    mismatched = [
        f"{expected[k][0]} (actual={actual[k][1]}, expected={expected[k][1]})"
        for k in sorted(expected)
        if k in actual and actual[k][1] != expected[k][1]
    ]
    if missing:
        issues.append(f"missing={missing}")
    if extra:
        issues.append(f"extra={extra}")
    if mismatched:
        issues.append(f"version_mismatch={mismatched}")
    return issues


def check_parity(
    lock_path: Path,
    sbom_path: Path,
    check_installed: bool = True,
    *,
    root: Path = ROOT,
    site_packages: Path | None = None,
    dist_paths: list[str] | None = None,
) -> dict:
    if not lock_path.is_file():
        raise RuntimeError(f"Missing lockfile: {lock_path}")
    if not sbom_path.is_file():
        raise RuntimeError(f"Missing SBOM file: {sbom_path}")

    lock_lines, lock_map = _parse_lock_lines(lock_path)
    components, sbom_lines, sbom_map = _parse_sbom(sbom_path)

    sbom_issues = _diff_package_maps(lock_map, sbom_map)
    if sbom_issues or lock_lines != sbom_lines:
        detail = "; ".join(sbom_issues) if sbom_issues else f"lock={len(lock_lines)} sbom={len(sbom_lines)}"
        raise RuntimeError(f"Lockfile vs SBOM component mismatch: {detail}")

    installed_checked = False
    env_mode = "skipped"
    if check_installed:
        installed_lines, installed_components, env_mode = collect_installed(
            root=root,
            site_packages=site_packages,
            dist_paths=dist_paths,
        )
        inst_map = {_norm_name(c["name"]): (c["name"], c["version"]) for c in installed_components}
        inst_issues = _diff_package_maps(lock_map, inst_map)
        if inst_issues or installed_lines != lock_lines:
            detail = "; ".join(inst_issues) if inst_issues else f"installed={len(installed_lines)} lock={len(lock_lines)}"
            raise RuntimeError(f"Installed packages vs requirements.lock mismatch ({env_mode}): {detail}")
        if installed_components != components:
            raise RuntimeError(f"Installed package metadata differs from {sbom_path.name} ({env_mode})")
        installed_checked = True

    return {
        "ok": True,
        "component_count": len(components),
        "lock_sbom_match": True,
        "installed_match": installed_checked,
        "environment_mode": env_mode,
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

    lock_lines, components, _env_mode = collect_installed()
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
