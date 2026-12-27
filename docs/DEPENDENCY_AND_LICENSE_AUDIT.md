# Dependency, License, and Supply-Chain Audit

- **Generated:** `2026-12-27`
- **Artifacts:** [`requirements.lock`](../requirements.lock) · [`sbom/cyclonedx-sbom.json`](../sbom/cyclonedx-sbom.json)
- **Generator:** `python3 scripts/generate_sbom.py`

## Summary of Installed Runtime & Test Packages (22 non-pip packages)

| Package | Version | License (Metadata) | Classification |
| --- | --- | --- | --- |
| `annotated-doc` | `0.0.7` | MIT | Permissive |
| `annotated-types` | `0.8.0` | MIT | Permissive |
| `anyio` | `4.16.0` | MIT | Permissive |
| `certifi` | `2026.11.20` | MPL-2.0 | Weak copyleft (file-level) — unmodified PyPI wheel |
| `click` | `8.5.1` | BSD-3-Clause | Permissive |
| `fastapi` | `0.165.1` | MIT | Permissive |
| `h11` | `0.16.0` | MIT | Permissive |
| `httpcore` | `1.0.9` | BSD-3-Clause | Permissive |
| `httpx` | `0.29.0` | BSD-3-Clause | Permissive |
| `idna` | `3.20` | BSD-3-Clause | Permissive |
| `iniconfig` | `2.3.1` | MIT | Permissive |
| `opentelemetry-api` | `1.45.3` | Apache-2.0 | Permissive |
| `packaging` | `26.4` | Apache-2.0 OR BSD-2-Clause | Permissive |
| `pluggy` | `1.7.0` | MIT | Permissive |
| `pydantic` | `2.14.4` | MIT | Permissive |
| `pydantic_core` | `2.50.5` | MIT | Permissive |
| `Pygments` | `2.21.0` | BSD-2-Clause | Permissive |
| `pytest` | `9.2.0` | MIT | Permissive (test-only) |
| `starlette` | `1.10.0` | BSD-3-Clause | Permissive |
| `typing-inspection` | `0.4.5` | MIT | Permissive |
| `typing_extensions` | `4.16.0` | PSF-2.0 | Permissive |
| `uvicorn` | `0.55.0` | BSD-3-Clause | Permissive |

## Findings & Honest Limitations

1. **Repository root license absent:** **No root `LICENSE` file is currently present** in the repository. Choosing an explicit distribution license remains an unresolved legal decision (`HO-03` in [`FINAL_HANDOVER_CHECKLIST.md`](./FINAL_HANDOVER_CHECKLIST.md)).
2. **No GPL / AGPL / SSPL licenses** were observed in the metadata of installed packages.
3. **`certifi` is `MPL-2.0`** (weak file-level copyleft). Using it unmodified as a standard dependency is commonly compatible with permissive or proprietary projects, but **formal legal clearance is not claimed here**.
4. **Online CVE scan (`pip-audit`):** Maintained locally via ephemeral Docker container execution (`0` known vulnerabilities reported in Milestone 8/9 maintainer-executed runs) and automated in `.github/workflows/ci.yml` (`pip-audit -r requirements.lock`). Offline fallback checks use `scripts/generate_sbom.py --check`.
5. **No external paid AI SDKs or API clients** are installed or required.
6. **Frontend:** Zero npm build dependencies (`web/app.js` is plain ES module JavaScript).
7. **No IP claims:** Nothing in this dependency audit asserts copyright originality, patentability, ownership, or trademark clearance (`Patent/IP = NO-GO / DEFERRED`).
