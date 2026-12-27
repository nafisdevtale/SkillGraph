# Dependency, License, and Supply-Chain Audit

**Generated:** `2026-12-27`  
**Artifacts:** [`requirements.lock`](../requirements.lock) · [`sbom/cyclonedx-sbom.json`](../sbom/cyclonedx-sbom.json)  
**Generator:** `python3 scripts/generate_sbom.py`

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

1. **No GPL / AGPL / SSPL licenses** were observed in the metadata of installed packages.
2. **`certifi` is `MPL-2.0`** (weak file-level copyleft). Using it unmodified as a standard dependency is generally compatible with proprietary or permissive projects, but **formal legal clearance is not claimed here**.
3. **Offline CVE scan unavailable:** This sandbox environment has no network access and `pip-audit` is not installed locally. Online vulnerability scanning **must** be executed on a networked host or via `.github/workflows/ci.yml` (`pip-audit -r requirements.lock`) before public deployment.
4. **No external paid AI SDKs or API clients** are installed or required.
5. **Frontend:** Zero npm build dependencies (`web/app.js` is plain ES module JavaScript).
