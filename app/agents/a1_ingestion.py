"""A1 — Evidence Ingestion (metadata parsing & candidate edge drafting only; never merges identity)."""
from __future__ import annotations

from typing import Any


def deterministic_fallback(purpose: str, data: dict[str, Any]) -> dict[str, Any]:
    title = str(data.get("artifact_title", "untitled"))
    kind = str(data.get("artifact_kind", "other"))
    sha = str(data.get("artifact_sha256", "0" * 64))
    text_len = len(str(data.get("extracted_text", "")))
    return {
        "advisory_only": True,
        "human_approval_required": True,
        "authoritative_write_performed": False,
        "csm26_state": "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
        "fallback_used": True,
        "summary": (
            f"Deterministic metadata parse for '{title}' ({kind}, {text_len} chars, digest {sha[:12]}...). "
            "Candidate CACG edges require human attribution review; no identity merge performed."
        ),
        "citations": [],
        "suggested_metadata": {
            "artifact_title": title,
            "artifact_kind": kind,
            "char_count": text_len,
            "sha256_prefix": sha[:16],
        },
        "candidate_cacg_edges": [
            {
                "from_node_type": "ARTIFACT",
                "to_node_type": "EVIDENCE",
                "role": "CANDIDATE_SUPPORT",
                "status": "PENDING_HUMAN_REVIEW",
            }
        ],
        "identity_merge_performed": False,
        "attribution_approved": False,
    }
