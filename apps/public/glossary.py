"""Loader and category registry for content/glossary.yaml."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

GLOSSARY_FILE = Path(__file__).resolve().parents[2] / "content" / "glossary.yaml"

GLOSSARY_CATEGORIES: tuple[dict[str, str], ...] = (
    {
        "key": "protocol",
        "label": "Protocol",
        "description": "Network, transport, or identity protocols watched at public edges.",
    },
    {
        "key": "kex",
        "label": "Key Exchange",
        "description": "Algorithms and handshakes that negotiate session confidentiality.",
    },
    {
        "key": "signature",
        "label": "Signature & Key",
        "description": "Asymmetric signing algorithms, key families, and DNSSEC keys.",
    },
    {
        "key": "cipher",
        "label": "Symmetric Cipher",
        "description": "Bulk authenticated encryption algorithms protecting data in transit.",
    },
    {
        "key": "hash",
        "label": "Hash & Digest",
        "description": "One-way fingerprints, thumbprints, and Merkle commitments.",
    },
    {
        "key": "trust",
        "label": "Trust & WebPKI",
        "description": "Certificate infrastructure, key sets, compliance, and threat models.",
    },
    {
        "key": "proof",
        "label": "Proof & Witness",
        "description": "Independent third-party beacons and timestamping witnesses.",
    },
    {
        "key": "concept",
        "label": "Concept",
        "description": "Core cryptographic ideas, threat models, and observatory concepts.",
    },
)

CATEGORY_BY_KEY: dict[str, dict[str, str]] = {c["key"]: c for c in GLOSSARY_CATEGORIES}

GLOSSARY_TAGS: tuple[dict[str, str], ...] = (
    {
        "key": "nums",
        "label": "NUMS / Rigid",
        "slug": "nums",
        "description": (
            "Nothing-Up-My-Sleeve: constants come mechanically from simple math or text."
        ),
    },
    {
        "key": "opaque-seed",
        "label": "Opaque seed",
        "slug": "opaque-seed",
        "description": "Parameters rely on unexplained seeds or externally supplied constants.",
    },
    {
        "key": "pqc",
        "label": "Post-quantum",
        "slug": "post-quantum",
        "description": "Built on math believed to resist a future quantum computer (CRQC).",
    },
    {
        "key": "structured-lattice",
        "label": "Structured lattice",
        "slug": "structured-lattice",
        "description": "Uses module-lattice algebra; fast and compact, shares lattice family risk.",
    },
    {
        "key": "hash-based",
        "label": "Hash-based",
        "slug": "slh-dsa",
        "description": (
            "Security depends only on hash functions, with no lattice or elliptic-curve math."
        ),
    },
    {
        "key": "classical",
        "label": "Classical",
        "slug": "crqc",
        "description": "Asymmetric factoring or elliptic-curve math vulnerable to a future CRQC.",
    },
)

TAG_BY_KEY: dict[str, dict[str, str]] = {t["key"]: t for t in GLOSSARY_TAGS}


@lru_cache(maxsize=1)
def load_glossary_entries(path: Path | None = None) -> list[dict[str, Any]]:
    """Load and normalise glossary entries from content/glossary.yaml."""
    target = path or GLOSSARY_FILE
    if not target.is_file():
        return []
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    entries = raw.get("entries") or []
    if not isinstance(entries, list):
        raise ValueError(f"{target} must contain a top-level 'entries' list")

    normalised: list[dict[str, Any]] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        cat_key = str(item.get("category") or "").strip()
        cat_meta = CATEGORY_BY_KEY.get(cat_key, {"key": cat_key, "label": cat_key.title()})
        tag_keys = [
            str(t).strip()
            for t in (item.get("tags") or [])
            if str(t).strip() in TAG_BY_KEY
        ]
        tag_items = [TAG_BY_KEY[t] for t in tag_keys]
        normalised.append(
            {
                "slug": str(item.get("slug") or "").strip(),
                "term": str(item.get("term") or "").strip(),
                "aliases": [str(a).strip() for a in (item.get("aliases") or []) if str(a).strip()],
                "expansion": str(item.get("expansion") or "").strip(),
                "category": cat_key,
                "category_label": cat_meta["label"],
                "tags": tag_keys,
                "tag_items": tag_items,
                "short": str(item.get("short") or "").strip(),
                "detail": str(item.get("detail") or "").strip(),
                "spec_label": str(item.get("spec_label") or "").strip() or None,
                "spec_url": str(item.get("spec_url") or "").strip() or None,
            }
        )
    return normalised
