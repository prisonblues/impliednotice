"""Single-source-of-truth loader for content/sources.yaml."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

SOURCES_FILE = Path(__file__).resolve().parents[2] / "content" / "sources.yaml"

DB_SOURCE_FIELDS = (
    "slug",
    "name",
    "operator",
    "feed",
    "kind",
    "discovery_url",
    "jwks_url",
    "reference_url",
    "coverage_note",
    "min_interval_seconds",
    "baseline_days_required",
    "enabled",
)


# Matches the Source.min_interval_seconds column default.
DEFAULT_MIN_INTERVAL_SECONDS = 900


@lru_cache(maxsize=1)
def load_source_definitions(path: Path | None = None) -> list[dict[str, Any]]:
    """Read and validate all authority entries from content/sources.yaml."""
    target = path or SOURCES_FILE
    if not target.is_file():
        return []
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    entries = raw.get("sources") or []
    if not isinstance(entries, list):
        raise ValueError(f"{target} must contain a top-level 'sources' list")
    for entry in entries:
        _validate_max_interval(entry)
    return entries


def _validate_max_interval(entry: dict[str, Any]) -> None:
    """``max_interval_seconds`` is optional; when set it must not undercut the minimum."""
    value = entry.get("max_interval_seconds")
    if value is None:
        return
    slug = entry.get("slug")
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{slug}: max_interval_seconds must be a positive integer")
    minimum = entry.get("min_interval_seconds", DEFAULT_MIN_INTERVAL_SECONDS)
    if value < minimum:
        raise ValueError(
            f"{slug}: max_interval_seconds ({value}) is below min_interval_seconds ({minimum})"
        )


def load_source_map(path: Path | None = None) -> dict[str, dict[str, Any]]:
    return {entry["slug"]: entry for entry in load_source_definitions(path)}


def to_db_row_dict(entry: dict[str, Any]) -> dict[str, Any]:
    """Extract only SQLAlchemy Source model columns from a YAML authority entry."""
    return {k: entry[k] for k in DB_SOURCE_FIELDS if k in entry}
