"""Public signal levels and source metadata backed by content/sources.yaml."""

from __future__ import annotations

from typing import Any

from apps.models.registry import load_source_map

SIGNAL_LEVELS: list[dict[str, str]] = [
    {
        "code": "0",
        "name": "Normal",
        "badge": "normal",
        "summary": (
            "Available observations are within expectations, including routine rotations "
            "and planned migrations. Check collection health for current coverage."
        ),
    },
    {
        "code": "1",
        "name": "Notable shift",
        "badge": "notable",
        "summary": (
            "An unexpected change worth reviewing, or a rotation materially overdue "
            "despite successful checks through its expected window."
        ),
    },
    {
        "code": "2",
        "name": "Major shift",
        "badge": "major",
        "summary": (
            "A shift corroborated across independent operators, or a major withdrawal "
            "of trust at one operator."
        ),
    },
]

SIGNAL_BY_CODE = {item["code"]: item for item in SIGNAL_LEVELS}

SIGNIFICANCE_TO_LEVEL = {
    "routine": "0",
    "notable": "1",
    "watch": "1",
    "urgent": "2",
}

CONFIRMED_COMPROMISE = "confirmed"

# The headline reads "Establishing baseline" until this share of monitored sources has
# enough history to say what is usual for them.
BASELINE_MATURE_SHARE = 0.5


def baseline_signal(mature: int, total: int) -> dict[str, str | None]:
    return {
        "code": None,
        "name": "Establishing baseline",
        "badge": "awaiting",
        "summary": (
            f"{mature} of {total} monitored sources have enough history to judge what is "
            "usual for them. Structural changes are still reviewed and published during "
            "this period; a quiet day is not yet evidence of normal behaviour."
        ),
    }

TAXONOMY_FILTERS = {
    "sector": [
        ("private", "Private"),
        ("state", "State"),
        ("nonprofit", "Nonprofit / Standards"),
    ],
    "region": [
        ("western", "Western"),
        ("non-western", "Non-Western"),
    ],
    "role": [
        ("ai-lab", "AI Labs"),
        ("identity", "Identity"),
        ("infrastructure", "Infrastructure"),
        ("webpki", "WebPKI"),
        ("research", "Researchers"),
        ("finance", "Finance"),
    ],
}

DEFAULT_PROFILE: dict[str, Any] = {
    "sector": "private",
    "region": "western",
    "roles": [],
    "operator_org": None,
    "infra_cluster": None,
    "is_control": False,
    "what_it_means": (
        "Public cryptographic endpoint monitored for material shifts in keys, algorithms, "
        "or trust chains."
    ),
    "what_we_watch": "Raw timestamped snapshots and deterministic diffs.",
    "triggers": {
        "0": "Routine rollover or announced maintenance.",
        "1": "Unannounced algorithm change, key-size jump, or abrupt withdrawal.",
        "2": "Corroborated defensive shift across independent operators.",
    },
}


def _build_profile_map() -> dict[str, dict[str, Any]]:
    profiles: dict[str, dict[str, Any]] = {}
    for slug, entry in load_source_map().items():
        triggers = entry.get("triggers") or {}
        profiles[slug] = {
            "sector": entry.get("sector", "private"),
            "region": entry.get("region", "western"),
            "roles": list(entry.get("roles") or []),
            "operator_org": entry.get("operator_org"),
            "infra_cluster": entry.get("infra_cluster"),
            "is_control": bool(entry.get("is_control", False)),
            "what_it_means": entry.get("what_it_means") or DEFAULT_PROFILE["what_it_means"],
            "what_we_watch": entry.get("what_we_watch") or DEFAULT_PROFILE["what_we_watch"],
            "triggers": {
                code: triggers.get(f"L{int(code) + 1}") or description
                for code, description in DEFAULT_PROFILE["triggers"].items()
            },
        }
    return profiles


SOURCE_PROFILES: dict[str, dict[str, Any]] = _build_profile_map()


def get_source_profile(slug: str) -> dict[str, Any]:
    return SOURCE_PROFILES.get(slug, DEFAULT_PROFILE)


def get_source_dependency_tags(slug: str) -> dict[str, str]:
    """Return (operator_org, infra_cluster) tags for shared-dependency de-duplication."""
    profile = SOURCE_PROFILES.get(slug, {})
    return {
        "operator_org": profile.get("operator_org") or slug,
        "infra_cluster": profile.get("infra_cluster") or slug,
    }


def evaluate_signal_level(
    latest_run, active_event, *, has_observations=False
) -> dict[str, str | None]:
    """Evaluate a published signal and indicate when observations are unavailable."""
    code = SIGNIFICANCE_TO_LEVEL.get(active_event.significance) if active_event else None
    if code in {"1", "2"}:
        return SIGNAL_BY_CODE[code]

    if has_observations or (latest_run and latest_run.outcome != "error"):
        return SIGNAL_BY_CODE["0"]

    if latest_run is None:
        return {
            "code": None,
            "name": "Pending First Check",
            "badge": "awaiting",
            "summary": "Configured and waiting for its first scheduled check.",
        }

    return {
        "code": None,
        "name": "No successful checks",
        "badge": "error",
        "summary": "Collection attempts have failed. See the check log for details.",
    }
