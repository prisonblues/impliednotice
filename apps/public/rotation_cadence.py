"""Public history of intervals between newly observed OIDC signing keys."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from itertools import groupby
from statistics import median

from apps import db
from apps.models import FetchRun, ObservedKey

HISTORY_DAYS = 365
BASELINE_WINDOW = 8
MIN_INTERVALS = 4
CHECK_GRACE = timedelta(minutes=15)


def _milliseconds(at: datetime) -> int:
    return int(at.replace(tzinfo=timezone.utc).timestamp() * 1000)


def _looks_like_signing_key(key) -> bool:
    operations = (key.jwk_public_json or {}).get("key_ops")
    return key.use in (None, "sig") and (
        not operations or (isinstance(operations, list) and "verify" in operations)
    )


def _has_check_gap(previous, check, poll_interval: int) -> bool:
    if previous is None or previous.outcome == "error" or not previous.snapshot_id:
        return True
    due = previous.next_due_at or previous.checked_at + timedelta(seconds=poll_interval)
    return (
        check.checked_at > due + CHECK_GRACE
        or check.target_url != previous.target_url
        or check.outcome == "ok_baseline"
    )


def _cadence_for_source(source, checks, sightings, first_ok) -> dict:
    previous_check = None
    previous_introduction = None
    gap = False
    intervals = []
    prior_intervals = []
    introductions = 0
    last_introduction_ms = None
    for check in checks:
        gap = gap or _has_check_gap(previous_check, check, source.min_interval_seconds)
        previous_check = check
        if check.outcome == "error" or not check.snapshot_id:
            gap = True
            continue
        if check.outcome != "ok_changed":
            continue
        key_count = sightings[(source.id, check.checked_at)]
        if not key_count or check.checked_at == previous_introduction:
            continue

        introductions += 1
        last_introduction_ms = _milliseconds(check.checked_at)
        if previous_introduction is not None:
            elapsed = (check.checked_at - previous_introduction).total_seconds()
            long_enough = first_ok is not None and (
                check.checked_at - first_ok >= timedelta(days=source.baseline_days_required)
            )
            baseline = (
                median(prior_intervals[-BASELINE_WINDOW:])
                if len(prior_intervals) >= MIN_INTERVALS and long_enough
                else None
            )
            intervals.append(
                {
                    "time_ms": last_introduction_ms,
                    "seconds": elapsed if not gap else None,
                    "baseline_seconds": baseline if not gap else None,
                    "pace": baseline / elapsed if not gap and baseline else None,
                    "check_id": check.id,
                    "key_count": key_count,
                }
            )
            if not gap:
                prior_intervals.append(elapsed)
        previous_introduction = check.checked_at
        gap = False

    return {
        "slug": source.slug,
        "name": source.name,
        "introductions": introductions,
        "last_introduction_ms": last_introduction_ms,
        "intervals": intervals,
    }


def build_rotation_cadence(summaries: list[dict], now: datetime) -> dict:
    """Group each check's first sightings into one batch and exclude baseline keys."""
    issuers = {item["source"].id: item for item in summaries if item["source"].kind == "oidc_jwks"}
    start = now - timedelta(days=HISTORY_DAYS)
    sightings = Counter(
        (key.source_id, key.first_seen_at)
        for key in db.session.query(
            ObservedKey.source_id,
            ObservedKey.first_seen_at,
            ObservedKey.use,
            ObservedKey.jwk_public_json,
        ).filter(
            ObservedKey.source_id.in_(issuers),
            ObservedKey.first_seen_at.between(start, now),
            # Pending and transient sightings are not confirmed introductions.
            ObservedKey.status.in_(("active", "retired")),
        )
        if _looks_like_signing_key(key)
    )
    checks = (
        db.session.query(
            FetchRun.source_id,
            FetchRun.id,
            FetchRun.checked_at,
            FetchRun.outcome,
            FetchRun.snapshot_id,
            FetchRun.target_url,
            FetchRun.next_due_at,
        )
        .filter(
            FetchRun.source_id.in_(issuers),
            FetchRun.checked_at.between(start, now),
        )
        .order_by(FetchRun.source_id, FetchRun.checked_at, FetchRun.id)
        .yield_per(500)
    )

    results = {}
    for source_id, source_checks in groupby(checks, key=lambda check: check.source_id):
        item = issuers[source_id]
        first_ok = item["first_ok"]
        results[source_id] = _cadence_for_source(
            item["source"],
            source_checks,
            sightings,
            first_ok.checked_at if first_ok else None,
        )

    return {
        "window_days": HISTORY_DAYS,
        "minimum_baseline_intervals": MIN_INTERVALS,
        "sources": [
            results[source_id]
            if source_id in results
            else _cadence_for_source(item["source"], (), sightings, None)
            for source_id, item in issuers.items()
        ],
    }
