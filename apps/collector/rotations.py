"""Evidence-backed detection of materially late OIDC signing-key retirements."""

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from statistics import median
from urllib.parse import urlsplit

from sqlalchemy.exc import IntegrityError

from apps import db
from apps.collector.detectors import load_announced_migrations
from apps.models import Event, FetchRun

MIN_LATE = timedelta(days=1)
CHECK_GRACE = timedelta(minutes=15)
MIN_INTERVALS = 4


@dataclass(frozen=True)
class RotationExpectation:
    key: str
    window_start: datetime
    window_end: datetime
    late_after: datetime
    coverage_start: datetime
    basis: str
    reference_title: str = ""
    reference_url: str = ""


def _has_retirement(run: FetchRun) -> bool:
    """A retirement is confirmed, or a key has gone missing and awaits confirmation."""
    summary = run.diff_summary or {}
    return run.outcome == "ok_changed" and bool(
        summary.get("removed") or summary.get("pending_removed")
    )


def _retirement_runs(run: FetchRun):
    """Checks that confirmed a retirement.

    The collector lists a key under ``removed`` only after consecutive checks missed it,
    so a key that flapped out of one response never enters the cadence.
    """
    return FetchRun.query.filter(
        FetchRun.source_id == run.source_id,
        FetchRun.checked_at <= run.checked_at,
        FetchRun.outcome == "ok_changed",
        FetchRun.diff_summary["removed"][0].as_string().is_not(None),
    )


def _scheduled_expectations(run: FetchRun) -> list[RotationExpectation]:
    source = run.source
    expectations = []
    for entry in load_announced_migrations():
        if not entry["expected_jwks_retirement"] or entry["source_slugs"] != [source.slug]:
            continue
        start, end = entry["window_start"], entry["window_end"]
        try:
            url = urlsplit(entry["reference_url"])
        except ValueError:
            continue
        if (
            start is None
            or end is None
            or start > end
            or url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or entry["change_types"] != ["jwks_key_retirement"]
            or entry["algorithms"]
        ):
            continue
        late_after = end + max(MIN_LATE, timedelta(seconds=2 * source.min_interval_seconds))
        expectations.append(
            RotationExpectation(
                key=f"schedule:{entry['id']}:{end.isoformat()}",
                window_start=start,
                window_end=end,
                late_after=late_after,
                coverage_start=start,
                basis="published schedule",
                reference_title=entry["title"],
                reference_url=entry["reference_url"],
            )
        )
    return expectations


def _cadence_expectation(run: FetchRun) -> RotationExpectation | None:
    retirements = (
        _retirement_runs(run)
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
        .limit(MIN_INTERVALS + 1)
        .all()
    )
    if len(retirements) <= MIN_INTERVALS:
        return None

    latest, oldest = retirements[0], retirements[-1]
    span = latest.checked_at - oldest.checked_at
    if span < timedelta(days=run.source.baseline_days_required):
        return None
    intervals = [
        newer.checked_at - older.checked_at
        for newer, older in zip(retirements, retirements[1:])
    ]
    typical = timedelta(seconds=median(interval.total_seconds() for interval in intervals))
    # A short burst of related retirements cannot establish a multi-day rotation rhythm.
    tolerance = typical / 5
    if typical < MIN_LATE or any(abs(interval - typical) > tolerance for interval in intervals):
        return None

    expected_at = latest.checked_at + typical
    window_end = expected_at + tolerance
    return RotationExpectation(
        key=f"cadence:{latest.id}",
        window_start=expected_at - tolerance,
        window_end=window_end,
        late_after=window_end + max(MIN_LATE, typical / 4),
        coverage_start=oldest.checked_at,
        basis="observed cadence",
    )


def _find_uninterrupted_coverage(
    run: FetchRun, expectation: RotationExpectation
) -> FetchRun | None:
    """Return the opening check only when every scheduled check supports the finding."""
    if _retirement_runs(run).filter(FetchRun.checked_at >= expectation.window_start).first():
        return None

    opening = (
        FetchRun.query.filter(
            FetchRun.source_id == run.source_id,
            FetchRun.checked_at < expectation.coverage_start,
        )
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
        .first()
    )
    if opening is None:
        return None

    checks = (
        FetchRun.query.filter(
            FetchRun.source_id == run.source_id,
            FetchRun.checked_at >= expectation.coverage_start,
            FetchRun.checked_at <= run.checked_at,
        )
        .order_by(FetchRun.checked_at.asc(), FetchRun.id.asc())
        .yield_per(500)
    )
    previous = opening
    for check in checks:
        if (
            previous.outcome == "error"
            or previous.snapshot_id is None
            or previous.target_url != run.target_url
            or previous.next_due_at is None
            or check.checked_at > previous.next_due_at + CHECK_GRACE
            or check.outcome in ("error", "ok_baseline")
            or check.snapshot_id is None
            or check.target_url != run.target_url
        ):
            return None
        if check.id == run.id:
            return opening
        previous = check

    return None


def draft_overdue_rotation(run: FetchRun) -> Event | None:
    """Draft a single review item for a missed, adequately observed JWKS rotation window."""
    if (
        run.source.kind != "oidc_jwks"
        or run.outcome in ("error", "ok_baseline")
        or not run.snapshot_id
        or _has_retirement(run)
    ):
        return None

    scheduled = _scheduled_expectations(run)
    cadence = _cadence_expectation(run)
    # Prefer an operator-published window if it covers this estimated rotation.
    if cadence is not None and not any(
        item.window_start <= cadence.window_end and item.window_end >= cadence.window_start
        for item in scheduled
    ):
        scheduled.append(cadence)

    for expectation in sorted(scheduled, key=lambda item: item.window_end, reverse=True):
        if run.checked_at < expectation.late_after:
            continue
        digest = hashlib.sha256(expectation.key.encode()).hexdigest()[:16]
        slug = f"{run.source.slug}-expected-rotation-overdue-{digest}"
        if Event.query.filter_by(slug=slug).first() is not None:
            continue
        opening = _find_uninterrupted_coverage(run, expectation)
        if opening is None:
            continue

        source = run.source
        title = "Expected rotation overdue"
        window_end = expectation.window_end.strftime("%Y-%m-%d %H:%M UTC")
        links = []
        if expectation.reference_url:
            links.append(
                {"label": expectation.reference_title, "url": expectation.reference_url}
            )
        event = Event(
            slug=slug,
            source_id=source.id,
            feed=source.feed,
            status="draft",
            significance="notable",
            title=f"{title} · {source.name}"[:255],
            summary=(
                f"No signing-key retirement followed the {expectation.basis} window "
                f"ending {window_end}. Scheduled observations continued through the window."
            ),
            uncertainty_note=(
                "This measures public key retirement in the monitored key set. "
                "Verify the operator's schedule and any change to its rollover policy."
            ),
            official_links=links,
            before_snapshot_id=opening.snapshot_id,
            after_snapshot_id=run.snapshot_id,
            fetch_run_id=run.id,
            observed_at=run.checked_at,
            diff_data={
                "expected_rotation_overdue": True,
                "basis": expectation.basis,
                "expected_window_start": expectation.window_start.isoformat() + "Z",
                "expected_window_end": expectation.window_end.isoformat() + "Z",
                "materially_overdue_at": expectation.late_after.isoformat() + "Z",
                "coverage_start_fetch_run_id": opening.id,
                "coverage_end_fetch_run_id": run.id,
            },
        )
        try:
            with db.session.begin_nested():
                db.session.add(event)
        except IntegrityError:
            if Event.query.filter_by(slug=slug).first() is None:
                raise
            continue
        return event
    return None
