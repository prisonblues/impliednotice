from datetime import datetime, timedelta

import httpx
import pytest

from apps import db
from apps.collector.oidc import collect_oidc_source
from apps.collector.rotations import _has_retirement, _retirement_runs
from apps.models import Event, FetchRun, ObservedKey, Source


def _jwks_source():
    source = Source.query.filter_by(slug="google-oidc").one()
    source.discovery_url = None
    source.jwks_url = "https://issuer.example/jwks"
    source.min_interval_seconds = 86400
    db.session.commit()
    return source


@pytest.mark.parametrize("interruption", [None, "gap", "error", "irregular"])
def test_overdue_rotation_requires_reliable_cadence_and_coverage(app, interruption):
    source = _jwks_source()
    start = datetime(2026, 1, 1)
    payload = {"keys": [{"kid": "current", "kty": "RSA", "n": "uA", "e": "AQAB"}]}
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json=payload, headers={"ETag": '"one"'})
        )
    ) as client:
        baseline = collect_oidc_source(source, client=client, force=True, now=start)
    assert baseline.outcome == "ok_baseline"

    # Five staged retirements provide four measured 10-day intervals.
    retirements = {1, 11, 21, 31, 41}
    if interruption == "irregular":
        retirements = {1, 11, 16, 31, 41}
    for day in range(1, 56):
        if interruption == "gap" and day == 51:
            continue
        outcome = "ok_changed" if day in retirements else "ok_not_modified"
        if interruption == "error" and day == 51:
            outcome = "error"
        checked_at = start + timedelta(days=day)
        db.session.add(
            FetchRun(
                source_id=source.id,
                target_url=source.jwks_url,
                outcome=outcome,
                checked_at=checked_at,
                next_due_at=checked_at + timedelta(days=1),
                snapshot_id=baseline.snapshot_id if outcome != "error" else None,
                diff_summary={"removed": [{"kid": f"key-{day}"}]} if day in retirements else None,
            )
        )
    db.session.commit()

    with httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(304))
    ) as client:
        check = collect_oidc_source(
            source, client=client, force=True, now=start + timedelta(days=56)
        )
        assert check.outcome == "ok_not_modified"
        assert check.snapshot_id == baseline.snapshot_id
        collect_oidc_source(source, client=client, force=True, now=start + timedelta(days=57))

    if interruption is not None:
        assert Event.query.count() == 0
        return
    event = Event.query.one()
    assert event.status == "draft"
    assert event.significance == "notable"
    assert event.fetch_run_id == check.id
    assert event.diff_data["expected_rotation_overdue"] is True
    assert event.diff_data["basis"] == "observed cadence"


@pytest.mark.parametrize("retired_on_time", [True, False])
def test_published_jwks_schedule_can_work_before_cadence_matures(
    app, tmp_path, retired_on_time
):
    source = _jwks_source()
    start = datetime(2026, 1, 1)
    schedule = tmp_path / "migrations.yaml"
    schedule.write_text(
        """migrations:
  - id: issuer-transition
    source_slugs: [google-oidc]
    change_types: [jwks_key_retirement]
    expected_jwks_retirement: true
    window_start: "2026-01-02T00:00:00Z"
    window_end: "2026-01-03T00:00:00Z"
    title: Issuer transition schedule
    reference_url: https://issuer.example/key-rollover
""",
        encoding="utf-8",
    )
    app.config["ANNOUNCED_MIGRATIONS_PATH"] = str(schedule)
    current_key = {"kid": "current", "kty": "RSA", "n": "uA", "e": "AQAB"}
    old_key = {"kid": "old", "kty": "RSA", "n": "uQ", "e": "AQAB"}
    payload = {"keys": [current_key, old_key]}
    with httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
    ) as client:
        collect_oidc_source(source, client=client, force=True, now=start)
        for day in range(1, 5):
            if retired_on_time and day == 2:
                payload["keys"] = [current_key]
            collect_oidc_source(source, client=client, force=True, now=start + timedelta(days=day))

    event = Event.query.one()
    assert event.status == "draft"
    assert event.significance == ("routine" if retired_on_time else "notable")
    if retired_on_time:
        assert event.diff_data["announced"] is True
    else:
        assert event.diff_data["basis"] == "published schedule"
    assert event.official_links[-1]["url"] == "https://issuer.example/key-rollover"


@pytest.mark.parametrize("confirmed", [True, False])
def test_empty_jwks_drafts_at_once_then_the_same_draft_is_confirmed_or_retracted(app, confirmed):
    source = _jwks_source()
    start = datetime(2026, 1, 1)
    key = {"kid": "current", "kty": "RSA", "n": "uA", "e": "AQAB", "use": "sig"}
    payload = {"keys": [key]}
    with httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
    ) as client:
        baseline = collect_oidc_source(source, client=client, force=True, now=start)
        payload["keys"] = []
        withdrawal = collect_oidc_source(
            source, client=client, force=True, now=start + timedelta(days=1)
        )
        event = Event.query.one()
        assert event.status == "draft"
        assert event.significance == "urgent"
        assert event.before_snapshot_id == baseline.snapshot_id
        assert event.after_snapshot_id == withdrawal.snapshot_id
        assert "all_signing_keys_withdrawn" in event.diff_data["detector_codes"]
        # Drafted at once, but the retirement itself still waits for a second check.
        assert event.diff_data["unconfirmed"] is True
        assert withdrawal.diff_summary["removed"] == []
        assert ObservedKey.query.one().status == "active"

        payload["keys"] = [] if confirmed else [key]
        follow_up = collect_oidc_source(
            source, client=client, force=True, now=start + timedelta(days=2)
        )

    same_event = Event.query.one()
    tracked = ObservedKey.query.one()
    assert same_event.id == event.id
    if confirmed:
        assert same_event.diff_data["unconfirmed"] is False
        assert same_event.diff_data["confirmed_fetch_run_id"] == follow_up.id
        assert same_event.significance == "urgent"
        assert (tracked.status, tracked.retired_at) == ("retired", start + timedelta(days=1))
        assert _has_retirement(follow_up)
    else:
        assert same_event.diff_data["retracted"] is True
        assert same_event.significance == "routine"
        assert (tracked.status, tracked.retired_at) == ("active", None)
        assert not _has_retirement(follow_up)


def test_flapping_key_never_counts_as_a_retirement_or_rotation(app):
    source = _jwks_source()
    start = datetime(2026, 1, 1)
    stable = {"kid": "stable", "kty": "RSA", "n": "uA", "e": "AQAB"}
    flapping = {"kid": "flapping", "kty": "RSA", "n": "uQ", "e": "AQAB"}
    edge = {"kid": "edge-only", "kty": "RSA", "n": "ug", "e": "AQAB"}
    payload = {"keys": [stable, flapping]}
    with httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
    ) as client:
        collect_oidc_source(source, client=client, force=True, now=start)
        for day, keys in enumerate(
            ([stable, edge], [stable, flapping], [stable], [stable, flapping]), start=1
        ):
            payload["keys"] = keys
            last = collect_oidc_source(
                source, client=client, force=True, now=start + timedelta(days=day)
            )

    assert _retirement_runs(last).count() == 0
    for run in FetchRun.query.filter_by(outcome="ok_changed"):
        assert run.diff_summary["added"] == run.diff_summary["removed"] == []
    assert Event.query.count() == 0
    statuses = {key.kid: key.status for key in ObservedKey.query}
    assert statuses == {"stable": "active", "flapping": "active", "edge-only": "transient"}
