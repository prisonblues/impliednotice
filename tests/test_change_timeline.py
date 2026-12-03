"""Tests for the homepage change timeline in /api/charts.json."""

from datetime import datetime, timedelta

import pytest

from apps import db
from apps.models import Event, FetchRun, Source

NOW = datetime(2026, 12, 2, 12)


@pytest.fixture
def frozen(monkeypatch):
    monkeypatch.setattr("apps.public.charts_api.utcnow", lambda: NOW)


def _check(slug: str, hours_ago: float, outcome: str = "ok_unchanged", due_hours=None) -> int:
    source = Source.query.filter_by(slug=slug).one()
    checked_at = NOW - timedelta(hours=hours_ago)
    run = FetchRun(
        source_id=source.id,
        target_url=source.discovery_url or "https://example.test",
        checked_at=checked_at,
        outcome=outcome,
        next_due_at=checked_at + timedelta(hours=due_hours) if due_hours else None,
    )
    db.session.add(run)
    db.session.flush()
    return run.id


def _event(slug: str, check_id: int, **fields) -> None:
    run = db.session.get(FetchRun, check_id)
    event = Event(
        slug=slug,
        source_id=run.source_id,
        feed=run.source.feed,
        fetch_run_id=run.id,
        title=f"Title for {slug}",
        summary="Summary.",
        observed_at=run.checked_at,
        **{"status": "published", "significance": "watch", **fields},
    )
    db.session.add(event)


def _timeline(client) -> dict:
    return client.get("/api/charts.json").get_json()["change_timeline"]


def _rows(timeline: dict) -> dict:
    return {row["slug"]: row for cluster in timeline["clusters"] for row in cluster["rows"]}


def _ms(hours_ago: float) -> int:
    return int((NOW - timedelta(hours=hours_ago) - datetime(1970, 1, 1)).total_seconds() * 1000)


def test_sources_sharing_an_operator_or_infrastructure_share_a_cluster(client, frozen):
    timeline = _timeline(client)
    clusters = {
        row["slug"]: cluster["operator"]
        for cluster in timeline["clusters"]
        for row in cluster["rows"]
    }
    assert clusters["github-ssh"] == clusters["github-actions-oidc"]
    assert clusters["github-ssh"] == clusters["microsoft-entra-oidc"]
    assert "GitHub" in clusters["github-ssh"] and "Microsoft" in clusters["github-ssh"]
    # A shared edge joins two organisations into one cluster.
    assert clusters["openai-tls"] == clusters["cloudflare-tls"]
    assert clusters["google-oidc"] != clusters["microsoft-entra-oidc"]
    assert timeline["default_range"] == "14d"
    assert [item["key"] for item in timeline["ranges"]] == ["72h", "14d", "90d"]


def test_change_checks_and_published_events_become_marks(client, frozen):
    _check("google-oidc", 400, "ok_baseline")
    plain = _check("google-oidc", 30, "ok_changed")
    flagged = _check("google-oidc", 20, "ok_changed")
    _check("google-oidc", 1)
    _check("google-oidc", 24 * 100, "ok_changed")  # outside the 90-day window
    _event("google-shift", flagged, significance="urgent", diff_data={"announced": True})
    _event("google-routine", plain, significance="routine")
    db.session.commit()

    timeline = _timeline(client)
    row = _rows(timeline)["google-oidc"]
    assert row["changes"] == [
        {"check_id": plain, "time_ms": _ms(30)},
        {"check_id": flagged, "time_ms": _ms(20)},
    ]
    assert row["events"] == [
        {
            "slug": "google-shift",
            "title": "Title for google-shift",
            "level": 2,
            "announced": True,
            "time_ms": _ms(20),
            "check_id": flagged,
        }
    ]
    assert row["tracking_since_ms"] == _ms(24 * 100)
    assert timeline["history_days"] == 100
    assert timeline["totals"]["changes"] == 2
    assert timeline["totals"]["events"] == 1
    assert timeline["corroboration_windows"] == []


def test_gap_bands_follow_the_scheduled_interval(client, frozen):
    # google-oidc polls every 15 minutes unless the provider's cache header says longer.
    _check("google-oidc", 40, "ok_baseline", due_hours=6)
    _check("google-oidc", 34, due_hours=6)
    _check("google-oidc", 33, "error")
    _check("google-oidc", 20, due_hours=6)
    _check("google-oidc", 19.75)
    _check("google-oidc", 19.5, "error")
    _check("google-oidc", 18)
    _check("microsoft-entra-oidc", 0.25, "ok_baseline")
    db.session.commit()

    rows = _rows(_timeline(client))
    assert rows["google-oidc"]["gaps"] == [
        {"start_ms": _ms(34), "end_ms": _ms(20)},
        {"start_ms": _ms(19.75), "end_ms": _ms(18)},
        {"start_ms": _ms(18), "end_ms": _ms(0)},
    ]
    assert rows["microsoft-entra-oidc"]["gaps"] == []
    assert rows["apple-oidc"]["gaps"] == []
    assert rows["apple-oidc"]["tracking_since_ms"] is None


def test_corroboration_window_needs_independent_clusters_in_the_same_feed(client, frozen):
    google = _check("google-oidc", 100, "ok_changed")
    github = _check("github-actions-oidc", 90, "ok_changed")
    transport = _check("cloudflare-tls", 80, "ok_changed")
    late = _check("openai-oidc", 10, "ok_changed")
    _event("google-shift", google)
    _event("github-shift", github, significance="urgent")
    _event("cloudflare-shift", transport)
    _event("openai-shift", late)
    db.session.commit()
    assert _timeline(client)["corroboration_windows"] == [
        {
            "feed": "sign-ins",
            "start_ms": _ms(100),
            "end_ms": _ms(28),
            "cluster_count": 2,
            "event_slugs": ["google-shift", "github-shift"],
        }
    ]

    # Two sources of one operator cluster do not corroborate each other.
    Event.query.filter_by(slug="google-shift").delete()
    _event("entra-shift", _check("microsoft-entra-oidc", 95, "ok_changed"))
    db.session.commit()
    assert _timeline(client)["corroboration_windows"] == []


def test_draft_events_leave_the_payload_byte_identical(client, frozen):
    _check("google-oidc", 200, "ok_baseline")
    google = _check("google-oidc", 50, "ok_changed")
    entra = _check("microsoft-entra-oidc", 40, "ok_changed")
    _event("google-published", google)
    db.session.commit()
    before = client.get("/api/charts.json").get_data()
    assert b"google-published" in before

    _event("google-draft", google, status="draft", significance="urgent",
           diff_data={"announced": True})
    _event("entra-draft", entra, status="draft", significance="urgent")
    _event("entra-archived", entra, status="archived", significance="urgent")
    db.session.add(Event(
        slug="cross-operator-draft", source_id=None, feed="sign-ins", status="draft",
        significance="urgent", title="Draft corroboration", summary="Summary.",
        observed_at=NOW - timedelta(hours=39),
        diff_data={"corroboration": True, "independent_cluster_count": 2},
    ))
    db.session.commit()

    after = client.get("/api/charts.json").get_data()
    assert after == before
    assert b"draft" not in after.split(b'"change_timeline"')[1].split(b'"clusters"')[0]
