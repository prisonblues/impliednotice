"""Headline signal honesty: baseline mode and the public review backlog."""

from datetime import timedelta

from apps import db
from apps.models import Event, FetchRun, Source, utcnow


def _record_checks(age: timedelta) -> None:
    when = utcnow() - age
    for source in Source.query.filter_by(enabled=True).all():
        db.session.add(
            FetchRun(
                source_id=source.id,
                checked_at=when,
                target_url="https://example.test/",
                outcome="ok_unchanged",
                next_due_at=utcnow() + timedelta(hours=1),
            )
        )
    db.session.commit()


def test_headline_is_establishing_baseline_until_history_is_long_enough(app, client):
    _record_checks(timedelta(minutes=5))

    status = client.get("/api/status.json").get_json()
    assert status["overall_signal"]["name"] == "Establishing baseline"
    assert status["overall_signal"]["code"] is None
    assert status["baseline"]["established"] is False
    assert status["baseline"]["mature"] == 0

    _record_checks(timedelta(days=45))
    _record_checks(timedelta(minutes=1))

    status = client.get("/api/status.json").get_json()
    assert status["baseline"]["established"] is True
    assert status["overall_signal"]["code"] == "0"


def test_review_backlog_counts_unreviewed_candidates_without_exposing_them(app, client):
    _record_checks(timedelta(minutes=5))
    source = Source.query.filter_by(slug="google-oidc").one()
    db.session.add_all(
        [
            Event(
                slug="draft-watch",
                source_id=source.id,
                status="draft",
                significance="watch",
                title="SECRET DRAFT TITLE",
                summary="unreviewed",
                created_at=utcnow() - timedelta(days=3),
            ),
            Event(
                slug="draft-routine",
                source_id=source.id,
                status="draft",
                significance="routine",
                title="routine rollover",
                summary="no decision needed",
            ),
        ]
    )
    db.session.commit()

    status = client.get("/api/status.json").get_json()
    assert status["review_backlog"]["pending"] == 1
    assert status["review_backlog"]["oldest_pending_days"] == 3

    home = client.get("/").get_data(as_text=True)
    assert "await" in home and "human review" in home
    assert "SECRET DRAFT TITLE" not in home
    assert "SECRET DRAFT TITLE" not in client.get("/api/status.json").get_data(as_text=True)
