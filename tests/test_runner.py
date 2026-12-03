"""Collector pass orchestration: isolation between sources and reviewer-requested passes."""

from datetime import datetime

from apps import db
from apps.collector import runner
from apps.models import CollectorRequest, FetchRun, Source


def test_one_crashing_collector_does_not_stop_the_pass(app, monkeypatch):
    now = datetime(2026, 12, 2, 12, 0, 0)
    collected: list[str] = []

    def fake_collect(source, force, now, transports):
        if source.slug == "google-oidc":
            raise RuntimeError("boom outside the collector's own handler")
        collected.append(source.slug)
        return None

    monkeypatch.setattr(runner, "_collect_one", fake_collect)
    runs = runner.collect_sources(force=True, now=now)

    assert runs == []
    assert "microsoft-entra-oidc" in collected
    assert Source.query.filter_by(slug="google-oidc").one().enabled is True


def test_reviewer_request_runs_a_forced_pass_once(app, monkeypatch):
    seen: list[tuple[str | None, bool]] = []

    def fake_collect_sources(*, source_slug=None, force=False, **_):
        seen.append((source_slug, force))
        source = Source.query.filter_by(slug=source_slug).one()
        return [FetchRun(source_id=source.id, target_url="x", outcome="error")]

    monkeypatch.setattr(runner, "collect_sources", fake_collect_sources)
    db.session.add(CollectorRequest(requested_by="reviewer", source_slug="github-ssh"))
    db.session.commit()

    assert runner.serve_collector_requests() == 1
    assert seen == [("github-ssh", True)]
    request = CollectorRequest.query.one()
    assert request.handled_at is not None
    assert request.result == "1 check(s), 1 error(s)"
    assert runner.serve_collector_requests() == 0
