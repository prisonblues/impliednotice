"""Storage report: totals, growth windows, projection, console panel and CLI."""

import hashlib
import zlib
from datetime import datetime, timedelta

from apps import db
from apps.models import EvidenceBlob, EvidenceItem, FetchRun, Source
from apps.storage_stats import (
    BYTES_PER_GB,
    format_bytes,
    register_cli,
    storage_stats,
)

NOW = datetime(2026, 12, 1, 12, 0, 0)


def _store(payload: bytes, created_at: datetime) -> EvidenceBlob:
    source = Source.query.filter_by(slug="google-oidc").one()
    blob = EvidenceBlob(
        sha256=hashlib.sha256(payload).hexdigest(),
        size_bytes=len(payload),
        data_zlib=zlib.compress(payload),
        created_at=created_at,
    )
    run = FetchRun(source_id=source.id, target_url="https://example.test", outcome="ok_unchanged")
    db.session.add_all([blob, run])
    db.session.flush()
    db.session.add(
        EvidenceItem(fetch_run_id=run.id, source_id=source.id, blob_id=blob.id, label="http.body")
    )
    db.session.commit()
    return blob


def _stored(*blobs: EvidenceBlob) -> int:
    return sum(len(blob.data_zlib) for blob in blobs)


def test_empty_archive_reports_zeroes_and_no_projection(app):
    stats = storage_stats(now=NOW, budget_gb=1)
    assert stats["evidence"]["blobs"] == 0
    assert stats["evidence"]["items"] == 0
    assert stats["evidence"]["stored_bytes"] == 0
    assert stats["projection"]["budget_bytes"] == BYTES_PER_GB
    assert stats["projection"]["days_until_budget"] is None
    assert {"evidence_blobs", "evidence_items", "fetch_runs"} <= {
        row["table"] for row in stats["tables"]
    }


def test_totals_and_growth_windows_split_by_blob_age(app):
    old = _store(b"a" * 4000, NOW - timedelta(days=30))
    week = _store(bytes(range(256)) * 8, NOW - timedelta(days=3))
    today = _store(b"recent payload " * 50, NOW - timedelta(hours=2))

    evidence = storage_stats(now=NOW, budget_gb=1)["evidence"]
    assert (evidence["blobs"], evidence["items"]) == (3, 3)
    assert evidence["raw_bytes"] == old.size_bytes + week.size_bytes + today.size_bytes
    assert evidence["stored_bytes"] == _stored(old, week, today)
    assert evidence["growth_24h"] == {
        "raw_bytes": today.size_bytes, "stored_bytes": _stored(today),
    }
    assert evidence["growth_7d"] == {
        "raw_bytes": week.size_bytes + today.size_bytes, "stored_bytes": _stored(week, today),
    }
    assert evidence["oldest_blob_at"] == old.created_at


def test_projection_divides_remaining_budget_by_weekly_rate(app):
    _store(b"x" * 100, NOW - timedelta(days=30))
    recent = _store(bytes(range(256)) * 40, NOW - timedelta(days=1))

    projection = storage_stats(now=NOW, budget_gb=1)["projection"]
    per_day = _stored(recent) / 7
    assert projection["stored_bytes_per_day"] == per_day
    remaining = projection["budget_bytes"] - projection["used_bytes"]
    assert projection["days_until_budget"] == remaining / per_day
    assert 0 < projection["used_fraction"] < 1


def test_projection_uses_observed_span_when_history_is_shorter_than_a_week(app):
    blob = _store(bytes(range(256)) * 40, NOW - timedelta(days=2))
    projection = storage_stats(now=NOW, budget_gb=1)["projection"]
    assert projection["stored_bytes_per_day"] == _stored(blob) / 2


def test_exhausted_budget_reports_zero_days(app):
    _store(bytes(range(256)) * 40, NOW - timedelta(days=1))
    projection = storage_stats(now=NOW, budget_gb=0.0000001)["projection"]
    assert projection["days_until_budget"] == 0.0


def test_budget_defaults_to_environment_setting(app, monkeypatch):
    monkeypatch.setenv("EVIDENCE_STORAGE_BUDGET_GB", "3")
    assert storage_stats(now=NOW)["projection"]["budget_bytes"] == 3 * BYTES_PER_GB
    monkeypatch.delenv("EVIDENCE_STORAGE_BUDGET_GB")
    assert storage_stats(now=NOW)["projection"]["budget_bytes"] == 20 * BYTES_PER_GB


def test_format_bytes_picks_a_readable_unit():
    assert format_bytes(None) == "—"
    assert format_bytes(512) == "512 B"
    assert format_bytes(1536) == "1.5 KiB"
    assert format_bytes(5 * BYTES_PER_GB) == "5.0 GiB"
    assert format_bytes(2048 * BYTES_PER_GB) == "2048.0 GiB"


def test_review_dashboard_shows_the_storage_panel_and_public_pages_do_not(client):
    _store(b"panel payload " * 20, NOW)
    page = client.get("/review/")
    assert page.status_code == 200
    assert "Evidence Storage" in page.text
    assert "EVIDENCE_STORAGE_BUDGET_GB" in page.text
    assert "evidence_blobs" in page.text
    assert "Evidence Storage" not in client.get("/").text


def test_cli_prints_one_summary_line(app):
    _store(b"cli payload", NOW)
    if "storage-stats" not in app.cli.commands:
        register_cli(app)
    result = app.test_cli_runner().invoke(args=["storage-stats"])
    assert result.exit_code == 0, result.output
    lines = result.output.strip().splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("storage: ")
    assert "evidence_blobs=1" in lines[0]
    assert "days_until_budget=" in lines[0]

    detailed = app.test_cli_runner().invoke(args=["storage-stats", "--tables"])
    assert any(line.startswith("evidence_blobs: rows=") for line in detailed.output.splitlines())
