"""Append-only guards created by the migration. They exist on PostgreSQL only."""

import hashlib
import zlib
from datetime import timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from apps import db
from apps.config import TestConfig
from apps.models import EvidenceBlob, EvidenceItem, FetchRun, Snapshot, Source, utcnow

pytestmark = pytest.mark.skipif(
    not TestConfig.SQLALCHEMY_DATABASE_URI.startswith("postgresql"),
    reason="append-only triggers need TEST_DATABASE_URL pointing at PostgreSQL",
)

APPEND_ONLY_TABLES = ("snapshots", "fetch_runs", "evidence_blobs", "evidence_items")


@pytest.fixture
def committed(app) -> dict[str, int]:
    """One committed row in each evidence table, keyed by table name."""
    source = Source.query.filter_by(slug="google-oidc").one()
    payload = b"bytes exactly as received"
    snapshot = Snapshot(source_id=source.id, kind="jwks", sha256="a" * 64, raw_body='{"keys":[]}')
    blob = EvidenceBlob(
        sha256=hashlib.sha256(payload).hexdigest(),
        size_bytes=len(payload),
        data_zlib=zlib.compress(payload),
    )
    db.session.add_all([snapshot, blob])
    db.session.flush()
    run = FetchRun(
        source_id=source.id, target_url="https://example.test/jwks", outcome="ok_baseline",
        snapshot_id=snapshot.id,
    )
    db.session.add(run)
    db.session.flush()
    item = EvidenceItem(
        fetch_run_id=run.id, source_id=source.id, blob_id=blob.id, label="http.body",
    )
    db.session.add(item)
    db.session.commit()
    return {
        "snapshots": snapshot.id,
        "fetch_runs": run.id,
        "evidence_blobs": blob.id,
        "evidence_items": item.id,
    }


def _refused(statement: str, **params) -> None:
    with pytest.raises(DBAPIError, match="append-only table"):
        db.session.execute(text(statement), params)
    db.session.rollback()


@pytest.mark.parametrize("table", APPEND_ONLY_TABLES)
def test_deleting_a_committed_evidence_row_is_refused(committed, table):
    _refused(f"DELETE FROM {table} WHERE id = :id", id=committed[table])
    remaining = db.session.execute(
        text(f"SELECT count(*) FROM {table} WHERE id = :id"), {"id": committed[table]}
    ).scalar_one()
    assert remaining == 1


@pytest.mark.parametrize("table", APPEND_ONLY_TABLES)
def test_truncating_an_evidence_table_is_refused(committed, table):
    _refused(f"TRUNCATE {table} CASCADE")


@pytest.mark.parametrize(
    ("table", "assignment"),
    [
        ("snapshots", "raw_body = 'rewritten'"),
        ("snapshots", "sha256 = repeat('b', 64)"),
        ("fetch_runs", "outcome = 'error'"),
        ("fetch_runs", "checked_at = checked_at - interval '1 day'"),
        ("evidence_blobs", "size_bytes = 1"),
        ("evidence_items", "label = 'renamed'"),
    ],
)
def test_rewriting_an_immutable_column_on_a_committed_row_is_refused(
    committed, table, assignment
):
    _refused(f"UPDATE {table} SET {assignment} WHERE id = :id", id=committed[table])


def test_orm_rewrite_of_committed_snapshot_body_is_refused(committed):
    snapshot = db.session.get(Snapshot, committed["snapshots"])
    snapshot.raw_body = '{"keys":["forged"]}'
    with pytest.raises(DBAPIError, match="column raw_body is immutable"):
        db.session.commit()
    db.session.rollback()
    assert db.session.get(Snapshot, committed["snapshots"]).raw_body == '{"keys":[]}'


def test_mutable_columns_on_committed_rows_can_still_change(committed):
    later = utcnow() + timedelta(hours=1)
    snapshot = db.session.get(Snapshot, committed["snapshots"])
    run = db.session.get(FetchRun, committed["fetch_runs"])
    snapshot.last_seen_at = later
    run.next_due_at = later
    db.session.commit()
    db.session.expire_all()
    assert db.session.get(Snapshot, committed["snapshots"]).last_seen_at == later
    assert db.session.get(FetchRun, committed["fetch_runs"]).next_due_at == later


def test_setting_an_immutable_column_to_its_current_value_is_allowed(committed):
    db.session.execute(
        text("UPDATE fetch_runs SET outcome = outcome WHERE id = :id"),
        {"id": committed["fetch_runs"]},
    )
    db.session.commit()


def test_row_can_be_completed_inside_its_inserting_transaction(app):
    source = Source.query.filter_by(slug="google-oidc").one()
    run = FetchRun(source_id=source.id, target_url="https://example.test/jwks", outcome="error")
    snapshot = Snapshot(source_id=source.id, kind="jwks", sha256="c" * 64, raw_body="draft")
    db.session.add_all([run, snapshot])
    db.session.flush()

    snapshot.raw_body = '{"keys":[]}'
    run.outcome = "ok_baseline"
    run.snapshot_id = snapshot.id
    db.session.commit()

    db.session.expire_all()
    stored = db.session.get(FetchRun, run.id)
    assert (stored.outcome, stored.snapshot_id) == ("ok_baseline", snapshot.id)
    assert db.session.get(Snapshot, snapshot.id).raw_body == '{"keys":[]}'
    _refused("UPDATE fetch_runs SET outcome = 'error' WHERE id = :id", id=run.id)
