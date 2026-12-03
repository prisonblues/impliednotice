"""Core SQLAlchemy models for Implied Notice.

Two deliberate layers:
1. Automated, append-only observations: Source, Snapshot (content-addressed raw
   evidence), FetchRun (public ping/check log), ObservedKey (RFC 7638 thumbprint
   lifetimes).
2. Human-reviewed Event Cards: Event (draft -> published), carrying plain-English
   explanations, before/after snapshot links, uncertainty statements, and legal
   readiness context.
"""

import zlib
from datetime import datetime, timezone
from hashlib import sha256

from sqlalchemy import Index, UniqueConstraint

from apps import db


def utcnow() -> datetime:
    """Naive UTC timestamp matching Postgres TIMESTAMP WITHOUT TIME ZONE."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Source(db.Model):
    __tablename__ = "sources"

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(64), unique=True, nullable=False, index=True)
    name = db.Column(db.String(128), nullable=False)
    operator = db.Column(db.String(128), nullable=False)
    # sign-ins | certificates | secure-connections
    feed = db.Column(db.String(32), nullable=False, index=True)
    kind = db.Column(db.String(32), nullable=False)  # oidc_jwks | ca_feed | tls_probe
    discovery_url = db.Column(db.String(512), nullable=True)
    jwks_url = db.Column(db.String(512), nullable=True)
    reference_url = db.Column(db.String(512), nullable=True)
    coverage_note = db.Column(db.Text, nullable=False, default="")
    min_interval_seconds = db.Column(db.Integer, nullable=False, default=900)
    baseline_days_required = db.Column(db.Integer, nullable=False, default=30)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    snapshots = db.relationship("Snapshot", back_populates="source", lazy="dynamic")
    fetch_runs = db.relationship("FetchRun", back_populates="source", lazy="dynamic")
    observed_keys = db.relationship("ObservedKey", back_populates="source", lazy="dynamic")
    events = db.relationship("Event", back_populates="source", lazy="dynamic")


class Snapshot(db.Model):
    """Immutable, content-addressed raw document observed from a source."""

    __tablename__ = "snapshots"
    __table_args__ = (
        UniqueConstraint("source_id", "kind", "sha256", name="uq_snapshot_source_kind_sha"),
        Index("ix_snapshots_source_last_seen", "source_id", "last_seen_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    source_id = db.Column(db.Integer, db.ForeignKey("sources.id"), nullable=False, index=True)
    kind = db.Column(db.String(32), nullable=False, default="jwks")  # discovery | jwks | tls | ca
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    raw_body = db.deferred(db.Column(db.Text, nullable=False))
    # SHA-256 of the downloadable bytes. Equals ``sha256`` except for legacy rows.
    body_sha256 = db.Column(db.String(64), nullable=True)
    parsed_json = db.Column(db.JSON, nullable=True)
    key_count = db.Column(db.Integer, nullable=True)
    key_thumbprints = db.Column(db.JSON, nullable=True)
    first_seen_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    source = db.relationship("Source", back_populates="snapshots")

    @property
    def payload_sha256(self) -> str:
        """Hash of the archived bytes, including for legacy snapshot addresses."""
        if self.body_sha256:
            return self.body_sha256
        return sha256(self.raw_body.encode("utf-8")).hexdigest()


class FetchRun(db.Model):
    """Transparent public ping/check log — one row per collector check."""

    __tablename__ = "fetch_runs"
    __table_args__ = (
        Index("ix_fetch_runs_source_checked_id", "source_id", "checked_at", "id"),
        Index("ix_fetch_runs_source_outcome_checked", "source_id", "outcome", "checked_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    source_id = db.Column(db.Integer, db.ForeignKey("sources.id"), nullable=False, index=True)
    checked_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    target_url = db.Column(db.String(512), nullable=False)
    http_status = db.Column(db.Integer, nullable=True)
    latency_ms = db.Column(db.Integer, nullable=True)
    # ok_unchanged | ok_not_modified | ok_changed | ok_baseline | error
    outcome = db.Column(db.String(32), nullable=False, index=True)
    etag = db.Column(db.String(256), nullable=True)
    last_modified = db.Column(db.String(128), nullable=True)
    cache_control = db.Column(db.String(256), nullable=True)
    cache_max_age = db.Column(db.Integer, nullable=True)
    next_due_at = db.Column(db.DateTime, nullable=True)
    snapshot_id = db.Column(
        db.Integer, db.ForeignKey("snapshots.id"), nullable=True, index=True
    )
    discovery_snapshot_id = db.Column(
        db.Integer, db.ForeignKey("snapshots.id"), nullable=True, index=True
    )
    error_message = db.Column(db.Text, nullable=True)
    diff_summary = db.Column(db.JSON, nullable=True)
    # Label of the collector vantage point that made this observation.
    vantage = db.Column(db.String(64), nullable=True)

    source = db.relationship("Source", back_populates="fetch_runs")
    snapshot = db.relationship("Snapshot", foreign_keys=[snapshot_id])
    discovery_snapshot = db.relationship("Snapshot", foreign_keys=[discovery_snapshot_id])
    evidence_items = db.relationship(
        "EvidenceItem", back_populates="fetch_run", order_by="EvidenceItem.id"
    )


class ObservedKey(db.Model):
    """Public signing key tracked across its observed lifetime by RFC 7638 thumbprint."""

    __tablename__ = "observed_keys"
    __table_args__ = (
        UniqueConstraint("source_id", "thumbprint", name="uq_observed_key_source_thumbprint"),
    )

    id = db.Column(db.Integer, primary_key=True)
    source_id = db.Column(db.Integer, db.ForeignKey("sources.id"), nullable=False, index=True)
    thumbprint = db.Column(db.String(64), nullable=False, index=True)
    kid = db.Column(db.String(256), nullable=True)
    kty = db.Column(db.String(32), nullable=False)
    alg = db.Column(db.String(32), nullable=True)
    use = db.Column(db.String(32), nullable=True)
    key_size = db.Column(db.Integer, nullable=True)
    curve = db.Column(db.String(32), nullable=True)
    # active | retired
    status = db.Column(db.String(16), nullable=False, default="active", index=True)
    first_seen_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    retired_at = db.Column(db.DateTime, nullable=True)
    # Flap control: a key absent from a successful check is "missing" until enough
    # consecutive checks confirm the withdrawal. ``seen_count`` counts the successful
    # checks that included the key.
    missing_since = db.Column(db.DateTime, nullable=True)
    missing_count = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    seen_count = db.Column(db.Integer, nullable=False, default=1, server_default="1")
    first_snapshot_id = db.Column(db.Integer, db.ForeignKey("snapshots.id"), nullable=True)
    last_snapshot_id = db.Column(db.Integer, db.ForeignKey("snapshots.id"), nullable=True)
    jwk_public_json = db.Column(db.JSON, nullable=False)

    source = db.relationship("Source", back_populates="observed_keys")
    first_snapshot = db.relationship("Snapshot", foreign_keys=[first_snapshot_id])
    last_snapshot = db.relationship("Snapshot", foreign_keys=[last_snapshot_id])


class Event(db.Model):
    """Individually linkable Event Card — drafted automatically or manually, human-reviewed."""

    __tablename__ = "events"

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(128), unique=True, nullable=False, index=True)
    source_id = db.Column(db.Integer, db.ForeignKey("sources.id"), nullable=True, index=True)
    feed = db.Column(db.String(32), nullable=False, default="sign-ins", index=True)
    # draft | published | archived
    status = db.Column(db.String(16), nullable=False, default="draft", index=True)
    # routine | notable | watch | urgent | confirmed (editorial disclosure)
    significance = db.Column(db.String(16), nullable=False, default="routine")
    title = db.Column(db.String(256), nullable=False)
    summary = db.Column(db.Text, nullable=False)
    body = db.Column(db.Text, nullable=False, default="")
    uncertainty_note = db.Column(db.Text, nullable=False, default="")
    official_links = db.Column(db.JSON, nullable=False, default=list)
    legal_angle = db.Column(db.Text, nullable=False, default="")
    before_snapshot_id = db.Column(db.Integer, db.ForeignKey("snapshots.id"), nullable=True)
    after_snapshot_id = db.Column(db.Integer, db.ForeignKey("snapshots.id"), nullable=True)
    fetch_run_id = db.Column(db.Integer, db.ForeignKey("fetch_runs.id"), nullable=True)
    diff_data = db.Column(db.JSON, nullable=True)
    observed_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    published_at = db.Column(db.DateTime, nullable=True, index=True)
    reviewed_by = db.Column(db.String(128), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    source = db.relationship("Source", back_populates="events")
    before_snapshot = db.relationship("Snapshot", foreign_keys=[before_snapshot_id])
    after_snapshot = db.relationship("Snapshot", foreign_keys=[after_snapshot_id])
    fetch_run = db.relationship("FetchRun", foreign_keys=[fetch_run_id])
    revisions = db.relationship(
        "EventRevision", back_populates="event", order_by="EventRevision.id"
    )


class EventRevision(db.Model):
    """Append-only editorial history: one row per saved change to an Event Card."""

    __tablename__ = "event_revisions"

    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(db.Integer, db.ForeignKey("events.id"), nullable=False, index=True)
    revised_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    revised_by = db.Column(db.String(128), nullable=True)
    # create | edit | publish | unpublish | archive
    action = db.Column(db.String(32), nullable=False)
    # Editorial fields as they stood after this change.
    data = db.Column(db.JSON, nullable=False)

    event = db.relationship("Event", back_populates="revisions")


class EvidenceBlob(db.Model):
    """Content-addressed bytes exactly as received from an observed endpoint."""

    __tablename__ = "evidence_blobs"

    id = db.Column(db.Integer, primary_key=True)
    sha256 = db.Column(db.String(64), unique=True, nullable=False, index=True)
    size_bytes = db.Column(db.BigInteger, nullable=False)
    data_zlib = db.deferred(db.Column(db.LargeBinary, nullable=False))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    @property
    def data(self) -> bytes:
        return zlib.decompress(self.data_zlib)


class EvidenceItem(db.Model):
    """One raw artefact captured during a check, linked to its content-addressed bytes."""

    __tablename__ = "evidence_items"
    __table_args__ = (Index("ix_evidence_items_source_captured", "source_id", "captured_at"),)

    id = db.Column(db.Integer, primary_key=True)
    fetch_run_id = db.Column(
        db.Integer, db.ForeignKey("fetch_runs.id"), nullable=False, index=True
    )
    source_id = db.Column(db.Integer, db.ForeignKey("sources.id"), nullable=False)
    blob_id = db.Column(db.Integer, db.ForeignKey("evidence_blobs.id"), nullable=False, index=True)
    # Stable artefact name within a check, e.g. "tls.chain.pem" or "dns.dnskey.wire".
    label = db.Column(db.String(64), nullable=False)
    content_type = db.Column(db.String(96), nullable=False, default="application/octet-stream")
    captured_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    # Capture context: resolver or peer address, request URL, response headers.
    meta = db.Column(db.JSON, nullable=True)

    fetch_run = db.relationship("FetchRun", back_populates="evidence_items")
    blob = db.relationship("EvidenceBlob")


class CollectorRequest(db.Model):
    """A reviewer's request for an immediate collection pass, served by the collector loop."""

    __tablename__ = "collector_requests"

    id = db.Column(db.Integer, primary_key=True)
    requested_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    requested_by = db.Column(db.String(128), nullable=True)
    source_slug = db.Column(db.String(64), nullable=True)
    handled_at = db.Column(db.DateTime, nullable=True, index=True)
    result = db.Column(db.String(256), nullable=True)


class EvidenceAnchor(db.Model):
    """Point-in-time Merkle commitment anchored to drand, RFC 3161 TSA, and OpenTimestamps."""

    __tablename__ = "evidence_anchors"

    id = db.Column(db.Integer, primary_key=True)
    anchor_date = db.Column(db.String(16), unique=True, nullable=False, index=True)
    window_start = db.Column(db.DateTime, nullable=True)
    window_end = db.Column(db.DateTime, nullable=False)
    snapshot_count = db.Column(db.Integer, nullable=False, default=0)
    # impliednotice-pit-v1 (payload digests only) | impliednotice-pit-v2 (bound metadata
    # leaves plus the day's check log).
    commitment_version = db.Column(
        db.String(32), nullable=False, default="impliednotice-pit-v1",
        server_default="impliednotice-pit-v1",
    )
    check_count = db.Column(db.Integer, nullable=True)
    checklog_blob_id = db.Column(db.Integer, db.ForeignKey("evidence_blobs.id"), nullable=True)
    witness_attempts = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    witness_checked_at = db.Column(db.DateTime, nullable=True)
    prev_commitment_sha256 = db.Column(db.String(64), nullable=True)
    merkle_root = db.Column(db.String(64), nullable=False, index=True)
    commitment_sha256 = db.Column(db.String(64), nullable=False, index=True)
    leaf_entries = db.Column(db.JSON, nullable=False, default=list)

    # Not-before (T1) public randomness beacon witness (drand League of Entropy)
    drand_chain_hash = db.Column(db.String(64), nullable=True)
    drand_round = db.Column(db.BigInteger, nullable=True)
    drand_randomness = db.Column(db.String(128), nullable=True)
    drand_signature = db.Column(db.String(256), nullable=True)
    drand_fetched_at = db.Column(db.DateTime, nullable=True)
    # True when the collector checked the round signature against the pinned chain key.
    drand_verified = db.Column(db.Boolean, nullable=False, default=False, server_default="false")

    # Not-after (T2) independent timestamp witnesses. The three tsa_* columns describe the
    # first granted RFC 3161 token; tsa_witnesses lists every authority asked, as
    # {url, status, token_b64, obtained_at}.
    tsa_url = db.Column(db.String(256), nullable=True)
    tsa_status = db.Column(db.String(32), nullable=False, default="unavailable")
    tsa_token_b64 = db.Column(db.Text, nullable=True)
    tsa_witnesses = db.Column(db.JSON, nullable=True)
    tsa_granted_count = db.Column(db.Integer, nullable=False, default=0, server_default="0")

    ots_calendar_url = db.Column(db.String(256), nullable=True)
    ots_status = db.Column(db.String(32), nullable=False, default="unavailable")
    ots_proof_b64 = db.Column(db.Text, nullable=True)

    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    checklog_blob = db.relationship("EvidenceBlob")


@db.event.listens_for(Snapshot, "before_insert")
def _set_snapshot_body_sha256(mapper, connection, target):  # noqa: ARG001
    if not target.body_sha256 and target.raw_body is not None:
        target.body_sha256 = sha256(target.raw_body.encode("utf-8")).hexdigest()
