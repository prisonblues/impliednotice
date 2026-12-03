"""OIDC discovery + JWKS collector with caching respect, raw snapshots, and key diffing."""

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from flask import current_app

from apps import db
from apps.collector.common import (
    Deadline,
    approved_url,
    check_deadline,
    fetch_bytes,
    is_due,
    latest_successful_run,
    record_error_run,
    store_evidence,
    vantage_label,
)
from apps.collector.detectors import assess_oidc_change
from apps.collector.rotations import draft_overdue_rotation
from apps.collector.thumbprint import (
    PRIVATE_JWK_FIELDS,
    UNRECOGNISED_PREFIX,
    describe_jwk,
    format_key_label,
)
from apps.models import Event, FetchRun, ObservedKey, Snapshot, Source, utcnow
from apps.models.registry import load_source_map

_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_INTERVAL_SECONDS = 6 * 3600
MAX_JWKS_URI_LENGTH = 512
WELL_KNOWN_SUFFIX = "/.well-known/openid-configuration"
EVIDENCE_HEADERS = ("ETag", "Last-Modified", "Date", "Cache-Control")
# ObservedKey column widths: an unrecognised key type may carry arbitrarily long strings.
KEY_COLUMN_LIMITS = {"kid": 256, "kty": 32, "alg": 32, "use": 32, "curve": 32}
PENDING_NOTES = ("reappeared", "pending_added", "pending_removed", "flap_suppressed", "transient")

DISCOVERY_ALG_FIELDS: tuple[str, ...] = (
    "id_token_signing_alg_values_supported",
    "dpop_signing_alg_values_supported",
    "token_endpoint_auth_signing_alg_values_supported",
    "request_object_signing_alg_values_supported",
)


def parse_max_age(cache_control: str | None) -> int | None:
    if not cache_control:
        return None
    match = _MAX_AGE_RE.search(cache_control)
    if not match:
        return None
    return int(match.group(1))


def compute_next_due(
    now: datetime, min_interval: int, max_age: int | None, max_interval: int | None = None
) -> datetime:
    """Honour ``Cache-Control: max-age`` within ``[min_interval, max_interval]``."""
    # A long cache lifetime must not blind monitoring, so max-age is capped at
    # max_interval (6 hours unless the registry sets one); never faster than min_interval.
    cap = max(min_interval, max_interval or DEFAULT_MAX_INTERVAL_SECONDS)
    if max_age is not None and max_age > 0:
        wait = max(min_interval, min(max_age, cap))
    else:
        wait = min_interval
    return now + timedelta(seconds=wait)


def registry_max_interval(source: Source) -> int | None:
    """The source's optional ``max_interval_seconds`` from content/sources.yaml."""
    return load_source_map().get(source.slug, {}).get("max_interval_seconds")


def _get_or_create_snapshot(
    source: Source,
    kind: str,
    raw_body: str,
    parsed_json: Any,
    now: datetime,
    key_thumbprints: list[str] | None = None,
) -> Snapshot:
    sha = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    snap = Snapshot.query.filter_by(source_id=source.id, kind=kind, sha256=sha).first()
    if snap is not None:
        snap.last_seen_at = now
        return snap

    snap = Snapshot(
        source_id=source.id,
        kind=kind,
        sha256=sha,
        raw_body=raw_body,
        parsed_json=parsed_json,
        key_count=len(key_thumbprints) if key_thumbprints is not None else None,
        key_thumbprints=key_thumbprints,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.session.add(snap)
    db.session.flush()
    return snap


def _compute_discovery_diff(
    prev_disc: dict[str, Any],
    curr_disc: dict[str, Any],
) -> dict[str, Any]:
    """Diff signing algorithm lists, jwks_uri and issuer between two OIDC discovery docs."""
    fields: dict[str, dict[str, Any]] = {}
    for name in DISCOVERY_ALG_FIELDS:
        raw_prev = prev_disc.get(name)
        raw_curr = curr_disc.get(name)
        prev_list = [str(v) for v in raw_prev] if isinstance(raw_prev, list) else []
        curr_list = [str(v) for v in raw_curr] if isinstance(raw_curr, list) else []
        prev_set = set(prev_list)
        curr_set = set(curr_list)
        added = sorted(curr_set - prev_set)
        removed = sorted(prev_set - curr_set)
        if added or removed:
            fields[name] = {
                "added": added,
                "removed": removed,
                "before": prev_list,
                "after": curr_list,
            }

    jwks_uri_change = None
    if prev_disc.get("jwks_uri") != curr_disc.get("jwks_uri"):
        jwks_uri_change = {
            "before": prev_disc.get("jwks_uri"),
            "after": curr_disc.get("jwks_uri"),
        }

    issuer_change = None
    if prev_disc.get("issuer") != curr_disc.get("issuer"):
        issuer_change = {"before": prev_disc.get("issuer"), "after": curr_disc.get("issuer")}

    return {
        "fields": fields,
        "jwks_uri": jwks_uri_change,
        "issuer": issuer_change,
        "has_changes": bool(fields or jwks_uri_change or issuer_change),
    }


def _normalise_issuer(value: str) -> str:
    parts = urlsplit(value.strip())
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


def _issuer_mismatch(discovery_url: str, disc_json: Any) -> dict[str, Any] | None:
    """Compare the advertised issuer with the one the discovery URL implies.

    A mismatch is recorded, never an error: multi-tenant endpoints legitimately publish
    an issuer template such as ``https://login.example/{tenantid}/v2.0``.
    """
    expected = discovery_url.removesuffix(WELL_KNOWN_SUFFIX)
    observed = disc_json.get("issuer") if isinstance(disc_json, dict) else None
    try:
        if isinstance(observed, str) and _normalise_issuer(observed) == _normalise_issuer(expected):
            return None
    except ValueError:
        pass
    return {"expected": expected, "observed": observed}


def _public_jwks_keys(jwks_json: Any) -> list[dict[str, Any]]:
    """Return the JWK objects of a JWKS, refusing a document with private key material."""
    if not isinstance(jwks_json, dict):
        raise ValueError("JWKS document must be a JSON object")
    raw_keys = jwks_json.get("keys")
    if not isinstance(raw_keys, list):
        raise ValueError("JWKS document does not contain a 'keys' list")
    keys = [raw_key for raw_key in raw_keys if isinstance(raw_key, dict)]
    for raw_key in keys:
        if raw_key.get("kty") == "oct" or PRIVATE_JWK_FIELDS.intersection(raw_key):
            raise ValueError("JWKS response contains private key material and was not archived")
    return keys


def _duplicate_order(info: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        info["kid"] or "",
        info["alg"] or "",
        info["use"] or "",
        json.dumps(info["public_jwk"], sort_keys=True),
    )


def _describe_keys(raw_keys: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Describe each distinct key once, however often or in whatever order it is published."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for raw_key in raw_keys:
        info = describe_jwk(raw_key)
        groups.setdefault(info["thumbprint"], []).append(info)
    described = {}
    for thumbprint, infos in groups.items():
        infos.sort(key=_duplicate_order)
        kids = sorted({info["kid"] for info in infos if info["kid"]})
        described[thumbprint] = {**infos[0], "kids": kids}
    return described


def _keys_from_snapshot(snapshot: Snapshot) -> dict[str, dict[str, Any]]:
    parsed = snapshot.parsed_json
    raw_keys = parsed.get("keys") if isinstance(parsed, dict) else None
    if not isinstance(raw_keys, list):
        return {}
    return _describe_keys([raw_key for raw_key in raw_keys if isinstance(raw_key, dict)])


def _iso(value: datetime) -> str:
    return value.isoformat() + "Z"


def _is_signing(entry: dict[str, Any]) -> bool:
    return entry.get("use") in (None, "sig")


def _column_values(info: dict[str, Any]) -> dict[str, Any]:
    """Tracked key metadata, clipped to the ObservedKey column widths."""
    values: dict[str, Any] = {
        name: info[name][:limit] if info[name] else info[name]
        for name, limit in KEY_COLUMN_LIMITS.items()
    }
    values["key_size"] = info["key_size"]
    return values


def _key_entry(row: ObservedKey) -> dict[str, Any]:
    """Diff entry for a key that has left the document, built from its tracked state."""
    return {
        "thumbprint": row.thumbprint,
        "kid": row.kid,
        "kty": row.kty,
        "alg": row.alg,
        "use": row.use,
        "key_size": row.key_size,
        "curve": row.curve,
        "unrecognised": row.thumbprint.startswith(UNRECOGNISED_PREFIX),
        "public_jwk": row.jwk_public_json,
    }


@dataclass
class _KeyPass:
    """Applies one successful JWKS observation to the tracked key lifetimes.

    A change counts only once ``polls`` consecutive successful checks agree, so a mixed
    edge response during a staged rollout neither retires a key nor reports a new one.
    ``added``, ``removed`` and ``reappeared`` hold confirmed changes only.
    """

    source: Source
    snapshot: Snapshot
    now: datetime
    polls: int
    baseline: bool
    added: list[dict[str, Any]] = field(default_factory=list)
    removed: list[dict[str, Any]] = field(default_factory=list)
    reappeared: list[dict[str, Any]] = field(default_factory=list)
    metadata_changes: list[dict[str, Any]] = field(default_factory=list)
    pending_added: list[dict[str, Any]] = field(default_factory=list)
    pending_removed: list[dict[str, Any]] = field(default_factory=list)
    flap_suppressed: list[dict[str, Any]] = field(default_factory=list)
    transient: list[dict[str, Any]] = field(default_factory=list)
    retired_rows: list[ObservedKey] = field(default_factory=list)
    change_times: list[datetime] = field(default_factory=list)
    empty: bool = False

    def apply(self, current_keys: dict[str, dict[str, Any]]) -> dict[str, ObservedKey]:
        self.empty = not current_keys
        rows = {
            row.thumbprint: row
            for row in ObservedKey.query.filter_by(source_id=self.source.id).all()
        }
        for thumbprint, row in rows.items():
            if thumbprint not in current_keys:
                self._absent(row)
        for thumbprint, info in current_keys.items():
            row = rows.get(thumbprint)
            if row is None:
                rows[thumbprint] = self._new_key(info)
            else:
                self._present(row, info)
        return rows

    def _new_key(self, info: dict[str, Any]) -> ObservedKey:
        confirmed = self.baseline or self.polls <= 1
        row = ObservedKey(
            source_id=self.source.id,
            thumbprint=info["thumbprint"],
            status="active" if confirmed else "pending",
            first_seen_at=self.now,
            last_seen_at=self.now,
            missing_count=0,
            seen_count=1,
            first_snapshot_id=self.snapshot.id,
            last_snapshot_id=self.snapshot.id,
            jwk_public_json=info["public_jwk"],
            **_column_values(info),
        )
        db.session.add(row)
        (self.added if confirmed else self.pending_added).append(info)
        if confirmed:
            self.change_times.append(self.now)
        return row

    def _present(self, row: ObservedKey, info: dict[str, Any]) -> None:
        if row.status == "active":
            self._still_active(row, info)
        else:
            if row.status == "transient":
                # An earlier unconfirmed blip is not the start of this key's lifetime.
                row.first_seen_at = self.now
                row.first_snapshot_id = self.snapshot.id
            streak = (row.seen_count or 0) + 1 if row.status == "pending" else 1
            self._sighting(row, info, streak)
        row.last_seen_at = self.now
        row.last_snapshot_id = self.snapshot.id
        row.jwk_public_json = info["public_jwk"]

    def _still_active(self, row: ObservedKey, info: dict[str, Any]) -> None:
        row.seen_count = (row.seen_count or 0) + 1
        if row.missing_since is not None:
            self.flap_suppressed.append(
                {
                    "thumbprint": row.thumbprint,
                    "kid": row.kid,
                    "change": "removal",
                    "missing_since": _iso(row.missing_since),
                    "missing_count": row.missing_count,
                }
            )
            row.missing_since = None
            row.missing_count = 0
        changes = {
            name: {"before": getattr(row, name), "after": value}
            for name, value in _column_values(info).items()
            if name != "kty" and getattr(row, name) != value
        }
        if changes:
            self.metadata_changes.append({"thumbprint": row.thumbprint, "changes": changes})
        self._set_columns(row, info)

    def _sighting(self, row: ObservedKey, info: dict[str, Any], streak: int) -> None:
        """Count a sighting of a key that is not confirmed active (new, retired or transient)."""
        was_retired = row.retired_at is not None
        row.seen_count = streak
        self._set_columns(row, info)
        if streak < self.polls:
            row.status = "pending"
            self.pending_added.append({**info, "previously_retired": True} if was_retired else info)
            return
        row.status = "active"
        if not was_retired:
            self.added.append(info)
            self.change_times.append(row.first_seen_at)
            return
        # The earlier retirement stays on record in the diff; it is not a new introduction.
        self.reappeared.append(
            {
                **info,
                "first_seen_at": _iso(row.first_seen_at),
                "previous_retired_at": _iso(row.retired_at),
            }
        )
        row.retired_at = None

    def _absent(self, row: ObservedKey) -> None:
        if row.status == "pending":
            self._drop_pending(row)
        elif row.status == "active":
            if row.missing_since is None:
                row.missing_since = self.now
                row.missing_count = 0
            row.missing_count = (row.missing_count or 0) + 1
            if row.missing_count < self.polls:
                self.pending_removed.append(_key_entry(row))
                return
            row.status = "retired"
            row.retired_at = row.missing_since
            row.missing_since = None
            row.missing_count = 0
            self.removed.append(_key_entry(row))
            self.retired_rows.append(row)
            self.change_times.append(row.retired_at)

    def _drop_pending(self, row: ObservedKey) -> None:
        """A key that vanished before it was confirmed never joins the lifetime record."""
        note = {"thumbprint": row.thumbprint, "kid": row.kid, "seen_count": row.seen_count}
        if row.retired_at is not None:
            row.status = "retired"
            self.flap_suppressed.append({**note, "change": "reappearance"})
        else:
            row.status = "transient"
            self.transient.append({**note, "kty": row.kty, "alg": row.alg})

    @staticmethod
    def _set_columns(row: ObservedKey, info: dict[str, Any]) -> None:
        for name, value in _column_values(info).items():
            setattr(row, name, value)

    def diff(self, rows: dict[str, ObservedKey]) -> dict[str, Any]:
        added = {info["thumbprint"] for info in self.added}
        retained = sorted(
            thumbprint
            for thumbprint, row in rows.items()
            if row.status == "active" and thumbprint not in added
        )
        diff: dict[str, Any] = {
            "added": self.added,
            "removed": self.removed,
            "retained_count": len(retained),
            "retained_thumbprints": retained,
            "metadata_changes": self.metadata_changes,
        }
        notes = {name: getattr(self, name) for name in PENDING_NOTES if getattr(self, name)}
        diff.update(notes)
        diff["has_changes"] = not self.baseline and bool(
            self.added or self.removed or self.metadata_changes or notes
        )
        if self.baseline:
            diff["baseline"] = True
        return diff


def _jwk_role_label(keys: list[dict[str, Any]]) -> str:
    """Return an accurate label distinguishing signing (sig) from encryption (enc) JWKs."""
    uses = {(k.get("use") or "sig").lower() for k in keys}
    if uses == {"enc"}:
        return "encryption key(s)"
    if "enc" in uses:
        return "key(s)"
    return "signing key(s)"


def _build_draft_event(
    source: Source,
    fetch_run: FetchRun,
    prev_snapshot: Snapshot,
    curr_snapshot: Snapshot,
    diff: dict[str, Any],
    now: datetime,
    *,
    prev_run: FetchRun | None = None,
    active_keys: list[ObservedKey] | None = None,
    retired_keys: list[ObservedKey] | None = None,
    changed_at: datetime | None = None,
) -> Event:
    # With flap control the card is drafted at confirmation; the change itself dates
    # from the first check that saw it.
    changed_at = changed_at or now
    added = diff.get("added") or []
    removed = diff.get("removed") or []
    reappeared = diff.get("reappeared") or []
    retained_count = int(diff.get("retained_count", 0))
    meta_changes = diff.get("metadata_changes") or []
    disc_diff = diff.get("discovery_diff")

    parts: list[str] = []
    if added:
        labels = ", ".join(sorted({format_key_label(k) for k in added}))
        parts.append(f"published {len(added)} new {_jwk_role_label(added)} ({labels})")
    if removed:
        labels = ", ".join(sorted({format_key_label(k) for k in removed}))
        parts.append(f"removed {len(removed)} {_jwk_role_label(removed)} ({labels})")
    if reappeared:
        parts.append(f"republished {len(reappeared)} previously retired key(s)")
    if meta_changes and not added and not removed:
        parts.append(f"updated metadata on {len(meta_changes)} existing key(s)")
    if isinstance(disc_diff, dict) and disc_diff.get("has_changes"):
        disc_parts = []
        if disc_diff.get("fields"):
            disc_parts.append("OIDC discovery signing algorithms")
        if disc_diff.get("jwks_uri"):
            disc_parts.append("jwks_uri")
        if disc_diff.get("issuer"):
            disc_parts.append("issuer")
        parts.append(f"updated {' and '.join(disc_parts)}")

    action_text = " and ".join(parts) if parts else "changed its published signing key set"
    title = f"{source.operator} {action_text}"

    summary_sentences = [f"{source.name} {action_text}."]
    if added or removed:
        if retained_count > 0:
            summary_sentences.append(
                f"{retained_count} previously published key(s) remain in the verification set."
            )
        elif removed:
            summary_sentences.append(
                "No previously published keys remained in the verification set after this change."
            )
    if diff.get("unconfirmed"):
        summary_sentences.append(
            "Only one check has seen this so far; the next check will confirm or retract it."
        )

    # Assess baseline maturity
    first_run = (
        FetchRun.query.filter(FetchRun.source_id == source.id, FetchRun.outcome != "error")
        .order_by(FetchRun.checked_at.asc())
        .first()
    )
    history_days = (now - first_run.checked_at).days if first_run else 0
    if history_days < source.baseline_days_required:
        uncertainty = (
            f"Automated observation only. Monitoring history for {source.name} is "
            f"{history_days} day(s) (baseline target: {source.baseline_days_required} days), "
            "which is still too short to judge whether this rotation cadence is unusual. "
            "Publication makes a key available to verifiers and does not by itself "
            "prove active signing."
        )
    else:
        uncertainty = (
            "Automated observation pending human review. Publication makes a key available to "
            "verifiers and does not by itself prove active signing or explain the motive."
        )

    if active_keys is None:
        active_keys = ObservedKey.query.filter_by(source_id=source.id, status="active").all()
    if retired_keys is None:
        retired_keys = ObservedKey.query.filter_by(source_id=source.id, status="retired").all()

    detector_codes: set[str] = set()
    significance, reasons, announced_ref = assess_oidc_change(
        source,
        diff,
        prev_run,
        active_keys,
        retired_keys,
        changed_at,
        detector_codes=detector_codes,
    )

    event_diff = dict(diff)
    if changed_at != now:
        event_diff["first_observed_at"] = _iso(changed_at)
        event_diff["confirmed_at"] = _iso(now)
    event_diff["detector_codes"] = sorted(detector_codes)
    if reasons:
        event_diff["detector_reasons"] = reasons
    event_diff["announced"] = announced_ref is not None
    if announced_ref is not None:
        event_diff["announced_ref"] = announced_ref

    slug_base = f"{now.strftime('%Y-%m-%d')}-{source.slug}-{curr_snapshot.sha256[:8]}"
    slug = slug_base
    suffix = 2
    while Event.query.filter_by(slug=slug).first() is not None:
        slug = f"{slug_base}-{suffix}"
        suffix += 1

    links = []
    if source.reference_url:
        links.append(
            {"label": f"{source.operator} verification guidance", "url": source.reference_url}
        )
    if announced_ref and announced_ref.get("reference_url"):
        links.append(
            {"label": announced_ref["title"], "url": announced_ref["reference_url"]}
        )

    body_lines = [
        f"Detected automatically during check #{fetch_run.id} at "
        f"{now.strftime('%Y-%m-%d %H:%M UTC')}. Review the before/after diff below, "
        "check for any published operator notice, and edit before publishing.",
    ]
    if changed_at != now:
        body_lines.append(
            f"First observed at {changed_at.strftime('%Y-%m-%d %H:%M UTC')} and held "
            "until a consecutive check confirmed it."
        )
    if reasons:
        body_lines.append("")
        body_lines.append("Automated detector notes:")
        for reason in reasons:
            body_lines.append(f"- {reason}")

    event = Event(
        slug=slug,
        source_id=source.id,
        feed=source.feed,
        status="draft",
        significance=significance,
        title=title[:255],
        summary=" ".join(summary_sentences),
        body="\n".join(body_lines),
        uncertainty_note=uncertainty,
        official_links=links,
        before_snapshot_id=prev_snapshot.id,
        after_snapshot_id=curr_snapshot.id,
        fetch_run_id=fetch_run.id,
        diff_data=event_diff,
        observed_at=changed_at,
    )
    db.session.add(event)
    return event


@dataclass
class _Document:
    """A 200 response body, kept so the bytes received join the evidence archive."""

    label: str
    response: httpx.Response
    body: bytes


@dataclass
class _Check:
    """State shared by the steps of one collection check."""

    source: Source
    now: datetime
    prev_run: FetchRun | None
    target_url: str
    started: float = field(default_factory=time.monotonic)
    documents: list[_Document] = field(default_factory=list)
    prev_snap: Snapshot | None = None
    prev_disc_snap: Snapshot | None = None
    discovery_snap: Snapshot | None = None
    discovery_diff: dict[str, Any] | None = None
    issuer_mismatch: dict[str, Any] | None = None

    def latency_ms(self) -> int:
        return int((time.monotonic() - self.started) * 1000)


def _confirm_polls() -> int:
    return max(1, int(current_app.config.get("COLLECT_OIDC_CONFIRM_POLLS", 2)))


def _fetch(
    client: httpx.Client, url: str, hosts: set[str], headers: dict[str, str], deadline: Deadline
) -> tuple[httpx.Response, bytes]:
    return fetch_bytes(
        client, url, hosts, headers=headers, max_bytes=MAX_DOCUMENT_BYTES, deadline=deadline
    )


def _collect_discovery(check: _Check, fetched: tuple[httpx.Response, bytes], hosts: set[str]):
    """Archive the discovery document, adopt its jwks_uri and diff it against the last one."""
    source = check.source
    response, body = fetched
    disc_json = json.loads(body)
    jwks_uri = disc_json.get("jwks_uri") if isinstance(disc_json, dict) else None
    if not isinstance(jwks_uri, str) or not jwks_uri:
        raise ValueError("OIDC discovery document missing 'jwks_uri'")
    if len(jwks_uri) > MAX_JWKS_URI_LENGTH:
        raise ValueError("OIDC jwks_uri is longer than the archive records")
    approved_url(jwks_uri, hosts, what="OIDC URL")
    check.discovery_snap = _get_or_create_snapshot(
        source=source,
        kind="discovery",
        raw_body=body.decode("utf-8"),
        parsed_json=disc_json,
        now=check.now,
    )
    check.documents.append(_Document("http.discovery.body", response, body))
    source.jwks_url = jwks_uri
    check.target_url = jwks_uri
    check.issuer_mismatch = _issuer_mismatch(source.discovery_url, disc_json)

    prev = check.prev_disc_snap
    if (
        prev is not None
        and prev.id != check.discovery_snap.id
        and isinstance(prev.parsed_json, dict)
        and isinstance(disc_json, dict)
    ):
        candidate = _compute_discovery_diff(prev.parsed_json, disc_json)
        if candidate["has_changes"]:
            check.discovery_diff = candidate


def _conditional_headers(check: _Check, headers: dict[str, str]) -> dict[str, str]:
    conditional = dict(headers)
    prev_run = check.prev_run
    if prev_run and prev_run.target_url == check.target_url:
        if prev_run.etag:
            conditional["If-None-Match"] = prev_run.etag
        elif prev_run.last_modified:
            conditional["If-Modified-Since"] = prev_run.last_modified
    return conditional


def _observe_keys(
    check: _Check, response: httpx.Response, body: bytes
) -> tuple[Snapshot, dict[str, dict[str, Any]]]:
    """Return the JWKS snapshot this check saw and the keys it publishes."""
    if response.status_code == 304:
        prev_snap = check.prev_snap
        if prev_snap is None or check.prev_run.target_url != check.target_url:
            raise ValueError("JWKS endpoint answered 304 to an unconditional request")
        prev_snap.last_seen_at = check.now
        return prev_snap, _keys_from_snapshot(prev_snap)

    parsed_json = json.loads(body)
    raw_keys = _public_jwks_keys(parsed_json)
    # Archive the document before interpreting any key, so a key type this collector
    # cannot yet parse is still preserved.
    snapshot = _get_or_create_snapshot(
        source=check.source,
        kind="jwks",
        raw_body=body.decode("utf-8"),
        parsed_json=parsed_json,
        now=check.now,
    )
    current_keys = _describe_keys(raw_keys)
    if snapshot.key_thumbprints is None:
        snapshot.key_thumbprints = sorted(current_keys)
        snapshot.key_count = len(current_keys)
    check.documents.append(_Document("http.jwks.body", response, body))
    return snapshot, current_keys


def _assemble_diff(
    check: _Check, key_pass: _KeyPass, rows: dict[str, ObservedKey], max_age: int | None
) -> dict[str, Any]:
    diff = key_pass.diff(rows)
    if check.discovery_diff is not None:
        diff["discovery_diff"] = check.discovery_diff
        diff["has_changes"] = True
    if check.issuer_mismatch is not None:
        diff["issuer_mismatch"] = check.issuer_mismatch

    # An empty JWKS cannot wait for a second poll: report it at once, marked unconfirmed.
    if key_pass.empty:
        if any(_is_signing(entry) for entry in key_pass.removed):
            diff["all_signing_keys_withdrawn"] = True
        elif any(_is_signing(entry) for entry in key_pass.pending_removed):
            diff["all_signing_keys_withdrawn"] = True
            diff["unconfirmed"] = True

    if key_pass.retired_rows:
        # Overlap runs from each retained key's first sighting to the first check that
        # missed the retired key, both taken from confirmed state.
        retired_at = min(row.retired_at for row in key_pass.retired_rows)
        overlaps = [
            max(0.0, (retired_at - rows[thumbprint].first_seen_at).total_seconds())
            for thumbprint in diff["retained_thumbprints"]
        ]
        diff["co_publication_seconds"] = round(max(overlaps, default=0.0), 1)
        prev_run = check.prev_run
        if prev_run is not None and prev_run.cache_max_age is not None:
            max_age = prev_run.cache_max_age
        if max_age is not None:
            diff["cache_max_age"] = max_age
    return diff


def _record_run(
    check: _Check, response: httpx.Response, snapshot: Snapshot, diff: dict[str, Any]
) -> FetchRun:
    source, now, prev_run = check.source, check.now, check.prev_run
    not_modified = response.status_code == 304
    cache_control = response.headers.get("Cache-Control")
    max_age = parse_max_age(cache_control)
    next_due = compute_next_due(
        now, source.min_interval_seconds, max_age, registry_max_interval(source)
    )
    if diff.get("pending_added") or diff.get("pending_removed"):
        # Confirm or dismiss a pending change at the next poll, not after the cache lifetime.
        next_due = now + timedelta(seconds=source.min_interval_seconds)

    if diff.get("baseline"):
        outcome = "ok_baseline"
    elif diff["has_changes"]:
        outcome = "ok_changed"
    else:
        outcome = "ok_not_modified" if not_modified else "ok_unchanged"
    keep_diff = outcome in ("ok_changed", "ok_baseline") or "issuer_mismatch" in diff

    etag = response.headers.get("ETag")
    last_modified = response.headers.get("Last-Modified")
    run = FetchRun(
        source_id=source.id,
        checked_at=now,
        target_url=check.target_url,
        http_status=response.status_code,
        latency_ms=check.latency_ms(),
        outcome=outcome,
        etag=etag or (prev_run.etag if not_modified else None),
        last_modified=last_modified or (prev_run.last_modified if not_modified else None),
        cache_control=cache_control,
        cache_max_age=max_age,
        next_due_at=next_due,
        snapshot_id=snapshot.id,
        discovery_snapshot_id=check.discovery_snap.id if check.discovery_snap else None,
        diff_summary=diff if keep_diff else None,
        vantage=vantage_label(),
    )
    db.session.add(run)
    db.session.flush()
    return run


def _store_document(run: FetchRun, document: _Document) -> None:
    response = document.response
    store_evidence(
        run,
        document.label,
        document.body,
        content_type=response.headers.get("Content-Type", "application/json"),
        meta={
            "url": str(response.url),
            "status": response.status_code,
            "headers": {
                name: response.headers[name]
                for name in EVIDENCE_HEADERS
                if name in response.headers
            },
        },
    )


def _snapshot_before(source: Source, at: datetime) -> Snapshot | None:
    """The JWKS snapshot held by the last successful check before ``at``."""
    run = (
        FetchRun.query.filter(
            FetchRun.source_id == source.id,
            FetchRun.outcome != "error",
            FetchRun.snapshot_id.is_not(None),
            FetchRun.checked_at < at,
        )
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
        .first()
    )
    return db.session.get(Snapshot, run.snapshot_id) if run else None


def _open_withdrawal_draft(source: Source) -> Event | None:
    """The draft raised for an empty JWKS that later checks have not yet settled."""
    drafts = (
        Event.query.filter_by(source_id=source.id, status="draft")
        .order_by(Event.id.desc())
        .limit(20)
    )
    for draft in drafts:
        data = draft.diff_data or {}
        if data.get("unconfirmed") and not data.get("retracted"):
            return draft
    return None


def _settle_withdrawal_draft(draft: Event, run: FetchRun, key_pass: _KeyPass) -> bool:
    """Update the unconfirmed-withdrawal draft in place; True when it is now confirmed."""
    reported = {entry["thumbprint"] for entry in draft.diff_data.get("removed") or []}
    stamp = run.checked_at.strftime("%Y-%m-%d %H:%M UTC")
    data = dict(draft.diff_data)
    if reported & {entry["thumbprint"] for entry in key_pass.removed}:
        data["unconfirmed"] = False
        data["confirmed_fetch_run_id"] = run.id
        data["confirmed_at"] = _iso(run.checked_at)
        note = f"Confirmed by check #{run.id} at {stamp}: the keys were still absent."
    elif reported & {entry["thumbprint"] for entry in key_pass.flap_suppressed}:
        data["retracted"] = True
        data["retracted_fetch_run_id"] = run.id
        draft.significance = "routine"
        note = f"Not confirmed: check #{run.id} at {stamp} found the keys published again."
    else:
        return False
    draft.diff_data = data
    draft.body = f"{draft.body}\n\n{note}"
    return not data["unconfirmed"]


def _draft_events(
    check: _Check, run: FetchRun, key_pass: _KeyPass, rows: dict[str, ObservedKey]
) -> None:
    """Draft a review card for confirmed changes; pending and suppressed flaps stay quiet."""
    diff = run.diff_summary
    jwks_changed = bool(
        key_pass.added or key_pass.removed or key_pass.reappeared or key_pass.metadata_changes
    )
    draft = None
    if key_pass.removed or key_pass.flap_suppressed or diff.get("unconfirmed"):
        draft = _open_withdrawal_draft(check.source)
    if draft is not None and _settle_withdrawal_draft(draft, run, key_pass):
        # The withdrawal is already on that draft; only other changes need a new card.
        jwks_changed = bool(key_pass.added or key_pass.reappeared or key_pass.metadata_changes)
    first_empty_sighting = bool(diff.get("unconfirmed")) and draft is None
    if not (jwks_changed or first_empty_sighting or check.discovery_diff):
        return

    event_diff = diff
    if first_empty_sighting:
        event_diff = {
            **diff,
            "removed": key_pass.pending_removed,
            "retained_count": 0,
            "retained_thumbprints": [],
        }
    changed_at = min(key_pass.change_times, default=check.now)
    if jwks_changed or first_empty_sighting:
        before = _snapshot_before(check.source, changed_at) or check.prev_snap
        after = run.snapshot
    else:
        before, after = check.prev_disc_snap, check.discovery_snap
    _build_draft_event(
        check.source,
        run,
        before,
        after,
        event_diff,
        check.now,
        prev_run=check.prev_run,
        active_keys=[row for row in rows.values() if row.status == "active"],
        retired_keys=[row for row in rows.values() if row.status == "retired"],
        changed_at=changed_at,
    )


def _run_check(check: _Check, client: httpx.Client) -> FetchRun:
    source = check.source
    deadline = check_deadline()
    headers = {"User-Agent": current_app.config["COLLECT_USER_AGENT"], "Accept": "application/json"}
    configured_url = source.discovery_url or source.jwks_url or ""
    hosts = {httpx.URL(configured_url).host}
    hosts.update(load_source_map().get(source.slug, {}).get("jwks_hosts", ()))

    if source.discovery_url:
        fetched = _fetch(client, source.discovery_url, hosts, headers, deadline)
        _collect_discovery(check, fetched, hosts)
    if not check.target_url:
        raise ValueError("Source has neither discovery_url nor jwks_url")

    response, body = _fetch(
        client, check.target_url, hosts, _conditional_headers(check, headers), deadline
    )
    snapshot, current_keys = _observe_keys(check, response, body)
    key_pass = _KeyPass(
        source=source,
        snapshot=snapshot,
        now=check.now,
        polls=_confirm_polls(),
        baseline=check.prev_snap is None,
    )
    rows = key_pass.apply(current_keys)
    max_age = parse_max_age(response.headers.get("Cache-Control"))
    run = _record_run(check, response, snapshot, _assemble_diff(check, key_pass, rows, max_age))
    for document in check.documents:
        _store_document(run, document)
    if run.outcome == "ok_changed":
        _draft_events(check, run, key_pass, rows)
    draft_overdue_rotation(run)
    db.session.commit()
    return run


def collect_oidc_source(
    source: Source,
    *,
    client: httpx.Client | None = None,
    force: bool = False,
    now: datetime | None = None,
) -> FetchRun | None:
    """Run one OIDC discovery + JWKS collection check for a source.

    Supports both full OIDC discovery+JWKS sources and JWKS-only sources
    (where `discovery_url` is None, e.g. UK Open Banking).
    Returns the recorded FetchRun, or None if the source is not yet due (when force=False).
    """
    now = now or utcnow()
    if not is_due(source, now, force=force):
        return None

    prev_run = latest_successful_run(source)
    check = _Check(
        source=source,
        now=now,
        prev_run=prev_run,
        target_url=source.jwks_url or source.discovery_url or "",
    )
    if prev_run is not None and prev_run.snapshot_id:
        check.prev_snap = db.session.get(Snapshot, prev_run.snapshot_id)
    if prev_run is not None and prev_run.discovery_snapshot_id:
        check.prev_disc_snap = db.session.get(Snapshot, prev_run.discovery_snapshot_id)

    owns_client = client is None
    if owns_client:
        client = httpx.Client(timeout=current_app.config.get("COLLECT_TIMEOUT_SECONDS", 15.0))
    try:
        return _run_check(check, client)
    except Exception as exc:  # noqa: BLE001 — record failures transparently in fetch_runs
        run = record_error_run(
            source,
            now,
            check.target_url or source.discovery_url or "",
            exc,
            latency_ms=check.latency_ms(),
        )
        current_app.logger.warning("Collection failed for %s: %s", source.slug, exc)
        return run
    finally:
        if owns_client:
            client.close()
