"""Evidence downloads and snapshot pages, addressed by SHA-256."""

import base64
import hashlib
import json
from string import hexdigits
from typing import Any

from flask import Response, abort, current_app, jsonify, make_response, render_template, request
from sqlalchemy.orm import joinedload

from apps import download_limit
from apps.models import EvidenceBlob, FetchRun, Snapshot
from apps.public.helpers import IMMUTABLE_CACHE, _dt_to_iso, _not_modified
from apps.public.routes import blueprint

SNAPSHOT_INLINE_LIMIT = 200_000
SNAPSHOT_CANDIDATE_LIMIT = 50


@blueprint.get("/evidence/<sha256_hex>")
@download_limit
def evidence_download(sha256_hex: str):
    """Serve raw evidence exactly as captured. Always a download, never rendered inline."""
    address = sha256_hex.lower()
    if len(address) != 64 or any(c not in hexdigits for c in address):
        abort(404)
    blob = EvidenceBlob.query.filter_by(sha256=address).first()
    if blob is None:
        abort(404)
    cached = _not_modified(blob.sha256, IMMUTABLE_CACHE)
    if cached is not None:
        return cached
    digest = base64.b64encode(bytes.fromhex(blob.sha256)).decode("ascii")
    response = Response(
        blob.data,
        mimetype="application/octet-stream",
        headers={
            "Content-Digest": f"sha-256=:{digest}:",
            "Content-Disposition": f'attachment; filename="{blob.sha256}.bin"',
            "Cache-Control": IMMUTABLE_CACHE,
            "X-Robots-Tag": "noindex",
        },
    )
    response.set_etag(blob.sha256)
    return response


def _prefix_upper_bound(prefix: str) -> str | None:
    """Smallest hex string that sorts after every address starting with ``prefix``."""
    stem = prefix.rstrip("f")
    if not stem:
        return None
    return stem[:-1] + hexdigits[int(stem[-1], 16) + 1]


def _snapshots_at(address: str) -> list[Snapshot]:
    """Snapshot rows at a full address, or every row matching a prefix (bounded).

    The same bytes can be archived under several sources, and a short prefix can match
    several addresses, so this never silently picks one row.
    """
    if not 8 <= len(address) <= 64 or any(c not in hexdigits for c in address):
        abort(404)
    prefix = address.lower()
    query = Snapshot.query.options(joinedload(Snapshot.source))
    if len(prefix) == 64:
        query = query.filter(Snapshot.sha256 == prefix)
    else:
        # A range uses the sha256 index. LIKE would scan under a non-C collation.
        query = query.filter(Snapshot.sha256 >= prefix)
        upper = _prefix_upper_bound(prefix)
        if upper is not None:
            query = query.filter(Snapshot.sha256 < upper)
    matches = query.order_by(Snapshot.sha256, Snapshot.id).limit(SNAPSHOT_CANDIDATE_LIMIT).all()
    if not matches:
        abort(404)
    return matches


def _snapshot_candidates(matches: list[Snapshot]) -> list[dict[str, Any]]:
    return [
        {
            "sha256": snap.sha256,
            "kind": snap.kind,
            "source_slug": snap.source.slug,
            "source_name": snap.source.name,
            "first_seen_at": _dt_to_iso(snap.first_seen_at),
        }
        for snap in matches
    ]


def _choose_snapshot(matches: list[Snapshot]) -> Snapshot:
    """Pick among rows sharing one address, honouring ``?source=`` and ``?kind=``."""
    slug = request.args.get("source", "").strip()
    kind = request.args.get("kind", "").strip()
    chosen = [
        snap
        for snap in matches
        if (not slug or snap.source.slug == slug) and (not kind or snap.kind == kind)
    ]
    if not chosen:
        abort(404)
    return chosen[0]


def _snapshot_document(snap: Snapshot) -> tuple[str, bool]:
    """Readable document for the HTML view, cut short when very large."""
    document = (
        json.dumps(snap.parsed_json, indent=2, sort_keys=False)
        if snap.parsed_json is not None
        else snap.raw_body
    )
    if len(document) <= SNAPSHOT_INLINE_LIMIT:
        return document, False
    return document[:SNAPSHOT_INLINE_LIMIT], True


@blueprint.get("/snapshots/<sha256_prefix>")
@download_limit
def snapshot_detail(sha256_prefix: str):
    matches = _snapshots_at(sha256_prefix)
    if len({snap.sha256 for snap in matches}) > 1:
        return render_template(
            "public/snapshot_ambiguous.html",
            prefix=sha256_prefix.lower(),
            candidates=_snapshot_candidates(matches),
            truncated=len(matches) == SNAPSHOT_CANDIDATE_LIMIT,
        ), 300
    snap = _choose_snapshot(matches)
    referencing_runs = (
        FetchRun.query.filter(
            (FetchRun.snapshot_id == snap.id) | (FetchRun.discovery_snapshot_id == snap.id)
        )
        .order_by(FetchRun.checked_at.desc())
        .limit(20)
        .all()
    )
    # The page also shows last-seen time and recent checks, so it revalidates hourly
    # instead of being immutable like the raw download.
    fingerprint = (
        snap.id,
        snap.payload_sha256,
        _dt_to_iso(snap.last_seen_at),
        referencing_runs[0].id if referencing_runs else None,
        len(matches),
        current_app.config["GIT_SHA"],
    )
    etag = hashlib.sha256(repr(fingerprint).encode()).hexdigest()[:32]
    cache_control = "public, max-age=3600"
    cached = _not_modified(etag, cache_control)
    if cached is not None:
        return cached
    pretty_json, truncated = _snapshot_document(snap)
    response = make_response(
        render_template(
            "public/snapshot_detail.html",
            snap=snap,
            payload_sha256=snap.payload_sha256,
            pretty_json=pretty_json,
            truncated=truncated,
            inline_limit=SNAPSHOT_INLINE_LIMIT,
            other_copies=[other for other in matches if other is not snap],
            referencing_runs=referencing_runs,
        )
    )
    response.set_etag(etag)
    response.headers["Cache-Control"] = cache_control
    return response


@blueprint.get("/snapshots/<sha256_prefix>.json")
@download_limit
def snapshot_raw_json(sha256_prefix: str):
    matches = _snapshots_at(sha256_prefix)
    narrowed = bool(request.args.get("source") or request.args.get("kind"))
    distinct_bodies = len({(snap.sha256, snap.payload_sha256) for snap in matches}) > 1
    if distinct_bodies and not (narrowed and len({snap.sha256 for snap in matches}) == 1):
        response = jsonify(
            error="ambiguous_snapshot_address",
            detail="Several archived documents match. Request one by its full sha256.",
            candidates=_snapshot_candidates(matches),
        )
        response.status_code = 409
        return response
    snap = _choose_snapshot(matches)
    # Only a full address is permanent: a prefix can become ambiguous later.
    cache_control = IMMUTABLE_CACHE if len(sha256_prefix) == 64 else "public, max-age=3600"
    cached = _not_modified(snap.payload_sha256, cache_control)
    if cached is not None:
        return cached
    digest = base64.b64encode(bytes.fromhex(snap.payload_sha256)).decode("ascii")
    response = Response(
        snap.raw_body.encode("utf-8"),
        mimetype="application/json",
        headers={"Content-Digest": f"sha-256=:{digest}:", "Cache-Control": cache_control},
    )
    response.set_etag(snap.payload_sha256)
    return response
