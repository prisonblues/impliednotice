"""Authenticity page and the daily evidence anchor downloads."""

import base64
from typing import Any
from urllib.parse import urlparse

from flask import Response, abort, current_app, jsonify, render_template

from apps.collector.anchors import anchor_tsa_witnesses, build_commitment_preimage
from apps.models import EvidenceAnchor, utcnow
from apps.public.helpers import _dt_to_iso, archive_totals
from apps.public.routes import blueprint

# Where a reader gets the root certificate to check each authority's token with
# ``openssl ts -verify``. Keyed by the host of the configured TSA URL.
_TSA_DIRECTORY = {
    "freetsa.org": {
        "name": "FreeTSA",
        "home_url": "https://freetsa.org/index_en.php",
        "ca_name": "FreeTSA root CA",
        "ca_url": "https://freetsa.org/files/cacert.pem",
    },
    "timestamp.digicert.com": {
        "name": "DigiCert",
        "home_url": "https://www.digicert.com/kb/digicert-root-certificates.htm",
        "ca_name": "DigiCert Trusted Root G4",
        "ca_url": "https://cacerts.digicert.com/DigiCertTrustedRootG4.crt.pem",
    },
}


def _tsa_public_info(url: str | None) -> dict[str, Any]:
    host = urlparse(url or "").hostname or ""
    known = _TSA_DIRECTORY.get(host, {})
    return {
        "url": url,
        "name": known.get("name", host),
        "home_url": known.get("home_url"),
        "ca_name": known.get("ca_name"),
        "ca_url": known.get("ca_url"),
    }


def _anchor_tsa_public(anchor: EvidenceAnchor) -> list[dict[str, Any]]:
    """Allow-list view of every RFC 3161 witness, numbered from 1 in a stable order."""
    public = []
    for index, witness in enumerate(anchor_tsa_witnesses(anchor), start=1):
        info = _tsa_public_info(witness.get("url"))
        has_token = bool(witness.get("token_b64"))
        public.append(
            {
                "index": index,
                "url": info["url"],
                "name": info["name"],
                "status": witness.get("status"),
                "obtained_at": witness.get("obtained_at"),
                "tsr_url": f"/anchors/{anchor.anchor_date}.{index}.tsr" if has_token else None,
                "ca_url": info["ca_url"],
            }
        )
    return public


def _tsr_response(token_b64: str, filename: str) -> Response:
    return Response(
        base64.b64decode(token_b64),
        status=200,
        mimetype="application/timestamp-reply",
        headers={
            "Content-Disposition": f'inline; filename="{filename}"',
            "Cache-Control": "public, max-age=86400",
        },
    )


def _anchor_public_summary(anchor: EvidenceAnchor) -> dict[str, Any]:
    """Explicit allow-list summary for a point-in-time evidence anchor."""
    return {
        "anchor_date": anchor.anchor_date,
        "window_start": _dt_to_iso(anchor.window_start),
        "window_end": _dt_to_iso(anchor.window_end),
        "snapshot_count": anchor.snapshot_count,
        "prev_commitment_sha256": anchor.prev_commitment_sha256,
        "merkle_root": anchor.merkle_root,
        "commitment_version": anchor.commitment_version,
        "check_count": anchor.check_count,
        "commitment_sha256": anchor.commitment_sha256,
        "drand": {
            "chain_hash": anchor.drand_chain_hash,
            "round": anchor.drand_round,
            "randomness": anchor.drand_randomness,
            "signature": anchor.drand_signature,
            "fetched_at": _dt_to_iso(anchor.drand_fetched_at),
            "verified": bool(anchor.drand_verified),
        },
        "tsa": {
            "url": anchor.tsa_url,
            "status": anchor.tsa_status,
            "tsr_url": f"/anchors/{anchor.anchor_date}.tsr" if anchor.tsa_token_b64 else None,
            "witnesses": _anchor_tsa_public(anchor),
        },
        "opentimestamps": {
            "calendar_url": anchor.ots_calendar_url,
            "status": anchor.ots_status,
            "ots_url": f"/anchors/{anchor.anchor_date}.ots" if anchor.ots_proof_b64 else None,
        },
        "proof_json_url": f"/anchors/{anchor.anchor_date}.json",
        "created_at": _dt_to_iso(anchor.created_at),
    }


_ANCHOR_LEAF_FIELDS = {
    "snapshot": ("type", "source_slug", "kind", "sha256", "payload_sha256", "first_seen_at"),
    "checklog": ("type", "sha256", "check_count", "window_start", "window_end"),
}


def _anchor_leaf_public(leaf: dict[str, Any]) -> dict[str, Any]:
    """Allow-list view of one Merkle leaf entry.

    ``bound_fields`` names the keys whose canonical JSON hashes to ``leaf_sha256`` in v2
    anchors. v1 entries carry no type and commit to ``payload_sha256`` directly.
    """
    leaf_type = leaf.get("type") or "snapshot"
    fields = _ANCHOR_LEAF_FIELDS.get(leaf_type, _ANCHOR_LEAF_FIELDS["snapshot"])
    public = {name: leaf.get(name) for name in fields if name != "type"}
    public["type"] = leaf_type
    public["leaf_sha256"] = leaf.get("leaf_sha256")
    public["bound_fields"] = [name for name in fields if name in leaf]
    address = leaf.get("sha256")
    if leaf_type == "checklog":
        public["download_url"] = f"/evidence/{address}" if address else None
    else:
        public["snapshot_id"] = leaf.get("snapshot_id")
        public["snapshot_url"] = f"/snapshots/{address}.json" if address else None
    return public


@blueprint.get("/authenticity")
def authenticity():
    anchors = (
        EvidenceAnchor.query.order_by(EvidenceAnchor.anchor_date.desc(), EvidenceAnchor.id.desc())
        .limit(30)
        .all()
    )
    total_snapshots = archive_totals()["snapshots"]
    total_anchors = EvidenceAnchor.query.count()
    return render_template(
        "public/authenticity.html",
        anchors=anchors,
        tsa_witnesses={a.anchor_date: _anchor_tsa_public(a) for a in anchors},
        total_snapshots=total_snapshots,
        total_anchors=total_anchors,
        drand_chain_hash=current_app.config.get("ANCHOR_DRAND_CHAIN_HASH", ""),
        drand_public_key=current_app.config.get("ANCHOR_DRAND_PUBLIC_KEY", ""),
        tsa_authorities=[
            _tsa_public_info(url) for url in current_app.config.get("ANCHOR_TSA_URLS", ())
        ],
        ots_urls=current_app.config.get("ANCHOR_OTS_URLS", ()),
        primary_doh=current_app.config.get("COLLECT_DOH_ENDPOINT", ""),
        secondary_doh=current_app.config.get("COLLECT_SECONDARY_DOH_ENDPOINT", ""),
    )


@blueprint.get("/api/anchors.json")
def api_anchors():
    anchors = (
        EvidenceAnchor.query.order_by(EvidenceAnchor.anchor_date.desc(), EvidenceAnchor.id.desc())
        .limit(60)
        .all()
    )
    resp = jsonify(
        brand=current_app.config["BRAND_NAME"],
        schema_version="impliednotice.anchors/1",
        generated_at=_dt_to_iso(utcnow()),
        count=len(anchors),
        anchors=[_anchor_public_summary(a) for a in anchors],
    )
    resp.headers["Cache-Control"] = "public, max-age=60"
    return resp


@blueprint.get("/anchors/<anchor_date>.json")
def anchor_bundle_json(anchor_date: str):
    anchor = EvidenceAnchor.query.filter_by(anchor_date=anchor_date).first()
    if anchor is None:
        abort(404)
    payload = _anchor_public_summary(anchor)
    payload["commitment_preimage"] = build_commitment_preimage(
        anchor_date=anchor.anchor_date,
        merkle_root=anchor.merkle_root,
        prev_commitment_sha256=anchor.prev_commitment_sha256,
        drand_chain_hash=anchor.drand_chain_hash,
        drand_round=anchor.drand_round,
        drand_randomness=anchor.drand_randomness,
        version=anchor.commitment_version,
    )
    payload["leaves"] = [
        _anchor_leaf_public(leaf) for leaf in (anchor.leaf_entries or []) if isinstance(leaf, dict)
    ]
    resp = jsonify(payload)
    resp.headers["Cache-Control"] = "public, max-age=300"
    return resp


@blueprint.get("/anchors/<anchor_date>.tsr")
def anchor_tsa_token(anchor_date: str):
    anchor = EvidenceAnchor.query.filter_by(anchor_date=anchor_date).first()
    if anchor is None or not anchor.tsa_token_b64:
        abort(404)
    return _tsr_response(anchor.tsa_token_b64, f"impliednotice-{anchor.anchor_date}.tsr")


@blueprint.get("/anchors/<anchor_date>.<int:index>.tsr")
def anchor_tsa_witness_token(anchor_date: str, index: int):
    """The token from the ``index``-th authority (1-based) listed in the anchor bundle."""
    anchor = EvidenceAnchor.query.filter_by(anchor_date=anchor_date).first()
    witnesses = anchor_tsa_witnesses(anchor) if anchor is not None else []
    if not 1 <= index <= len(witnesses) or not witnesses[index - 1].get("token_b64"):
        abort(404)
    return _tsr_response(
        witnesses[index - 1]["token_b64"], f"impliednotice-{anchor_date}.{index}.tsr"
    )


@blueprint.get("/anchors/<anchor_date>.ots")
def anchor_ots_proof(anchor_date: str):
    anchor = EvidenceAnchor.query.filter_by(anchor_date=anchor_date).first()
    if anchor is None or not anchor.ots_proof_b64:
        abort(404)
    raw = base64.b64decode(anchor.ots_proof_b64)
    return Response(
        raw,
        status=200,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="impliednotice-{anchor.anchor_date}.ots"',
            "Cache-Control": "public, max-age=86400",
        },
    )
