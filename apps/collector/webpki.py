"""Machine-readable WebPKI collector (OneCRL, CT log lists, ACME directories, CCADB CSV)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from datetime import date, datetime
from typing import Any

import httpx
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec
from flask import current_app

from apps import db
from apps.collector.common import (
    Deadline,
    check_deadline,
    fetch_bytes,
    is_due,
    latest_successful_run,
    record_error_run,
    store_evidence,
    url_host,
    vantage_label,
)
from apps.collector.detectors import assess_webpki_change
from apps.collector.oidc import compute_next_due, parse_max_age
from apps.models import Event, FetchRun, Snapshot, Source, utcnow
from apps.models.registry import load_source_map

MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_CSV_BYTES = 64 * 1024 * 1024
BULK_DEADLINE_SECONDS = 300.0

# Kinds whose upstream body is byte-stable while nothing changed, so the raw hash may sit in
# the hashed Snapshot document. CT log lists carry a per-publication timestamp and ACME
# directories a random entry; their raw hash lives on the EvidenceItem only.
STABLE_BODY_KINDS: frozenset[str] = frozenset({"mozilla-onecrl", "ccadb_csv"})

CCADB_SCHEMA = 3
CCADB_PEM_COLUMN = "X.509 Certificate (PEM)"
# Measurement -> the columns any one of which lets a CCADB report supply it.
CCADB_MEASUREMENT_COLUMNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("expiry", ("Valid To (GMT)", CCADB_PEM_COLUMN)),
    ("intermediates", ("Certificate Record Type",)),
    ("revocation", ("Revocation Status",)),
    ("root_key_algorithms", ("Public Key Algorithm", CCADB_PEM_COLUMN)),
)
# Summary keys that hold no measurement when the named measurement is unavailable.
CCADB_CATEGORY_NEEDS: dict[str, tuple[str, ...]] = {
    "roots": (),
    "intermediates": ("intermediates",),
    "revoked_intermediates": ("intermediates", "revocation"),
}
CCADB_OTHER_OWNERS = "_other"
CCADB_UNPARSED_CERTIFICATE = "unparsed certificate"
# (category in the not_after index, as-listed owner key, as-of owner key)
CCADB_CATEGORIES: tuple[tuple[str, str, str], ...] = (
    ("roots", "active_roots", "active_roots"),
    ("intermediates", "active_intermediates", "active_intermediates"),
    ("revoked_intermediates", "revoked_intermediates", "revoked_unexpired_intermediates"),
)

ACME_STANDARD_ENDPOINTS: tuple[str, ...] = (
    "newAccount",
    "newNonce",
    "newOrder",
    "revokeCert",
    "keyChange",
    "renewalInfo",
)

TRACKED_CCADB_OWNERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Amazon", ("amazon",)),
    ("CFCA", ("china financial certification authority", "cfca")),
    ("DigiCert", ("digicert",)),
    ("GDCA", ("guangdong certificate authority", "gdca")),
    ("GlobalSign", ("globalsign",)),
    ("Google Trust Services", ("google trust services",)),
    ("Let's Encrypt", ("internet security research group", "let's encrypt")),
    ("Sectigo", ("sectigo", "comodo")),
    ("vTrus", ("itruschina", "vtrus")),
)

CCADB_TRUST_STATUS_COLS: tuple[str, ...] = (
    "Apple Status",
    "Chrome Status",
    "Google Chrome Status",
    "Microsoft Status",
    "Mozilla Status",
)

WEBPKI_KIND_ALIASES: dict[str, str] = {
    "onecrl": "mozilla-onecrl",
    "ct-log-list": "ct_log_list",
    "acme-directory": "acme_directory",
    "ccadb-csv": "ccadb_csv",
}


def canonical_webpki_kind(kind: str | None) -> str:
    if not kind:
        return ""
    return WEBPKI_KIND_ALIASES.get(kind.strip().lower(), kind.strip().lower())


def detect_webpki_kind(
    *,
    url: str = "",
    payload: Any = None,
    content_type: str = "",
) -> str:
    """Detect WebPKI payload type by payload shape, content type, and URL."""
    url_low = (url or "").lower()
    ct_low = (content_type or "").lower()

    if (
        isinstance(payload, str)
        or "text/csv" in ct_low
        or "allcertificaterecordscsv" in url_low
        or url_low.endswith(".csv")
    ):
        return "ccadb_csv"

    if isinstance(payload, dict):
        if isinstance(payload.get("operators"), list):
            return "ct_log_list"
        if any(k in payload for k in ("newOrder", "newAccount", "newNonce")):
            return "acme_directory"
        if isinstance(payload.get("data"), list):
            return "mozilla-onecrl"

    if "onecrl" in url_low:
        return "mozilla-onecrl"
    if "log_list" in url_low or "/ct/" in url_low:
        return "ct_log_list"
    if "acme" in url_low or "/directory" in url_low:
        return "acme_directory"
    if "ccadb" in url_low:
        return "ccadb_csv"

    raise ValueError(f"Unable to determine WebPKI payload kind for URL {url!r}")


def normalise_onecrl(payload: dict[str, Any]) -> dict[str, Any]:
    """Build a compact deterministic summary of Mozilla OneCRL records."""
    data = payload.get("data")
    if not isinstance(data, list):
        raise ValueError("OneCRL response missing 'data' list")

    records: dict[str, dict[str, Any]] = {}
    for rec in data:
        if not isinstance(rec, dict):
            continue
        rec_id = str(
            rec.get("id")
            or f"{rec.get('issuerName', '')}:{rec.get('serialNumber', '')}"
            or rec.get("pubKeyHash")
            or ""
        )
        if not rec_id:
            continue
        details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
        records[rec_id] = {
            "id": rec_id,
            "name": str(details.get("name") or rec.get("subject") or ""),
            "issuer_name": str(rec.get("issuerName") or ""),
            "serial_number": str(rec.get("serialNumber") or ""),
            "pub_key_hash": str(rec.get("pubKeyHash") or ""),
            "bug": str(details.get("bug") or ""),
            "why": str(details.get("why") or ""),
            "created": str(details.get("created") or ""),
            "enabled": bool(rec.get("enabled", True)),
        }

    ordered_records = {k: records[k] for k in sorted(records.keys())}
    recent_revocations = sorted(
        ordered_records.values(),
        key=lambda r: (r["created"], r["id"]),
        reverse=True,
    )[:20]

    return {
        "webpki_kind": "mozilla-onecrl",
        "record_count": len(ordered_records),
        "enabled_count": sum(1 for r in ordered_records.values() if r["enabled"]),
        "recent_revocations": recent_revocations,
        "records": ordered_records,
    }


def normalise_ct_log_list(payload: dict[str, Any]) -> dict[str, Any]:
    """Build a compact deterministic summary of a CT v3 log list (Chrome, Apple, static CT)."""
    operators = payload.get("operators")
    if not isinstance(operators, list):
        raise ValueError("CT log list response missing 'operators' list")

    logs: dict[str, dict[str, Any]] = {}
    state_counter: Counter[str] = Counter()

    for op in operators:
        if not isinstance(op, dict):
            continue
        op_name = str(op.get("name") or "unknown")
        combined_logs = list(op.get("logs") or []) + list(op.get("tiled_logs") or [])
        for log in combined_logs:
            if not isinstance(log, dict):
                continue
            log_url = str(log.get("url") or log.get("submission_url") or "")
            log_id = str(log.get("log_id") or log_url or log.get("description") or "")
            if not log_id:
                continue
            state_obj = log.get("state")
            if isinstance(state_obj, dict) and state_obj:
                state_name = next(iter(state_obj.keys()))
            else:
                state_name = "unknown"
            state_counter[state_name] += 1
            logs[log_id] = {
                "log_id": log_id,
                "description": str(log.get("description") or ""),
                "operator": op_name,
                "state": str(state_name),
                "url": log_url,
            }

    state_counts = {
        "usable": state_counter.get("usable", 0),
        "readonly": state_counter.get("readonly", 0),
        "retired": state_counter.get("retired", 0),
        "rejected": state_counter.get("rejected", 0),
    }
    for state, count in sorted(state_counter.items()):
        if state not in state_counts:
            state_counts[state] = count

    return {
        "webpki_kind": "ct_log_list",
        "version": str(payload.get("version") or ""),
        "log_count": len(logs),
        "state_counts": state_counts,
        "logs": {k: logs[k] for k in sorted(logs.keys())},
    }


def normalise_acme_directory(payload: dict[str, Any]) -> dict[str, Any]:
    """Build a compact deterministic summary of any RFC 8555 ACME directory."""
    if not isinstance(payload, dict) or not (
        payload.get("newOrder") or payload.get("newAccount") or payload.get("newNonce")
    ):
        raise ValueError("ACME directory response missing expected directory fields")

    endpoints = {
        key: str(payload[key])
        for key in ACME_STANDARD_ENDPOINTS
        if key in payload and payload[key] is not None
    }
    meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
    raw_profiles = meta.get("profiles") if isinstance(meta.get("profiles"), dict) else {}
    profiles = {str(k): str(v) for k, v in sorted(raw_profiles.items())}
    raw_caa = meta.get("caaIdentities") if isinstance(meta.get("caaIdentities"), list) else []
    caa_identities = sorted(str(item) for item in raw_caa)

    return {
        "webpki_kind": "acme_directory",
        "endpoints": endpoints,
        "profiles": profiles,
        "caa_identities": caa_identities,
        "external_account_required": bool(meta.get("externalAccountRequired", False)),
        "terms_of_service": str(meta.get("termsOfService") or ""),
    }


def _match_tracked_ccadb_owner(owner_name: str) -> str | None:
    low = (owner_name or "").strip().lower()
    if not low:
        return None
    for canonical, needles in TRACKED_CCADB_OWNERS:
        if any(needle in low for needle in needles):
            return canonical
    return None


def _parse_ccadb_date(raw_value: str | None) -> date | None:
    text = (raw_value or "").strip()
    if not text:
        return None
    for fmt in ("%Y.%m.%d", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(text[:10], fmt).date()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def _ccadb_row_category(row: dict[str, str], has_record_type_col: bool) -> str | None:
    """Classify a CCADB row from what it lists, never from today's date."""
    rec_type = (
        (row.get("Certificate Record Type") or "").strip().lower()
        if has_record_type_col
        else "root certificate"
    )
    rev_status = (row.get("Revocation Status") or "").strip().lower()
    is_revoked = "revoked" in rev_status and "not revoked" not in rev_status
    if "root" in rec_type:
        trust_vals = [
            (row.get(col) or "").strip().lower()
            for col in CCADB_TRUST_STATUS_COLS
            if (row.get(col) or "").strip()
        ]
        trust_included = (not trust_vals) or any(v == "included" for v in trust_vals)
        return "roots" if trust_included and not is_revoked else None
    if "intermediate" in rec_type:
        return "revoked_intermediates" if is_revoked else "intermediates"
    return None


def _ccadb_unavailable(fieldnames: Iterable[str]) -> list[str]:
    """Measurements this report's columns cannot supply."""
    present = set(fieldnames)
    return [
        name for name, columns in CCADB_MEASUREMENT_COLUMNS if not present.intersection(columns)
    ]


def _ccadb_key_family(cert: x509.Certificate) -> str:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        # A key type this library cannot load, such as a post-quantum signature key.
        return f"OID {cert.public_key_algorithm_oid.dotted_string}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA"
    return type(key).__name__.removesuffix("PublicKey").upper()


def _ccadb_certificate_facts(row: dict[str, str]) -> tuple[date | None, str]:
    """Expiry date and key algorithm, from the report's columns or its embedded certificate."""
    valid_to = _parse_ccadb_date(row.get("Valid To (GMT)"))
    algorithm = (row.get("Public Key Algorithm") or "").strip()
    pem = (row.get(CCADB_PEM_COLUMN) or "").strip().strip("'")
    if pem and (valid_to is None or not algorithm):
        try:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii", "replace"))
        except ValueError:
            return valid_to, algorithm or CCADB_UNPARSED_CERTIFICATE
        valid_to = valid_to or cert.not_valid_after_utc.date()
        algorithm = algorithm or _ccadb_key_family(cert)
    return valid_to, algorithm


def _ccadb_available(category: str, unavailable: list[str]) -> bool:
    return not set(CCADB_CATEGORY_NEEDS[category]).intersection(unavailable)


def normalise_ccadb_csv(lines_or_text: str | Iterable[str]) -> dict[str, Any]:
    """Stream-parse CCADB CSV into a compact summary that depends only on the bytes received.

    Counts are as listed, expired certificates included; ``not_after`` keeps the expiry dates
    so ``ccadb_counts_as_of`` can derive unexpired counts for any day without rehashing.
    ``unavailable`` names what the report's columns cannot supply; those counts are ``None``.
    """
    line_iter: Iterable[str]
    if isinstance(lines_or_text, str):
        line_iter = io.StringIO(lines_or_text)
    else:
        line_iter = lines_or_text

    reader = csv.DictReader(line_iter)
    if not reader.fieldnames or "CA Owner" not in reader.fieldnames:
        raise ValueError("CCADB CSV response missing expected 'CA Owner' column header")
    has_record_type_col = "Certificate Record Type" in reader.fieldnames
    unavailable = _ccadb_unavailable(reader.fieldnames)

    index: dict[str, dict[str, Counter[str]]] = {
        category: defaultdict(Counter) for category, _, _ in CCADB_CATEGORIES
    }
    distinct_owners: set[str] = set()
    root_key_algs: Counter[str] = Counter()
    total_rows = 0

    for row in reader:
        total_rows += 1
        ca_owner = (row.get("CA Owner") or "").strip()
        if ca_owner:
            distinct_owners.add(ca_owner)
        category = _ccadb_row_category(row, has_record_type_col)
        if category is None:
            continue
        bucket = _match_tracked_ccadb_owner(ca_owner) or CCADB_OTHER_OWNERS
        valid_to, pub_alg = _ccadb_certificate_facts(row)
        index[category][bucket][valid_to.isoformat() if valid_to else ""] += 1
        if category == "roots" and pub_alg:
            root_key_algs[pub_alg] += 1

    listed: dict[str, dict[str, int] | None] = {
        category: (
            {bucket: sum(dates.values()) for bucket, dates in index[category].items()}
            if _ccadb_available(category, unavailable)
            else None
        )
        for category, _, _ in CCADB_CATEGORIES
    }

    def total(category: str) -> int | None:
        counts = listed[category]
        return None if counts is None else sum(counts.values())

    def owned(category: str, name: str) -> int | None:
        counts = listed[category]
        return None if counts is None else counts.get(name, 0)

    return {
        "webpki_kind": "ccadb_csv",
        "schema": CCADB_SCHEMA,
        "unavailable": unavailable,
        "total_rows": total_rows,
        "total_ca_owners": len(distinct_owners),
        "total_active_roots": total("roots"),
        "total_active_intermediates": total("intermediates"),
        "total_revoked_intermediates": total("revoked_intermediates"),
        "tracked_owners": {
            name: {key: owned(category, name) for category, key, _ in CCADB_CATEGORIES}
            for name in sorted(name for name, _ in TRACKED_CCADB_OWNERS)
        },
        "root_key_algorithms": (
            None
            if "root_key_algorithms" in unavailable
            else {k: root_key_algs[k] for k in sorted(root_key_algs)}
        ),
        "not_after": {
            category: {
                bucket: dict(sorted(index[category][bucket].items()))
                for bucket in sorted(index[category])
            }
            for category, _, _ in CCADB_CATEGORIES
        },
    }


def ccadb_counts_as_of(summary: dict[str, Any], as_of: date) -> dict[str, Any]:
    """Unexpired CCADB counts on a given day, for display and diffs; never part of the hash."""
    index = summary.get("not_after") or {}
    unavailable = list(summary.get("unavailable") or ())
    cutoff = as_of.isoformat()
    totals: dict[str, int | None] = {}
    tracked: dict[str, dict[str, int | None]] = {}
    for category, _, key in CCADB_CATEGORIES:
        if not _ccadb_available(category, unavailable):
            totals[key] = None
            continue
        totals[key] = 0
        for bucket, dates in (index.get(category) or {}).items():
            live = sum(n for day, n in dates.items() if not day or day >= cutoff)
            totals[key] += live
            if bucket != CCADB_OTHER_OWNERS:
                tracked.setdefault(bucket, {k: 0 for _, _, k in CCADB_CATEGORIES})[key] += live
    for counts in tracked.values():
        counts.update({key: None for key, value in totals.items() if value is None})
    return {
        "as_of": cutoff,
        "unavailable": unavailable,
        # Without expiry dates every listed certificate counts, whatever its validity.
        "expiry_applied": "expiry" not in unavailable,
        "total_active_roots": totals["active_roots"],
        "total_active_intermediates": totals["active_intermediates"],
        "total_revoked_unexpired_intermediates": totals["revoked_unexpired_intermediates"],
        "tracked_owners": {k: tracked[k] for k in sorted(tracked)},
    }


WEBPKI_NORMALISERS: dict[str, Callable[[Any], dict[str, Any]]] = {
    "mozilla-onecrl": normalise_onecrl,
    "ct_log_list": normalise_ct_log_list,
    "acme_directory": normalise_acme_directory,
    "ccadb_csv": normalise_ccadb_csv,
}


def normalise_webpki_payload(
    payload: Any,
    *,
    url: str = "",
    content_type: str = "",
    webpki_format: str = "",
) -> dict[str, Any]:
    """Normalise by the registry-declared format, else by the shape of the payload."""
    kind = canonical_webpki_kind(webpki_format) or detect_webpki_kind(
        url=url, payload=payload, content_type=content_type
    )
    normaliser = WEBPKI_NORMALISERS.get(kind)
    if normaliser is None:
        raise ValueError(f"Unsupported WebPKI format: {kind!r}")
    return normaliser(payload)


def compute_webpki_diff(
    prev_summary: dict[str, Any],
    curr_summary: dict[str, Any],
    *,
    as_of: datetime | None = None,
) -> dict[str, Any]:
    kind = canonical_webpki_kind(
        curr_summary.get("webpki_kind") or prev_summary.get("webpki_kind")
    )

    if kind == "mozilla-onecrl":
        prev_recs = prev_summary.get("records") or {}
        curr_recs = curr_summary.get("records") or {}
        prev_ids = set(prev_recs.keys())
        curr_ids = set(curr_recs.keys())
        added = [curr_recs[i] for i in sorted(curr_ids - prev_ids)]
        removed = [prev_recs[i] for i in sorted(prev_ids - curr_ids)]
        return {
            "webpki_kind": "mozilla-onecrl",
            "added": added,
            "removed": removed,
            "record_count_before": len(prev_recs),
            "record_count_after": len(curr_recs),
            "has_changes": bool(added or removed),
        }

    if kind == "ct_log_list":
        prev_logs = prev_summary.get("logs") or {}
        curr_logs = curr_summary.get("logs") or {}
        prev_ids = set(prev_logs.keys())
        curr_ids = set(curr_logs.keys())

        added = [curr_logs[i] for i in sorted(curr_ids - prev_ids)]
        removed = [prev_logs[i] for i in sorted(prev_ids - curr_ids)]
        transitions = []
        for log_id in sorted(prev_ids & curr_ids):
            before_state = prev_logs[log_id].get("state")
            after_state = curr_logs[log_id].get("state")
            if before_state != after_state:
                transitions.append(
                    {
                        "log_id": log_id,
                        "description": curr_logs[log_id].get("description") or "",
                        "operator": curr_logs[log_id].get("operator") or "",
                        "before": before_state,
                        "after": after_state,
                    }
                )
        return {
            "webpki_kind": "ct_log_list",
            "added": added,
            "removed": removed,
            "state_transitions": transitions,
            "state_counts_before": prev_summary.get("state_counts") or {},
            "state_counts_after": curr_summary.get("state_counts") or {},
            "has_changes": bool(added or removed or transitions),
        }

    if kind == "acme_directory":
        prev_profiles = prev_summary.get("profiles") or {}
        curr_profiles = curr_summary.get("profiles") or {}
        profiles_added = {
            k: curr_profiles[k] for k in sorted(curr_profiles) if k not in prev_profiles
        }
        profiles_removed = {
            k: prev_profiles[k] for k in sorted(prev_profiles) if k not in curr_profiles
        }
        profiles_changed = {
            k: {"before": prev_profiles[k], "after": curr_profiles[k]}
            for k in sorted(set(prev_profiles) & set(curr_profiles))
            if prev_profiles[k] != curr_profiles[k]
        }

        prev_caa = set(prev_summary.get("caa_identities") or [])
        curr_caa = set(curr_summary.get("caa_identities") or [])
        caa_added = sorted(curr_caa - prev_caa)
        caa_removed = sorted(prev_caa - curr_caa)

        prev_eps = prev_summary.get("endpoints") or {}
        curr_eps = curr_summary.get("endpoints") or {}
        endpoints_changed = {
            k: {"before": prev_eps.get(k), "after": curr_eps.get(k)}
            for k in sorted(set(prev_eps) | set(curr_eps))
            if prev_eps.get(k) != curr_eps.get(k)
        }

        return {
            "webpki_kind": "acme_directory",
            "profiles_added": profiles_added,
            "profiles_removed": profiles_removed,
            "profiles_changed": profiles_changed,
            "caa_added": caa_added,
            "caa_removed": caa_removed,
            "endpoints_changed": endpoints_changed,
            "has_changes": bool(
                profiles_added
                or profiles_removed
                or profiles_changed
                or caa_added
                or caa_removed
                or endpoints_changed
            ),
        }

    if kind == "ccadb_csv":
        if "not_after" not in prev_summary:
            # Older summaries were filtered by their collection date and are not comparable.
            return {"webpki_kind": "ccadb_csv", "schema_migrated": True, "has_changes": False}
        if prev_summary.get("unavailable") != curr_summary.get("unavailable"):
            # A different report, or one whose columns changed, measures different things;
            # its counts are a new starting point and not a change in the trust stores.
            return {
                "webpki_kind": "ccadb_csv",
                "schema_migrated": True,
                "report_format_changed": True,
                "unavailable": curr_summary.get("unavailable"),
                "has_changes": False,
            }
        # Both sides are counted on the same day, so natural expiry cancels out and only
        # an upstream edit can move a count.
        ref_date = (as_of or utcnow()).date()
        prev_counts = ccadb_counts_as_of(prev_summary, ref_date)
        curr_counts = ccadb_counts_as_of(curr_summary, ref_date)
        prev_roots = prev_counts["total_active_roots"]
        curr_roots = curr_counts["total_active_roots"]
        prev_rev = prev_counts["total_revoked_unexpired_intermediates"] or 0
        curr_rev = curr_counts["total_revoked_unexpired_intermediates"] or 0

        prev_tracked = prev_counts["tracked_owners"]
        curr_tracked = curr_counts["tracked_owners"]
        tracked_changes: dict[str, dict[str, Any]] = {}
        for owner in sorted(set(prev_tracked) | set(curr_tracked)):
            p_row = prev_tracked.get(owner) or {}
            c_row = curr_tracked.get(owner) or {}
            p_r = int(p_row.get("active_roots") or 0)
            c_r = int(c_row.get("active_roots") or 0)
            p_rv = int(p_row.get("revoked_unexpired_intermediates") or 0)
            c_rv = int(c_row.get("revoked_unexpired_intermediates") or 0)
            if p_r != c_r or c_rv > p_rv:
                tracked_changes[owner] = {
                    "active_roots_before": p_r,
                    "active_roots_after": c_r,
                    "revoked_unexpired_before": p_rv,
                    "revoked_unexpired_after": c_rv,
                }

        prev_algs = prev_summary.get("root_key_algorithms") or {}
        curr_algs = curr_summary.get("root_key_algorithms") or {}
        root_algs_added = sorted(set(curr_algs) - set(prev_algs))
        root_algs_removed = sorted(set(prev_algs) - set(curr_algs))

        rev_delta = curr_rev - prev_rev
        roots_delta = curr_roots - prev_roots
        has_changes = bool(
            tracked_changes
            or roots_delta != 0
            or rev_delta > 0
            or root_algs_added
            or root_algs_removed
        )
        return {
            "webpki_kind": "ccadb_csv",
            "as_of": ref_date.isoformat(),
            "unavailable": curr_summary.get("unavailable"),
            "total_active_roots_before": prev_roots,
            "total_active_roots_after": curr_roots,
            "total_active_roots_delta": roots_delta,
            "total_revoked_unexpired_before": prev_rev,
            "total_revoked_unexpired_after": curr_rev,
            "revoked_unexpired_delta": rev_delta,
            "tracked_owner_changes": tracked_changes,
            "root_key_algorithms_added": root_algs_added,
            "root_key_algorithms_removed": root_algs_removed,
            "has_changes": has_changes,
        }

    raise ValueError(f"Unsupported WebPKI diff kind: {kind!r}")


def _get_or_create_snapshot(
    source: Source,
    summary_doc: dict[str, Any],
    now: datetime,
) -> Snapshot:
    raw_body = json.dumps(summary_doc, sort_keys=True, separators=(",", ":"))
    sha = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    snap = Snapshot.query.filter_by(source_id=source.id, kind="webpki", sha256=sha).first()
    if snap is not None:
        snap.last_seen_at = now
        return snap

    if "record_count" in summary_doc:
        item_count = summary_doc["record_count"]
    elif "log_count" in summary_doc:
        item_count = summary_doc["log_count"]
    elif "total_active_roots" in summary_doc:
        item_count = summary_doc["total_active_roots"]
    else:
        item_count = len(summary_doc.get("profiles") or {})

    snap = Snapshot(
        source_id=source.id,
        kind="webpki",
        sha256=sha,
        raw_body=raw_body,
        parsed_json=summary_doc,
        key_count=item_count,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.session.add(snap)
    db.session.flush()
    return snap


def _build_webpki_draft_event(
    source: Source,
    fetch_run: FetchRun,
    prev_snapshot: Snapshot,
    curr_snapshot: Snapshot,
    diff: dict[str, Any],
    now: datetime,
) -> Event:
    detector_codes: set[str] = set()
    significance, reasons, announced_ref = assess_webpki_change(
        source, diff, now, detector_codes=detector_codes
    )
    kind = canonical_webpki_kind(diff.get("webpki_kind"))

    if kind == "mozilla-onecrl":
        added_n = len(diff.get("added") or [])
        removed_n = len(diff.get("removed") or [])
        if added_n and not removed_n:
            title = f"{source.name} added {added_n} revocation record(s)"
        elif removed_n and not added_n:
            title = f"{source.name} removed {removed_n} revocation record(s)"
        else:
            title = f"{source.name} updated ({added_n} added, {removed_n} removed)"
    elif kind == "ct_log_list":
        rejected = [
            t for t in (diff.get("state_transitions") or []) if t.get("after") == "rejected"
        ]
        if rejected:
            title = f"{source.name} moved {len(rejected)} log(s) to rejected"
        else:
            tr_count = len(diff.get("state_transitions") or [])
            title = f"{source.name} updated ({tr_count} state change(s))"
    elif kind == "acme_directory":
        p_add = sorted((diff.get("profiles_added") or {}).keys())
        p_rem = sorted((diff.get("profiles_removed") or {}).keys())
        if p_rem:
            title = f"{source.name} removed profile(s): {', '.join(p_rem)}"
        elif p_add:
            title = f"{source.name} added profile(s): {', '.join(p_add)}"
        else:
            title = f"{source.name} directory metadata changed"
    elif kind == "ccadb_csv":
        rev_delta = int(diff.get("revoked_unexpired_delta") or 0)
        roots_delta = int(diff.get("total_active_roots_delta") or 0)
        if rev_delta > 0:
            title = f"{source.name}: +{rev_delta} revoked unexpired intermediate CA(s)"
        elif roots_delta != 0:
            title = f"{source.name}: active root count changed ({roots_delta:+d})"
        else:
            title = f"{source.name}: CA certificate records changed"
    else:
        title = f"{source.name} WebPKI metadata changed"

    summary = reasons[0] if reasons else f"{source.name} published a material WebPKI change."

    event_diff = dict(diff)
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
        links.append({"label": f"{source.operator} reference", "url": source.reference_url})
    if announced_ref and announced_ref.get("reference_url"):
        links.append({"label": announced_ref["title"], "url": announced_ref["reference_url"]})

    body_lines = [
        f"Detected automatically during WebPKI check #{fetch_run.id} at "
        f"{now.strftime('%Y-%m-%d %H:%M UTC')}.",
    ]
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
        summary=summary,
        body="\n".join(body_lines),
        uncertainty_note=(
            "Automated WebPKI observation pending human review. Verify the underlying "
            "Bugzilla incident, CA disclosure, or operator announcement before publishing."
        ),
        official_links=links,
        before_snapshot_id=prev_snapshot.id,
        after_snapshot_id=curr_snapshot.id,
        fetch_run_id=fetch_run.id,
        diff_data=event_diff,
        observed_at=now,
    )
    db.session.add(event)
    return event


def _is_csv_source(source: Source, target_url: str) -> bool:
    url_low = target_url.lower()
    return (
        source.kind == "webpki_csv"
        or "allcertificaterecordscsv" in url_low
        or url_low.endswith(".csv")
    )


def _registry_entry(source: Source) -> dict[str, Any]:
    return load_source_map().get(source.slug) or {}


def _approved_hosts(source: Source, target_url: str) -> set[str]:
    """The configured URL's own host plus any hosts the registry lists for the source."""
    extra = _registry_entry(source).get("approved_hosts") or ()
    return {url_host(target_url), *(str(host) for host in extra)}


def _canonical_url(url: str | httpx.URL) -> str:
    """The form stored in ``FetchRun.target_url`` for a response from this URL."""
    return str(httpx.URL(url))[:512]


def _validators(prev_run: FetchRun | None, target_url: str) -> dict[str, str]:
    """Replay a validator only to the URL whose response it came from."""
    if not (prev_run and prev_run.snapshot_id):
        return {}
    if prev_run.target_url != _canonical_url(target_url):
        return {}
    if prev_run.etag:
        return {"If-None-Match": prev_run.etag}
    if prev_run.last_modified:
        return {"If-Modified-Since": prev_run.last_modified}
    return {}


def _deadline(is_csv: bool) -> Deadline:
    if not is_csv:
        return check_deadline()
    return Deadline(
        float(current_app.config.get("COLLECT_BULK_DEADLINE_SECONDS", BULK_DEADLINE_SECONDS))
    )


def _status_error(message: str, response: httpx.Response) -> httpx.HTTPStatusError:
    return httpx.HTTPStatusError(message, request=response.request, response=response)


def _response_run(source: Source, now: datetime, response: httpx.Response) -> FetchRun:
    cache_control = response.headers.get("Cache-Control")
    max_age = parse_max_age(cache_control)
    return FetchRun(
        source_id=source.id,
        checked_at=now,
        target_url=_canonical_url(response.url),
        http_status=response.status_code,
        etag=response.headers.get("ETag"),
        last_modified=response.headers.get("Last-Modified"),
        cache_control=cache_control,
        cache_max_age=max_age,
        next_due_at=compute_next_due(
            now,
            source.min_interval_seconds,
            max_age,
            _registry_entry(source).get("max_interval_seconds"),
        ),
        vantage=vantage_label(),
    )


def _summarise_body(source: Source, response: httpx.Response, body: bytes) -> dict[str, Any]:
    content_type = response.headers.get("Content-Type", "")
    if _is_csv_source(source, str(response.url)):
        lines = io.TextIOWrapper(
            io.BytesIO(body), encoding=response.charset_encoding or "utf-8", errors="replace"
        )
        summary_doc = normalise_ccadb_csv(lines)
    else:
        summary_doc = normalise_webpki_payload(
            json.loads(body),
            url=str(response.url),
            content_type=content_type,
            webpki_format=str(_registry_entry(source).get("webpki_format") or ""),
        )
    if summary_doc["webpki_kind"] in STABLE_BODY_KINDS:
        summary_doc["source_sha256"] = hashlib.sha256(body).hexdigest()
        summary_doc["source_bytes"] = len(body)
    return summary_doc


def _evidence_meta(response: httpx.Response) -> dict[str, Any]:
    headers = response.headers
    return {
        "final_url": str(response.url),
        "status": response.status_code,
        "etag": headers.get("ETag"),
        "last_modified": headers.get("Last-Modified"),
        "date": headers.get("Date"),
        "content_type": headers.get("Content-Type"),
    }


def _record_not_modified(run: FetchRun, prev_run: FetchRun, now: datetime) -> FetchRun:
    prev_snap = db.session.get(Snapshot, prev_run.snapshot_id)
    if prev_snap:
        prev_snap.last_seen_at = now
    run.outcome = "ok_not_modified"
    run.etag = run.etag or prev_run.etag
    run.last_modified = run.last_modified or prev_run.last_modified
    run.snapshot_id = prev_run.snapshot_id
    db.session.add(run)
    db.session.commit()
    return run


def _record_body(
    source: Source,
    run: FetchRun,
    prev_run: FetchRun | None,
    response: httpx.Response,
    body: bytes,
) -> FetchRun:
    now = run.checked_at
    summary_doc = _summarise_body(source, response, body)
    curr_snap = _get_or_create_snapshot(source, summary_doc, now)
    prev_snap = (
        db.session.get(Snapshot, prev_run.snapshot_id)
        if (prev_run and prev_run.snapshot_id)
        else None
    )
    if prev_snap is None:
        run.outcome = "ok_baseline"
        diff: dict[str, Any] = {
            "webpki_kind": summary_doc["webpki_kind"],
            "baseline": True,
            "has_changes": False,
        }
        if summary_doc["webpki_kind"] == "ccadb_csv":
            diff["counts_as_of"] = ccadb_counts_as_of(summary_doc, now.date())
    else:
        diff = compute_webpki_diff(prev_snap.parsed_json or {}, summary_doc, as_of=now)
        run.outcome = "ok_changed" if diff["has_changes"] else "ok_unchanged"

    run.snapshot_id = curr_snap.id
    if run.outcome != "ok_unchanged" or diff.get("schema_migrated"):
        run.diff_summary = diff
    db.session.add(run)
    db.session.flush()
    store_evidence(
        run,
        "http.body",
        body,
        content_type=response.headers.get("Content-Type") or "application/octet-stream",
        meta=_evidence_meta(response),
    )
    if run.outcome == "ok_changed" and prev_snap is not None:
        _build_webpki_draft_event(source, run, prev_snap, curr_snap, diff, now)
    db.session.commit()
    return run


def _check_source(
    source: Source,
    client: httpx.Client,
    target_url: str,
    now: datetime,
    start: float,
) -> FetchRun:
    if not target_url:
        raise ValueError("WebPKI source missing discovery_url")
    is_csv = _is_csv_source(source, target_url)
    prev_run = latest_successful_run(source)
    validators = _validators(prev_run, target_url)
    response, body = fetch_bytes(
        client,
        target_url,
        _approved_hosts(source, target_url),
        headers={
            "User-Agent": current_app.config["COLLECT_USER_AGENT"],
            "Accept": "text/csv, */*" if is_csv else "application/json",
            **validators,
        },
        max_bytes=MAX_CSV_BYTES if is_csv else MAX_JSON_BYTES,
        deadline=_deadline(is_csv),
    )
    run = _response_run(source, now, response)
    run.latency_ms = int((time.monotonic() - start) * 1000)

    if response.status_code == 304:
        if not validators or prev_run is None or run.target_url != prev_run.target_url:
            raise _status_error("304 Not Modified without a matching validator sent", response)
        return _record_not_modified(run, prev_run, now)
    if response.status_code != 200:
        raise _status_error(f"Unexpected HTTP status {response.status_code}", response)
    return _record_body(source, run, prev_run, response, body)


def collect_webpki_source(
    source: Source,
    *,
    client: httpx.Client | None = None,
    force: bool = False,
    now: datetime | None = None,
) -> FetchRun | None:
    """Run one conditional-GET WebPKI collection check (JSON or CCADB CSV)."""
    now = now or utcnow()
    if not is_due(source, now, force=force):
        return None

    target_url = source.discovery_url or ""
    owns_client = client is None
    if owns_client:
        client = httpx.Client(timeout=current_app.config.get("COLLECT_TIMEOUT_SECONDS", 15.0))

    start = time.monotonic()
    try:
        return _check_source(source, client, target_url, now, start)
    except Exception as exc:  # noqa: BLE001 — record failures transparently in fetch_runs
        run = record_error_run(
            source, now, target_url, exc, latency_ms=int((time.monotonic() - start) * 1000)
        )
        current_app.logger.warning("WebPKI collection failed for %s: %s", source.slug, exc)
        return run
    finally:
        if owns_client:
            client.close()
