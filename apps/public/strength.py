"""Classical security-strength estimates for comparable archived measurements."""

import re
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func

from apps import db
from apps.collector.thumbprint import extract_key_size
from apps.models import FetchRun, Snapshot, Source
from apps.public.algorithm_mix import (
    ALGORITHM_VIEWS,
    RSA_SIZE_UNKNOWN,
    SIGNING_KEY_KINDS,
    SIGNING_SIZE_VIEW,
    VERIFIED_SOA_STATUSES,
    measure_algorithm_families,
    signing_jwks,
    ssh_ciphers,
    tls_leaf_key,
)

NIST_KEY_GUIDANCE = (
    "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf#page=67"
)
NIST_DNSSEC_GUIDANCE = (
    "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-81r3.pdf#page=31"
)
NIST_AES_GUIDANCE = "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25"

METRICS = {
    "dnssec_published": ("DNSSEC · published keys", 112, NIST_DNSSEC_GUIDANCE),
    "dnssec_signing": ("DNSSEC · verified SOA signing", 112, NIST_DNSSEC_GUIDANCE),
    "oidc_keys": ("Sign-ins · published verification keys", 112, NIST_KEY_GUIDANCE),
    "tls_encryption": ("TLS · negotiated AES", 128, NIST_AES_GUIDANCE),
    "tls_leaf": ("TLS · leaf certificate keys", 112, NIST_KEY_GUIDANCE),
    "ssh_encryption": ("SSH · advertised AES", 128, NIST_AES_GUIDANCE),
}

_RSA_TIERS = ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80))
_CURVE_TIERS = {
    "P-224": 112,
    "P-256": 128,
    "P-384": 192,
    "P-521": 256,
    "Ed25519": 128,
    "Ed448": 192,
}
_DNSSEC_CURVES = {13: "P-256", 14: "P-384", 15: "Ed25519", 16: "Ed448"}
_DNSSEC_NAMED_CURVES = {
    "ECDSAP256SHA256": "P-256",
    "ECDSAP384SHA384": "P-384",
    "ED25519": "Ed25519",
    "ED448": "Ed448",
}
_AES_CIPHER = re.compile(r"(?:TLS_AES_|aes)(128|192|256)[_-]")


def _key_strength(
    key_type: str | None,
    size: int | None = None,
    curve: str | None = None,
) -> tuple[int, str] | None:
    if key_type == "RSA" and isinstance(size, int):
        bits = next((bits for minimum, bits in _RSA_TIERS if size >= minimum), None)
        return (bits, f"RSA-{size}") if bits else None
    if key_type in ("EC", "OKP") and curve in _CURVE_TIERS:
        label = f"ECDSA {curve}" if curve.startswith("P-") else curve
        return _CURVE_TIERS[curve], label
    return None


def _aes_strength(name: str | None) -> tuple[int, str] | None:
    match = _AES_CIPHER.match(name) if isinstance(name, str) else None
    return (int(match.group(1)), name) if match else None


def _dnssec_signer_strength(key: dict) -> tuple[int, str] | None:
    algorithm = key.get("algorithm")
    if algorithm in (8, 10):
        return _key_strength("RSA", size=key.get("rsa_size"))
    return _key_strength("EC", curve=_DNSSEC_CURVES.get(algorithm))


def _weakest_by_metric(groups: dict[str, list[tuple[int, str] | None]]) -> dict[str, Any]:
    result = {}
    for metric, measurements in groups.items():
        scores = sorted({score for score in measurements if score is not None})
        if not scores:
            continue
        bits = scores[0][0]
        label, reference, url = METRICS[metric]
        result[metric] = {
            "label": label,
            "bits": bits,
            "algorithms": [name for score, name in scores if score == bits],
            "options": [{"algorithm": name, "bits": score} for score, name in scores],
            "benchmark_bits": reference,
            "reference_url": url,
        }
    return result


def measure_strength(kind: str, snapshot: dict | None) -> dict[str, Any]:
    """Score known components only, retaining their evidence basis and individual tiers."""
    if not isinstance(snapshot, dict):
        return {}
    if kind == "dnssec_doh":
        signing = snapshot.get("soa_signing") or {}
        published = [
            _key_strength("RSA", size=size) for size in snapshot.get("rsa_key_sizes") or []
        ]
        published.extend(_dnssec_signer_strength(key) for key in snapshot.get("ksks") or [])
        published.extend(
            _key_strength("EC", curve=_DNSSEC_NAMED_CURVES.get(name))
            for name in snapshot.get("zsk_algorithms") or []
        )
        return _weakest_by_metric(
            {
                "dnssec_signing": [
                    _dnssec_signer_strength(key)
                    for key in signing.get("signers", [])
                    if signing.get("status") in VERIFIED_SOA_STATUSES
                ],
                "dnssec_published": published,
            }
        )
    if kind == "oidc_jwks":
        return _weakest_by_metric(
            {
                "oidc_keys": [
                    _key_strength(key.get("kty"), size=extract_key_size(key), curve=key.get("crv"))
                    for key in signing_jwks(snapshot)
                ]
            }
        )
    if kind == "tls_probe":
        return _weakest_by_metric(
            {
                "tls_encryption": [_aes_strength(snapshot.get("cipher_suite"))],
                "tls_leaf": [_key_strength(*tls_leaf_key(snapshot))],
            }
        )
    if kind == "ssh_kex":
        return _weakest_by_metric(
            {"ssh_encryption": [_aes_strength(cipher) for cipher in ssh_ciphers(snapshot)]}
        )
    return {}


def build_algorithm_mix(now: datetime, sources: list[Source]) -> dict:
    """Classify each endpoint's last check per day in one archive pass."""
    kinds = {kind for _, kind in ALGORITHM_VIEWS.values()}
    tracked = {source.id: source for source in sources if source.kind in kinds}
    by_kind = {
        kind: [source for source in tracked.values() if source.kind == kind] for kind in kinds
    }
    views = {
        SIGNING_SIZE_VIEW: (
            "Signing keys · family and key size",
            sum(len(by_kind[kind]) for kind in SIGNING_KEY_KINDS),
        ),
        **{key: (label, len(by_kind[kind])) for key, (label, kind) in ALGORITHM_VIEWS.items()},
    }
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=29)
    days = [(start + timedelta(days=i)).date().isoformat() for i in range(30)]
    day_index = {day: i for i, day in enumerate(days)}
    day = func.date(FetchRun.checked_at).label("day")
    latest = (
        db.session.query(
            FetchRun.source_id,
            FetchRun.snapshot_id,
            FetchRun.outcome,
            day,
            func.row_number()
            .over(
                partition_by=(FetchRun.source_id, day),
                order_by=(FetchRun.checked_at.desc(), FetchRun.id.desc()),
            )
            .label("daily_rank"),
        )
        .filter(
            FetchRun.source_id.in_(tracked),
            FetchRun.checked_at.between(start, now),
        )
        .subquery()
    )
    rows = (
        db.session.query(
            latest.c.day,
            latest.c.source_id,
            Snapshot.id,
            Snapshot.parsed_json,
        )
        .select_from(latest)
        .join(
            Snapshot,
            (latest.c.snapshot_id == Snapshot.id) & (Snapshot.source_id == latest.c.source_id),
        )
        .filter(latest.c.daily_rank == 1, latest.c.outcome != "error")
        .order_by(latest.c.source_id, latest.c.day)
    )
    allocations = {key: [Counter() for _ in days] for key in views}
    observed = {key: [0] * len(days) for key in views}
    size_members = [set() for _ in days]
    missing_sizes = [[] for _ in days]
    cached = {}
    for day, source_id, snap_id, snapshot in rows:
        source = tracked[source_id]
        index = day_index[str(day)]
        if snap_id not in cached:
            cached[snap_id] = measure_algorithm_families(source.kind, snapshot)
        families_by_view = cached[snap_id]
        for key, families in families_by_view.items():
            if families:
                if key == SIGNING_SIZE_VIEW:
                    if RSA_SIZE_UNKNOWN in families:
                        missing_sizes[index].append({"name": source.name, "slug": source.slug})
                        continue
                    size_members[index].add(source_id)
                observed[key][index] += 1
                weight = 1 / len(families)
                allocations[key][index].update(dict.fromkeys(families, weight))

    mix = {"days": days, "views": []}
    for key, (label, monitored) in views.items():
        families = sorted({family for day_counts in allocations[key] for family in day_counts})
        view = {
            "key": key,
            "label": label,
            "monitored": monitored,
            "observed": observed[key],
            "series": [
                {
                    "name": family,
                    "values": [
                        day_counts[family] / total * 100 if total else None
                        for day_counts, total in zip(allocations[key], observed[key], strict=True)
                    ],
                }
                for family in families
            ],
        }
        if key == SIGNING_SIZE_VIEW:
            view["missing_sizes"] = missing_sizes
            view["coverage_changed"] = [
                bool(
                    index
                    and members
                    and size_members[index - 1]
                    and members != size_members[index - 1]
                )
                for index, members in enumerate(size_members)
            ]
        mix["views"].append(view)
    return mix
