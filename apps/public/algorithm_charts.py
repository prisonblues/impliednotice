"""Algorithm posture and post-quantum transport history for the chart API."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from apps import db
from apps.collector.thumbprint import extract_key_size
from apps.models import FetchRun, Snapshot, Source
from apps.public.algorithm_mix import negotiated_tls_group, tls_leaf_key
from apps.public.helpers import DNSSEC_ALG_NAMES, _dt_to_ms

_PQ_KEX_TOKENS: tuple[str, ...] = ("mlkem", "ml-kem", "kyber", "sntrup", "frodokem")
_TRANSPORT_KINDS = {"tls_probe": "tls", "ssh_kex": "ssh"}
_ASYM_BUCKETS: tuple[str, ...] = (
    "ECDSA P-256",
    "ECDSA P-384+",
    "Ed25519",
    "RSA-2048",
    "RSA-3072/4096",
    "RSA (size unknown)",
    "Other",
)


def _classify_key_family(
    kty: str | None,
    key_size: int | None,
    curve: str | None,
) -> str:
    k = (kty or "").upper()
    c = (curve or "").lower().replace("_", "-")
    if "ED25519" in k or "ED448" in k or "ed25519" in c or "ed448" in c:
        return "Ed25519"
    if k in ("EC", "ECDSA"):
        if any(tok in c for tok in ("384", "521", "512")) or (key_size and key_size >= 384):
            return "ECDSA P-384+"
        if any(tok in c for tok in ("256", "secp256", "prime256")) or (
            key_size and key_size == 256
        ):
            return "ECDSA P-256"
        return "ECDSA P-256"
    if k == "RSA":
        if key_size and key_size >= 3072:
            return "RSA-3072/4096"
        if key_size == 2048:
            return "RSA-2048"
        return "RSA (size unknown)" if not key_size else "Other"
    return "Other"


def _classify_dnssec_alg_family(alg_name: str) -> str:
    upper = alg_name.upper()
    if "ECDSAP256" in upper:
        return "ECDSA P-256"
    if "ECDSAP384" in upper:
        return "ECDSA P-384+"
    if "ED25519" in upper or "ED448" in upper:
        return "Ed25519"
    if "RSA" in upper:
        return "RSA (size unknown)"
    return "Other"


def _transport_has_hybrid(kind: str, snapshot: dict | None) -> bool | None:
    if not isinstance(snapshot, dict):
        return None
    if kind == "tls_probe":
        # A carried-forward group is the last known value, not what this check measured.
        if (snapshot.get("carried_forward") or {}).get("kex_group"):
            return None
        group = negotiated_tls_group(snapshot)
        algorithms = [group] if group else []
    else:
        algorithms = snapshot.get("kex_algorithms") or []
    if not algorithms:
        return None
    return any(
        token in str(algorithm).lower()
        for algorithm in algorithms
        for token in _PQ_KEX_TOKENS
    )


def _transport_state(sample_id: int | None, by_snapshot: dict[int, bool | None]) -> str:
    hybrid = by_snapshot.get(sample_id)
    if hybrid is None:
        return "not_measured"
    return "hybrid" if hybrid else "classical"


def _build_algorithm_history(now: datetime, sources: list[Source]) -> dict[str, Any]:
    """One state per transport endpoint per interval, taken from its latest check.

    An interval without a check stays ``None``. A failed check, or one that could not
    measure the key exchange, is ``not_measured``.
    """
    hour_ms, day_ms = 3_600_000, 86_400_000
    windows = {"hourly": (hour_ms, 48), "daily": (day_ms, 30)}
    now_ms = _dt_to_ms(now)
    starts = {
        name: (now_ms // step - count + 1) * step
        for name, (step, count) in windows.items()
    }
    transport = {source.id: source for source in sources if source.kind in _TRANSPORT_KINDS}
    start = datetime.fromtimestamp(starts["daily"] / 1000, tz=timezone.utc).replace(tzinfo=None)
    runs = (
        db.session.query(
            FetchRun.source_id,
            FetchRun.checked_at,
            FetchRun.outcome,
            FetchRun.snapshot_id,
        )
        .filter(FetchRun.source_id.in_(transport), FetchRun.checked_at.between(start, now))
        .order_by(FetchRun.checked_at, FetchRun.id)
        .yield_per(500)
    )
    samples = {name: defaultdict(dict) for name in windows}
    for source_id, checked_at, outcome, snapshot_id in runs:
        sample_id = snapshot_id if outcome != "error" else None
        checked_ms = _dt_to_ms(checked_at)
        for name, (step, _count) in windows.items():
            if checked_ms >= starts[name]:
                samples[name][source_id][(checked_ms // step) * step] = sample_id

    sample_ids = {
        sample_id
        for by_source in samples.values()
        for intervals in by_source.values()
        for sample_id in intervals.values()
        if sample_id is not None
    }
    by_snapshot = {
        sample_id: _transport_has_hybrid(transport[source_id].kind, snapshot)
        for sample_id, source_id, snapshot in db.session.query(
            Snapshot.id, Snapshot.source_id, Snapshot.parsed_json
        ).filter(Snapshot.id.in_(sample_ids), Snapshot.source_id.in_(transport))
    }

    times = {
        name: [starts[name] + offset * step for offset in range(count)]
        for name, (step, count) in windows.items()
    }
    endpoints = [
        {
            "slug": source.slug,
            "name": source.name,
            "protocol": _TRANSPORT_KINDS[source.kind],
            **{
                name: [
                    _transport_state(samples[name][source.id][time_ms], by_snapshot)
                    if time_ms in samples[name][source.id]
                    else None
                    for time_ms in times[name]
                ]
                for name in windows
            },
        }
        for source in sorted(
            transport.values(), key=lambda item: (item.kind != "tls_probe", item.name.lower())
        )
    ]
    return {
        **{
            name: {"step_ms": step, "times": times[name]}
            for name, (step, _count) in windows.items()
        },
        "endpoints": endpoints,
    }


def _build_algorithm_posture_payload(summaries: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute live PQ transport KEX and asymmetric key family counts across enabled sources."""
    pq_sources: list[tuple[str, str]] = []
    classical_sources: list[tuple[str, str]] = []

    asym_sources: dict[str, list[tuple[str, str]]] = {b: [] for b in _ASYM_BUCKETS}
    asym_seen: dict[str, set[str]] = {b: set() for b in _ASYM_BUCKETS}
    asym_key_counts: Counter[str] = Counter()
    classified_asym_slugs: set[str] = set()

    def _record_asym(bucket: str, slug: str, name: str) -> None:
        asym_key_counts[bucket] += 1
        classified_asym_slugs.add(slug)
        if slug not in asym_seen[bucket]:
            asym_seen[bucket].add(slug)
            asym_sources[bucket].append((slug, name))

    for item in summaries:
        src = item["source"]
        latest_ok = item["latest_ok"]
        snap_json = (
            latest_ok.snapshot.parsed_json
            if (
                latest_ok
                and latest_ok.snapshot
                and isinstance(latest_ok.snapshot.parsed_json, dict)
            )
            else None
        )

        if src.kind in _TRANSPORT_KINDS:
            hybrid = _transport_has_hybrid(src.kind, snap_json)
            if hybrid is not None:
                (pq_sources if hybrid else classical_sources).append((src.slug, src.name))

        if src.kind == "tls_probe" and snap_json:
            l_type, l_bits, l_curve = tls_leaf_key(snap_json)
            if l_type:
                bucket = _classify_key_family(
                    str(l_type),
                    int(l_bits) if isinstance(l_bits, int) else None,
                    str(l_curve) if l_curve else None,
                )
                _record_asym(bucket, src.slug, src.name)

        elif src.kind == "oidc_jwks" and item["active_keys"]:
            for key in item["active_keys"]:
                size = key.key_size
                if key.kty == "RSA" and size is None:
                    try:
                        size = extract_key_size(key.jwk_public_json)
                    except (TypeError, ValueError):
                        pass
                bucket = _classify_key_family(key.kty, size, key.curve)
                _record_asym(bucket, src.slug, src.name)

        elif src.kind == "dnssec_doh" and snap_json:
            rsa_sizes = snap_json.get("rsa_key_sizes") or []
            for size in rsa_sizes:
                _record_asym(_classify_key_family("RSA", size, None), src.slug, src.name)
            algs = snap_json.get("algorithms") or snap_json.get("algorithm_names") or []
            if not algs and isinstance(snap_json.get("dnskeys"), list):
                for entry in snap_json["dnskeys"]:
                    if not isinstance(entry, dict):
                        continue
                    a_name = entry.get("algorithm_name")
                    if not a_name:
                        raw_a = entry.get("algorithm")
                        if isinstance(raw_a, int):
                            a_name = DNSSEC_ALG_NAMES.get(raw_a, f"ALG-{raw_a}")
                        elif raw_a:
                            a_name = str(raw_a)
                    if a_name:
                        algs.append(a_name)
            for alg_val in algs:
                alg_str = (
                    DNSSEC_ALG_NAMES.get(alg_val, str(alg_val))
                    if isinstance(alg_val, int)
                    else str(alg_val)
                )
                bucket = _classify_dnssec_alg_family(alg_str)
                if bucket != "RSA (size unknown)" or not rsa_sizes:
                    _record_asym(bucket, src.slug, src.name)

    transport_total = len(pq_sources) + len(classical_sources)
    pq_pct = round((len(pq_sources) / transport_total) * 100.0, 1) if transport_total else 0.0

    transport_kex = [
        {
            "key": "pq_hybrid",
            "label": "PQ Hybrid (ML-KEM / sntrup)",
            "count": len(pq_sources),
            "slugs": [s for s, _ in pq_sources],
            "names": [n for _, n in pq_sources],
        },
        {
            "key": "classical",
            "label": "Classical (X25519 / ECDHE)",
            "count": len(classical_sources),
            "slugs": [s for s, _ in classical_sources],
            "names": [n for _, n in classical_sources],
        },
    ]

    asymmetric_keys = [
        {
            "label": b,
            "count": len(asym_sources[b]),
            "key_count": asym_key_counts[b],
            "slugs": [s for s, _ in asym_sources[b]],
            "names": [n for _, n in asym_sources[b]],
        }
        for b in _ASYM_BUCKETS
    ]

    return {
        "transport_kex": transport_kex,
        "asymmetric_keys": asymmetric_keys,
        "pq_transport_count": len(pq_sources),
        "classical_transport_count": len(classical_sources),
        "transport_total": transport_total,
        "pq_transport_pct": pq_pct,
        "asymmetric_authorities": len(classified_asym_slugs),
    }
