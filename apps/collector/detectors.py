"""Deterministic cryptographic escalation detectors & announced-migration ledger.

Implements Phase 1.5 detectors described in docs/signal-research.md:
1. Announced-migration ledger (`content/announced_migrations.yaml`) to prevent false L2/L3.
2. OIDC / JWKS structural & cadence detector (`assess_oidc_change`):
   - zero / short co-publication overlap on retired keys
   - RSA key-size jumps (e.g. 2048 -> >=3072)
   - ECC curve jumps / NIST->Edwards pivots
   - algorithm family exits & signing algorithm shifts
   - OIDC discovery algorithm list contraction/expansion & jwks_uri change
   - baseline-gated rotation cadence acceleration
3. SSH KEXINIT detector (`assess_ssh_kex_change`):
   - ML-KEM / sntrup761 rollbacks & PQ preference shifts
   - host-key family drops (RSA / Ed25519 / ECDSA)
   - AES-128 cipher drops & cipher preference flips
4. WebPKI JSON detector (`assess_webpki_change`):
   - OneCRL intermediate CA revocations
   - Chrome CT log rejections & abrupt removals
   - Let's Encrypt ACME profile additions/removals & CAA shifts
5. Cross-operator corroboration (`detect_cross_operator_corroboration`):
   - Groups matching shifts per feed and collapses shared organizations or infrastructure.
   - Drafts a major shift when at least two independent clusters report it.
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml
from flask import current_app, has_app_context

from apps import db
from apps.models import Event, FetchRun, ObservedKey, Source, utcnow
from apps.public.signals import get_source_dependency_tags, get_source_profile

DEFAULT_MIGRATIONS_PATH = (
    Path(__file__).resolve().parents[2] / "content" / "announced_migrations.yaml"
)

SIGNIFICANCE_RANK = {
    "routine": 0,
    "notable": 1,
    "watch": 2,
    "urgent": 3,
}

CURVE_STRENGTH = {
    "P-256": 256,
    "secp256k1": 256,
    "Ed25519": 256,
    "P-384": 384,
    "Ed448": 448,
    "P-521": 521,
}

NIST_CURVES = {"P-256", "P-384", "P-521"}
EDWARDS_CURVES = {"Ed25519", "Ed448"}

PQ_SSH_KEX_MARKERS = ("mlkem", "sntrup761")
MLKEM_MARKERS = ("mlkem",)
SNTRUP_MARKERS = ("sntrup761",)

CORROBORATION_TYPES = {
    "acme_profile_removed": "ACME profile withdrawals",
    "all_signing_keys_withdrawn": "abrupt signing-key withdrawals",
    "ct_log_rejected": "CT log rejections",
    "dnssec_algorithm_jump": "DNSSEC algorithm changes",
    "dnssec_algorithm_removed": "DNSSEC algorithm withdrawals",
    "dnssec_stripped": "DNSSEC trust withdrawals",
    "dnssec_ksk_zero_overlap": "abrupt DNSSEC KSK replacements",
    "dnssec_ds_removed": "DNSSEC parent DS withdrawals",
    "dnssec_chain_bogus": "DNSSEC validation failures",
    "dnssec_chain_unsigned": "DNSSEC trust withdrawals",
    "dnssec_soa_bogus": "DNSSEC validation failures",
    "dnssec_soa_unsigned": "DNSSEC trust withdrawals",
    "ecc_curve_jump": "signing key curve margin increases",
    "key_family_exit": "signing-key family withdrawals",
    "onecrl_revocation_added": "intermediate CA revocations",
    "rsa_key_size_jump": "RSA key-size margin increases",
    "ssh_aes128_drop": "AES-128 withdrawals",
    "ssh_pq_rollback": "post-quantum key exchange rollbacks",
    "tls_aes128_to_256": "AES-128 withdrawals",
    "tls_pq_rollback": "post-quantum key exchange rollbacks",
    "zero_overlap_withdrawal": "abrupt signing-key withdrawals",
}

# Legacy detector prose is generated from the evidence in these cases and has
# stable prefixes. Reuse it when valid older observations lack machine codes.
LEGACY_CORROBORATION_CODES = (
    ("Zero-overlap key withdrawal:", "zero_overlap_withdrawal"),
    ("Cryptographic family exit:", "key_family_exit"),
    ("RSA key-size margin jump", "rsa_key_size_jump"),
    ("ECC curve margin jump", "ecc_curve_jump"),
    ("Post-quantum SSH KEX removed/rolled back:", "ssh_pq_rollback"),
    ("ML-KEM demoted", "ssh_pq_rollback"),
    ("ML-KEM KEX demoted", "ssh_pq_rollback"),
    ("Post-quantum TLS KEX rolled back", "tls_pq_rollback"),
    ("DNSSEC algorithm jump/addition:", "dnssec_algorithm_jump"),
    ("DNSSEC records vanished", "dnssec_stripped"),
    ("CT log moved to 'rejected' state:", "ct_log_rejected"),
    ("ACME profile(s) removed:", "acme_profile_removed"),
)


def _elevate(current: str, candidate: str) -> str:
    if SIGNIFICANCE_RANK.get(candidate, 0) > SIGNIFICANCE_RANK.get(current, 0):
        return candidate
    return current


def _parse_utc_datetime(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def load_announced_migrations(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load announced cryptographic migration windows from YAML."""
    if path is None:
        if has_app_context() and current_app.config.get("ANNOUNCED_MIGRATIONS_PATH"):
            path = Path(current_app.config["ANNOUNCED_MIGRATIONS_PATH"])
        else:
            path = DEFAULT_MIGRATIONS_PATH
    else:
        path = Path(path)

    if not path.is_file():
        return []

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = raw.get("migrations") if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        return []

    normalised: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("id"):
            continue
        normalised.append(
            {
                "id": str(entry["id"]),
                "source_slugs": [str(s) for s in (entry.get("source_slugs") or [])],
                "change_types": [str(c).lower() for c in (entry.get("change_types") or [])],
                "algorithms": [str(a).lower() for a in (entry.get("algorithms") or [])],
                "window_start": _parse_utc_datetime(entry.get("window_start")),
                "window_end": _parse_utc_datetime(entry.get("window_end")),
                "title": str(entry.get("title") or entry["id"]),
                "reference_url": str(entry.get("reference_url") or ""),
                "notes": str(entry.get("notes") or ""),
                "expected_jwks_retirement": entry.get("expected_jwks_retirement") is True,
            }
        )
    return normalised


def match_announced_migration(
    source_slug: str,
    now: datetime,
    *,
    change_types: Iterable[str] | None = None,
    algorithms: Iterable[str] | None = None,
    migrations: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Return matching announced migration metadata if the change falls in an announced window."""
    ledger = migrations if migrations is not None else load_announced_migrations()
    if not ledger:
        return None

    obs_types = {str(c).lower() for c in (change_types or []) if c}
    obs_algs = {str(a).lower() for a in (algorithms or []) if a}

    for entry in ledger:
        slugs = entry.get("source_slugs") or []
        if slugs and "*" not in slugs and source_slug not in slugs:
            continue

        start = _parse_utc_datetime(entry.get("window_start"))
        end = _parse_utc_datetime(entry.get("window_end"))
        if start and now < start:
            continue
        if end and now > end:
            continue

        entry_types = {str(c).lower() for c in (entry.get("change_types") or [])}
        if entry_types and not (obs_types & entry_types):
            continue

        entry_algs = {str(a).lower() for a in (entry.get("algorithms") or [])}
        if entry_algs and not (obs_algs & entry_algs):
            continue

        return {
            "id": entry["id"],
            "title": entry["title"],
            "reference_url": entry.get("reference_url") or "",
            "notes": entry.get("notes") or "",
            "change_types": sorted(entry_types),
        }

    return None


def _alg_family_from_jwa(alg: str) -> str:
    upper = alg.upper()
    if upper.startswith(("RS", "PS")):
        return "RSA"
    if upper.startswith("ES"):
        return "EC"
    if upper.startswith("ED"):
        return "OKP"
    if "ML-DSA" in upper or "MLDSA" in upper:
        return "ML-DSA"
    if "SLH-DSA" in upper or "SLHDSA" in upper:
        return "SLH-DSA"
    return upper


def _check_cadence_acceleration(source: Source, now: datetime) -> tuple[str | None, str | None]:
    """Baseline-gated rotation cadence acceleration check.

    Stays quiet until >=4 prior rotations OR >=90 days of history (with >=2 prior rotations).
    Flags intervals < 0.25 * rolling_median and < 72h, or >=2 rotations in 72h when median > 72h.
    Counts confirmed rotations only: the collector lists a key under ``added``/``removed``
    once consecutive checks agree, and keeps pending, transient and reappeared keys apart.
    """
    first_ok = (
        FetchRun.query.filter(FetchRun.source_id == source.id, FetchRun.outcome != "error")
        .order_by(FetchRun.checked_at.asc(), FetchRun.id.asc())
        .first()
    )
    history_days = (now - first_ok.checked_at).days if first_ok else 0

    prior_changed_runs = (
        FetchRun.query.filter(
            FetchRun.source_id == source.id,
            FetchRun.outcome == "ok_changed",
            FetchRun.checked_at < now,
        )
        .order_by(FetchRun.checked_at.asc(), FetchRun.id.asc())
        .all()
    )
    rotation_times: list[datetime] = []
    for run in prior_changed_runs:
        summary = run.diff_summary or {}
        if summary.get("added") or summary.get("removed"):
            rotation_times.append(run.checked_at)

    if len(rotation_times) < 4 and not (history_days >= 90 and len(rotation_times) >= 2):
        return None, None

    intervals = [
        (rotation_times[i] - rotation_times[i - 1]).total_seconds()
        for i in range(1, len(rotation_times))
        if rotation_times[i] > rotation_times[i - 1]
    ]
    if not intervals:
        return None, None

    rolling_median_s = statistics.median(intervals)
    latest_interval_s = (now - rotation_times[-1]).total_seconds()
    window_72h_s = 72 * 3600
    rotations_in_72h = 1 + sum(
        1 for ts in rotation_times if 0 < (now - ts).total_seconds() <= window_72h_s
    )

    fast_ratio = rolling_median_s > 0 and latest_interval_s < (0.25 * rolling_median_s)
    under_72h = latest_interval_s < window_72h_s
    burst_72h = rotations_in_72h >= 2 and rolling_median_s > window_72h_s

    if (fast_ratio and under_72h) or burst_72h:
        sig = "watch" if rotations_in_72h >= 3 else "notable"
        median_days = rolling_median_s / 86400.0
        latest_hours = latest_interval_s / 3600.0
        reason = (
            f"Cadence acceleration: latest rotation interval {latest_hours:.1f}h "
            f"vs rolling median {median_days:.1f}d ({rotations_in_72h} rotation(s) in 72h)"
        )
        return sig, reason

    return None, None


def assess_oidc_change(
    source: Source,
    diff: dict[str, Any],
    prev_run: FetchRun | None,
    active_keys: list[ObservedKey],
    retired_keys: list[ObservedKey],
    now: datetime,
    *,
    migrations: list[dict[str, Any]] | None = None,
    detector_codes: set[str] | None = None,
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Evaluate an OIDC / JWKS diff and return (significance, reasons, announced_ref)."""
    significance = "routine"
    reasons: list[str] = []
    reason_codes: set[str] = set()
    involved_algs: set[str] = set()

    added = diff.get("added") or []
    removed = diff.get("removed") or []
    retained_count = int(diff.get("retained_count", 0))
    retained_tps = set(diff.get("retained_thumbprints") or [])

    def _is_enc(item: dict[str, Any]) -> bool:
        return str(item.get("use") or "").lower() == "enc"

    sig_added = [k for k in added if not _is_enc(k)]
    sig_removed = [k for k in removed if not _is_enc(k)]
    enc_added = [k for k in added if _is_enc(k)]
    enc_removed = [k for k in removed if _is_enc(k)]

    # 0. A key this collector cannot parse, or a retired key coming back
    unrecognised_types = sorted(
        {str(k.get("kty") or "unknown") for k in added if k.get("unrecognised")}
    )
    if unrecognised_types:
        significance = _elevate(significance, "notable")
        reason_codes.add("unrecognised_key_type")
        reasons.append(
            f"Unrecognised or malformed key published (kty: {', '.join(unrecognised_types)}); "
            "tracked by a fallback identifier because no RFC 7638 thumbprint applies."
        )
    reappeared = diff.get("reappeared") or []
    if reappeared:
        significance = _elevate(significance, "notable")
        reason_codes.add("retired_key_reappeared")
        reasons.append(f"{len(reappeared)} previously retired key(s) were published again.")

    for k in added + removed:
        if k.get("alg"):
            involved_algs.add(str(k["alg"]))
        if k.get("curve"):
            involved_algs.add(str(k["curve"]))
        if k.get("kty") == "RSA" and k.get("key_size"):
            involved_algs.add(f"RSA-{k['key_size']}")
        if k.get("kty"):
            involved_algs.add(str(k["kty"]))

    # 1. Zero or short co-publication overlap on retired signing keys
    if sig_removed:
        reason_codes.add("jwks_key_retirement")
        cache_max_age = diff.get("cache_max_age")
        if cache_max_age is None and prev_run is not None:
            cache_max_age = prev_run.cache_max_age

        retained_sig = [
            k
            for k in active_keys
            if k.thumbprint in retained_tps and (k.use or "sig").lower() != "enc"
        ]
        co_pub_s = diff.get("co_publication_seconds")
        if co_pub_s is None:
            if retained_count == 0:
                co_pub_s = 0.0
            elif retained_sig:
                co_pub_s = max(
                    max(0.0, (now - k.first_seen_at).total_seconds()) for k in retained_sig
                )

        # If monitoring history is still shorter than cache_max_age and at least one
        # retained signing key was already present at our initial baseline, its true
        # publication time is left-censored and cannot prove short overlap.
        overlap_left_censored = False
        if (
            cache_max_age is not None
            and cache_max_age > 0
            and retained_sig
            and source is not None
        ):
            first_ok = (
                FetchRun.query.filter(
                    FetchRun.source_id == source.id,
                    FetchRun.outcome != "error",
                )
                .order_by(FetchRun.checked_at.asc(), FetchRun.id.asc())
                .first()
            )
            if (
                first_ok is not None
                and (now - first_ok.checked_at).total_seconds() < cache_max_age
            ):
                baseline_cutoff = first_ok.checked_at + timedelta(seconds=60)
                if any(k.first_seen_at <= baseline_cutoff for k in retained_sig):
                    overlap_left_censored = True

        if diff.get("all_signing_keys_withdrawn"):
            significance = "urgent"
            reason_codes.add("all_signing_keys_withdrawn")
            reasons.append("The endpoint published an empty JWKS after advertising signing keys.")
        elif retained_count == 0 or (co_pub_s is not None and co_pub_s <= 0):
            significance = _elevate(significance, "watch")
            reason_codes.add("zero_overlap_withdrawal")
            reasons.append(
                "Zero-overlap key withdrawal: active signing key(s) removed with no previously "
                "published verification key remaining."
            )
        elif (
            not overlap_left_censored
            and co_pub_s is not None
            and cache_max_age is not None
            and cache_max_age > 0
            and co_pub_s < cache_max_age
        ):
            significance = _elevate(significance, "watch")
            reason_codes.add("short_co_publication_overlap")
            reasons.append(
                f"Short co-publication overlap ({int(co_pub_s)}s) below advertised "
                f"Cache-Control max-age ({int(cache_max_age)}s)."
            )

    if (enc_added or enc_removed) and not (sig_added or sig_removed):
        reason_codes.add("jwks_encryption_key_change")
        reasons.append(
            f"JWE encryption key set updated (added={len(enc_added)}, removed={len(enc_removed)}); "
            "signing keys unchanged."
        )

    # Build previous & current signing-key pools from active_keys + diff
    retained_active = [
        {
            "kty": k.kty,
            "key_size": k.key_size,
            "curve": k.curve,
            "alg": k.alg,
            "use": k.use,
        }
        for k in active_keys
        if k.thumbprint in retained_tps and (k.use or "sig").lower() != "enc"
    ]
    prev_pool = retained_active + list(sig_removed)
    curr_pool = retained_active + list(sig_added)

    # 2. RSA key-size jump (2048 -> >=3072) or size shift (signing keys)
    added_rsa_sizes = [
        int(k["key_size"]) for k in sig_added if k.get("kty") == "RSA" and k.get("key_size")
    ]
    prev_rsa_sizes = [
        int(k["key_size"]) for k in prev_pool if k.get("kty") == "RSA" and k.get("key_size")
    ]
    if added_rsa_sizes and prev_rsa_sizes:
        max_prev = max(prev_rsa_sizes)
        max_added = max(added_rsa_sizes)
        if max_prev <= 2048 and max_added >= 3072:
            significance = _elevate(significance, "notable")
            reason_codes.add("rsa_key_size_jump")
            reasons.append(f"RSA key-size margin jump ({max_prev}-bit -> {max_added}-bit).")
        elif set(added_rsa_sizes) != set(prev_rsa_sizes):
            significance = _elevate(significance, "notable")
            reason_codes.add("rsa_key_size_change")
            reasons.append(
                f"RSA key size changed ({sorted(set(prev_rsa_sizes))} -> "
                f"{sorted(set(added_rsa_sizes))})."
            )

    # 3. ECC curve jump (e.g. P-256 -> P-384 / P-521) or NIST -> Edwards pivot (signing keys)
    added_curves = {str(k["curve"]) for k in sig_added if k.get("curve")}
    prev_curves = {str(k["curve"]) for k in prev_pool if k.get("curve")}
    if added_curves and prev_curves and added_curves != prev_curves:
        max_prev_bits = max((CURVE_STRENGTH.get(c, 0) for c in prev_curves), default=0)
        max_added_bits = max((CURVE_STRENGTH.get(c, 0) for c in added_curves), default=0)
        if max_added_bits > max_prev_bits:
            significance = _elevate(significance, "notable")
            reason_codes.add("ecc_curve_jump")
            reasons.append(
                f"ECC curve margin jump ({', '.join(sorted(prev_curves))} -> "
                f"{', '.join(sorted(added_curves))})."
            )
        elif (prev_curves & NIST_CURVES) and (added_curves & EDWARDS_CURVES):
            significance = _elevate(significance, "notable")
            reason_codes.add("ecc_curve_pivot")
            reasons.append(
                f"ECC curve family pivot from NIST ({', '.join(sorted(prev_curves))}) "
                f"to Edwards ({', '.join(sorted(added_curves))})."
            )
        else:
            significance = _elevate(significance, "notable")
            reason_codes.add("ecc_curve_change")
            reasons.append(
                f"ECC curve changed ({', '.join(sorted(prev_curves))} -> "
                f"{', '.join(sorted(added_curves))})."
            )

    # 4. Key family exit / introduction & signing algorithm shift (signing keys)
    prev_families = {str(k["kty"]) for k in prev_pool if k.get("kty")}
    curr_families = {str(k["kty"]) for k in curr_pool if k.get("kty")}
    exited_families = sorted(prev_families - curr_families)
    introduced_families = sorted(curr_families - prev_families)

    if exited_families and curr_families:
        significance = _elevate(significance, "watch")
        reason_codes.add("key_family_exit")
        reasons.append(
            f"Cryptographic family exit: {', '.join(exited_families)} removed entirely "
            f"(remaining: {', '.join(sorted(curr_families))})."
        )
    if introduced_families and prev_families:
        significance = _elevate(significance, "notable")
        reason_codes.add("key_family_added")
        reasons.append(f"New cryptographic key family published: {', '.join(introduced_families)}.")

    added_algs = {str(k["alg"]) for k in sig_added if k.get("alg")}
    removed_algs = {str(k["alg"]) for k in sig_removed if k.get("alg")}
    prev_algs = {str(k["alg"]) for k in prev_pool if k.get("alg")}
    if added_algs and (added_algs - prev_algs or (removed_algs and added_algs != removed_algs)):
        significance = _elevate(significance, "notable")
        reason_codes.add("signing_alg_shift")
        reasons.append(
            f"Signing algorithm shift: added {', '.join(sorted(added_algs))}"
            + (f", removed {', '.join(sorted(removed_algs))}" if removed_algs else "")
            + "."
        )

    # 5. Discovery document algorithm contraction / expansion / jwks_uri change
    disc_diff = diff.get("discovery_diff")
    if isinstance(disc_diff, dict) and disc_diff.get("has_changes"):
        for field, change in (disc_diff.get("fields") or {}).items():
            f_added = change.get("added") or []
            f_removed = change.get("removed") or []
            f_after = change.get("after") or []
            involved_algs.update(f_added)
            involved_algs.update(f_removed)
            if f_removed:
                rem_fams = {_alg_family_from_jwa(a) for a in f_removed}
                after_fams = {_alg_family_from_jwa(a) for a in f_after}
                dropped_fams = rem_fams - after_fams
                if dropped_fams:
                    significance = _elevate(significance, "watch")
                    reason_codes.add("discovery_alg_family_exit")
                    reasons.append(
                        f"Discovery {field} dropped entire family "
                        f"{', '.join(sorted(dropped_fams))} (removed {', '.join(f_removed)})."
                    )
                else:
                    significance = _elevate(significance, "notable")
                    reason_codes.add("discovery_alg_contraction")
                    reasons.append(f"Discovery {field} removed {', '.join(f_removed)}.")
            if f_added:
                significance = _elevate(significance, "notable")
                reason_codes.add("discovery_alg_expansion")
                reasons.append(f"Discovery {field} added {', '.join(f_added)}.")

        if disc_diff.get("jwks_uri"):
            significance = _elevate(significance, "notable")
            reason_codes.add("discovery_jwks_uri_changed")
            uri_change = disc_diff["jwks_uri"]
            reasons.append(
                f"Discovery jwks_uri changed from {uri_change.get('before')} "
                f"to {uri_change.get('after')}."
            )

        if disc_diff.get("issuer"):
            significance = _elevate(significance, "notable")
            reason_codes.add("discovery_issuer_changed")
            issuer_change = disc_diff["issuer"]
            reasons.append(
                f"Discovery issuer changed from {issuer_change.get('before')} "
                f"to {issuer_change.get('after')}."
            )

    # 6. Baseline-gated cadence acceleration (only when JWKS keys rotated)
    if added or removed:
        cadence_sig, cadence_reason = _check_cadence_acceleration(source, now)
        if cadence_sig and cadence_reason:
            significance = _elevate(significance, cadence_sig)
            reason_codes.add("cadence_acceleration")
            reasons.append(cadence_reason)

    # 7. Announced-migration ledger check
    announced_ref = match_announced_migration(
        source.slug,
        now,
        change_types=reason_codes,
        algorithms=involved_algs,
        migrations=migrations,
    )
    if announced_ref is not None:
        withdrawal_codes = {"zero_overlap_withdrawal", "all_signing_keys_withdrawn"}
        requires_explicit_scope = withdrawal_codes & reason_codes
        allowed_codes = set(announced_ref.get("change_types") or [])
        if requires_explicit_scope <= allowed_codes:
            significance = "routine"
            reasons.append(
                f"Matches announced migration '{announced_ref['title']}' ({announced_ref['id']})."
            )
        else:
            announced_ref = None

    if detector_codes is not None:
        detector_codes.update(reason_codes)
    return significance, reasons, announced_ref


def _is_pq_ssh_kex(name: str) -> bool:
    low = name.lower()
    return any(m in low for m in PQ_SSH_KEX_MARKERS)


def _is_mlkem_ssh_kex(name: str) -> bool:
    low = name.lower()
    return any(m in low for m in MLKEM_MARKERS)


def _is_sntrup_ssh_kex(name: str) -> bool:
    low = name.lower()
    return any(m in low for m in SNTRUP_MARKERS)


def _hostkey_family(alg: str) -> str:
    low = alg.lower()
    if "rsa" in low:
        return "RSA"
    if "ed25519" in low or "ed448" in low:
        return "EdDSA"
    if "ecdsa" in low:
        return "ECDSA"
    return low


def assess_ssh_kex_change(
    source: Source,
    diff: dict[str, Any],
    now: datetime,
    *,
    migrations: list[dict[str, Any]] | None = None,
    detector_codes: set[str] | None = None,
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Evaluate an SSH_MSG_KEXINIT diff and return (significance, reasons, announced_ref)."""
    significance = "routine"
    reasons: list[str] = []
    reason_codes: set[str] = set()
    involved_algs: set[str] = set()

    lists_diff = diff.get("lists") or {}

    # 1. KEX algorithms: ML-KEM / sntrup761 rollback, preference shift, or PQ rollout
    kex = lists_diff.get("kex_algorithms")
    if kex:
        kex_added = kex.get("added") or []
        kex_removed = kex.get("removed") or []
        kex_before = kex.get("before") or []
        kex_after = kex.get("after") or []
        involved_algs.update(kex_added)
        involved_algs.update(kex_removed)

        pq_removed = [a for a in kex_removed if _is_pq_ssh_kex(a)]
        pq_added = [a for a in kex_added if _is_pq_ssh_kex(a)]

        if pq_removed:
            significance = _elevate(significance, "watch")
            reason_codes.add("ssh_pq_rollback")
            reasons.append(f"Post-quantum SSH KEX removed/rolled back: {', '.join(pq_removed)}.")
        if pq_added:
            significance = _elevate(significance, "notable")
            reason_codes.add("ssh_pq_added")
            reasons.append(f"Post-quantum SSH KEX added: {', '.join(pq_added)}.")

        if kex.get("top_changed"):
            before_top = kex_before[0] if kex_before else None
            after_top = kex_after[0] if kex_after else None
            if before_top:
                involved_algs.add(before_top)
            if after_top:
                involved_algs.add(after_top)
            if before_top and _is_mlkem_ssh_kex(before_top) and (
                not after_top or not _is_mlkem_ssh_kex(after_top)
            ):
                significance = _elevate(significance, "watch")
                reason_codes.add("ssh_pq_rollback")
                if after_top and _is_sntrup_ssh_kex(after_top):
                    reasons.append(
                        f"ML-KEM demoted in favor of non-lattice {after_top} "
                        f"(was {before_top})."
                    )
                else:
                    reasons.append(
                        f"ML-KEM KEX demoted from #1 preference ({before_top} -> {after_top})."
                    )
            else:
                significance = _elevate(significance, "notable")
                reason_codes.add("ssh_kex_reordered")
                reasons.append(f"Top SSH KEX preference changed: {before_top} -> {after_top}.")
        elif kex_removed or kex_added:
            reason_codes.add("ssh_alg_change")
            reasons.append(
                f"SSH KEX algorithms updated (added={len(kex_added)}, removed={len(kex_removed)})."
            )

    # 2. Host-key algorithms: RSA / Ed25519 / ECDSA drops
    host = lists_diff.get("server_host_key_algorithms")
    if host:
        h_added = host.get("added") or []
        h_removed = host.get("removed") or []
        h_before = host.get("before") or []
        h_after = host.get("after") or []
        involved_algs.update(h_added)
        involved_algs.update(h_removed)

        before_fams = {_hostkey_family(a) for a in h_before}
        after_fams = {_hostkey_family(a) for a in h_after}
        dropped_fams = sorted(before_fams - after_fams)
        if dropped_fams:
            significance = _elevate(significance, "watch")
            reason_codes.add("ssh_hostkey_family_drop")
            reasons.append(
                f"SSH host-key family dropped: {', '.join(dropped_fams)} "
                f"(removed {', '.join(h_removed)})."
            )
        elif h_removed:
            significance = _elevate(significance, "notable")
            reason_codes.add("ssh_hostkey_removed")
            reasons.append(f"SSH host-key algorithm(s) removed: {', '.join(h_removed)}.")
        elif host.get("top_changed"):
            significance = _elevate(significance, "notable")
            reason_codes.add("ssh_hostkey_reordered")
            reasons.append(
                f"Top SSH host-key preference changed: "
                f"{h_before[0] if h_before else None} -> {h_after[0] if h_after else None}."
            )
        elif h_added:
            reason_codes.add("ssh_alg_change")
            reasons.append(f"SSH host-key algorithm(s) added: {', '.join(h_added)}.")

    # 2b. The presented host key itself was replaced
    if diff.get("host_key_changed"):
        host_key = diff.get("host_key") or {}
        hk_before = host_key.get("before") or {}
        hk_after = host_key.get("after") or {}
        involved_algs.update(
            k for k in (hk_before.get("key_type"), hk_after.get("key_type")) if k
        )
        significance = _elevate(significance, "watch")
        reason_codes.add("ssh_hostkey_changed")
        reasons.append(
            f"SSH host key changed: {hk_before.get('key_type')} "
            f"{hk_before.get('fingerprint_sha256')} -> {hk_after.get('key_type')} "
            f"{hk_after.get('fingerprint_sha256')}."
        )
        if host_key.get("before_carried_forward"):
            reasons.append(
                "The host key could not be captured on the check(s) in between; the earlier "
                "fingerprint is the last captured value."
            )

    # 3. Symmetric ciphers (c2s & s2c): AES-128 drops & preference flips
    aes128_flagged = False
    cipher_flip_flagged = False
    for direction_key in (
        "encryption_algorithms_client_to_server",
        "encryption_algorithms_server_to_client",
    ):
        enc = lists_diff.get(direction_key)
        if not enc:
            continue
        e_added = enc.get("added") or []
        e_removed = enc.get("removed") or []
        e_before = enc.get("before") or []
        e_after = enc.get("after") or []
        involved_algs.update(e_added)
        involved_algs.update(e_removed)

        had_aes128 = any("aes128" in a.lower() for a in e_before)
        has_aes128 = any("aes128" in a.lower() for a in e_after)
        removed_aes128 = [a for a in e_removed if "aes128" in a.lower()]

        if had_aes128 and not has_aes128 and not aes128_flagged:
            aes128_flagged = True
            significance = _elevate(significance, "watch")
            reason_codes.add("ssh_aes128_drop")
            reasons.append(
                f"All AES-128 SSH ciphers dropped ({', '.join(removed_aes128)})."
            )
        elif removed_aes128 and not aes128_flagged:
            aes128_flagged = True
            significance = _elevate(significance, "notable")
            reason_codes.add("ssh_aes128_drop")
            reasons.append(f"AES-128 SSH cipher(s) removed: {', '.join(removed_aes128)}.")

        if enc.get("top_changed") and not cipher_flip_flagged:
            b_top = e_before[0] if e_before else ""
            a_top = e_after[0] if e_after else ""
            if "aes128" in b_top.lower() and (
                "aes256" in a_top.lower() or "chacha20" in a_top.lower()
            ):
                cipher_flip_flagged = True
                significance = _elevate(significance, "notable")
                reason_codes.add("ssh_cipher_preference_flip")
                reasons.append(f"Top SSH cipher flipped from {b_top} to {a_top}.")

    # 4. Announced migration check
    announced_ref = match_announced_migration(
        source.slug,
        now,
        change_types=reason_codes,
        algorithms=involved_algs,
        migrations=migrations,
    )
    if announced_ref is not None:
        significance = "routine"
        reasons.append(
            f"Matches announced migration '{announced_ref['title']}' ({announced_ref['id']})."
        )

    if detector_codes is not None:
        detector_codes.update(reason_codes)
    return significance, reasons, announced_ref


def assess_webpki_change(
    source: Source,
    diff: dict[str, Any],
    now: datetime,
    *,
    migrations: list[dict[str, Any]] | None = None,
    detector_codes: set[str] | None = None,
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Evaluate a WebPKI JSON/CSV diff and return (significance, reasons, announced_ref)."""
    significance = "routine"
    reasons: list[str] = []
    reason_codes: set[str] = set()
    involved_items: set[str] = set()

    # The diff names its own format; a new source never needs its slug listed here.
    raw_kind = str(diff.get("webpki_kind") or "").lower()
    kind = {
        "onecrl": "mozilla-onecrl",
        "ct-log-list": "ct_log_list",
        "acme-directory": "acme_directory",
        "ccadb-csv": "ccadb_csv",
    }.get(raw_kind, raw_kind)

    if kind == "mozilla-onecrl":
        added_recs = diff.get("added") or []
        removed_recs = diff.get("removed") or []
        if added_recs:
            reason_codes.add("onecrl_revocation_added")
            compromise_terms = ("compromise", "key", "breach", "emergency", "distrust")
            is_urgent_reason = any(
                any(term in str(r.get("why") or "").lower() for term in compromise_terms)
                for r in added_recs
            )
            significance = _elevate(significance, "watch" if is_urgent_reason else "notable")
            reasons.append(
                f"{source.name} added {len(added_recs)} intermediate/CA revocation record(s)."
            )
        if removed_recs:
            reason_codes.add("onecrl_revocation_removed")
            significance = _elevate(significance, "notable")
            reasons.append(
                f"{source.name} removed {len(removed_recs)} revocation record(s)."
            )

    elif kind == "ct_log_list":
        transitions = diff.get("state_transitions") or []
        added_logs = diff.get("added") or []
        removed_logs = diff.get("removed") or []

        rejected_transitions = [t for t in transitions if t.get("after") == "rejected"]
        rejected_added = [entry for entry in added_logs if entry.get("state") == "rejected"]
        if rejected_transitions or rejected_added:
            reason_codes.add("ct_log_rejected")
            significance = _elevate(significance, "watch")
            names = [
                t.get("description") or t.get("log_id")
                for t in rejected_transitions + rejected_added
            ]
            reasons.append(f"CT log moved to 'rejected' state: {', '.join(names[:5])}.")

        usable_removed = [entry for entry in removed_logs if entry.get("state") == "usable"]
        if usable_removed:
            reason_codes.add("ct_log_usable_removed")
            significance = _elevate(significance, "notable")
            reasons.append(
                f"{len(usable_removed)} previously usable CT log(s) removed from list."
            )

        # Multiple logs from the same operator leaving usable simultaneously
        op_exits: dict[str, int] = defaultdict(int)
        for t in transitions:
            if t.get("before") == "usable" and t.get("after") in ("retired", "rejected"):
                op_exits[str(t.get("operator") or "unknown")] += 1
        multi_ops = [op for op, count in op_exits.items() if count >= 2]
        if multi_ops:
            reason_codes.add("ct_log_multi_transition")
            significance = _elevate(significance, "notable")
            reasons.append(
                f"Multiple CT logs exited usable state for operator(s): {', '.join(multi_ops)}."
            )

        if transitions and not reasons:
            reason_codes.add("ct_log_state_transition")
            reasons.append(f"{len(transitions)} CT log lifecycle state transition(s) observed.")
        if added_logs and not rejected_added:
            reason_codes.add("ct_log_added")
            reasons.append(f"{len(added_logs)} new CT log(s) added to {source.name}.")

    elif kind == "acme_directory":
        profiles_added = diff.get("profiles_added") or {}
        profiles_removed = diff.get("profiles_removed") or {}
        profiles_changed = diff.get("profiles_changed") or {}
        caa_added = diff.get("caa_added") or []
        caa_removed = diff.get("caa_removed") or []
        endpoints_changed = diff.get("endpoints_changed") or {}

        involved_items.update(profiles_added.keys())
        involved_items.update(profiles_removed.keys())

        if profiles_removed:
            reason_codes.add("acme_profile_removed")
            significance = _elevate(significance, "notable")
            reasons.append(
                f"ACME profile(s) removed: {', '.join(sorted(profiles_removed.keys()))}."
            )
        if profiles_added:
            reason_codes.add("acme_profile_added")
            significance = _elevate(significance, "notable")
            reasons.append(
                f"ACME profile(s) added: {', '.join(sorted(profiles_added.keys()))}."
            )
        if profiles_changed:
            reason_codes.add("acme_profile_changed")
            reasons.append(
                f"ACME profile URL(s) updated: {', '.join(sorted(profiles_changed.keys()))}."
            )
        if caa_added or caa_removed:
            reason_codes.add("acme_caa_changed")
            significance = _elevate(significance, "notable")
            reasons.append(
                f"ACME CAA identities changed (added={caa_added}, removed={caa_removed})."
            )
        if endpoints_changed:
            reason_codes.add("acme_endpoint_changed")
            significance = _elevate(significance, "notable")
            ep_names = ", ".join(sorted(endpoints_changed.keys()))
            reasons.append(f"ACME directory endpoint(s) changed: {ep_names}.")

    elif kind == "ccadb_csv":
        # Both sides of the diff are counted on the diff's "as_of" day, so a certificate
        # passing its expiry date never appears here; every delta is an upstream edit.
        tracked_changes = diff.get("tracked_owner_changes") or {}
        roots_delta = int(diff.get("total_active_roots_delta") or 0)
        rev_delta = int(diff.get("revoked_unexpired_delta") or 0)
        root_algs_added = diff.get("root_key_algorithms_added") or []
        root_algs_removed = diff.get("root_key_algorithms_removed") or []

        involved_items.update(root_algs_added)
        involved_items.update(root_algs_removed)

        for owner, ch in sorted(tracked_changes.items()):
            r_before = int(ch.get("active_roots_before") or 0)
            r_after = int(ch.get("active_roots_after") or 0)
            rv_before = int(ch.get("revoked_unexpired_before") or 0)
            rv_after = int(ch.get("revoked_unexpired_after") or 0)
            if r_after < r_before:
                reason_codes.add("ccadb_root_removed")
                significance = _elevate(significance, "watch")
                reasons.append(
                    f"CCADB active root count dropped for {owner} ({r_before} -> {r_after})."
                )
            elif r_after > r_before:
                reason_codes.add("ccadb_root_added")
                significance = _elevate(significance, "notable")
                reasons.append(
                    f"CCADB active root count increased for {owner} ({r_before} -> {r_after})."
                )
            if rv_after > rv_before:
                delta_owner = rv_after - rv_before
                reason_codes.add("ccadb_intermediate_revoked")
                significance = _elevate(significance, "watch" if delta_owner >= 2 else "notable")
                reasons.append(
                    f"CCADB recorded +{delta_owner} revoked unexpired intermediate(s) "
                    f"for {owner} ({rv_before} -> {rv_after})."
                )

        if rev_delta > 0 and "ccadb_intermediate_revoked" not in reason_codes:
            reason_codes.add("ccadb_intermediate_revoked")
            significance = _elevate(significance, "watch" if rev_delta >= 3 else "notable")
            reasons.append(
                f"CCADB total revoked unexpired intermediates rose by +{rev_delta}."
            )
        if roots_delta < 0 and "ccadb_root_removed" not in reason_codes:
            reason_codes.add("ccadb_root_removed")
            significance = _elevate(significance, "notable")
            reasons.append(f"CCADB total active roots decreased by {abs(roots_delta)}.")
        elif roots_delta > 0 and "ccadb_root_added" not in reason_codes:
            reason_codes.add("ccadb_root_added")
            significance = _elevate(significance, "notable")
            reasons.append(f"CCADB total active roots increased by +{roots_delta}.")
        if root_algs_added:
            reason_codes.add("ccadb_root_alg_added")
            significance = _elevate(significance, "notable")
            reasons.append(
                f"CCADB active roots introduced new key algorithm(s): "
                f"{', '.join(root_algs_added)}."
            )
        if root_algs_removed:
            reason_codes.add("ccadb_root_alg_removed")
            significance = _elevate(significance, "notable")
            reasons.append(
                f"CCADB active roots retired key algorithm(s): {', '.join(root_algs_removed)}."
            )

    announced_ref = match_announced_migration(
        source.slug,
        now,
        change_types=reason_codes,
        algorithms=involved_items,
        migrations=migrations,
    )
    if announced_ref is not None:
        significance = "routine"
        reasons.append(
            f"Matches announced migration '{announced_ref['title']}' ({announced_ref['id']})."
        )

    if detector_codes is not None:
        detector_codes.update(reason_codes)
    return significance, reasons, announced_ref


def _is_pq_tls_kex(group: str) -> bool:
    low = group.lower()
    return "mlkem" in low or "kyber" in low


def assess_tls_change(
    source: Source,
    diff: dict[str, Any],
    now: datetime,
    *,
    migrations: list[dict[str, Any]] | None = None,
    detector_codes: set[str] | None = None,
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Evaluate a TLS 1.3 transport & leaf certificate diff."""
    significance = "routine"
    reasons: list[str] = []
    reason_codes: set[str] = set()
    involved_algs: set[str] = set()

    changes = diff.get("changes") or {}
    leaf_changes = diff.get("leaf_changes") or {}

    # 1. TLS protocol version changes
    if "tls_version" in changes:
        before_v = str(changes["tls_version"].get("before") or "")
        after_v = str(changes["tls_version"].get("after") or "")
        involved_algs.update(v for v in (before_v, after_v) if v)
        if "1.3" in before_v and "1.3" not in after_v:
            significance = _elevate(significance, "watch")
            reason_codes.add("tls_version_downgrade")
            reasons.append(f"TLS protocol downgraded from {before_v} to {after_v}.")
        else:
            significance = _elevate(significance, "notable")
            reason_codes.add("tls_version_changed")
            reasons.append(f"TLS protocol changed from {before_v} to {after_v}.")

    # 2. Negotiated TLS 1.3 KEX group (ML-KEM rollback vs PQ rollout)
    if "kex_group" in changes:
        before_kex = str(changes["kex_group"].get("before") or "")
        after_kex = str(changes["kex_group"].get("after") or "")
        involved_algs.update(g for g in (before_kex, after_kex) if g)
        if _is_pq_tls_kex(before_kex) and not _is_pq_tls_kex(after_kex):
            significance = _elevate(significance, "watch")
            reason_codes.add("tls_pq_rollback")
            reasons.append(
                f"Post-quantum TLS KEX rolled back from {before_kex} to classical {after_kex}."
            )
        elif not _is_pq_tls_kex(before_kex) and _is_pq_tls_kex(after_kex):
            significance = _elevate(significance, "notable")
            reason_codes.add("tls_pq_added")
            reasons.append(
                f"Post-quantum TLS KEX enabled: {before_kex} -> {after_kex}."
            )
        else:
            significance = _elevate(significance, "notable")
            reason_codes.add("tls_kex_changed")
            reasons.append(f"Negotiated TLS KEX group changed: {before_kex} -> {after_kex}.")
        if changes["kex_group"].get("before_carried_forward"):
            reasons.append(
                f"The KEX group could not be measured on the check(s) in between; {before_kex} "
                "is the last measured value."
            )

    # 3. Negotiated cipher suite (AES-128 -> AES-256 flip, etc.)
    if "cipher_suite" in changes:
        before_c = str(changes["cipher_suite"].get("before") or "")
        after_c = str(changes["cipher_suite"].get("after") or "")
        involved_algs.update(c for c in (before_c, after_c) if c)
        b_low = before_c.lower()
        a_low = after_c.lower()
        if "aes_128" in b_low and "aes_256" in a_low:
            significance = _elevate(significance, "watch")
            reason_codes.add("tls_aes128_to_256")
            reasons.append(
                f"TLS cipher suite flipped from AES-128 to AES-256 ({before_c} -> {after_c})."
            )
        else:
            significance = _elevate(significance, "notable")
            reason_codes.add("tls_cipher_changed")
            reasons.append(f"Negotiated TLS cipher suite changed: {before_c} -> {after_c}.")

    # 4. Leaf SPKI key family / size / curve jump
    if "public_key_type" in leaf_changes:
        before_t = str(leaf_changes["public_key_type"].get("before") or "")
        after_t = str(leaf_changes["public_key_type"].get("after") or "")
        involved_algs.update(t for t in (before_t, after_t) if t)
        significance = _elevate(significance, "watch")
        reason_codes.add("tls_leaf_key_family_changed")
        reasons.append(f"TLS leaf certificate key family changed: {before_t} -> {after_t}.")
        if after_t.startswith("unrecognised:"):
            reason_codes.add("tls_leaf_key_unrecognised")
            reasons.append(
                "The new leaf key algorithm is not one this collector can parse "
                f"(SPKI algorithm OID {after_t.partition(':')[2]})."
            )

    if "public_key_bits" in leaf_changes and "public_key_type" not in leaf_changes:
        before_b = leaf_changes["public_key_bits"].get("before")
        after_b = leaf_changes["public_key_bits"].get("after")
        if isinstance(before_b, int) and isinstance(after_b, int):
            if after_b > before_b:
                significance = _elevate(significance, "watch")
                reason_codes.add("tls_leaf_key_size_jump")
                reasons.append(
                    f"TLS leaf certificate key size jumped from {before_b}-bit to {after_b}-bit."
                )
            else:
                significance = _elevate(significance, "notable")
                reason_codes.add("tls_leaf_key_size_changed")
                reasons.append(
                    f"TLS leaf certificate key size changed from {before_b}-bit to {after_b}-bit."
                )

    if "public_key_curve" in leaf_changes and "public_key_type" not in leaf_changes:
        before_cv = str(leaf_changes["public_key_curve"].get("before") or "")
        after_cv = str(leaf_changes["public_key_curve"].get("after") or "")
        involved_algs.update(c for c in (before_cv, after_cv) if c)
        if CURVE_STRENGTH.get(after_cv, 0) > CURVE_STRENGTH.get(before_cv, 0):
            significance = _elevate(significance, "watch")
            reason_codes.add("tls_leaf_curve_jump")
            reasons.append(
                f"TLS leaf certificate ECDSA curve jumped: {before_cv} -> {after_cv}."
            )
        elif "tls_leaf_key_size_jump" not in reason_codes:
            significance = _elevate(significance, "notable")
            reason_codes.add("tls_leaf_curve_changed")
            reasons.append(
                f"TLS leaf certificate curve changed: {before_cv} -> {after_cv}."
            )

    if "issuer" in leaf_changes:
        before_iss = str(leaf_changes["issuer"].get("before") or "")
        after_iss = str(leaf_changes["issuer"].get("after") or "")
        significance = _elevate(significance, "notable")
        reason_codes.add("tls_issuer_changed")
        reasons.append(f"TLS leaf certificate issuer changed: {before_iss} -> {after_iss}.")

    if "signature_hash_algorithm" in leaf_changes:
        before_h = str(leaf_changes["signature_hash_algorithm"].get("before") or "")
        after_h = str(leaf_changes["signature_hash_algorithm"].get("after") or "")
        involved_algs.update(h for h in (before_h, after_h) if h)
        significance = _elevate(significance, "notable")
        reason_codes.add("tls_sig_hash_changed")
        reasons.append(f"TLS leaf certificate signature hash changed: {before_h} -> {after_h}.")

    announced_ref = match_announced_migration(
        source.slug,
        now,
        change_types=reason_codes,
        algorithms=involved_algs,
        migrations=migrations,
    )
    if announced_ref is not None:
        significance = "routine"
        reasons.append(
            f"Matches announced migration '{announced_ref['title']}' ({announced_ref['id']})."
        )

    if detector_codes is not None:
        detector_codes.update(reason_codes)
    return significance, reasons, announced_ref


def _dnssec_chain_status(
    diff: dict[str, Any], significance: str, reasons: list[str], reason_codes: set[str]
) -> str:
    """Vanished records, and a chain or SOA signature that stopped validating."""
    if bool(diff.get("dnssec_stripped")):
        significance = _elevate(significance, "watch")
        reason_codes.add("dnssec_stripped")
        reasons.append(
            f"DNSSEC records vanished for zone '{diff.get('zone')}': no DNSKEY or DS returned."
        )

    # Validation that stops succeeding is a finding in its own right. A move to
    # "indeterminate" is a collection gap and never sets these flags.
    for flag, field, code, what in (
        ("chain_degraded", "chain_status", "dnssec_chain", "DNSSEC chain of trust"),
        ("soa_signing_degraded", "soa_status", "dnssec_soa", "SOA signature"),
    ):
        after = diff.get(f"{field}_after")
        if diff.get(flag) and after in ("bogus", "unsigned"):
            significance = _elevate(significance, "watch")
            reason_codes.add(f"{code}_{after}")
            reasons.append(f"{what} went from {diff.get(f'{field}_before')} to {after}.")
    return significance


def _dnssec_algorithm_changes(
    diff: dict[str, Any],
    significance: str,
    reasons: list[str],
    reason_codes: set[str],
    involved_algs: set[str],
) -> str:
    """Algorithms added or removed, and a changed SOA signing profile."""
    algs_added = diff.get("algorithms_added") or []
    algs_removed = diff.get("algorithms_removed") or []
    involved_algs.update(algs_added)
    involved_algs.update(algs_removed)

    if algs_removed:
        significance = _elevate(significance, "watch")
        reason_codes.add("dnssec_algorithm_removed")
        reasons.append(
            f"DNSSEC algorithm(s) removed: {', '.join(algs_removed)} "
            f"(active now: {', '.join(diff.get('algorithms_after') or []) or 'none'})."
        )
    if algs_added:
        significance = _elevate(significance, "watch" if algs_removed else "notable")
        reason_codes.add("dnssec_algorithm_jump")
        reasons.append(
            f"DNSSEC algorithm jump/addition: {', '.join(algs_added)} added "
            f"(previously: {', '.join(diff.get('algorithms_before') or []) or 'none'})."
        )

    if diff.get("soa_signing_profile_changed"):
        significance = _elevate(significance, "notable")
        reason_codes.add("dnssec_soa_signing_profile_changed")
        before = diff["soa_signing_profiles_before"]
        after = diff["soa_signing_profiles_after"]
        involved_algs.update(profile.split(" ", 1)[0] for profile in (*before, *after))
        reasons.append(
            f"SOA signing ({diff.get('soa_status_after')}) changed from {', '.join(before)} "
            f"to {', '.join(after)}."
        )
    return significance


def _dnssec_counts(diff: dict[str, Any]) -> dict[str, int]:
    return {
        key: int(diff.get(key) or 0)
        for key in ("retained_ksk_count", "ds_count_before", "ds_count_after")
    }


def _dnssec_ksk_changes(
    diff: dict[str, Any],
    counts: dict[str, int],
    significance: str,
    reasons: list[str],
    reason_codes: set[str],
) -> str:
    ksks_added = diff.get("ksks_added") or []
    ksks_removed = diff.get("ksks_removed") or []
    retained_ksk_count = counts["retained_ksk_count"]

    if ksks_removed and retained_ksk_count == 0:
        significance = _elevate(significance, "watch")
        reason_codes.add("dnssec_ksk_zero_overlap")
        removed_tags = ", ".join(str(k.get("key_tag")) for k in ksks_removed)
        reasons.append(
            f"Zero-overlap DNSSEC KSK replacement: KSK(s) [{removed_tags}] removed with "
            "no retained prior KSK."
        )
    elif ksks_added or ksks_removed:
        significance = _elevate(significance, "notable")
        reason_codes.add("dnssec_ksk_replacement")
        reasons.append(
            f"DNSSEC KSK set changed (added={len(ksks_added)}, removed={len(ksks_removed)}, "
            f"retained={retained_ksk_count})."
        )
    return significance


def _dnssec_ds_changes(
    diff: dict[str, Any],
    counts: dict[str, int],
    significance: str,
    reasons: list[str],
    reason_codes: set[str],
) -> str:
    ds_added = diff.get("ds_added") or []
    ds_removed = diff.get("ds_removed") or []
    ds_count_before = counts["ds_count_before"]
    ds_count_after = counts["ds_count_after"]

    if ds_removed:
        if ds_count_before > 0 and ds_count_after == 0:
            significance = _elevate(significance, "watch")
            reason_codes.add("dnssec_ds_removed")
            reasons.append(
                f"All parent DS delegation records removed ({ds_count_before} -> 0)."
            )
        else:
            significance = _elevate(significance, "notable")
            reason_codes.add("dnssec_ds_removed")
            reasons.append(
                f"{len(ds_removed)} parent DS record(s) removed "
                f"({ds_count_before} -> {ds_count_after})."
            )
    if ds_added and not ds_removed:
        significance = _elevate(significance, "notable")
        reason_codes.add("dnssec_ds_added")
        reasons.append(f"{len(ds_added)} new parent DS record(s) published.")
    return significance


def _dnssec_ttl_drop(
    diff: dict[str, Any], significance: str, reasons: list[str], reason_codes: set[str]
) -> str:
    if bool(diff.get("emergency_ttl_drop")):
        significance = _elevate(significance, "watch")
        reason_codes.add("dnssec_emergency_ttl_drop")
        reasons.append(
            "Emergency DNSSEC TTL drop: signed original TTL fell from "
            f"{diff.get('min_ttl_before')}s to {diff.get('min_ttl_after')}s."
        )
    return significance


def assess_dnssec_change(
    source: Source,
    diff: dict[str, Any],
    now: datetime,
    *,
    migrations: list[dict[str, Any]] | None = None,
    detector_codes: set[str] | None = None,
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Evaluate a sovereign DNSSEC key, delegation, or observed signing change."""
    significance = "routine"
    reasons: list[str] = []
    reason_codes: set[str] = set()
    involved_algs: set[str] = set()
    counts = _dnssec_counts(diff)

    significance = _dnssec_chain_status(diff, significance, reasons, reason_codes)
    significance = _dnssec_algorithm_changes(
        diff, significance, reasons, reason_codes, involved_algs
    )
    significance = _dnssec_ksk_changes(diff, counts, significance, reasons, reason_codes)
    significance = _dnssec_ds_changes(diff, counts, significance, reasons, reason_codes)
    significance = _dnssec_ttl_drop(diff, significance, reasons, reason_codes)

    announced_ref = match_announced_migration(
        source.slug,
        now,
        change_types=reason_codes,
        algorithms=involved_algs,
        migrations=migrations,
    )
    if announced_ref is not None:
        significance = "routine"
        reasons.append(
            f"Matches announced migration '{announced_ref['title']}' ({announced_ref['id']})."
        )

    if detector_codes is not None:
        detector_codes.update(reason_codes)
    return significance, reasons, announced_ref


def _group_independent_clusters(events: list[Event]) -> list[dict[str, Any]]:
    """Group candidate events into components sharing operator_org or infra_cluster.

    Two clusters in the returned list are guaranteed to share NEITHER operator_org
    NOR infra_cluster.
    """
    items: list[tuple[Event, dict[str, str]]] = []
    for ev in events:
        if ev.source is None:
            continue
        tags = get_source_dependency_tags(ev.source.slug)
        items.append((ev, tags))

    n = len(items)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for i in range(n):
        for j in range(i + 1, n):
            ti, tj = items[i][1], items[j][1]
            if (
                ti["operator_org"] == tj["operator_org"]
                or ti["infra_cluster"] == tj["infra_cluster"]
            ):
                union(i, j)

    grouped: dict[int, list[tuple[Event, dict[str, str]]]] = defaultdict(list)
    for idx, pair in enumerate(items):
        grouped[find(idx)].append(pair)

    clusters: list[dict[str, Any]] = []
    for group in grouped.values():
        clusters.append(
            {
                "operator_orgs": sorted({t["operator_org"] for _, t in group}),
                "infra_clusters": sorted({t["infra_cluster"] for _, t in group}),
                "source_slugs": sorted({ev.source.slug for ev, _ in group if ev.source}),
                "operators": sorted({ev.source.operator for ev, _ in group if ev.source}),
                "event_ids": sorted({ev.id for ev, _ in group}),
                "events": [ev for ev, _ in group],
            }
        )
    return clusters


def _corroboration_types(diff_data: dict[str, Any]) -> set[str]:
    codes = diff_data.get("detector_codes")
    if codes is None:
        reasons = diff_data.get("detector_reasons") or []
        codes = {
            code for prefix, code in LEGACY_CORROBORATION_CODES
            if any(reason.startswith(prefix) for reason in reasons)
        }
    return {CORROBORATION_TYPES[code] for code in codes if code in CORROBORATION_TYPES}


def detect_cross_operator_corroboration(
    now: datetime | None = None,
    window_hours: int = 72,
) -> list[Event]:
    """Draft a major shift when independent operators show the same type of change."""
    now = now or utcnow()
    cutoff = now - timedelta(hours=window_hours)

    recent_events = (
        Event.query.filter(
            Event.observed_at.between(cutoff, now),
            Event.status.in_(("draft", "published")),
            Event.significance.in_(("notable", "watch", "urgent")),
            Event.source_id.isnot(None),
        )
        .order_by(Event.observed_at.asc(), Event.id.asc())
        .all()
    )

    by_shift: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in recent_events:
        diff_data = ev.diff_data or {}
        if diff_data.get("announced") is True or diff_data.get("expected_rotation_overdue") is True:
            continue
        # Only confirmed, standing changes can corroborate each other.
        if any(diff_data.get(flag) for flag in ("unconfirmed", "reverted", "retracted")):
            continue
        if ev.source and get_source_profile(ev.source.slug).get("is_control"):
            continue
        for shift_type in _corroboration_types(diff_data):
            by_shift[ev.feed, shift_type].append(ev)

    l3_events: list[Event] = []
    dirty = False

    for (feed, shift_type), feed_events in sorted(by_shift.items()):
        clusters = _group_independent_clusters(feed_events)
        if len(clusters) < 2:
            continue

        all_event_ids = sorted({ev.id for c in clusters for ev in c["events"]})
        all_source_slugs = sorted({slug for c in clusters for slug in c["source_slugs"]})
        all_operators = sorted({op for c in clusters for op in c["operators"]})

        # Each independent shift keeps its own editorial draft.
        existing_l3 = (
            Event.query.filter(
                Event.source_id.is_(None),
                Event.feed == feed,
                Event.significance == "urgent",
                Event.status.in_(("draft", "published")),
                Event.observed_at.between(cutoff, now),
                Event.diff_data["shift_type"].as_string() == shift_type,
            )
            .order_by(Event.observed_at.desc(), Event.id.desc())
            .first()
        )

        cluster_summary = [
            {
                "operator_orgs": c["operator_orgs"],
                "infra_clusters": c["infra_clusters"],
                "source_slugs": c["source_slugs"],
                "event_ids": c["event_ids"],
            }
            for c in clusters
        ]
        corroboration_payload = {
            "corroboration": True,
            "window_hours": window_hours,
            "feed": feed,
            "shift_type": shift_type,
            "independent_cluster_count": len(clusters),
            "clusters": cluster_summary,
            "event_ids": all_event_ids,
            "source_slugs": all_source_slugs,
        }

        title = (
            f"Corroborated {shift_type} across {len(clusters)} independent operators "
            f"({', '.join(all_operators[:4])})"
        )
        summary = (
            f"{len(clusters)} independent operator/infrastructure clusters "
            f"({', '.join(all_operators)}) recorded unannounced {shift_type} "
            f"in the {feed} feed within a {window_hours}-hour window."
        )
        body_lines = [
            "Automated cross-operator corroboration detected at "
            f"{now.strftime('%Y-%m-%d %H:%M UTC')}.",
            f"Independent clusters ({len(clusters)}):",
        ]
        for c in clusters:
            body_lines.append(
                f"- org={','.join(c['operator_orgs'])} "
                f"cluster={','.join(c['infra_clusters'])} "
                f"sources={','.join(c['source_slugs'])} "
                f"events={c['event_ids']}"
            )
        body = "\n".join(body_lines)

        if existing_l3 is not None:
            if existing_l3.status == "draft":
                existing_l3.title = title[:255]
                existing_l3.summary = summary
                existing_l3.body = body
                existing_l3.diff_data = corroboration_payload
                existing_l3.updated_at = now
                dirty = True
            l3_event = existing_l3
        else:
            slug_base = f"{now.strftime('%Y-%m-%d')}-corroborated-{feed}"
            slug = slug_base
            suffix = 2
            while Event.query.filter_by(slug=slug).first() is not None:
                slug = f"{slug_base}-{suffix}"
                suffix += 1

            l3_event = Event(
                slug=slug,
                source_id=None,
                feed=feed,
                status="draft",
                significance="urgent",
                title=title[:255],
                summary=summary,
                body=body,
                uncertainty_note=(
                    "Automated cross-operator corroboration candidate pending human review. "
                    "Verify whether an unrecorded shared vendor dependency, library advisory, "
                    "or coordinated maintenance notice explains these parallel shifts."
                ),
                official_links=[],
                diff_data=corroboration_payload,
                observed_at=now,
            )
            db.session.add(l3_event)
            db.session.flush()
            dirty = True

        # Retain the first associated candidate for a draft that has several changes.
        for c in clusters:
            for ev in c["events"]:
                if ev.status == "draft":
                    updated_diff = dict(ev.diff_data or {})
                    if not updated_diff.get("corroboration_candidate_slug"):
                        updated_diff["corroboration_candidate_slug"] = l3_event.slug
                        ev.diff_data = updated_diff
                        dirty = True

        l3_events.append(l3_event)

    if dirty:
        db.session.commit()

    return l3_events
