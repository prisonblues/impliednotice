"""Plain-English headline metric for a source's latest snapshot, per collector kind."""

from typing import Any

from apps.models import FetchRun, ObservedKey, Source, utcnow
from apps.public.helpers import DNSSEC_ALG_NAMES


def _format_tls_probe_metric(snap_json: dict[str, Any] | None) -> tuple[str, str, str]:
    """Format negotiated TLS version, KEX group/cipher, and leaf key shape."""
    if not snap_json:
        return ("TLS Negotiated", "—", "awaiting probe")

    tls_ver = str(
        snap_json.get("tls_version")
        or snap_json.get("protocol")
        or snap_json.get("version")
        or "TLS"
    )
    kex_group = (
        snap_json.get("kex_group")
        or snap_json.get("key_exchange_group")
        or snap_json.get("named_group")
        or snap_json.get("group")
    )
    raw_cipher = snap_json.get("cipher") or snap_json.get("cipher_suite")
    if isinstance(raw_cipher, dict):
        cipher = raw_cipher.get("name") or raw_cipher.get("cipher")
    elif isinstance(raw_cipher, (list, tuple)) and raw_cipher:
        cipher = raw_cipher[0]
    else:
        cipher = raw_cipher

    leaf = snap_json.get("leaf_cert") or snap_json.get("leaf") or {}
    if not isinstance(leaf, dict):
        leaf = {}
    leaf_type = (
        snap_json.get("leaf_key_type")
        or leaf.get("public_key_type")
        or leaf.get("key_type")
        or leaf.get("kty")
    )
    leaf_size = (
        snap_json.get("leaf_key_size")
        or leaf.get("public_key_bits")
        or leaf.get("key_size")
        or leaf.get("bits")
    )
    leaf_curve = (
        snap_json.get("leaf_curve")
        or leaf.get("public_key_curve")
        or leaf.get("curve")
    )

    leaf_label = ""
    if leaf_type:
        lt = str(leaf_type)
        if leaf_curve:
            leaf_label = f"{lt} {leaf_curve}"
        elif leaf_size:
            leaf_label = f"{lt}-{leaf_size}"
        else:
            leaf_label = lt

    if kex_group:
        primary = f"{tls_ver} · {kex_group}"
        detail_parts = [str(cipher)] if cipher else []
    elif cipher:
        primary = f"{tls_ver} · {cipher}"
        detail_parts = []
    else:
        primary = tls_ver
        detail_parts = []

    if leaf_label:
        detail_parts.append(f"leaf {leaf_label}")

    return ("TLS Negotiated", primary, " · ".join(detail_parts))


def _format_dnssec_metric(snap_json: dict[str, Any] | None) -> tuple[str, str, str]:
    """Format DNSKEY algorithm names (e.g. RSASHA256 / ECDSAP256SHA256) and KSK/ZSK counts."""
    if not snap_json:
        return ("DNSKEY", "—", "awaiting query")

    raw_keys = snap_json.get("dnskeys") or snap_json.get("keys") or []
    alg_names: list[str] = []
    seen_algs: set[str] = set()
    ksk_count = 0
    zsk_count = 0

    if isinstance(raw_keys, list) and raw_keys:
        for entry in raw_keys:
            if not isinstance(entry, dict):
                continue
            flags = entry.get("flags")
            role = str(entry.get("role") or entry.get("key_type") or "").upper()
            if flags == 257 or role == "KSK" or entry.get("is_ksk") is True:
                ksk_count += 1
            elif flags == 256 or role == "ZSK" or entry.get("is_ksk") is False:
                zsk_count += 1

            alg_name = entry.get("algorithm_name") or entry.get("alg_name")
            if not alg_name:
                raw_alg = entry.get("algorithm") or entry.get("alg")
                if isinstance(raw_alg, int):
                    alg_name = DNSSEC_ALG_NAMES.get(raw_alg, f"ALG-{raw_alg}")
                elif isinstance(raw_alg, str) and raw_alg.isdigit():
                    alg_num = int(raw_alg)
                    alg_name = DNSSEC_ALG_NAMES.get(alg_num, f"ALG-{alg_num}")
                elif raw_alg:
                    alg_name = str(raw_alg)
            if alg_name and str(alg_name) not in seen_algs:
                seen_algs.add(str(alg_name))
                alg_names.append(str(alg_name))

    if not alg_names:
        pre_algs = snap_json.get("algorithm_names") or snap_json.get("algorithms") or []
        if isinstance(pre_algs, list):
            for a in pre_algs:
                if isinstance(a, int):
                    name = DNSSEC_ALG_NAMES.get(a, f"ALG-{a}")
                elif isinstance(a, str) and a.isdigit():
                    name = DNSSEC_ALG_NAMES.get(int(a), f"ALG-{a}")
                else:
                    name = str(a)
                if name and name not in seen_algs:
                    seen_algs.add(name)
                    alg_names.append(name)

    if ksk_count == 0 and isinstance(snap_json.get("ksk_count"), int):
        ksk_count = snap_json["ksk_count"]
    if zsk_count == 0 and isinstance(snap_json.get("zsk_count"), int):
        zsk_count = snap_json["zsk_count"]

    value = ", ".join(alg_names) if alg_names else f"{len(raw_keys)} keys"
    detail_parts = [f"{ksk_count} KSK · {zsk_count} ZSK"]
    ttl = snap_json.get("min_ttl") if snap_json.get("min_ttl") is not None else snap_json.get("ttl")
    if isinstance(ttl, int):
        detail_parts.append(f"TTL {ttl}s")
    return ("DNSKEY", value, " · ".join(detail_parts))


def _format_source_metric(
    source: Source,
    active_keys: list[ObservedKey],
    key_shapes: list[str],
    latest_ok: FetchRun | None,
) -> tuple[str, str, str]:
    """Build a kind-appropriate primary metric (OIDC, SSH, TLS, DNSSEC, or WebPKI)."""
    if source.kind == "oidc_jwks":
        return (
            "Active Keys",
            str(len(active_keys)),
            ", ".join(key_shapes) if key_shapes else "awaiting snapshot",
        )

    snap_json = (
        latest_ok.snapshot.parsed_json
        if (latest_ok and latest_ok.snapshot and isinstance(latest_ok.snapshot.parsed_json, dict))
        else None
    )
    if source.kind == "ssh_kex":
        if not snap_json:
            return ("Preferred KEX", "—", "awaiting probe")
        kex = snap_json.get("kex_algorithms") or []
        top_kex = kex[0] if kex else "unknown"
        pq_present = [k for k in kex if "mlkem" in k.lower() or "sntrup" in k.lower()]
        detail = f"PQ: {', '.join(pq_present[:2])}" if pq_present else "no PQ KEX advertised"
        return ("Top KEX", top_kex, detail)

    if source.kind == "tls_probe":
        return _format_tls_probe_metric(snap_json)

    if source.kind == "dnssec_doh":
        return _format_dnssec_metric(snap_json)

    if source.kind in ("webpki_json", "webpki_csv"):
        if not snap_json:
            return ("Observed State", "—", "awaiting fetch")
        kind = snap_json.get("webpki_kind")
        if kind == "mozilla-onecrl":
            return (
                "OneCRL Entries",
                str(snap_json.get("record_count", 0)),
                f"{snap_json.get('enabled_count', 0)} enabled revocations",
            )
        if kind in ("chrome-ct-logs", "ct_log_list"):
            counts = snap_json.get("state_counts") or {}
            return (
                "CT Logs",
                f"{counts.get('usable', 0)} usable",
                f"readonly={counts.get('readonly', 0)} · rejected={counts.get('rejected', 0)}",
            )
        if kind in ("letsencrypt-acme", "acme_directory"):
            profiles = sorted((snap_json.get("profiles") or {}).keys())
            caa = snap_json.get("caa_identities") or []
            if profiles:
                return ("ACME Profiles", str(len(profiles)), ", ".join(profiles))
            return (
                "ACME Directory",
                f"{len(snap_json.get('endpoints') or {})} endpoints",
                f"CAA: {', '.join(caa[:2])}" if caa else "active RFC 8555 directory",
            )
        if kind == "ccadb_csv":
            # Imported here: the collector package imports this module's siblings.
            from apps.collector.webpki import ccadb_counts_as_of

            snap_json = {**snap_json, **ccadb_counts_as_of(snap_json, utcnow().date())}
            roots = snap_json.get("total_active_roots")
            owners = snap_json.get("total_ca_owners") or 0
            interm = snap_json.get("total_active_intermediates")
            algorithms = snap_json.get("root_key_algorithms") or {}
            if interm is not None:
                revoked = snap_json.get("total_revoked_unexpired_intermediates") or 0
                detail = f"{interm} intermediates · {revoked} revoked unexpired"
            elif algorithms:
                # This report carries roots only; intermediates are not measured.
                detail = " · ".join(f"{name} {count}" for name, count in algorithms.items())
            else:
                detail = f"{owners} CA owners across browser root programs"
            shown = f"{roots} active" if roots is not None else "not measured"
            return ("CCADB Roots", shown, detail)
    return ("Checks", "—", "")
