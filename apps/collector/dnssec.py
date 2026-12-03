"""Sovereign DNSSEC collector: chain-validated keys, delegations, and signed SOA records."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import socket
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx
from flask import current_app

from apps import db
from apps.collector.common import (
    Deadline,
    DeadlineExceeded,
    check_deadline,
    fetch_bytes,
    is_due,
    latest_successful_run,
    record_error_run,
    store_evidence,
    url_host,
    vantage_label,
)
from apps.collector.detectors import assess_dnssec_change
from apps.collector.dnssec_signing import (
    BOGUS,
    DNSKEY_RRTYPE,
    DS_RRTYPE,
    RSA_DNSKEY_ALGORITHMS,
    SIGNED_STATUSES,
    SOA_RRTYPE,
    UNSIGNED,
    VALIDATED,
    answer_rrset,
    answer_rrsigs,
    chain_doc,
    comparable_status,
    observe_soa,
    rsa_dnskey_size,
    validate_chain,
)
from apps.models import Event, FetchRun, Snapshot, Source, utcnow

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
SECONDARY_DOH_ENDPOINT = "https://dns.google/dns-query"
DNS_MESSAGE_TYPE = "application/dns-message"
MAX_DNS_MESSAGE_BYTES = 65535
DOH_TRANSPORT = "DoH"
SYSTEM_TRANSPORT = "system resolver"

DNSSEC_ALGORITHMS: dict[int, str] = {
    5: "RSASHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}

DS_DIGEST_TYPES: dict[int, str] = {
    1: "SHA-1",
    2: "SHA-256",
    3: "GOST",
    4: "SHA-384",
}

EMERGENCY_TTL_THRESHOLD_SECONDS = 300
HIGH_TTL_BASELINE_SECONDS = 1800

MATERIAL_CHANGE_KEYS = (
    "algorithms_added",
    "algorithms_removed",
    "ksks_added",
    "ksks_removed",
    "ds_added",
    "ds_removed",
    "emergency_ttl_drop",
    "dnssec_stripped",
    "chain_degraded",
    "soa_signing_degraded",
    "soa_signing_profile_changed",
)
# Findings that something is gone or broken; the system-resolver fallback alone never
# establishes these.
REMOVAL_KEYS = (
    "dnssec_stripped",
    "algorithms_removed",
    "ksks_removed",
    "ds_removed",
    "chain_degraded",
    "soa_signing_degraded",
)


def parse_dnssec_target(url: str) -> str:
    """Parse a dnssec://<zone> URL into a normalised DNS zone name ('.' for root)."""
    if not isinstance(url, str) or not url.startswith("dnssec://"):
        raise ValueError(f"Invalid DNSSEC target URL: {url!r}")
    raw = url[len("dnssec://") :].strip().rstrip("/")
    if not raw:
        raise ValueError(f"Missing zone in DNSSEC target URL: {url!r}")
    if raw == ".":
        return "."
    zone = raw.rstrip(".").lower()
    if not zone or any(ch.isspace() for ch in zone):
        raise ValueError(f"Invalid DNSSEC zone name: {url!r}")
    return zone


def algorithm_name(alg_id: int) -> str:
    return DNSSEC_ALGORITHMS.get(alg_id, f"ALG-{alg_id}")


def digest_type_name(digest_type: int) -> str:
    return DS_DIGEST_TYPES.get(digest_type, f"DIGEST-{digest_type}")



def dnskey_records(rrset: dns.rrset.RRset | None) -> list[dict[str, Any]]:
    """Describe each DNSKEY in a deterministic order."""
    records: list[dict[str, Any]] = []
    for key in rrset or []:
        flags = int(key.flags)
        alg_id = int(key.algorithm)
        pubkey_b64 = base64.b64encode(key.key).decode("ascii")
        role = "KSK" if flags == 257 else "ZSK" if flags == 256 else f"flags-{flags}"
        rsa_size = rsa_dnskey_size(key.key) if alg_id in RSA_DNSKEY_ALGORITHMS else None
        records.append(
            {
                "flags": flags,
                "role": role,
                "protocol": int(key.protocol),
                "algorithm": alg_id,
                "algorithm_name": algorithm_name(alg_id),
                "key_tag": int(dns.dnssec.key_id(key)),
                "key_sha256": hashlib.sha256(pubkey_b64.encode("ascii")).hexdigest()[:16],
                **({"rsa_size": rsa_size} if rsa_size else {}),
            }
        )
    records.sort(key=lambda r: (r["flags"], r["algorithm"], r["key_tag"], r["key_sha256"]))
    return records


def ds_records(rrset: dns.rrset.RRset | None) -> list[dict[str, Any]]:
    """Describe each parent DS record in a deterministic order."""
    records = [
        {
            "key_tag": int(ds.key_tag),
            "algorithm": int(ds.algorithm),
            "algorithm_name": algorithm_name(int(ds.algorithm)),
            "digest_type": int(ds.digest_type),
            "digest_type_name": digest_type_name(int(ds.digest_type)),
            "digest": ds.digest.hex().upper(),
        }
        for ds in rrset or []
    ]
    records.sort(key=lambda r: (r["key_tag"], r["algorithm"], r["digest_type"], r["digest"]))
    return records


def _original_ttl(
    message: dns.message.Message | None, name: dns.name.Name, covers: dns.rdatatype.RdataType
) -> int | None:
    """The signed RRSIG original TTL, which a resolver's cache countdown cannot alter."""
    rrsigs = answer_rrsigs(message, name, covers)
    return min((int(sig.original_ttl) for sig in rrsigs), default=None) if rrsigs else None


def normalise_dnssec_state(
    zone: str,
    dnskey_message: dns.message.Message,
    ds_message: dns.message.Message | None,
) -> dict[str, Any]:
    """Build a deterministic DNSSEC posture summary from DNSKEY and DS responses.

    Only signed, stable facts belong here: the remaining cache TTL of an answer differs
    on every query and is kept with the raw evidence instead.
    """
    name = dns.name.from_text(zone)
    dnskeys = dnskey_records(answer_rrset(dnskey_message, name, DNSKEY_RRTYPE))
    delegations = ds_records(answer_rrset(ds_message, name, DS_RRTYPE))
    orig_ttls = [
        ttl
        for ttl in (
            _original_ttl(dnskey_message, name, DNSKEY_RRTYPE),
            _original_ttl(ds_message, name, DS_RRTYPE),
        )
        if ttl is not None
    ]
    original_min_ttl = min(orig_ttls) if orig_ttls else None
    ksks = [k for k in dnskeys if k["role"] == "KSK"]
    zsks = [k for k in dnskeys if k["role"] == "ZSK"]
    alg_ids = sorted({k["algorithm"] for k in dnskeys} | {d["algorithm"] for d in delegations})

    return {
        "zone": zone,
        "target": f"dnssec://{zone}",
        "algorithms": [algorithm_name(a) for a in alg_ids],
        "algorithm_ids": alg_ids,
        "rsa_key_sizes": sorted({key["rsa_size"] for key in dnskeys if "rsa_size" in key}),
        "ksks": ksks,
        "ksk_count": len(ksks),
        "zsk_count": len(zsks),
        "zsk_algorithms": sorted({z["algorithm_name"] for z in zsks}),
        "ds_records": delegations,
        "ds_count": len(delegations),
        "original_min_ttl": original_min_ttl,
        "min_ttl": original_min_ttl,
        "ttl_emergency_low": bool(
            original_min_ttl is not None and original_min_ttl <= EMERGENCY_TTL_THRESHOLD_SECONDS
        ),
    }


def _signing_profiles(signers) -> list[str]:
    return sorted({
        algorithm_name(key["algorithm"])
        + (f" ({key['rsa_size']}-bit)" if key.get("rsa_size") else "")
        for key in signers
    })


def _stable_hash_doc(summary_doc: dict[str, Any]) -> dict[str, Any]:
    """The posture that identifies a DNSSEC state, used to compare two observations.

    Excludes ZSK-only pre-publish count churn and anything that varies per query.
    """
    signing = summary_doc.get("soa_signing") or {}
    return {
        "zone": summary_doc.get("zone"),
        "algorithms": summary_doc.get("algorithms") or [],
        "algorithm_ids": summary_doc.get("algorithm_ids") or [],
        "ksks": summary_doc.get("ksks") or [],
        "ds_records": summary_doc.get("ds_records") or [],
        "ttl_emergency_low": bool(summary_doc.get("ttl_emergency_low")),
        "chain_status": (summary_doc.get("chain") or {}).get("status"),
        "soa_signing_status": signing.get("status"),
        "soa_signing_profiles": _signing_profiles(signing.get("signers") or []),
    }


def _ksk_id(key: dict[str, Any]) -> str:
    return key.get("key_sha256") or f"{key.get('key_tag')}:{key.get('algorithm')}"


def _ds_id(record: dict[str, Any]) -> str:
    return ":".join(
        str(record.get(part)) for part in ("key_tag", "algorithm", "digest_type", "digest")
    )


def _set_diff(
    prev: list[dict[str, Any]], curr: list[dict[str, Any]], identify: Callable[[dict], str]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """Return (added, removed, retained count) between two record lists."""
    before = {identify(item): item for item in prev}
    after = {identify(item): item for item in curr}
    added = [after[key] for key in sorted(after.keys() - before.keys())]
    removed = [before[key] for key in sorted(before.keys() - after.keys())]
    return added, removed, len(before.keys() & after.keys())


def _status_diff(prev_doc: dict[str, Any], curr_doc: dict[str, Any]) -> dict[str, Any]:
    """Chain and SOA status transitions; older documents are read as self-consistent at most."""
    prev_chain = prev_doc.get("chain") or prev_doc.get("delegation") or {}
    chain_before = comparable_status(prev_chain.get("status"))
    chain_after = comparable_status((curr_doc.get("chain") or {}).get("status"))
    soa_before = comparable_status((prev_doc.get("soa_signing") or {}).get("status"))
    soa_after = comparable_status((curr_doc.get("soa_signing") or {}).get("status"))
    return {
        "chain_status_before": chain_before,
        "chain_status_after": chain_after,
        "chain_reason_after": (curr_doc.get("chain") or {}).get("reason"),
        # Losing validation to "indeterminate" is a collection gap, not a finding.
        "chain_degraded": chain_before in SIGNED_STATUSES and chain_after in (BOGUS, UNSIGNED),
        "soa_status_before": soa_before,
        "soa_status_after": soa_after,
        "soa_signing_degraded": soa_before in SIGNED_STATUSES and soa_after in (BOGUS, UNSIGNED),
    }


def _signing_diff(prev_doc: dict[str, Any], curr_doc: dict[str, Any]) -> dict[str, Any]:
    """SOA signer changes, compared only while both sides carry checked signatures."""
    prev_signing = prev_doc.get("soa_signing") or {}
    curr_signing = curr_doc.get("soa_signing") or {}
    statuses = {comparable_status(doc.get("status")) for doc in (prev_signing, curr_signing)}
    if not statuses <= SIGNED_STATUSES:
        return {}
    old_signers = {key["dnskey_sha256"]: key for key in prev_signing.get("signers") or []}
    new_signers = {key["dnskey_sha256"]: key for key in curr_signing.get("signers") or []}
    if old_signers.keys() == new_signers.keys():
        return {}
    before = _signing_profiles(old_signers.values())
    after = _signing_profiles(new_signers.values())
    return {
        "soa_signers_added": [
            new_signers[key] for key in sorted(new_signers.keys() - old_signers.keys())
        ],
        "soa_signers_removed": [
            old_signers[key] for key in sorted(old_signers.keys() - new_signers.keys())
        ],
        "soa_signing_profiles_before": before,
        "soa_signing_profiles_after": after,
        "soa_signing_profile_changed": before != after,
    }


def _emergency_ttl_drop(prev_ttl: Any, curr_ttl: Any) -> bool:
    # Compare only signed RRSIG original TTLs — recursive resolver answer TTLs
    # count down naturally in cache and must never trigger emergency TTL drops.
    return bool(
        isinstance(prev_ttl, int)
        and isinstance(curr_ttl, int)
        and prev_ttl >= HIGH_TTL_BASELINE_SECONDS
        and curr_ttl <= EMERGENCY_TTL_THRESHOLD_SECONDS
        and curr_ttl <= prev_ttl * 0.2
    )


def _has_dnssec(doc: dict[str, Any]) -> bool:
    return bool(doc.get("ksks") or doc.get("ds_records") or doc.get("algorithms"))


def compute_dnssec_diff(
    prev_doc: dict[str, Any],
    curr_doc: dict[str, Any],
) -> dict[str, Any]:
    """Diff DNSSEC algorithms, KSKs, DS records, chain status, and SOA signers.

    Ignores ZSK-only churn. Accepts snapshot documents written before chain validation.
    """
    prev_algs = set(prev_doc.get("algorithms") or [])
    curr_algs = set(curr_doc.get("algorithms") or [])
    ksks_added, ksks_removed, retained_ksk_count = _set_diff(
        prev_doc.get("ksks") or [], curr_doc.get("ksks") or [], _ksk_id
    )
    ds_added, ds_removed, _ = _set_diff(
        prev_doc.get("ds_records") or [], curr_doc.get("ds_records") or [], _ds_id
    )
    prev_ttl = prev_doc.get("original_min_ttl")
    curr_ttl = curr_doc.get("original_min_ttl")
    diff = {
        "zone": curr_doc.get("zone"),
        "algorithms_added": sorted(curr_algs - prev_algs),
        "algorithms_removed": sorted(prev_algs - curr_algs),
        "algorithms_before": sorted(prev_algs),
        "algorithms_after": sorted(curr_algs),
        "ksks_added": ksks_added,
        "ksks_removed": ksks_removed,
        "retained_ksk_count": retained_ksk_count,
        "ds_added": ds_added,
        "ds_removed": ds_removed,
        "ds_count_before": len(prev_doc.get("ds_records") or []),
        "ds_count_after": len(curr_doc.get("ds_records") or []),
        "min_ttl_before": prev_ttl,
        "min_ttl_after": curr_ttl,
        "emergency_ttl_drop": _emergency_ttl_drop(prev_ttl, curr_ttl),
        "dnssec_stripped": _has_dnssec(prev_doc) and not _has_dnssec(curr_doc),
        **_status_diff(prev_doc, curr_doc),
        **_signing_diff(prev_doc, curr_doc),
    }
    diff["has_changes"] = any(diff.get(key) for key in MATERIAL_CHANGE_KEYS)
    return diff


def _get_or_create_snapshot(
    source: Source,
    summary_doc: dict[str, Any],
    now: datetime,
) -> Snapshot:
    stable_body = json.dumps(_stable_hash_doc(summary_doc), sort_keys=True, separators=(",", ":"))
    posture_fingerprint = hashlib.sha256(stable_body.encode("utf-8")).hexdigest()
    doc = dict(summary_doc)
    doc["posture_fingerprint"] = posture_fingerprint

    raw_body = json.dumps(doc, sort_keys=True, separators=(",", ":"))
    sha = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    snap = Snapshot.query.filter_by(source_id=source.id, kind="dnssec", sha256=sha).first()
    if snap is not None:
        snap.last_seen_at = now
        return snap

    snap = Snapshot(
        source_id=source.id,
        kind="dnssec",
        sha256=sha,
        raw_body=raw_body,
        parsed_json=doc,
        key_count=len(doc.get("ksks") or []),
        first_seen_at=now,
        last_seen_at=now,
    )
    db.session.add(snap)
    db.session.flush()
    return snap


def _event_title(source: Source, diff: dict[str, Any]) -> str:
    if diff.get("dnssec_stripped"):
        return f"{source.name} DNSSEC records disappeared"
    if diff.get("chain_degraded"):
        return f"{source.name} DNSSEC chain became {diff.get('chain_status_after')}"
    if diff.get("algorithms_added") or diff.get("algorithms_removed"):
        after_algs = ", ".join(diff.get("algorithms_after") or []) or "none"
        return f"{source.name} changed DNSSEC algorithms ({after_algs})"
    if diff.get("ds_removed"):
        return f"{source.name} removed {len(diff['ds_removed'])} DNSSEC DS record(s)"
    if diff.get("ksks_added") or diff.get("ksks_removed"):
        return f"{source.name} rotated DNSSEC KSK"
    if diff.get("soa_signing_degraded"):
        return f"{source.name} SOA signature became {diff.get('soa_status_after')}"
    if diff.get("soa_signing_profile_changed"):
        return f"{source.name} changed the algorithms or key sizes signing its SOA record"
    if diff.get("emergency_ttl_drop"):
        return (
            f"{source.name} dropped DNSSEC TTL "
            f"({diff.get('min_ttl_before')}s -> {diff.get('min_ttl_after')}s)"
        )
    return f"{source.name} updated DNSSEC posture"


def _provenance_note(diff: dict[str, Any]) -> str:
    """Say which resolvers answered and how far the observation can be trusted."""
    resolvers = " and ".join(diff.get("resolvers") or []) or "an unrecorded resolver"
    if diff.get("dual_doh_confirmed"):
        agreement = "Both resolvers returned the same new state. "
    else:
        agreement = "Only one resolver was consulted. "
    if diff.get("authenticated"):
        trust = "The records validate to the pinned IANA root trust anchor. "
    else:
        trust = (
            f"The chain to the root trust anchor is {diff.get('chain_status_after')}, so the "
            "records are not authenticated. "
        )
    return (
        f"Automated DNSSEC observation via {resolvers} pending human review. {agreement}{trust}"
        "Verify against authoritative nameservers and check registry rollover notices "
        "before publishing."
    )


def _unique_event_slug(source: Source, snapshot: Snapshot, now: datetime) -> str:
    slug_base = f"{now.strftime('%Y-%m-%d')}-{source.slug}-{snapshot.sha256[:8]}"
    slug = slug_base
    suffix = 2
    while Event.query.filter_by(slug=slug).first() is not None:
        slug = f"{slug_base}-{suffix}"
        suffix += 1
    return slug


def _build_dnssec_draft_event(
    source: Source,
    fetch_run: FetchRun,
    prev_snapshot: Snapshot,
    diff: dict[str, Any],
    now: datetime,
) -> Event:
    detector_codes: set[str] = set()
    significance, reasons, announced_ref = assess_dnssec_change(
        source, diff, now, detector_codes=detector_codes
    )
    event_diff = {key: value for key, value in diff.items() if key != "observations"}
    event_diff["detector_codes"] = sorted(detector_codes)
    if reasons:
        event_diff["detector_reasons"] = reasons
    event_diff["announced"] = announced_ref is not None
    if announced_ref is not None:
        event_diff["announced_ref"] = announced_ref

    links = []
    if source.reference_url:
        links.append({"label": f"{source.operator} reference", "url": source.reference_url})
    if announced_ref and announced_ref.get("reference_url"):
        links.append({"label": announced_ref["title"], "url": announced_ref["reference_url"]})

    body_lines = [
        f"Detected automatically via DNSSEC check #{fetch_run.id} at "
        f"{now.strftime('%Y-%m-%d %H:%M UTC')}.",
        f"Resolvers: {', '.join(diff.get('resolvers') or [])}.",
    ]
    if reasons:
        body_lines.extend(["", "Automated detector notes:", *(f"- {r}" for r in reasons)])

    event = Event(
        slug=_unique_event_slug(source, fetch_run.snapshot, now),
        source_id=source.id,
        feed=source.feed,
        status="draft",
        significance=significance,
        title=_event_title(source, diff)[:255],
        summary=reasons[0] if reasons else f"{source.name} published a material DNSSEC change.",
        body="\n".join(body_lines),
        uncertainty_note=_provenance_note(diff),
        official_links=links,
        before_snapshot_id=prev_snapshot.id,
        after_snapshot_id=fetch_run.snapshot_id,
        fetch_run_id=fetch_run.id,
        diff_data=event_diff,
        observed_at=now,
    )
    db.session.add(event)
    return event


def _read_system_nameservers() -> list[str]:
    nameservers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped.startswith("nameserver"):
                    parts = stripped.split()
                    if len(parts) >= 2:
                        nameservers.append(parts[1])
    except OSError:
        pass
    return nameservers or ["127.0.0.11"]


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        part = sock.recv(n - len(chunks))
        if not part:
            raise EOFError("Unexpected EOF reading TCP DNS response")
        chunks.extend(part)
    return bytes(chunks)


def _send_dns_wire(nameserver: str, query: bytes, timeout: float) -> bytes:
    family = socket.AF_INET6 if ":" in nameserver else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (nameserver, 53))
        resp, _ = sock.recvfrom(65535)
    if len(resp) >= 4 and (struct.unpack("!H", resp[2:4])[0] & 0x0200):
        with socket.socket(family, socket.SOCK_STREAM) as tsock:
            tsock.settimeout(timeout)
            tsock.connect((nameserver, 53))
            tsock.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", _recv_exact(tsock, 2))[0]
            resp = _recv_exact(tsock, size)
    return resp


@dataclass(frozen=True)
class Resolver:
    """The resolver that actually produced an answer."""

    name: str
    url: str
    transport: str

    def describe(self) -> str:
        return f"{self.name} ({self.transport})"


@dataclass(frozen=True)
class Capture:
    """One DNS response exactly as received."""

    label: str
    resolver: Resolver
    wire: bytes
    message: dns.message.Message
    http_status: int | None

    def meta(self) -> dict[str, Any]:
        question = self.message.question[0]
        return {
            "resolver": self.resolver.url,
            "resolver_name": self.resolver.name,
            "transport": self.resolver.transport,
            "qname": question.name.to_text(),
            "qtype": dns.rdatatype.to_text(question.rdtype),
            "rcode": dns.rcode.to_text(self.message.rcode()),
            "ad": bool(self.message.flags & dns.flags.AD),
            "http_status": self.http_status,
        }


# A query function sends one question and returns (request, response bytes, resolver, HTTP status).
QueryFn = Callable[
    [dns.name.Name, dns.rdatatype.RdataType],
    tuple[dns.message.Message, bytes, Resolver, int | None],
]
SystemSend = Callable[[str, bytes, float], bytes]


@dataclass
class _Context:
    client: httpx.Client
    headers: dict[str, str]
    deadline: Deadline
    timeout: float
    primary: str
    secondary: str | None
    system_send: SystemSend | None

    @property
    def approved_hosts(self) -> set[str]:
        return {url_host(url) for url in (self.primary, self.secondary) if url}


@dataclass
class Observation:
    """Everything one resolver path said about a zone during one check."""

    doc: dict[str, Any]
    captures: list[Capture]
    soa: dict[str, Any]
    failed_queries: list[dict[str, str]]
    parent_status: str | None

    @property
    def resolvers(self) -> list[Resolver]:
        return list(dict.fromkeys(capture.resolver for capture in self.captures))

    @property
    def via_fallback(self) -> bool:
        return any(resolver.transport == SYSTEM_TRANSPORT for resolver in self.resolvers)

    def summary(self, role: str) -> dict[str, Any]:
        """Per-check record for ``FetchRun.diff_summary``; never part of the snapshot."""
        return {
            "role": role,
            "resolvers": [
                {"name": r.name, "url": r.url, "transport": r.transport} for r in self.resolvers
            ],
            "state": _stable_hash_doc(self.doc),
            "soa": self.soa,
            "failed_queries": self.failed_queries,
            "responses": [
                {
                    "label": capture.label,
                    "sha256": hashlib.sha256(capture.wire).hexdigest(),
                    **capture.meta(),
                }
                for capture in self.captures
            ],
        }


def _make_query(
    name: dns.name.Name, rdtype: dns.rdatatype.RdataType, query_id: int, payload: int
) -> dns.message.Message:
    request = dns.message.make_query(name, rdtype, want_dnssec=True, payload=payload, id=query_id)
    # CD asks the resolver for the records even when its own validation fails, so a
    # bogus chain is observed and judged here rather than hidden behind SERVFAIL.
    request.flags |= dns.flags.AD | dns.flags.CD
    return request


def _wire_endpoint(endpoint: str) -> str:
    """Google's ``/resolve`` path only speaks JSON; its RFC 8484 endpoint is ``/dns-query``."""
    url = httpx.URL(endpoint)
    if url.host == "dns.google" and url.path == "/resolve":
        return str(url.copy_with(path="/dns-query"))
    return endpoint


def _doh_query_fn(ctx: _Context, endpoint: str) -> QueryFn:
    resolver = Resolver(url_host(endpoint), endpoint, DOH_TRANSPORT)

    def query(name: dns.name.Name, rdtype: dns.rdatatype.RdataType):
        # RFC 8484 asks for ID 0 so that identical queries stay cacheable.
        request = _make_query(name, rdtype, 0, MAX_DNS_MESSAGE_BYTES)
        response, body = fetch_bytes(
            ctx.client,
            endpoint,
            ctx.approved_hosts,
            method="POST",
            headers=ctx.headers,
            content=request.to_wire(),
            max_bytes=MAX_DNS_MESSAGE_BYTES,
            deadline=ctx.deadline,
        )
        content_type = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if content_type != DNS_MESSAGE_TYPE:
            raise ValueError(f"DNS-over-HTTPS response has content type {content_type!r}")
        return request, body, resolver, response.status_code

    return query


def _system_query_fn(ctx: _Context, send: SystemSend) -> QueryFn:
    def query(name: dns.name.Name, rdtype: dns.rdatatype.RdataType):
        # 1232 bytes avoids UDP fragmentation; larger answers retry over TCP.
        request = _make_query(name, rdtype, secrets.randbelow(65536), 1232)
        last_exc: Exception | None = None
        for nameserver in _read_system_nameservers():
            try:
                wire = send(nameserver, request.to_wire(), ctx.deadline.timeout(ctx.timeout))
            except DeadlineExceeded:
                raise
            except (OSError, EOFError) as exc:
                last_exc = exc
                continue
            resolver = Resolver(nameserver, f"dns://{nameserver}:53", SYSTEM_TRANSPORT)
            return request, wire, resolver, None
        raise last_exc or OSError("No system DNS nameserver responded")

    return query


def _evidence_label(prefix: str, zone: dns.name.Name, name: dns.name.Name, rdtype: int) -> str:
    kind = dns.rdatatype.to_text(rdtype).lower()
    if name == zone:
        return f"{prefix}.{kind}.wire"
    owner = "root" if name == dns.name.root else name.to_text(omit_final_dot=True).lower()
    return f"{prefix}.chain.{owner}.{kind}.wire"


class _Asker:
    """Asks one resolver path, keeping every response exactly as it was received."""

    def __init__(self, zone: dns.name.Name, query: QueryFn, prefix: str):
        self._zone = zone
        self._query = query
        self._prefix = prefix
        self._answers: dict[tuple[dns.name.Name, int], dns.message.Message] = {}
        self.captures: list[Capture] = []
        self.failed_queries: list[dict[str, str]] = []

    def ask(self, name: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> dns.message.Message:
        key = (name, int(rdtype))
        if key in self._answers:
            return self._answers[key]
        request, wire, resolver, http_status = self._query(name, rdtype)
        message = dns.message.from_wire(wire)
        if not request.is_response(message):
            raise ValueError("DNS response does not match the query")
        if message.flags & dns.flags.TC:
            raise ValueError("Truncated DNS response")
        label = _evidence_label(self._prefix, self._zone, name, rdtype)
        self.captures.append(Capture(label, resolver, wire, message, http_status))
        self._answers[key] = message
        return message

    def try_ask(
        self, name: dns.name.Name, rdtype: dns.rdatatype.RdataType
    ) -> dns.message.Message | None:
        """Ask for supporting evidence; a failure leaves a gap instead of failing the check."""
        try:
            return self.ask(name, rdtype)
        except DeadlineExceeded:
            raise
        except (httpx.HTTPError, OSError, EOFError, ValueError, dns.exception.DNSException) as exc:
            label = _evidence_label(self._prefix, self._zone, name, rdtype)
            self.failed_queries.append({"label": label, "error": f"{type(exc).__name__}: {exc}"})
            return None


def _require_noerror(message: dns.message.Message, what: str) -> None:
    if message.rcode() != dns.rcode.NOERROR:
        raise ValueError(f"{what} query returned DNS status {dns.rcode.to_text(message.rcode())}")


def _observe(zone: str, query: QueryFn, now: datetime, prefix: str = "dns") -> Observation:
    """Read a zone's keys and delegation, then validate its chain from the root."""
    name = dns.name.from_text(zone)
    asker = _Asker(name, query, prefix)
    dnskey_message = asker.ask(name, DNSKEY_RRTYPE)
    _require_noerror(dnskey_message, "DNSKEY")
    ds_message = None
    if name != dns.name.root:
        ds_message = asker.ask(name, DS_RRTYPE)
        _require_noerror(ds_message, "DS")
    doc = normalise_dnssec_state(zone, dnskey_message, ds_message)
    links = validate_chain(zone, asker.try_ask, now)
    doc["chain"] = chain_doc(links)
    doc["soa_signing"], soa = observe_soa(links[-1], asker.try_ask(name, SOA_RRTYPE), now)
    return Observation(
        doc=doc,
        captures=asker.captures,
        soa=soa,
        failed_queries=asker.failed_queries,
        parent_status=links[-2].status if len(links) > 1 else None,
    )


def _observe_primary(zone: str, ctx: _Context, now: datetime) -> Observation:
    """Use the primary DoH resolver; the system resolver is a lower-grade last resort."""
    try:
        return _observe(zone, _doh_query_fn(ctx, ctx.primary), now)
    except httpx.RequestError:
        if ctx.system_send is None:
            raise
    return _observe(zone, _system_query_fn(ctx, ctx.system_send), now)


def _suppress(diff: dict[str, Any], code: str) -> dict[str, Any]:
    """Keep the candidate change on record without treating it as a finding."""
    return {**diff, "has_changes": False, "suppressed": code, code: True}


def _confirm_change(
    zone: str,
    ctx: _Context,
    now: datetime,
    observations: list[Observation],
    diff: dict[str, Any],
) -> dict[str, Any]:
    """Decide whether a candidate change is trustworthy enough to draft an Event.

    A change stands when the second DoH resolver returns the same new state, or when the
    new records validate to the pinned root anchor (authentic whichever resolver relayed
    them). Disappearing or broken records cannot be authenticated that way, so they
    always need both resolvers to agree.
    """
    primary = observations[0]
    diff["authenticated"] = primary.doc["chain"]["status"] == VALIDATED
    if diff.get("dnssec_stripped"):
        diff["parent_chain_status"] = primary.parent_status
        diff["ds_absence_proven"] = primary.doc["chain"]["ds_state"] == "absent_proven"
    if primary.via_fallback:
        removal = any(diff.get(key) for key in REMOVAL_KEYS)
        if diff["authenticated"] and not removal:
            return diff
        return _suppress(diff, "fallback_unconfirmed")
    diff["dual_doh_confirmed"] = False
    secondary = None
    if ctx.secondary:
        try:
            secondary = _observe(zone, _doh_query_fn(ctx, ctx.secondary), now, "dns.secondary")
        except DeadlineExceeded:
            raise
        except (httpx.HTTPError, OSError, ValueError, dns.exception.DNSException) as exc:
            diff["secondary_error"] = f"{type(exc).__name__}: {exc}"[:500]
    if secondary is None:
        return diff if diff["authenticated"] else _suppress(diff, "secondary_unconfirmed")
    observations.append(secondary)
    if _stable_hash_doc(secondary.doc) != _stable_hash_doc(primary.doc):
        return _suppress(diff, "flap_suppressed")
    diff["dual_doh_confirmed"] = True
    return diff


def _run_check(source: Source, ctx: _Context, now: datetime, start: float) -> FetchRun:
    zone = parse_dnssec_target(source.discovery_url or "")
    observations = [_observe_primary(zone, ctx, now)]
    primary = observations[0]
    prev_run = latest_successful_run(source)
    prev_snap = (
        db.session.get(Snapshot, prev_run.snapshot_id)
        if (prev_run and prev_run.snapshot_id)
        else None
    )
    if prev_snap is None:
        outcome = "ok_baseline"
        diff: dict[str, Any] = {
            "zone": zone,
            "baseline": True,
            "algorithms": primary.doc["algorithms"],
            "ksk_count": primary.doc["ksk_count"],
            "ds_count": primary.doc["ds_count"],
            "has_changes": False,
        }
    else:
        diff = compute_dnssec_diff(prev_snap.parsed_json or {}, primary.doc)
        if diff["has_changes"]:
            diff = _confirm_change(zone, ctx, now, observations, diff)
        outcome = "ok_changed" if diff["has_changes"] else "ok_unchanged"

    # A suppressed observation stays in the run record; the next check compares against
    # the last accepted state again.
    suppressed = prev_snap is not None and diff.get("suppressed")
    snapshot = prev_snap if suppressed else _get_or_create_snapshot(source, primary.doc, now)
    diff["resolvers"] = [
        resolver.describe() for observation in observations for resolver in observation.resolvers
    ]
    diff["observations"] = [
        observation.summary(role)
        for observation, role in zip(observations, ("primary", "secondary"), strict=False)
    ]
    run = FetchRun(
        source_id=source.id,
        checked_at=now,
        target_url=source.discovery_url or "",
        http_status=primary.captures[0].http_status,
        latency_ms=int((time.monotonic() - start) * 1000),
        outcome=outcome,
        next_due_at=now + timedelta(seconds=source.min_interval_seconds),
        snapshot_id=snapshot.id,
        diff_summary=diff,
        vantage=vantage_label(),
    )
    db.session.add(run)
    db.session.flush()
    for capture in (c for observation in observations for c in observation.captures):
        store_evidence(
            run, capture.label, capture.wire, content_type=DNS_MESSAGE_TYPE, meta=capture.meta()
        )
    if outcome == "ok_changed" and prev_snap is not None:
        _build_dnssec_draft_event(source, run, prev_snap, diff, now)
    return run


def _build_context(client: httpx.Client, system_send: SystemSend | None) -> _Context:
    config = current_app.config
    primary = _wire_endpoint(config.get("COLLECT_DOH_ENDPOINT", DOH_ENDPOINT))
    secondary = None
    if config.get("COLLECT_CONFIRM_CHANGES", False):
        configured = config.get("COLLECT_SECONDARY_DOH_ENDPOINT", SECONDARY_DOH_ENDPOINT)
        secondary = _wire_endpoint(configured) if configured else None
    return _Context(
        client=client,
        headers={
            "User-Agent": config.get("COLLECT_USER_AGENT", "ImpliedNotice/0.1"),
            "Accept": DNS_MESSAGE_TYPE,
            "Content-Type": DNS_MESSAGE_TYPE,
        },
        deadline=check_deadline(),
        timeout=float(config.get("COLLECT_TIMEOUT_SECONDS", 15.0)),
        primary=primary,
        secondary=secondary if secondary != primary else None,
        system_send=system_send,
    )


def collect_dnssec_source(
    source: Source,
    *,
    client: httpx.Client | None = None,
    force: bool = False,
    now: datetime | None = None,
    system_send: SystemSend | None = None,
) -> FetchRun | None:
    """Observe a zone's DNSSEC posture over DoH and validate it from the root anchors.

    When the primary DoH resolver is unreachable the system resolver is used, either the
    injected ``system_send`` or, for a collector-owned client, plain DNS on port 53.
    """
    now = now or utcnow()
    if not is_due(source, now, force=force):
        return None

    owns_client = client is None
    if owns_client:
        timeout = float(current_app.config.get("COLLECT_TIMEOUT_SECONDS", 15.0))
        client = httpx.Client(timeout=timeout)
        system_send = system_send or _send_dns_wire
    start = time.monotonic()
    try:
        run = _run_check(source, _build_context(client, system_send), now, start)
        db.session.commit()
        return run
    except Exception as exc:  # noqa: BLE001 — record failures transparently in fetch_runs
        latency_ms = int((time.monotonic() - start) * 1000)
        run = record_error_run(source, now, source.discovery_url or "", exc, latency_ms=latency_ms)
        current_app.logger.warning("DNSSEC collection failed for %s: %s", source.slug, exc)
        return run
    finally:
        if owns_client:
            client.close()
