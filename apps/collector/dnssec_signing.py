"""Validate a DNSSEC chain from the pinned IANA root anchors down to a monitored zone."""

import base64
import hashlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import dns.dnssec
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

SOA_RRTYPE = dns.rdatatype.SOA
DNSKEY_RRTYPE = dns.rdatatype.DNSKEY
DS_RRTYPE = dns.rdatatype.DS
RRSIG_RRTYPE = dns.rdatatype.RRSIG
RSA_DNSKEY_ALGORITHMS = {5, 7, 8, 10}
DS_DIGEST_ALG_NAMES = {1: "SHA1", 2: "SHA256", 4: "SHA384"}
MAX_NSEC3_ITERATIONS = 150
NSEC3_OPT_OUT_FLAG = 0x01
# No DS was returned: unproven, denied by an exact NSEC/NSEC3 match, or only shown to lie
# in an NSEC3 Opt-Out span (no secure delegation, but not an authenticated denial).
ABSENT_DS_STATES = ("absent", "absent_proven", "absent_optout")

# IANA root zone trust anchors, KSK-2017 and KSK-2024, as published in
# https://data.iana.org/root-anchors/root-anchors.xml (key tag, algorithm, digest type, digest).
ROOT_TRUST_ANCHORS: tuple[str, ...] = (
    "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
)

VALIDATED = "validated"  # every link verified up to a pinned root anchor
SELF_CONSISTENT = "self_consistent"  # signatures check, but the chain to the anchor is incomplete
BOGUS = "bogus"
UNSIGNED = "unsigned"
INDETERMINATE = "indeterminate"  # a needed response could not be fetched
SIGNED_STATUSES = {VALIDATED, SELF_CONSISTENT}

# Statuses written before chain validation existed only ever meant "self-consistent".
LEGACY_STATUSES = {
    "verified": SELF_CONSISTENT,
    "partial": SELF_CONSISTENT,
    "self_signed_no_ds": SELF_CONSISTENT,
    UNSIGNED: UNSIGNED,
}
CURRENT_STATUSES = {VALIDATED, SELF_CONSISTENT, BOGUS, UNSIGNED, INDETERMINATE}

Fetch = Callable[[dns.name.Name, dns.rdatatype.RdataType], dns.message.Message | None]


def rsa_dnskey_size(key: bytes) -> int | None:
    """Read the modulus after the exponent in an RFC 3110 public key."""
    if not key:
        return None
    header_size = 1 if key[0] else 3
    exponent_size = key[0] or int.from_bytes(key[1:3], "big")
    modulus_offset = header_size + exponent_size
    if not exponent_size or modulus_offset >= len(key):
        return None
    return int.from_bytes(key[modulus_offset:], "big").bit_length() or None


def comparable_status(value: Any) -> str:
    """Read a status from a current or pre-chain-validation snapshot document."""
    if value in CURRENT_STATUSES:
        return value
    return LEGACY_STATUSES.get(value, INDETERMINATE)


@dataclass
class ZoneLink:
    """One zone on the path from the root to the monitored zone."""

    name: dns.name.Name
    status: str = INDETERMINATE
    reason: str | None = None
    ds_state: str = "unavailable"
    keys: dns.rrset.RRset | None = None
    signer_tags: list[int] = field(default_factory=list)
    matched_ds_tags: list[int] = field(default_factory=list)

    def as_doc(self) -> dict[str, Any]:
        return {"zone": self.name.to_text(), "status": self.status, "reason": self.reason}


def root_anchor_rrset(anchors: Iterable[str] | None = None) -> dns.rrset.RRset | None:
    texts = ROOT_TRUST_ANCHORS if anchors is None else tuple(anchors)
    if not texts:
        return None
    return dns.rrset.from_text_list(dns.name.root, 0, "IN", "DS", list(texts))


def _find_rrset(
    section: list[dns.rrset.RRset],
    name: dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    covers: dns.rdatatype.RdataType = dns.rdatatype.NONE,
) -> dns.rrset.RRset | None:
    for rrset in section:
        if rrset.match(name, dns.rdataclass.IN, rdtype, covers):
            return rrset
    return None


def answer_rrset(
    message: dns.message.Message | None, name: dns.name.Name, rdtype: dns.rdatatype.RdataType
) -> dns.rrset.RRset | None:
    return _find_rrset(message.answer, name, rdtype) if message is not None else None


def answer_rrsigs(
    message: dns.message.Message | None, name: dns.name.Name, covers: dns.rdatatype.RdataType
) -> dns.rrset.RRset | None:
    if message is None:
        return None
    return _find_rrset(message.answer, name, RRSIG_RRTYPE, covers)


def _answered(message: dns.message.Message | None) -> bool:
    return message is not None and message.rcode() == dns.rcode.NOERROR


def _timestamp(now: datetime) -> float:
    return now.replace(tzinfo=timezone.utc).timestamp()


def _signature_valid(
    rrset: dns.rrset.RRset, rrsigs: dns.rrset.RRset | None, signer: ZoneLink, ts: float
) -> bool:
    """True when a trusted key of ``signer`` made at least one in-date signature."""
    if rrsigs is None or signer.keys is None:
        return False
    try:
        # Validate the evidence even for algorithms below today's policy floor.
        dns.dnssec.validate(
            rrset, rrsigs, {signer.name: signer.keys}, now=ts, policy=dns.dnssec.allow_all_policy
        )
    except (ValueError, KeyError, dns.exception.DNSException):
        return False
    return True


def _signing_keys(
    rrset: dns.rrset.RRset, rrsigs: dns.rrset.RRset | None, link: ZoneLink, ts: float
) -> list[Any]:
    """The zone keys that each made a valid signature over ``rrset``."""
    valid = []
    for signature in rrsigs or []:
        if signature.signer != link.name:
            continue
        for key in link.keys or []:
            if key.algorithm != signature.algorithm:
                continue
            if dns.dnssec.key_id(key) != signature.key_tag or key in valid:
                continue
            keyset = dns.rrset.from_rdata(link.name, 0, key)
            try:
                dns.dnssec.validate_rrsig(
                    rrset, signature, {link.name: keyset}, now=ts,
                    policy=dns.dnssec.allow_all_policy,
                )
            except (ValueError, KeyError, dns.exception.DNSException):
                continue
            valid.append(key)
    return valid


def _ds_matched_keys(link: ZoneLink, ds_rrset: dns.rrset.RRset | None) -> list[Any]:
    matched = []
    for ds in ds_rrset or []:
        digest_name = DS_DIGEST_ALG_NAMES.get(int(ds.digest_type))
        if not digest_name:
            continue
        for key in link.keys or []:
            if key.algorithm != ds.algorithm or dns.dnssec.key_id(key) != ds.key_tag:
                continue
            try:
                computed = dns.dnssec.make_ds(
                    link.name, key, digest_name, policy=dns.dnssec.allow_all_policy,
                    validating=True,
                )
            except (ValueError, dns.exception.DNSException):
                continue
            if computed.digest == ds.digest and key not in matched:
                matched.append(key)
    return matched


def _bitmap_has(windows: Iterable[tuple[int, bytes]], rdtype: int) -> bool:
    for window, bitmap in windows:
        if window != rdtype >> 8:
            continue
        index = (rdtype & 0xFF) >> 3
        return len(bitmap) > index and bool(bitmap[index] & (0x80 >> (rdtype & 7)))
    return False


def _denies_ds(name: dns.name.Name, rrset: dns.rrset.RRset, parent: dns.name.Name) -> bool:
    """An NSEC/NSEC3 record owned by exactly ``name`` whose type bitmap has no DS."""
    record = rrset[0]
    if rrset.rdtype == dns.rdatatype.NSEC:
        owner = name
    else:
        if record.iterations > MAX_NSEC3_ITERATIONS:
            return False
        hashed = dns.dnssec.nsec3_hash(name, record.salt, record.iterations, record.algorithm)
        owner = dns.name.from_text(hashed, parent)
    return rrset.name == owner and not _bitmap_has(record.windows, DS_RRTYPE)


def ds_absence_proven(
    name: dns.name.Name, message: dns.message.Message, parent: ZoneLink, ts: float
) -> bool:
    """The validated parent signed a statement that ``name`` has no DS record."""
    for rrset in message.authority:
        if rrset.rdtype not in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3):
            continue
        rrsigs = _find_rrset(message.authority, rrset.name, RRSIG_RRTYPE, rrset.rdtype)
        if _signature_valid(rrset, rrsigs, parent, ts) and _denies_ds(name, rrset, parent.name):
            return True
    return False


def _nsec3_relation(name: dns.name.Name, rrset: dns.rrset.RRset) -> str | None:
    """Whether an NSEC3 record ``matches`` the hash of ``name``, ``covers`` it, or neither."""
    record = rrset[0]
    hashed = dns.dnssec.nsec3_hash(name, record.salt, record.iterations, record.algorithm).upper()
    # Base32hex text sorts in the same order as the hash bytes it encodes.
    owner = rrset.name[0].decode("ascii", "replace").upper()
    following = base64.b32hexencode(record.next).decode("ascii")
    if hashed == owner:
        return "matches"
    if owner < following:
        covered = owner < hashed < following
    else:  # the last span of the chain wraps around to the first hash
        covered = hashed > owner or hashed < following
    return "covers" if covered else None


def _validated_nsec3(
    message: dns.message.Message, parent: ZoneLink, ts: float
) -> list[dns.rrset.RRset]:
    """NSEC3 records of the parent zone that carry a valid parent signature."""
    found = []
    for rrset in message.authority:
        if rrset.rdtype != dns.rdatatype.NSEC3 or rrset.name.parent() != parent.name:
            continue
        if rrset[0].iterations > MAX_NSEC3_ITERATIONS:
            continue
        rrsigs = _find_rrset(message.authority, rrset.name, RRSIG_RRTYPE, rrset.rdtype)
        if _signature_valid(rrset, rrsigs, parent, ts):
            found.append(rrset)
    return found


def _may_enclose(rrset: dns.rrset.RRset) -> bool:
    """RFC 5155 section 8.3: a closest encloser is no delegation point and owns no DNAME."""
    windows = rrset[0].windows
    delegation = _bitmap_has(windows, dns.rdatatype.NS) and not _bitmap_has(windows, SOA_RRTYPE)
    return not delegation and not _bitmap_has(windows, dns.rdatatype.DNAME)


def ds_optout_proven(
    name: dns.name.Name, message: dns.message.Message, parent: ZoneLink, ts: float
) -> bool:
    """The validated parent showed ``name`` lies in an NSEC3 Opt-Out span (RFC 5155 section 8.6).

    The proof is a closest encloser plus an Opt-Out record covering the next closer name.
    It shows there is no secure delegation. It is weaker than an exact NSEC/NSEC3 match:
    it authenticates neither the absence of a DS record nor the existence of the name.
    """
    if name == parent.name or not name.is_subdomain(parent.name):
        return False
    records = _validated_nsec3(message, parent, ts)
    next_closer = name
    while records and next_closer != parent.name:
        encloser = next_closer.parent()
        matching = [r for r in records if _nsec3_relation(encloser, r) == "matches"]
        if matching:
            return all(_may_enclose(r) for r in matching) and any(
                r[0].flags & NSEC3_OPT_OUT_FLAG and _nsec3_relation(next_closer, r) == "covers"
                for r in records
            )
        next_closer = encloser
    return False


def _absence_state(
    name: dns.name.Name, message: dns.message.Message, parent: ZoneLink, ts: float
) -> str:
    if parent.status != VALIDATED:
        return "absent"
    if ds_absence_proven(name, message, parent, ts):
        return "absent_proven"
    if ds_optout_proven(name, message, parent, ts):
        return "absent_optout"
    return "absent"


def _resolve_ds(
    name: dns.name.Name,
    parent: ZoneLink | None,
    anchors: dns.rrset.RRset | None,
    fetch: Fetch,
    ts: float,
) -> tuple[dns.rrset.RRset | None, str]:
    """Return the DS RRset that should vouch for ``name`` and how far it can be trusted."""
    if name == dns.name.root:
        return (anchors, "trusted") if anchors else (None, "no_anchor")
    message = fetch(name, DS_RRTYPE)
    if not _answered(message) or parent is None:
        return None, "unavailable"
    ds_rrset = answer_rrset(message, name, DS_RRTYPE)
    parent_validated = parent.status == VALIDATED
    if ds_rrset is None:
        return None, _absence_state(name, message, parent, ts)
    if not parent_validated:
        return ds_rrset, "untrusted"
    if not _signature_valid(ds_rrset, answer_rrsigs(message, name, DS_RRTYPE), parent, ts):
        return ds_rrset, "bogus"
    return ds_rrset, "trusted"


def _keyless_status(ds_state: str) -> tuple[str, str]:
    if ds_state in ("trusted", "bogus"):
        return BOGUS, "dnskey_missing"
    if ds_state == "unavailable":
        return INDETERMINATE, "ds_unavailable"
    return UNSIGNED, "no_dnskey"


def _unanchored_status(ds_state: str, parent: ZoneLink | None) -> tuple[str, str]:
    """Status of a zone whose own signatures check but whose DS is not anchored."""
    if ds_state == "unavailable":
        return INDETERMINATE, "ds_unavailable"
    if ds_state == "no_anchor":
        return SELF_CONSISTENT, "trust_anchor_unavailable"
    if ds_state in ABSENT_DS_STATES:
        return SELF_CONSISTENT, "no_ds"
    if parent is not None and parent.status == BOGUS:
        return BOGUS, "parent_bogus"
    if parent is not None and parent.status == INDETERMINATE:
        return INDETERMINATE, "parent_indeterminate"
    return SELF_CONSISTENT, "parent_not_validated"


def _keyed_status(
    link: ZoneLink,
    parent: ZoneLink | None,
    ds_rrset: dns.rrset.RRset | None,
    signers: list[Any],
) -> tuple[str, str | None]:
    """Classify a zone that published a DNSKEY RRset."""
    ds_state = link.ds_state
    matched = _ds_matched_keys(link, ds_rrset)
    link.matched_ds_tags = sorted({int(dns.dnssec.key_id(key)) for key in matched})
    if not signers:
        return BOGUS, "dnskey_rrsig_invalid"
    if ds_state == "bogus":
        return BOGUS, "ds_rrsig_invalid"
    if ds_rrset is not None and not matched:
        return BOGUS, "ds_mismatch"
    if ds_rrset is not None and not any(key in matched for key in signers):
        return BOGUS, "dnskey_not_signed_by_ds_key"
    if ds_state == "trusted":
        return VALIDATED, None
    return _unanchored_status(ds_state, parent)


def _evaluate_zone(
    name: dns.name.Name,
    parent: ZoneLink | None,
    anchors: dns.rrset.RRset | None,
    fetch: Fetch,
    ts: float,
) -> ZoneLink:
    ds_rrset, ds_state = _resolve_ds(name, parent, anchors, fetch, ts)
    link = ZoneLink(name, ds_state=ds_state)
    message = fetch(name, DNSKEY_RRTYPE)
    if not _answered(message):
        link.reason = "dnskey_unavailable"
        return link
    link.keys = answer_rrset(message, name, DNSKEY_RRTYPE)
    if link.keys is None:
        link.status, link.reason = _keyless_status(ds_state)
        return link
    rrsigs = answer_rrsigs(message, name, DNSKEY_RRTYPE)
    if rrsigs is None:
        signed_parent = ds_state in ("trusted", "bogus")
        link.status = BOGUS if signed_parent else UNSIGNED
        link.reason = "dnskey_rrsig_missing" if signed_parent else "dnskey_unsigned"
        return link
    signers = _signing_keys(link.keys, rrsigs, link, ts)
    link.signer_tags = sorted({int(dns.dnssec.key_id(key)) for key in signers})
    link.status, link.reason = _keyed_status(link, parent, ds_rrset, signers)
    return link


def validate_chain(
    zone: str, fetch: Fetch, now: datetime, anchors: Iterable[str] | None = None
) -> list[ZoneLink]:
    """Walk root -> each ancestor zone cut -> ``zone``; the last link is the monitored zone.

    Each zone's DNSKEY RRset must be signed by a key matching the parent's DS RRset, and
    each DS RRset must be signed by the parent's validated keys. ``anchors`` overrides the
    pinned root DS records (an empty value means no trust anchor is available).
    """
    target = dns.name.from_text(zone)
    ts = _timestamp(now)
    anchor_rrset = root_anchor_rrset(anchors)
    links: list[ZoneLink] = []
    for depth in range(1, len(target) + 1):
        name = target.split(depth)[1]
        parent = links[-1] if links else None
        link = _evaluate_zone(name, parent, anchor_rrset, fetch, ts)
        is_cut = (
            link.keys is not None
            or link.status == INDETERMINATE
            or link.ds_state not in ABSENT_DS_STATES
        )
        if name == target or is_cut:
            links.append(link)
    return links


def chain_doc(links: list[ZoneLink]) -> dict[str, Any]:
    """Stable chain posture for the snapshot document."""
    leaf = links[-1]
    return {
        "status": leaf.status,
        "reason": leaf.reason,
        "ds_state": leaf.ds_state,
        "dnskey_signer_tags": leaf.signer_tags,
        "matched_ds_tags": leaf.matched_ds_tags,
        "trust_anchor_tags": links[0].matched_ds_tags if links[0].status == VALIDATED else [],
        "zones": [link.as_doc() for link in links],
    }


def _signer_doc(key: Any) -> dict[str, Any]:
    size = rsa_dnskey_size(key.key) if key.algorithm in RSA_DNSKEY_ALGORITHMS else None
    return {
        "dnskey_sha256": hashlib.sha256(key.to_wire()).hexdigest(),
        "key_tag": int(dns.dnssec.key_id(key)),
        "algorithm": int(key.algorithm),
        "flags": int(key.flags),
        "rsa_size": size,
    }


def _soa_status(link: ZoneLink, signed: bool, signers: list[Any]) -> str:
    if not signed:
        return UNSIGNED
    if not signers or link.status == BOGUS:
        return BOGUS
    if link.status in (VALIDATED, INDETERMINATE):
        return link.status
    return SELF_CONSISTENT


def observe_soa(
    link: ZoneLink, message: dns.message.Message | None, now: datetime
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check the apex SOA signature against the zone's keys.

    Returns the stable signing posture and, separately, the per-check details (serial,
    signature validity window) that change on busy zones without any change of posture.
    """
    posture: dict[str, Any] = {"status": INDETERMINATE, "signers": []}
    soa = answer_rrset(message, link.name, SOA_RRTYPE) if _answered(message) else None
    if soa is None:
        return posture, {}
    rrsigs = answer_rrsigs(message, link.name, SOA_RRTYPE)
    signers = _signing_keys(soa, rrsigs, link, _timestamp(now))
    posture["signers"] = sorted(
        (_signer_doc(key) for key in signers), key=lambda doc: doc["dnskey_sha256"]
    )
    posture["status"] = _soa_status(link, rrsigs is not None, signers)
    volatile = {
        "serial": int(soa[0].serial),
        "rrsigs": [
            {
                "key_tag": int(sig.key_tag),
                "algorithm": int(sig.algorithm),
                "original_ttl": int(sig.original_ttl),
                "inception": int(sig.inception),
                "expiration": int(sig.expiration),
            }
            for sig in sorted(rrsigs or [], key=lambda sig: (sig.key_tag, sig.inception))
        ],
    }
    return posture, volatile
