"""Point-in-time (PIT) cryptographic anchoring for the Implied Notice archive.

Combines three independent mechanisms to bracket archived snapshots in time:
1. Domain-separated SHA-256 Merkle tree (RFC 6962 leaf/node prefixes) over the
   immutable payload hashes of archived snapshots, chained to the previous anchor.
2. Not-before (T1) witness: latest public randomness pulse from the drand
   League of Entropy quicknet beacon, bound into the commitment digest so the
   commitment could not have been computed before T1.
3. Not-after (T2) witnesses: independent submission of the 32-byte commitment
   digest to every configured RFC 3161 Trusted Timestamping Authority (.tsr) and an
   OpenTimestamps Bitcoin calendar (.ots) so the commitment could not have been
   backdated after T2. The calendar receipt is later upgraded to a proof that ends in
   a Bitcoin block header.

Commitment versions:
- ``impliednotice-pit-v1``: each Merkle leaf is a snapshot's payload SHA-256.
- ``impliednotice-pit-v2``: each leaf is the SHA-256 of a canonical JSON entry that binds
  the payload digest to its source, kind and first-seen time, plus one leaf for the
  window's check log (every check outcome and the digests of its raw evidence).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from flask import current_app
from sqlalchemy.exc import IntegrityError

from apps import db
from apps.models import (
    EvidenceAnchor,
    EvidenceBlob,
    EvidenceItem,
    FetchRun,
    Snapshot,
    Source,
    utcnow,
)

COMMITMENT_V1 = "impliednotice-pit-v1"
COMMITMENT_VERSION = "impliednotice-pit-v2"
WITNESS_RETRY_INTERVAL = timedelta(hours=1)
WITNESS_MAX_ATTEMPTS = 48
# A calendar attests its commitments in a Bitcoin block, which then needs confirmations.
OTS_UPGRADE_MIN_AGE = timedelta(hours=6)
OTS_UPGRADE_MAX_AGE = timedelta(days=30)
OTS_UPGRADE_MAX_BYTES = 10_000
_ISO = "%Y-%m-%dT%H:%M:%SZ"

# DER MessageImprint for a SHA-256 digest: SEQUENCE { AlgorithmIdentifier sha256, OCTET STRING }.
_IMPRINT_PREFIX = bytes.fromhex(
    "3031"  # MessageImprint SEQUENCE (49 bytes)
    "300d"  # AlgorithmIdentifier SEQUENCE (13 bytes)
    "0609608648016503040201"  # OID 2.16.840.1.101.3.4.2.1 (id-sha256)
    "0500"  # NULL
    "0420"  # OCTET STRING (32 bytes)
)

# OpenTimestamps v1 proof header magic + version (1) + SHA-256 op (0x08).
_OTS_HEADER = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08"

_OTS_PENDING_TAG = bytes.fromhex("83dfe30d2ef90c8e")
_OTS_BITCOIN_TAG = bytes.fromhex("0588960d73d71901")
_OTS_HASH_OPS = {0x02: "sha1", 0x03: "ripemd160", 0x08: "sha256"}
_OTS_MAX_MESSAGE = 4096
_OTS_MAX_DEPTH = 256
# The calendar URL comes from the receipt itself, so only well-known calendars are asked.
_OTS_CALENDAR_HOST_SUFFIXES = (
    ".calendar.opentimestamps.org",
    ".calendar.eternitywall.com",
    ".calendar.catallaxy.com",
)

# drand quicknet scheme bls-unchained-g1-rfc9380: signatures on G1, public key on G2.
_DRAND_DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def merkle_leaf_hash(payload_sha256_hex: str) -> bytes:
    """Compute an RFC 6962-style domain-separated Merkle leaf hash (0x00 || digest)."""
    raw = bytes.fromhex(payload_sha256_hex)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte SHA-256 hex digest, got {len(raw)} bytes")
    return _sha256_bytes(b"\x00" + raw)


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Compute an RFC 6962-style domain-separated internal node hash (0x01 || left || right)."""
    return _sha256_bytes(b"\x01" + left + right)


def compute_merkle_root(payload_digests: list[str]) -> str:
    """Return the hex SHA-256 Merkle root over an ordered list of snapshot payload SHA-256s."""
    if not payload_digests:
        return hashlib.sha256(b"").hexdigest()

    level = [merkle_leaf_hash(d) for d in payload_digests]
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            if idx + 1 < len(level):
                next_level.append(merkle_node_hash(level[idx], level[idx + 1]))
            else:
                next_level.append(level[idx])
        level = next_level
    return level[0].hex()


def compute_merkle_proof(payload_digests: list[str], index: int) -> list[dict[str, str]]:
    """Build a verifiable Merkle inclusion proof for ``payload_digests[index]``."""
    if index < 0 or index >= len(payload_digests):
        raise IndexError("Leaf index out of range")

    level = [merkle_leaf_hash(d) for d in payload_digests]
    proof: list[dict[str, str]] = []
    pos = index

    while len(level) > 1:
        if pos % 2 == 0:
            if pos + 1 < len(level):
                proof.append({"side": "right", "hash": level[pos + 1].hex()})
        else:
            proof.append({"side": "left", "hash": level[pos - 1].hex()})

        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            if idx + 1 < len(level):
                next_level.append(merkle_node_hash(level[idx], level[idx + 1]))
            else:
                next_level.append(level[idx])
        level = next_level
        pos //= 2

    return proof


def verify_merkle_proof(
    payload_sha256_hex: str,
    proof: list[dict[str, str]],
    expected_root_hex: str,
) -> bool:
    """Verify a Merkle inclusion proof against ``expected_root_hex``."""
    current = merkle_leaf_hash(payload_sha256_hex)
    for step in proof:
        sibling = bytes.fromhex(step["hash"])
        if step["side"] == "right":
            current = merkle_node_hash(current, sibling)
        elif step["side"] == "left":
            current = merkle_node_hash(sibling, current)
        else:
            return False
    return current.hex() == expected_root_hex


def build_commitment_preimage(
    *,
    anchor_date: str,
    merkle_root: str,
    prev_commitment_sha256: str | None,
    drand_chain_hash: str | None,
    drand_round: int | None,
    drand_randomness: str | None,
    version: str = COMMITMENT_VERSION,
) -> str:
    """Build the canonical UTF-8 preimage hashed to produce ``commitment_sha256``."""
    payload = {
        "version": version,
        "anchor_date": anchor_date,
        "merkle_root": merkle_root,
        "prev_commitment_sha256": prev_commitment_sha256,
        "drand_chain_hash": drand_chain_hash,
        "drand_round": drand_round,
        "drand_randomness": drand_randomness,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def compute_commitment_sha256(
    *,
    anchor_date: str,
    merkle_root: str,
    prev_commitment_sha256: str | None,
    drand_chain_hash: str | None,
    drand_round: int | None,
    drand_randomness: str | None,
    version: str = COMMITMENT_VERSION,
) -> str:
    preimage = build_commitment_preimage(
        version=version,
        anchor_date=anchor_date,
        merkle_root=merkle_root,
        prev_commitment_sha256=prev_commitment_sha256,
        drand_chain_hash=drand_chain_hash,
        drand_round=drand_round,
        drand_randomness=drand_randomness,
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def entry_leaf_sha256(entry: dict[str, Any]) -> str:
    """v2 leaf digest: SHA-256 of the entry's canonical JSON, excluding local row ids."""
    bound = {k: v for k, v in entry.items() if k not in ("snapshot_id", "leaf_sha256")}
    return hashlib.sha256(canonical_json(bound).encode("utf-8")).hexdigest()


def anchor_leaf_digests(anchor: EvidenceAnchor) -> list[str]:
    """Ordered leaf digests for an anchor, whichever commitment version produced it."""
    entries = anchor.leaf_entries or []
    if anchor.commitment_version == COMMITMENT_V1:
        return [entry["payload_sha256"] for entry in entries]
    return [entry["leaf_sha256"] for entry in entries]


def new_rfc3161_nonce() -> bytes:
    """Random positive 8-byte INTEGER content for the TimeStampReq nonce."""
    raw = bytearray(secrets.token_bytes(8))
    raw[0] = (raw[0] & 0x7F) | 0x40
    return bytes(raw)


def build_rfc3161_request(digest_hex: str, nonce: bytes | None = None) -> bytes:
    """Build a DER TimeStampReq for a SHA-256 digest with certReq=TRUE and optional nonce."""
    digest = bytes.fromhex(digest_hex)
    if len(digest) != 32:
        raise ValueError("RFC 3161 SHA-256 digest must be 32 bytes")
    nonce_der = (b"\x02" + bytes([len(nonce)]) + nonce) if nonce else b""
    body = b"\x02\x01\x01" + _IMPRINT_PREFIX + digest + nonce_der + b"\x01\x01\xff"
    return b"\x30" + bytes([len(body)]) + body


def rfc3161_token_covers(tsr_bytes: bytes, digest_hex: str, nonce: bytes | None) -> bool:
    """Check the token's MessageImprint is our digest and that it echoes our nonce.

    This binds the stored token to the commitment. Verifying the TSA's signature is
    left to readers (``openssl ts -verify``), who should not take our word for it.
    """
    if _IMPRINT_PREFIX + bytes.fromhex(digest_hex) not in tsr_bytes:
        return False
    return nonce is None or (b"\x02" + bytes([len(nonce)]) + nonce) in tsr_bytes


def _read_der_tl(data: bytes, offset: int) -> tuple[int, int, int]:
    """Read a DER tag and length at ``offset``, returning (tag, length, value_offset)."""
    if offset + 2 > len(data):
        raise ValueError("Truncated DER header")
    tag = data[offset]
    first_len = data[offset + 1]
    if first_len < 0x80:
        return tag, first_len, offset + 2
    num_octets = first_len & 0x7F
    if num_octets == 0 or offset + 2 + num_octets > len(data):
        raise ValueError("Invalid DER length")
    length = int.from_bytes(data[offset + 2 : offset + 2 + num_octets], "big")
    return tag, length, offset + 2 + num_octets


def parse_rfc3161_status(tsr_bytes: bytes) -> int | None:
    """Return PKIStatus integer (0=granted, 1=grantedWithMods) from DER TimeStampResp."""
    try:
        tag, _, pos = _read_der_tl(tsr_bytes, 0)
        if tag != 0x30:
            return None
        tag, _, pos = _read_der_tl(tsr_bytes, pos)
        if tag != 0x30:
            return None
        tag, length, pos = _read_der_tl(tsr_bytes, pos)
        if tag != 0x02 or length < 1 or pos + length > len(tsr_bytes):
            return None
        return int.from_bytes(tsr_bytes[pos : pos + length], "big")
    except ValueError:
        return None


def verify_drand_signature(round_num: int, signature_hex: str, public_key_hex: str) -> bool:
    """Verify an unchained drand round signature against the chain's public key.

    The signed message is SHA-256 of the round number as 8 big-endian bytes. The pairing
    is pure Python and takes a fraction of a second, so call it once per anchor.
    """
    # Imported here so the web process does not load the curve tables on every start.
    from py_ecc.bls.g2_primitives import subgroup_check
    from py_ecc.bls.hash_to_curve import hash_to_G1
    from py_ecc.bls.point_compression import decompress_G1, decompress_G2
    from py_ecc.optimized_bls12_381 import FQ12, G2, final_exponentiate, neg, pairing

    try:
        signature = bytes.fromhex(signature_hex)
        public_key = bytes.fromhex(public_key_hex)
        if len(signature) != 48 or len(public_key) != 96:
            return False
        sig_point = decompress_G1(int.from_bytes(signature, "big"))
        key_point = decompress_G2(
            (int.from_bytes(public_key[:48], "big"), int.from_bytes(public_key[48:], "big"))
        )
        if not subgroup_check(sig_point) or not subgroup_check(key_point):
            return False
        message = hashlib.sha256(round_num.to_bytes(8, "big")).digest()
        hashed = hash_to_G1(message, _DRAND_DST, hashlib.sha256)
        product = pairing(G2, sig_point, False) * pairing(key_point, neg(hashed), False)
        return final_exponentiate(product) == FQ12.one()
    except (ValueError, OverflowError):
        return False


def fetch_drand_pulse(
    client: httpx.Client,
    url: str,
    chain_hash: str,
    public_key_hex: str = "",
) -> dict[str, Any] | None:
    """Fetch the latest randomness pulse from drand and verify it against the pinned key.

    A pulse whose signature does not verify is rejected. Without a pinned key the pulse
    is accepted unverified and marked as such.
    """
    try:
        resp = client.get(url, headers={"Accept": "application/json"})
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return None

    round_num = data.get("round")
    randomness = str(data.get("randomness") or "").strip().lower()
    signature = str(data.get("signature") or "").strip().lower()
    if (
        not isinstance(round_num, int)
        or round_num <= 0
        or len(randomness) < 32
        or not _HEX_RE.match(randomness)
    ):
        return None

    # On unchained drand networks the randomness is SHA-256 of the round signature.
    if not _HEX_RE.match(signature) or (
        hashlib.sha256(bytes.fromhex(signature)).hexdigest() != randomness
    ):
        return None
    if public_key_hex and not verify_drand_signature(round_num, signature, public_key_hex):
        return None

    return {
        "chain_hash": chain_hash,
        "round": round_num,
        "randomness": randomness,
        "signature": signature,
        "verified": bool(public_key_hex),
    }


def request_rfc3161_timestamp(
    client: httpx.Client,
    tsa_url: str,
    digest_hex: str,
) -> tuple[str, bytes | None]:
    """Submit a SHA-256 commitment digest to an RFC 3161 TSA and validate PKIStatus."""
    if not tsa_url:
        return "disabled", None
    nonce = new_rfc3161_nonce()
    tsq = build_rfc3161_request(digest_hex, nonce)
    try:
        resp = client.post(
            tsa_url,
            content=tsq,
            headers={
                "Content-Type": "application/timestamp-query",
                "Accept": "application/timestamp-reply",
            },
        )
        resp.raise_for_status()
    except httpx.HTTPError:
        return "error", None

    status = parse_rfc3161_status(resp.content)
    if status not in (0, 1):
        return "rejected", None
    if not rfc3161_token_covers(resp.content, digest_hex, nonce):
        return "mismatch", None
    return "granted", resp.content


def request_opentimestamps(
    client: httpx.Client,
    calendar_urls: tuple[str, ...],
    digest_hex: str,
) -> tuple[str, str | None, bytes | None]:
    """Submit a raw 32-byte SHA-256 commitment digest to OpenTimestamps calendar servers."""
    digest = bytes.fromhex(digest_hex)
    if len(digest) != 32:
        raise ValueError("OpenTimestamps digest must be 32 bytes")

    for url in calendar_urls:
        try:
            resp = client.post(
                url,
                content=digest,
                headers={
                    "Accept": "application/vnd.opentimestamps.v1",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            resp.raise_for_status()
        except httpx.HTTPError:
            continue
        if resp.content and len(resp.content) <= 64 * 1024:
            ots_file = _OTS_HEADER + digest + resp.content
            return "submitted", url, ots_file
    return "error", None, None


def anchor_tsa_witnesses(anchor: EvidenceAnchor) -> list[dict[str, Any]]:
    """Every RFC 3161 witness of an anchor, including one stored before lists existed."""
    if anchor.tsa_witnesses is not None:
        return [dict(witness) for witness in anchor.tsa_witnesses]
    if anchor.tsa_token_b64:
        return [
            {
                "url": anchor.tsa_url,
                "status": "granted",
                "token_b64": anchor.tsa_token_b64,
                "obtained_at": None,
            }
        ]
    return []


def request_tsa_witnesses(
    client: httpx.Client,
    tsa_urls: tuple[str, ...],
    anchor: EvidenceAnchor,
    now: datetime,
) -> None:
    """Ask every configured TSA that has not granted a token yet and record the outcome.

    Witnesses keep their position, so a token's numbered download URL never changes.
    """
    witnesses = {witness["url"]: witness for witness in anchor_tsa_witnesses(anchor)}
    for url in tsa_urls:
        if witnesses.get(url, {}).get("status") == "granted":
            continue
        status, token = request_rfc3161_timestamp(client, url, anchor.commitment_sha256)
        witnesses[url] = {
            "url": url,
            "status": status,
            "token_b64": base64.b64encode(token).decode("ascii") if token else None,
            "obtained_at": now.strftime(_ISO) if token else None,
        }

    anchor.tsa_witnesses = list(witnesses.values())
    granted = [witness for witness in anchor.tsa_witnesses if witness["status"] == "granted"]
    anchor.tsa_granted_count = len(granted)
    if anchor.tsa_token_b64:
        return
    if granted:
        # The single-TSA columns describe the first token granted and then stay put, so
        # the unnumbered download keeps serving the same token.
        anchor.tsa_url = granted[0]["url"]
        anchor.tsa_status = "granted"
        anchor.tsa_token_b64 = granted[0]["token_b64"]
    else:
        anchor.tsa_url = tsa_urls[0] if tsa_urls else None
        anchor.tsa_status = anchor.tsa_witnesses[0]["status"] if tsa_urls else "disabled"


@dataclass(frozen=True)
class OtsAttestation:
    """One attestation found in a serialized OpenTimestamps timestamp."""

    tag: bytes
    payload: bytes
    message: bytes  # the commitment this attestation vouches for
    item_start: int  # offset of the item, including a leading 0xff fork marker
    item_end: int


class _OtsReader:
    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data = data
        self.pos = pos

    def take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise ValueError("Truncated OpenTimestamps data")
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def varuint(self) -> int:
        value = 0
        for shift in range(0, 64, 7):
            byte = self.take(1)[0]
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
        raise ValueError("OpenTimestamps varuint too long")

    def varbytes(self, max_len: int) -> bytes:
        length = self.varuint()
        if length > max_len:
            raise ValueError("OpenTimestamps varbytes too long")
        return self.take(length)


def _ots_apply_op(tag: int, reader: _OtsReader, message: bytes) -> bytes:
    if tag in _OTS_HASH_OPS:
        return hashlib.new(_OTS_HASH_OPS[tag], message).digest()
    if tag not in (0xF0, 0xF1):
        raise ValueError(f"Unsupported OpenTimestamps op 0x{tag:02x}")
    operand = reader.varbytes(_OTS_MAX_MESSAGE)
    result = message + operand if tag == 0xF0 else operand + message
    if not operand or len(result) > _OTS_MAX_MESSAGE:
        raise ValueError("Invalid OpenTimestamps append/prepend operand")
    return result


def _ots_walk(
    reader: _OtsReader, message: bytes, found: list[OtsAttestation], depth: int = 0
) -> int:
    """Parse the timestamp on ``message`` and return the offset of its last item.

    A timestamp is a run of items, each either an attestation (0x00) or an operation
    followed by the timestamp on its result. Every item but the last is led by 0xff.
    """
    if depth > _OTS_MAX_DEPTH:
        raise ValueError("OpenTimestamps proof nested too deeply")
    while True:
        item_start = reader.pos
        tag = reader.take(1)[0]
        forked = tag == 0xFF
        if forked:
            tag = reader.take(1)[0]
        if tag == 0x00:
            attestation_tag = reader.take(8)
            payload = reader.varbytes(8192)
            found.append(
                OtsAttestation(attestation_tag, payload, message, item_start, reader.pos)
            )
        else:
            _ots_walk(reader, _ots_apply_op(tag, reader, message), found, depth + 1)
        if not forked:
            return item_start


def parse_ots_timestamp(
    data: bytes, message: bytes, offset: int = 0
) -> tuple[list[OtsAttestation], int]:
    """Parse a whole serialized timestamp; return its attestations and last item offset."""
    reader = _OtsReader(data, offset)
    found: list[OtsAttestation] = []
    last_item_start = _ots_walk(reader, message, found)
    if reader.pos != len(data):
        raise ValueError("Trailing bytes after OpenTimestamps timestamp")
    return found, last_item_start


def parse_ots_proof(proof: bytes) -> list[OtsAttestation]:
    """Parse a detached SHA-256 ``.ots`` file and return every attestation in it."""
    start = len(_OTS_HEADER) + 32
    if not proof.startswith(_OTS_HEADER) or len(proof) <= start:
        raise ValueError("Not a SHA-256 OpenTimestamps proof")
    return parse_ots_timestamp(proof, proof[len(_OTS_HEADER) : start], start)[0]


def ots_has_bitcoin_attestation(proof: bytes) -> bool:
    return any(att.tag == _OTS_BITCOIN_TAG for att in parse_ots_proof(proof))


def _ots_pending_calendar(attestation: OtsAttestation) -> str | None:
    """The calendar URL of a pending attestation, when it names a well-known calendar."""
    if attestation.tag != _OTS_PENDING_TAG:
        return None
    try:
        url = _OtsReader(attestation.payload).varbytes(1000).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return None
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme != "https" or not host.endswith(_OTS_CALENDAR_HOST_SUFFIXES):
        return None
    return url.rstrip("/")


def splice_ots_upgrade(proof: bytes, pending: OtsAttestation, upgrade: bytes) -> bytes | None:
    """Merge a calendar's timestamp on ``pending.message`` into ``proof``.

    Returns None unless the calendar's timestamp ends in a Bitcoin block header. The
    pending attestation is kept, as the reference client does, and the calendar's items
    follow it as further branches of the same commitment.
    """
    upgrade_found, last_item_start = parse_ots_timestamp(upgrade, pending.message)
    if not any(att.tag == _OTS_BITCOIN_TAG for att in upgrade_found):
        return None
    head, tail = proof[: pending.item_start], proof[pending.item_end :]
    item = proof[pending.item_start : pending.item_end]
    if item[0] == 0xFF:
        # More items follow the pending one, so every added item needs a fork marker.
        branches = upgrade[:last_item_start] + b"\xff" + upgrade[last_item_start:]
        merged = head + item + branches + tail
    else:
        merged = head + b"\xff" + item + upgrade + tail

    before = {(att.tag, att.payload, att.message) for att in parse_ots_proof(proof)}
    after = {(att.tag, att.payload, att.message) for att in parse_ots_proof(merged)}
    added = {(att.tag, att.payload, att.message) for att in upgrade_found}
    if after != before | added:
        raise ValueError("Upgraded OpenTimestamps proof does not round-trip")
    return merged


def upgrade_opentimestamps(client: httpx.Client, proof: bytes) -> bytes | None:
    """Ask the calendar named in a pending proof for its Bitcoin attestation.

    Returns the upgraded proof, or None while the calendar has nothing confirmed yet.
    """
    try:
        attestations = parse_ots_proof(proof)
    except ValueError:
        return None
    for pending in attestations:
        calendar_url = _ots_pending_calendar(pending)
        if calendar_url is None:
            continue
        try:
            resp = client.get(
                f"{calendar_url}/timestamp/{pending.message.hex()}",
                headers={"Accept": "application/vnd.opentimestamps.v1"},
            )
        except httpx.HTTPError:
            continue
        if resp.status_code != 200 or not 0 < len(resp.content) <= OTS_UPGRADE_MAX_BYTES:
            continue
        try:
            upgraded = splice_ots_upgrade(proof, pending, resp.content)
        except ValueError:
            continue
        if upgraded is not None:
            return upgraded
    return None


def _snapshot_entry(snap: Snapshot, slug: str) -> dict[str, Any]:
    entry = {
        "type": "snapshot",
        "snapshot_id": snap.id,
        "source_slug": slug,
        "kind": snap.kind,
        "sha256": snap.sha256,
        "payload_sha256": snap.payload_sha256,
        "first_seen_at": snap.first_seen_at.strftime(_ISO),
    }
    entry["leaf_sha256"] = entry_leaf_sha256(entry)
    return entry


def build_checklog_bytes(window_start: datetime | None, window_end: datetime) -> tuple[bytes, int]:
    """Canonical JSON Lines record of every check in the window, with evidence digests."""
    query = (
        db.session.query(FetchRun, Source.slug)
        .join(Source, Source.id == FetchRun.source_id)
        .filter(FetchRun.checked_at <= window_end)
    )
    if window_start is not None:
        query = query.filter(FetchRun.checked_at > window_start)
    rows = query.order_by(FetchRun.id.asc()).all()

    evidence: dict[int, list[dict[str, str]]] = {}
    run_ids = [run.id for run, _ in rows]
    if run_ids:
        items = (
            db.session.query(EvidenceItem.fetch_run_id, EvidenceItem.label, EvidenceBlob.sha256)
            .join(EvidenceBlob, EvidenceBlob.id == EvidenceItem.blob_id)
            .filter(EvidenceItem.fetch_run_id.in_(run_ids))
            .order_by(EvidenceItem.id.asc())
            .all()
        )
        for run_id, label, sha in items:
            evidence.setdefault(run_id, []).append({"label": label, "sha256": sha})

    snapshot_shas = dict(
        db.session.query(Snapshot.id, Snapshot.sha256)
        .filter(Snapshot.id.in_({run.snapshot_id for run, _ in rows if run.snapshot_id}))
        .all()
    )
    lines = [
        canonical_json(
            {
                "check_id": run.id,
                "source_slug": slug,
                "checked_at": run.checked_at.strftime(_ISO),
                "outcome": run.outcome,
                "http_status": run.http_status,
                "vantage": run.vantage,
                "snapshot_sha256": snapshot_shas.get(run.snapshot_id),
                "evidence": evidence.get(run.id, []),
            }
        )
        for run, slug in rows
    ]
    return ("\n".join(lines) + "\n").encode("utf-8") if lines else b"", len(lines)


def _build_checklog(
    window_start: datetime | None, now: datetime
) -> tuple[EvidenceBlob, dict[str, Any]]:
    """Archive the window's check log and return its blob plus the Merkle leaf entry."""
    data, count = build_checklog_bytes(window_start, now)
    digest = hashlib.sha256(data).hexdigest()
    blob = EvidenceBlob.query.filter_by(sha256=digest).first()
    if blob is None:
        blob = EvidenceBlob(
            sha256=digest, size_bytes=len(data), data_zlib=zlib.compress(data, 6), created_at=now
        )
        db.session.add(blob)
        db.session.flush()
    entry = {
        "type": "checklog",
        "sha256": digest,
        "check_count": count,
        "window_start": window_start.strftime(_ISO) if window_start else None,
        "window_end": now.strftime(_ISO),
    }
    entry["leaf_sha256"] = entry_leaf_sha256(entry)
    return blob, entry


def create_daily_anchor(
    *,
    now: datetime | None = None,
    client: httpx.Client | None = None,
) -> EvidenceAnchor | None:
    """Create (or return existing) PIT Merkle anchor for the UTC day of ``now``."""
    now = now or utcnow()
    anchor_date = now.strftime("%Y-%m-%d")

    existing = EvidenceAnchor.query.filter_by(anchor_date=anchor_date).first()
    if existing is not None:
        return existing

    prev_anchor = (
        EvidenceAnchor.query.filter(EvidenceAnchor.anchor_date < anchor_date)
        .order_by(EvidenceAnchor.anchor_date.desc(), EvidenceAnchor.id.desc())
        .first()
    )
    window_start = prev_anchor.window_end if prev_anchor is not None else None

    snap_query = (
        db.session.query(Snapshot, Source.slug)
        .join(Source, Source.id == Snapshot.source_id)
        .filter(Snapshot.first_seen_at <= now)
    )
    if window_start is not None:
        snap_query = snap_query.filter(Snapshot.first_seen_at > window_start)
    rows = snap_query.order_by(Snapshot.id.asc()).all()

    if not rows and prev_anchor is None:
        return None

    leaf_entries = [_snapshot_entry(snap, slug) for snap, slug in rows]
    snapshot_count = len(leaf_entries)
    checklog_blob, checklog_entry = _build_checklog(window_start, now)
    leaf_entries.append(checklog_entry)
    leaf_digests = [entry["leaf_sha256"] for entry in leaf_entries]

    merkle_root = compute_merkle_root(leaf_digests)
    prev_commitment = prev_anchor.commitment_sha256 if prev_anchor is not None else None

    timeout = float(current_app.config.get("COLLECT_TIMEOUT_SECONDS", 15.0))
    ua = current_app.config.get("COLLECT_USER_AGENT", "ImpliedNotice/0.1")
    drand_url = current_app.config.get("ANCHOR_DRAND_URL", "")
    drand_chain = current_app.config.get("ANCHOR_DRAND_CHAIN_HASH", "")
    drand_key = current_app.config.get("ANCHOR_DRAND_PUBLIC_KEY", "")
    tsa_urls = tuple(current_app.config.get("ANCHOR_TSA_URLS", ()))
    ots_urls = tuple(current_app.config.get("ANCHOR_OTS_URLS", ()))

    anchor = EvidenceAnchor(anchor_date=anchor_date)
    owns_client = client is None
    if owns_client:
        client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": ua},
        )

    try:
        drand = None
        if drand_url:
            drand = fetch_drand_pulse(client, drand_url, drand_chain, drand_key)
        drand_fetched_at = now if drand is not None else None

        commitment_sha256 = compute_commitment_sha256(
            anchor_date=anchor_date,
            merkle_root=merkle_root,
            prev_commitment_sha256=prev_commitment,
            drand_chain_hash=drand["chain_hash"] if drand else None,
            drand_round=drand["round"] if drand else None,
            drand_randomness=drand["randomness"] if drand else None,
        )

        anchor.commitment_sha256 = commitment_sha256
        request_tsa_witnesses(client, tsa_urls, anchor, now)
        ots_status, ots_used_url, ots_bytes = request_opentimestamps(
            client, ots_urls, commitment_sha256
        )
    finally:
        if owns_client and client is not None:
            client.close()

    db.session.add(anchor)

    anchor.window_start = window_start
    anchor.window_end = now
    anchor.snapshot_count = snapshot_count
    anchor.commitment_version = COMMITMENT_VERSION
    anchor.check_count = checklog_entry["check_count"]
    anchor.checklog_blob_id = checklog_blob.id
    anchor.witness_attempts = 1
    anchor.witness_checked_at = now
    anchor.prev_commitment_sha256 = prev_commitment
    anchor.merkle_root = merkle_root
    anchor.leaf_entries = leaf_entries
    anchor.drand_chain_hash = drand["chain_hash"] if drand else None
    anchor.drand_round = drand["round"] if drand else None
    anchor.drand_randomness = drand["randomness"] if drand else None
    anchor.drand_signature = drand["signature"] if drand else None
    anchor.drand_verified = bool(drand and drand["verified"])
    anchor.drand_fetched_at = drand_fetched_at
    anchor.ots_calendar_url = ots_used_url
    anchor.ots_status = ots_status
    anchor.ots_proof_b64 = base64.b64encode(ots_bytes).decode("ascii") if ots_bytes else None
    anchor.created_at = now

    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        winner = EvidenceAnchor.query.filter_by(anchor_date=anchor_date).first()
        if winner is None:
            raise
        return winner
    return anchor


def ensure_daily_anchor(
    *,
    now: datetime | None = None,
    client: httpx.Client | None = None,
) -> EvidenceAnchor | None:
    """Create today's PIT anchor if AUTO_ANCHOR is enabled and today has not been anchored yet."""
    if not current_app.config.get("AUTO_ANCHOR", True):
        return None
    now = now or utcnow()
    anchor_date = now.strftime("%Y-%m-%d")
    if EvidenceAnchor.query.filter_by(anchor_date=anchor_date).first() is not None:
        return None
    return create_daily_anchor(now=now, client=client)


def _witness_client() -> httpx.Client:
    return httpx.Client(
        timeout=float(current_app.config.get("COLLECT_TIMEOUT_SECONDS", 15.0)),
        follow_redirects=False,
        headers={"User-Agent": current_app.config.get("COLLECT_USER_AGENT", "ImpliedNotice/0.1")},
    )


def _pending_witness_filter(
    now: datetime, tsa_urls: tuple[str, ...], ots_urls: tuple[str, ...]
) -> Any:
    """Anchors that still lack a receipt, or hold a calendar receipt old enough to upgrade."""
    missing = [EvidenceAnchor.tsa_granted_count < len(tsa_urls)]
    if ots_urls:
        missing.append(EvidenceAnchor.ots_status.notin_(("submitted", "confirmed")))
    return db.or_(
        db.and_(db.or_(*missing), EvidenceAnchor.witness_attempts < WITNESS_MAX_ATTEMPTS),
        db.and_(
            EvidenceAnchor.ots_status == "submitted",
            EvidenceAnchor.created_at <= now - OTS_UPGRADE_MIN_AGE,
            EvidenceAnchor.created_at >= now - OTS_UPGRADE_MAX_AGE,
        ),
    )


def retry_pending_witnesses(
    *,
    now: datetime | None = None,
    client: httpx.Client | None = None,
) -> int:
    """Re-request missing timestamp receipts and upgrade calendar receipts to Bitcoin proofs.

    A late receipt still proves the commitment existed by the time it was issued.
    """
    now = now or utcnow()
    tsa_urls = tuple(current_app.config.get("ANCHOR_TSA_URLS", ()))
    ots_urls = tuple(current_app.config.get("ANCHOR_OTS_URLS", ()))
    pending = (
        EvidenceAnchor.query.filter(
            _pending_witness_filter(now, tsa_urls, ots_urls),
            db.or_(
                EvidenceAnchor.witness_checked_at.is_(None),
                EvidenceAnchor.witness_checked_at < now - WITNESS_RETRY_INTERVAL,
            ),
        )
        .order_by(EvidenceAnchor.id.asc())
        .limit(5)
        .all()
    )
    if not pending:
        return 0

    owns_client = client is None
    client = client or _witness_client()
    try:
        for anchor in pending:
            _retry_anchor_witnesses(anchor, client, tsa_urls, ots_urls, now)
    finally:
        if owns_client:
            client.close()
    db.session.commit()
    return len(pending)


def _retry_anchor_witnesses(
    anchor: EvidenceAnchor,
    client: httpx.Client,
    tsa_urls: tuple[str, ...],
    ots_urls: tuple[str, ...],
    now: datetime,
) -> None:
    anchor.witness_checked_at = now
    attempts = anchor.witness_attempts or 0
    needs_tsa = (anchor.tsa_granted_count or 0) < len(tsa_urls)
    needs_ots = anchor.ots_status not in ("submitted", "confirmed") and bool(ots_urls)
    if attempts < WITNESS_MAX_ATTEMPTS and (needs_tsa or needs_ots):
        anchor.witness_attempts = attempts + 1
        if needs_tsa:
            request_tsa_witnesses(client, tsa_urls, anchor, now)
        if needs_ots:
            status, used_url, proof = request_opentimestamps(
                client, ots_urls, anchor.commitment_sha256
            )
            anchor.ots_status = status
            if proof:
                anchor.ots_calendar_url = used_url
                anchor.ots_proof_b64 = base64.b64encode(proof).decode("ascii")
    age = now - anchor.created_at
    if (
        anchor.ots_status == "submitted"
        and anchor.ots_proof_b64
        and OTS_UPGRADE_MIN_AGE <= age <= OTS_UPGRADE_MAX_AGE
    ):
        upgraded = upgrade_opentimestamps(client, base64.b64decode(anchor.ots_proof_b64))
        if upgraded:
            anchor.ots_proof_b64 = base64.b64encode(upgraded).decode("ascii")
            anchor.ots_status = "confirmed"
