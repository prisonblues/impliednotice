"""TLS 1.3 transport & leaf X.509 certificate posture collector."""

from __future__ import annotations

import hashlib
import re
import ssl
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from functools import lru_cache
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from flask import current_app

from apps import db
from apps.collector.common import check_deadline, is_due, record_error_run
from apps.collector.detectors import assess_tls_change
from apps.collector.probe import (
    Artefact,
    ChangePolicy,
    Observation,
    ProbeBudget,
    canonical_json,
    connect_resolved,
    peer_address,
    record_check,
)
from apps.models import Event, FetchRun, Snapshot, Source, utcnow

try:
    import certifi
except ImportError:  # pragma: no cover
    certifi = None  # type: ignore[assignment]

CURVE_ALIASES: dict[str, str] = {
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "p-256": "P-256",
    "secp384r1": "P-384",
    "p-384": "P-384",
    "secp521r1": "P-521",
    "p-521": "P-521",
    "secp256k1": "secp256k1",
    "x25519": "X25519",
    "x448": "X448",
}

_NEGOTIATED_GROUP_RE = re.compile(r"Negotiated\s+TLS1\.3\s+group:\s*([^\s,]+)", re.IGNORECASE)
_TEMP_KEY_RE = re.compile(r"(?:Server|Peer)\s+Temp\s+Key:\s*(.+)", re.IGNORECASE)
_SCLIENT_NEGOTIATED_RE = re.compile(r"^New, (\S+), Cipher is (\S+)", re.MULTILINE)
_SCLIENT_PEER_RE = re.compile(r"^Connecting to (\S+)", re.MULTILINE)
_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
)
# Older OpenSSL prints "Error setting groups"; 3.6 prints
# "Call to SSL_CONF_cmd(-groups, ...) failed".
_GROUPS_REJECTED_RE = re.compile(
    rb"error setting groups|SSL_CONF_cmd\(-groups,[^)]*\) failed", re.IGNORECASE
)

# Explicit pinned ClientHello offers so base-image OpenSSL upgrades cannot silently
# change what a server negotiates with us without a server-side change.
OPENSSL_TLS_GROUPS = (
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:"
    "X25519:secp256r1:secp384r1:secp521r1"
)
OPENSSL_CLASSICAL_TLS_GROUPS = "X25519:secp256r1:secp384r1:secp521r1"
OPENSSL_TLS13_CIPHERSUITES = (
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
)
OPENSSL_TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
)

# A profile names exactly what our ClientHello offered. Snapshots carry only the
# identifier; bump its version deliberately whenever a list below changes. Values
# negotiated under different profiles are never diffed against each other, so a
# client-side change cannot look like every operator moving at once.
PROFILE_SCLIENT_PQ = "openssl-s_client/pq-hybrid/v1"
PROFILE_SCLIENT_CLASSICAL = "openssl-s_client/classical/v1"
PROFILE_PYTHON_SSL = "python-ssl/v1"
CLIENT_PROFILES: dict[str, dict[str, str | None]] = {
    PROFILE_SCLIENT_PQ: {
        "groups": OPENSSL_TLS_GROUPS,
        "ciphersuites": OPENSSL_TLS13_CIPHERSUITES,
        "tls12_ciphers": OPENSSL_TLS12_CIPHERS,
    },
    PROFILE_SCLIENT_CLASSICAL: {
        "groups": OPENSSL_CLASSICAL_TLS_GROUPS,
        "ciphersuites": OPENSSL_TLS13_CIPHERSUITES,
        "tls12_ciphers": OPENSSL_TLS12_CIPHERS,
    },
    # Python cannot pin TLS 1.3 suites or groups; they follow the linked OpenSSL.
    PROFILE_PYTHON_SSL: {
        "groups": None,
        "ciphersuites": None,
        "tls12_ciphers": OPENSSL_TLS12_CIPHERS,
    },
}
# Negotiated values that depend on what the client offered, not only on the server.
CLIENT_DEPENDENT_FIELDS: tuple[str, ...] = ("cipher_suite", "kex_group")


@dataclass(frozen=True)
class SClientCapture:
    """Combined stdout+stderr of one ``openssl s_client`` handshake."""

    transcript: bytes
    returncode: int
    client_profile: str
    openssl_version: str | None = None


LEAF_DIFF_FIELDS: tuple[str, ...] = (
    "public_key_type",
    "public_key_bits",
    "public_key_curve",
    "issuer",
    "signature_hash_algorithm",
)


def parse_tls_target(url: str) -> tuple[str, int]:
    """Parse a tls://host:port URL into (host, port)."""
    parsed = urlparse(url)
    if parsed.scheme != "tls" or not parsed.hostname:
        raise ValueError(f"Invalid TLS target URL: {url!r}")
    port = parsed.port or 443
    return parsed.hostname, port


def _normalise_curve_name(raw_name: str) -> str:
    cleaned = raw_name.strip()
    return CURVE_ALIASES.get(cleaned.lower(), cleaned)


def _der_element(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (tag, value_start, value_end) of the DER element at ``offset``."""
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        size = length & 0x7F
        length = int.from_bytes(data[start : start + size], "big")
        start += size
    return tag, start, start + length


def _raw_spki_der(tbs: bytes) -> bytes:
    """Slice SubjectPublicKeyInfo out of a TBSCertificate without decoding the key."""
    _, pos, _ = _der_element(tbs, 0)
    first_tag, _, _ = _der_element(tbs, pos)
    # [0] version (absent in v1), serial, signature, issuer, validity, subject
    for _ in range(6 if first_tag == 0xA0 else 5):
        _, _, pos = _der_element(tbs, pos)
    _, _, end = _der_element(tbs, pos)
    return tbs[pos:end]


def _leaf_public_key(cert: x509.Certificate) -> tuple[str, int | None, str | None, bytes]:
    """Return (key type, bits, curve, SPKI DER), tolerating key algorithms we cannot load."""
    try:
        pub = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        oid = cert.public_key_algorithm_oid.dotted_string
        return f"unrecognised:{oid}", None, None, _raw_spki_der(cert.tbs_certificate_bytes)

    spki_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size, None, spki_der
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "EC", pub.key_size, _normalise_curve_name(pub.curve.name), spki_der
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, "Ed25519", spki_der
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448, "Ed448", spki_der
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size, None, spki_der
    return type(pub).__name__, getattr(pub, "key_size", None), None, spki_der


def _leaf_signature_hash(cert: x509.Certificate) -> str:
    try:
        sig_hash_obj = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return cert.signature_algorithm_oid.dotted_string
    if sig_hash_obj is not None:
        return sig_hash_obj.name.lower()
    return getattr(
        cert.signature_algorithm_oid,
        "_name",
        cert.signature_algorithm_oid.dotted_string,
    )


def parse_leaf_certificate(cert_der: bytes) -> dict[str, Any]:
    """Extract deterministic cryptographic posture from a DER-encoded X.509 leaf certificate."""
    cert = x509.load_der_x509_certificate(cert_der)
    key_type, key_bits, key_curve, spki_der = _leaf_public_key(cert)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    validity_days = max(0, int(round((not_after - not_before).total_seconds() / 86400.0)))

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "validity_days": validity_days,
        "public_key_type": key_type,
        "public_key_bits": key_bits,
        "public_key_curve": key_curve,
        "public_key_algorithm_oid": cert.public_key_algorithm_oid.dotted_string,
        "signature_hash_algorithm": _leaf_signature_hash(cert),
        "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
        "spki_sha256": hashlib.sha256(spki_der).hexdigest(),
        "leaf_pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    }


def parse_openssl_kex_group(output: str) -> str | None:
    """Parse negotiated TLS 1.3 key-exchange group from `openssl s_client` output."""
    if not output:
        return None

    m_group = _NEGOTIATED_GROUP_RE.search(output)
    if m_group:
        return _normalise_curve_name(m_group.group(1))

    m_temp = _TEMP_KEY_RE.search(output)
    if not m_temp:
        return None

    raw = m_temp.group(1).strip()
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        return None

    first = parts[0]
    if first.upper() == "ECDH" and len(parts) >= 2:
        return _normalise_curve_name(parts[1])
    if first.upper() == "DH" and len(parts) >= 2:
        bits = parts[1].split()[0]
        return f"DH-{bits}"
    return _normalise_curve_name(first)


def parse_sclient_transcript(text: str) -> dict[str, Any] | None:
    """Negotiated parameters and presented chain from one ``s_client -showcerts`` transcript."""
    negotiated = _SCLIENT_NEGOTIATED_RE.search(text)
    # Older OpenSSL repeats the leaf after "Server certificate"; keep the chain as sent.
    chain_pem = _PEM_CERT_RE.findall(text.split("\nServer certificate", 1)[0])
    verified = "Verify return code: 0 (ok)" in text
    if not verified or not negotiated or negotiated.group(1).startswith("(") or not chain_pem:
        return None
    return {
        "tls_version": negotiated.group(1),
        "cipher_suite": negotiated.group(2),
        "kex_group": parse_openssl_kex_group(text),
        "chain_pem": chain_pem,
    }


def _build_openssl_s_client_cmd(host: str, port: int, profile: str) -> list[str]:
    offer = CLIENT_PROFILES[profile]
    cmd = [
        "openssl",
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-verify_hostname",
        host,
        "-verify_return_error",
        "-showcerts",
        "-min_protocol",
        "TLSv1.2",
        "-groups",
        str(offer["groups"]),
        "-ciphersuites",
        str(offer["ciphersuites"]),
        "-cipher",
        str(offer["tls12_ciphers"]),
    ]
    if certifi is not None:
        cmd.extend(["-CAfile", certifi.where()])
    return cmd


def run_openssl_sclient(
    host: str,
    port: int = 443,
    *,
    timeout: float = 10.0,
) -> SClientCapture | None:
    """Run one verified ``openssl s_client`` handshake with pinned offers.

    Returns None when OpenSSL cannot be run at all. A build that rejects the
    post-quantum hybrid groups is retried with the classical list, and the capture
    names the profile that was actually offered.
    """
    for profile in (PROFILE_SCLIENT_PQ, PROFILE_SCLIENT_CLASSICAL):
        try:
            proc = subprocess.run(
                _build_openssl_s_client_cmd(host, port, profile),
                input=b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        transcript = (proc.stdout or b"") + (proc.stderr or b"")
        groups_rejected = proc.returncode != 0 and _GROUPS_REJECTED_RE.search(transcript)
        if groups_rejected and profile == PROFILE_SCLIENT_PQ:
            continue
        return SClientCapture(transcript, proc.returncode, profile)
    return None


@lru_cache(maxsize=1)
def _openssl_cli_version() -> str | None:
    try:
        proc = subprocess.run(
            ["openssl", "version"], capture_output=True, timeout=5.0, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.decode("utf-8", errors="replace").strip() or None


def _live_sclient(host: str, port: int, timeout: float) -> SClientCapture | None:
    capture = run_openssl_sclient(host, port, timeout=timeout)
    if capture is None:
        return None
    return replace(capture, openssl_version=_openssl_cli_version())


def _create_verified_ssl_context() -> ssl.SSLContext:
    cafile = certifi.where() if certifi is not None else None
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_ciphers(OPENSSL_TLS12_CIPHERS)
    return ctx


def _default_tls_connect(
    addr: tuple[str, int],
    budget: ProbeBudget,
    ctx: ssl.SSLContext,
) -> ssl.SSLSocket:
    raw_sock = connect_resolved(addr, budget)
    try:
        raw_sock.settimeout(budget.timeout())
        return ctx.wrap_socket(raw_sock, server_hostname=addr[0])
    except Exception:
        raw_sock.close()
        raise


def _cipher_bits(cipher_suite: str) -> int | None:
    upper = cipher_suite.upper().replace("_", "")
    if "AES256" in upper or "CHACHA20" in upper:
        return 256
    if "AES128" in upper:
        return 128
    return None


def _presented_chain(ssock: Any, leaf_der: bytes) -> list[bytes]:
    getter = getattr(ssock, "get_unverified_chain", None)
    chain = [cert for cert in (getter() or []) if isinstance(cert, bytes)] if getter else []
    return chain or [leaf_der]


def _tls_document(
    addr: tuple[str, int],
    negotiated: dict[str, Any],
    profile: str,
    chain_der: list[bytes],
) -> dict[str, Any]:
    return {
        "target": f"tls://{addr[0]}:{addr[1]}",
        **negotiated,
        "client_profile": profile,
        "offered_groups": CLIENT_PROFILES[profile]["groups"],
        "leaf_cert": parse_leaf_certificate(chain_der[0]),
        "chain_sha256": [hashlib.sha256(der).hexdigest() for der in chain_der],
    }


def _transcript_artefact(capture: SClientCapture, port: int, *, used: bool) -> Artefact:
    peer = _SCLIENT_PEER_RE.search(capture.transcript.decode("utf-8", errors="replace"))
    meta = {
        "peer_ip": peer.group(1) if peer else None,
        "port": port,
        "client_profile": capture.client_profile,
        "offered": CLIENT_PROFILES[capture.client_profile],
        "openssl_version": capture.openssl_version,
        "returncode": capture.returncode,
        "used_for_snapshot": used,
    }
    return ("tls.sclient.transcript", capture.transcript, "text/plain; charset=utf-8", meta)


def _observation_from_sclient(
    addr: tuple[str, int], capture: SClientCapture
) -> Observation | None:
    """Derive version, cipher, group and chain from one verified s_client connection.

    Returns None when the handshake failed or the transcript is incomplete, so the
    caller can fall back instead of recording an unverified observation.
    """
    parsed = parse_sclient_transcript(capture.transcript.decode("utf-8", errors="replace"))
    if capture.returncode != 0 or parsed is None:
        return None
    chain_pem = parsed.pop("chain_pem")
    try:
        chain_der = [ssl.PEM_cert_to_DER_cert(pem) for pem in chain_pem]
    except ValueError:
        return None
    negotiated = {**parsed, "cipher_bits": _cipher_bits(parsed["cipher_suite"])}
    doc = _tls_document(addr, negotiated, capture.client_profile, chain_der)
    transcript = _transcript_artefact(capture, addr[1], used=True)
    chain = (
        "tls.chain.pem",
        ("\n".join(chain_pem) + "\n").encode("ascii"),
        "application/x-pem-file",
        transcript[3],
    )
    return Observation(doc, [chain, transcript], [] if doc["kex_group"] else ["kex_group"])


def _observe_with_python_ssl(
    addr: tuple[str, int],
    budget: ProbeBudget,
    connect_fn: Callable[[tuple[str, int], float, ssl.SSLContext], Any] | None,
    kex_group: str | None,
) -> Observation:
    """Fallback handshake through Python ``ssl``, which cannot see the negotiated group."""
    ctx = _create_verified_ssl_context()
    if connect_fn is not None:
        ssock = connect_fn(addr, budget.timeout(), ctx)
    else:
        ssock = _default_tls_connect(addr, budget, ctx)
    try:
        cipher_tuple = ssock.cipher()
        negotiated = {
            "tls_version": ssock.version() or "",
            "cipher_suite": cipher_tuple[0] if cipher_tuple else "",
            "cipher_bits": cipher_tuple[2] if (cipher_tuple and len(cipher_tuple) >= 3) else None,
            "kex_group": kex_group or None,
        }
        leaf_der = ssock.getpeercert(binary_form=True)
        if not leaf_der:
            raise ValueError(f"TLS peer {addr[0]}:{addr[1]} did not provide a leaf certificate")
        chain_der = _presented_chain(ssock, leaf_der)
        peer_ip = peer_address(ssock)
    finally:
        try:
            ssock.close()
        except Exception:  # noqa: BLE001
            pass

    doc = _tls_document(addr, negotiated, PROFILE_PYTHON_SSL, chain_der)
    meta = {
        "peer_ip": peer_ip,
        "port": addr[1],
        "client_profile": PROFILE_PYTHON_SSL,
        "openssl_version": ssl.OPENSSL_VERSION,
    }
    chain_pem = "".join(ssl.DER_cert_to_PEM_cert(der) for der in chain_der).encode("ascii")
    return Observation(
        doc,
        [("tls.chain.pem", chain_pem, "application/x-pem-file", meta)],
        [] if doc["kex_group"] else ["kex_group"],
    )


def probe_tls_endpoint(
    host: str,
    port: int = 443,
    *,
    budget: ProbeBudget | None = None,
    connect_fn: Callable[[tuple[str, int], float, ssl.SSLContext], Any] | None = None,
    openssl_fn: Callable[[str, int, float], SClientCapture | str | None] | None = None,
) -> Observation:
    """Observe version, cipher, KEX group and presented chain of a verified TLS endpoint.

    One ``openssl s_client`` connection supplies all of them. Python ``ssl`` is the
    fallback when OpenSSL cannot be run or its handshake is unusable; the KEX group
    is then recorded as unmeasured. Live OpenSSL runs only when no transport is
    injected. An ``openssl_fn`` that returns a bare group name instead of an
    ``SClientCapture`` is the test interface for pairing a group with ``connect_fn``.
    """
    budget = budget or ProbeBudget(10.0, check_deadline())
    addr = (host, port)
    capture: SClientCapture | str | None = None
    if openssl_fn is not None:
        capture = openssl_fn(host, port, budget.timeout())
    elif connect_fn is None:
        capture = _live_sclient(host, port, budget.timeout())

    if not isinstance(capture, SClientCapture):
        return _observe_with_python_ssl(addr, budget, connect_fn, capture)
    observation = _observation_from_sclient(addr, capture)
    if observation is None:
        observation = _observe_with_python_ssl(addr, budget, connect_fn, None)
        observation.evidence.append(_transcript_artefact(capture, port, used=False))
    return observation


def _field_profile(doc: dict[str, Any], name: str) -> str:
    """Client profile a document's value was negotiated under.

    Documents from before profiles existed took the group from pinned s_client
    groups and everything else from Python ``ssl``.
    """
    legacy = PROFILE_SCLIENT_PQ if name == "kex_group" else PROFILE_PYTHON_SSL
    return doc.get("client_profile") or legacy


def _last_known(doc: dict[str, Any], name: str, profile: str) -> tuple[Any, bool]:
    """Latest value of ``name`` measured under ``profile``, and whether it was carried."""
    if doc.get(name) is not None and _field_profile(doc, name) == profile:
        return doc[name], False
    carried = (doc.get("carried_forward") or {}).get(name) or {}
    if carried.get("client_profile") == profile:
        return carried.get("value"), True
    return None, False


def _tls_carry_forward(prev_snap: Snapshot, doc: dict[str, Any]) -> None:
    """Keep the last known values this check could not measure comparably.

    They sit under ``carried_forward`` marked ``observed: false`` so the next
    measured value is compared with them; they are never shown as observed now.
    """
    prev_doc = prev_snap.parsed_json or {}
    prev_carried = prev_doc.get("carried_forward") or {}
    carried: dict[str, Any] = {}
    for name in CLIENT_DEPENDENT_FIELDS:
        candidates = []
        if prev_doc.get(name) is not None:
            candidates.append(
                {
                    "value": prev_doc[name],
                    "client_profile": _field_profile(prev_doc, name),
                    "last_observed_at": prev_snap.last_seen_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "observed": False,
                }
            )
        if prev_carried.get(name):
            candidates.append(prev_carried[name])
        measured = doc.get(name) is not None
        for candidate in candidates:
            superseded = measured and candidate["client_profile"] in (
                _field_profile(doc, name),
                PROFILE_PYTHON_SSL,
            )
            if not superseded:
                carried[name] = candidate
                break
    if carried:
        doc["carried_forward"] = carried


def compute_tls_diff(
    prev_doc: dict[str, Any],
    curr_doc: dict[str, Any],
) -> dict[str, Any]:
    """Diff material TLS cryptographic posture while ignoring routine certificate renewals.

    Client-dependent values are compared only with the last value measured under the
    same client profile, looking through checks that could not measure them.
    """
    changes: dict[str, dict[str, Any]] = {}

    if prev_doc.get("tls_version") != curr_doc.get("tls_version"):
        changes["tls_version"] = {
            "before": prev_doc.get("tls_version"),
            "after": curr_doc.get("tls_version"),
        }
    for name in CLIENT_DEPENDENT_FIELDS:
        after = curr_doc.get(name)
        if after is None:
            continue
        before, carried = _last_known(prev_doc, name, _field_profile(curr_doc, name))
        if before is not None and before != after:
            changes[name] = {"before": before, "after": after}
            if carried:
                changes[name]["before_carried_forward"] = True

    prev_leaf = prev_doc.get("leaf_cert") if isinstance(prev_doc.get("leaf_cert"), dict) else {}
    curr_leaf = curr_doc.get("leaf_cert") if isinstance(curr_doc.get("leaf_cert"), dict) else {}
    leaf_changes: dict[str, dict[str, Any]] = {}
    for name in LEAF_DIFF_FIELDS:
        before = prev_leaf.get(name)
        after = curr_leaf.get(name)
        if before != after:
            leaf_changes[name] = {"before": before, "after": after}

    cert_renewed = bool(
        prev_leaf.get("not_after")
        and curr_leaf.get("not_after")
        and prev_leaf.get("not_after") != curr_leaf.get("not_after")
    )

    return {
        "changes": changes,
        "leaf_changes": leaf_changes,
        "cert_renewed": cert_renewed,
        "has_changes": bool(changes or leaf_changes),
    }


def _tls_signature(diff: dict[str, Any]) -> dict[str, Any]:
    """Changed fields and the values they changed to, for comparing two probes."""
    signature = {name: change["after"] for name, change in (diff.get("changes") or {}).items()}
    for name, change in (diff.get("leaf_changes") or {}).items():
        signature[f"leaf.{name}"] = change["after"]
    return signature


def _tls_is_reverse(earlier: dict[str, Any], later: dict[str, Any]) -> bool:
    """True when ``later`` moves every field ``earlier`` changed back to where it was."""

    def flips(key: str) -> bool:
        first, second = earlier.get(key) or {}, later.get(key) or {}
        return first.keys() == second.keys() and all(
            first[name]["before"] == second[name]["after"]
            and first[name]["after"] == second[name]["before"]
            for name in first
        )

    changed = bool(earlier.get("changes") or earlier.get("leaf_changes"))
    return changed and flips("changes") and flips("leaf_changes")


def _tls_baseline_summary(doc: dict[str, Any]) -> dict[str, Any]:
    leaf = doc.get("leaf_cert") or {}
    return {
        "baseline": True,
        "tls_version": doc.get("tls_version"),
        "cipher_suite": doc.get("cipher_suite"),
        "kex_group": doc.get("kex_group"),
        "leaf_key": f"{leaf.get('public_key_type')}-{leaf.get('public_key_bits')}",
        "has_changes": False,
    }


def _get_or_create_snapshot(
    source: Source,
    canonical_doc: dict[str, Any],
    now: datetime,
) -> Snapshot:
    raw_body = canonical_json(canonical_doc)
    sha = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    snap = Snapshot.query.filter_by(source_id=source.id, kind="tls", sha256=sha).first()
    if snap is not None:
        snap.last_seen_at = now
        return snap

    snap = Snapshot(
        source_id=source.id,
        kind="tls",
        sha256=sha,
        raw_body=raw_body,
        parsed_json=canonical_doc,
        key_count=1,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.session.add(snap)
    db.session.flush()
    return snap


def _build_tls_draft_event(
    source: Source,
    fetch_run: FetchRun,
    prev_snapshot: Snapshot,
    curr_snapshot: Snapshot,
    diff: dict[str, Any],
    now: datetime,
) -> Event:
    detector_codes: set[str] = set()
    significance, reasons, announced_ref = assess_tls_change(
        source, diff, now, detector_codes=detector_codes
    )

    changes = diff.get("changes") or {}
    leaf_changes = diff.get("leaf_changes") or {}
    if "kex_group" in changes:
        kg = changes["kex_group"]
        title = f"{source.name} changed TLS KEX group ({kg['before']} -> {kg['after']})"
    elif "cipher_suite" in changes:
        cs = changes["cipher_suite"]
        title = f"{source.name} changed TLS cipher suite ({cs['before']} -> {cs['after']})"
    elif "public_key_type" in leaf_changes or "public_key_bits" in leaf_changes:
        title = f"{source.name} changed TLS leaf certificate key parameters"
    elif "issuer" in leaf_changes:
        title = f"{source.name} switched TLS certificate issuer"
    else:
        title = f"{source.name} updated TLS transport posture"

    summary = (
        reasons[0]
        if reasons
        else f"{source.name} changed its negotiated TLS parameters or leaf certificate posture."
    )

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
        f"Detected automatically during TLS probe #{fetch_run.id} at "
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
            "Automated TLS observation pending human review. Anycast edge endpoints may "
            "stage rollouts across POPs; verify on a follow-up check and cross-check "
            "shared CDN infrastructure clusters."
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


TLS_POLICY = ChangePolicy(
    kind="tls",
    carry_forward=_tls_carry_forward,
    diff=compute_tls_diff,
    signature=_tls_signature,
    baseline=_tls_baseline_summary,
    snapshot=_get_or_create_snapshot,
    draft_event=_build_tls_draft_event,
    is_reverse=_tls_is_reverse,
)


def collect_tls_probe_source(
    source: Source,
    *,
    force: bool = False,
    now: datetime | None = None,
    connect_fn: Callable[[tuple[str, int], float, ssl.SSLContext], Any] | None = None,
    openssl_fn: Callable[[str, int, float], SClientCapture | str | None] | None = None,
) -> FetchRun | None:
    """Run one verified TLS probe for a source and persist Snapshot, FetchRun, and Event."""
    now = now or utcnow()
    if not is_due(source, now, force=force):
        return None

    target_url = source.discovery_url or ""
    start = time.monotonic()
    try:
        host, port = parse_tls_target(target_url)
        budget = ProbeBudget(
            float(current_app.config.get("COLLECT_TLS_TIMEOUT_SECONDS", 10.0)),
            check_deadline(),
        )

        def probe() -> Observation:
            return probe_tls_endpoint(
                host, port, budget=budget, connect_fn=connect_fn, openssl_fn=openssl_fn
            )

        run = record_check(source, now, probe, TLS_POLICY)
        db.session.commit()
        return run
    except Exception as exc:  # noqa: BLE001 — record failures transparently in fetch_runs
        latency_ms = int((time.monotonic() - start) * 1000)
        run = record_error_run(source, now, target_url, exc, latency_ms=latency_ms)
        current_app.logger.warning("TLS probe failed for %s: %s", source.slug, exc)
        return run
