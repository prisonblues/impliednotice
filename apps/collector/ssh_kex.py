"""Pure-Python unauthenticated SSH banner & RFC 4253 SSH_MSG_KEXINIT collector."""

from __future__ import annotations

import base64
import hashlib
import os
import struct
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from flask import current_app

from apps import db
from apps.collector.common import check_deadline, is_due, record_error_run
from apps.collector.detectors import assess_ssh_kex_change
from apps.collector.probe import (
    ChangePolicy,
    Observation,
    ProbeBudget,
    canonical_json,
    connect_resolved,
    peer_address,
    record_check,
)
from apps.models import Event, FetchRun, Snapshot, Source, utcnow

CLIENT_BANNER = b"SSH-2.0-ImpliedNotice_0.1\r\n"
SSH_MSG_KEXINIT = 20
SSH_MSG_KEX_ECDH_INIT = 30
SSH_MSG_KEX_ECDH_REPLY = 31
MAX_PACKET_LENGTH = 256 * 1024
MAX_BANNER_LINES = 32
MAX_BANNER_LINE_BYTES = 1024

ECDSA_SSH_KEY_BITS: dict[str, int] = {
    "ecdsa-sha2-nistp256": 256,
    "ecdsa-sha2-nistp384": 384,
    "ecdsa-sha2-nistp521": 521,
}

KEXINIT_NAME_LIST_FIELDS: tuple[str, ...] = (
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_algorithms_client_to_server",
    "encryption_algorithms_server_to_client",
    "mac_algorithms_client_to_server",
    "mac_algorithms_server_to_client",
    "compression_algorithms_client_to_server",
    "compression_algorithms_server_to_client",
    "languages_client_to_server",
    "languages_server_to_client",
)

CRYPTO_DIFF_FIELDS: tuple[str, ...] = (
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_algorithms_client_to_server",
    "encryption_algorithms_server_to_client",
    "mac_algorithms_client_to_server",
    "mac_algorithms_server_to_client",
)


class _SocketReader:
    """Minimal buffered reader around a socket supporting .recv().

    Every read is bounded by what is left of the check deadline, so many slow
    banner lines or packets cannot add up to more than the budget.
    """

    def __init__(self, sock: Any, budget: ProbeBudget):
        self._sock = sock
        self._budget = budget
        self._buf = bytearray()

    def _fill(self, min_bytes: int = 1) -> None:
        while len(self._buf) < min_bytes:
            remaining = self._budget.timeout()
            if hasattr(self._sock, "settimeout"):
                self._sock.settimeout(remaining)
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("SSH peer closed connection unexpectedly")
            self._buf.extend(chunk)

    def readline(self, max_bytes: int = MAX_BANNER_LINE_BYTES) -> bytes:
        while True:
            nl = self._buf.find(b"\n")
            if nl != -1:
                line = bytes(self._buf[: nl + 1])
                del self._buf[: nl + 1]
                return line
            if len(self._buf) >= max_bytes:
                raise ValueError("SSH banner line exceeds maximum length")
            self._fill(len(self._buf) + 1)

    def read_exact(self, n: int) -> bytes:
        if n < 0:
            raise ValueError("Negative read size")
        if n == 0:
            return b""
        self._fill(n)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out


def parse_ssh_target(url: str) -> tuple[str, int]:
    """Parse an ssh://host:port URL into (host, port)."""
    parsed = urlparse(url)
    if parsed.scheme != "ssh" or not parsed.hostname:
        raise ValueError(f"Invalid SSH target URL: {url!r}")
    port = parsed.port or 22
    return parsed.hostname, port


def parse_kexinit_payload(payload: bytes) -> dict[str, Any]:
    """Parse an RFC 4253 Section 7.1 SSH_MSG_KEXINIT binary payload."""
    if len(payload) < 17:
        raise ValueError("SSH_MSG_KEXINIT payload too short")
    msg_type = payload[0]
    if msg_type != SSH_MSG_KEXINIT:
        raise ValueError(f"Expected SSH_MSG_KEXINIT (20), got message type {msg_type}")

    # Skip 1 byte msg_type + 16-byte random cookie
    offset = 17
    result: dict[str, Any] = {}

    for field in KEXINIT_NAME_LIST_FIELDS:
        if offset + 4 > len(payload):
            raise ValueError(f"Truncated KEXINIT payload before {field}")
        (list_len,) = struct.unpack(">I", payload[offset : offset + 4])
        offset += 4
        if offset + list_len > len(payload):
            raise ValueError(f"Truncated KEXINIT name-list for {field}")
        raw_list = payload[offset : offset + list_len].decode("ascii", errors="replace")
        offset += list_len
        result[field] = [item for item in raw_list.split(",") if item] if raw_list else []

    if offset + 5 > len(payload):
        raise ValueError("Truncated KEXINIT trailing flags/reserved bytes")
    first_kex_packet_follows = bool(payload[offset])
    result["first_kex_packet_follows"] = first_kex_packet_follows
    return result


def _read_ssh_string(blob: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(blob):
        raise ValueError("Truncated SSH string length")
    (length,) = struct.unpack(">I", blob[offset : offset + 4])
    offset += 4
    if offset + length > len(blob):
        raise ValueError("Truncated SSH string value")
    return blob[offset : offset + length], offset + length


def _encode_ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _build_ssh_binary_packet(payload: bytes) -> bytes:
    block_size = 8
    padding_len = block_size - ((len(payload) + 5) % block_size)
    if padding_len < 4:
        padding_len += block_size
    packet_len = 1 + len(payload) + padding_len
    return (
        struct.pack(">IB", packet_len, padding_len)
        + payload
        + os.urandom(padding_len)
    )


def parse_ssh_host_key_blob(blob: bytes) -> dict[str, Any]:
    """Parse an RFC 4253 / RFC 8709 SSH public host key wire blob."""
    raw_type, pos = _read_ssh_string(blob, 0)
    key_type = raw_type.decode("ascii", errors="replace")
    bits: int | None = None

    if key_type == "ssh-ed25519":
        bits = 256
    elif key_type == "ssh-rsa":
        _e_bytes, pos = _read_ssh_string(blob, pos)
        n_bytes, _ = _read_ssh_string(blob, pos)
        bits = int.from_bytes(n_bytes.lstrip(b"\x00"), "big").bit_length() or None
    elif key_type in ECDSA_SSH_KEY_BITS:
        bits = ECDSA_SSH_KEY_BITS[key_type]

    fp_digest = hashlib.sha256(blob).digest()
    fingerprint = "SHA256:" + base64.b64encode(fp_digest).rstrip(b"=").decode("ascii")
    return {
        "key_type": key_type,
        "key_bits": bits,
        "fingerprint_sha256": fingerprint,
        "public_key_b64": base64.b64encode(blob).decode("ascii"),
    }


def _read_ssh_packet(reader: _SocketReader) -> tuple[bytes, bytes]:
    """Return (payload, complete binary packet exactly as received)."""
    header = reader.read_exact(4)
    (packet_length,) = struct.unpack(">I", header)
    if packet_length < 2 or packet_length > MAX_PACKET_LENGTH:
        raise ValueError(f"Invalid SSH packet_length: {packet_length}")
    body = reader.read_exact(packet_length)
    padding_length = body[0]
    if padding_length >= packet_length - 1:
        raise ValueError(f"Invalid SSH padding_length: {padding_length}")
    return body[1 : packet_length - padding_length], header + body


def _capture_ssh_host_key(
    sock: Any,
    reader: _SocketReader,
    parsed_kex: dict[str, Any],
) -> tuple[dict[str, Any], bytes] | None:
    """Best-effort RFC 8731 curve25519-sha256 step: (parsed host key, raw blob) or None."""
    server_kex = parsed_kex.get("kex_algorithms") or []
    kex_alg = next(
        (alg for alg in ("curve25519-sha256", "curve25519-sha256@libssh.org") if alg in server_kex),
        None,
    )
    server_host_algs = parsed_kex.get("server_host_key_algorithms") or []
    if not kex_alg or not server_host_algs:
        return None

    ciphers_c2s = parsed_kex.get("encryption_algorithms_client_to_server") or [
        "aes128-gcm@openssh.com"
    ]
    ciphers_s2c = parsed_kex.get("encryption_algorithms_server_to_client") or ciphers_c2s
    macs_c2s = parsed_kex.get("mac_algorithms_client_to_server") or ["hmac-sha2-256"]
    macs_s2c = parsed_kex.get("mac_algorithms_server_to_client") or macs_c2s

    def _nl(items: list[str]) -> bytes:
        return _encode_ssh_string(",".join(items).encode("ascii"))

    client_kexinit = b"".join(
        [
            bytes([SSH_MSG_KEXINIT]),
            os.urandom(16),
            _nl([kex_alg]),
            _nl(server_host_algs),
            _nl(ciphers_c2s),
            _nl(ciphers_s2c),
            _nl(macs_c2s),
            _nl(macs_s2c),
            _nl(["none"]),
            _nl(["none"]),
            _nl([]),
            _nl([]),
            b"\x00",
            struct.pack(">I", 0),
        ]
    )
    eph_pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ecdh_init = bytes([SSH_MSG_KEX_ECDH_INIT]) + _encode_ssh_string(eph_pub)

    try:
        sock.sendall(_build_ssh_binary_packet(client_kexinit))
        sock.sendall(_build_ssh_binary_packet(ecdh_init))
        for _ in range(6):
            payload, _ = _read_ssh_packet(reader)
            if payload and payload[0] == SSH_MSG_KEX_ECDH_REPLY:
                host_key_blob, _ = _read_ssh_string(payload, 1)
                return parse_ssh_host_key_blob(host_key_blob), host_key_blob
    except (EOFError, OSError, ValueError):
        return None
    return None


def _read_banner(reader: _SocketReader) -> tuple[str, bytes]:
    """Return the identification string and every banner line exactly as received."""
    raw = bytearray()
    for _ in range(MAX_BANNER_LINES):
        line = reader.readline()
        raw.extend(line)
        decoded = line.decode("utf-8", errors="replace").rstrip("\r\n")
        if decoded.startswith("SSH-"):
            return decoded, bytes(raw)
    raise ValueError("Peer did not send a valid SSH identification banner")


def _read_kexinit(reader: _SocketReader) -> tuple[bytes, bytes]:
    """Skip IGNORE/DEBUG packets and return the KEXINIT (payload, raw packet)."""
    for _ in range(6):
        payload, packet = _read_ssh_packet(reader)
        if payload and payload[0] == SSH_MSG_KEXINIT:
            return payload, packet
    raise ValueError("Peer did not send SSH_MSG_KEXINIT packet")


def probe_ssh_kexinit(
    host: str,
    port: int = 22,
    *,
    budget: ProbeBudget | None = None,
    connect_fn: Callable[[tuple[str, int], float], Any] | None = None,
    capture_host_key: bool = False,
) -> Observation:
    """Perform an unauthenticated SSH banner exchange and capture server SSH_MSG_KEXINIT."""
    budget = budget or ProbeBudget(10.0, check_deadline())
    if connect_fn is not None:
        sock = connect_fn((host, port), budget.timeout())
    else:
        sock = connect_resolved((host, port), budget)
    try:
        if hasattr(sock, "settimeout"):
            sock.settimeout(budget.timeout())

        # RFC 4253 §4.2 allows either side to speak first; reading the server banner
        # first matches OpenSSH servers, and sending ours right after triggers KEXINIT
        # on both eager and wait-for-client servers.
        reader = _SocketReader(sock, budget)
        server_banner, banner_raw = _read_banner(reader)
        sock.sendall(CLIENT_BANNER)
        kexinit_payload, kexinit_packet = _read_kexinit(reader)

        parsed = parse_kexinit_payload(kexinit_payload)
        doc: dict[str, Any] = {
            "target": f"ssh://{host}:{port}",
            "server_banner": server_banner,
            # The cookie is random per connection; the lists after it are deterministic.
            "raw_kexinit_lists_b64": base64.b64encode(kexinit_payload[17:]).decode("ascii"),
        }
        for field in KEXINIT_NAME_LIST_FIELDS:
            doc[field] = parsed[field]
        doc["first_kex_packet_follows"] = parsed["first_kex_packet_follows"]

        meta = {"peer_ip": peer_address(sock), "port": port}
        binary = "application/octet-stream"
        observation = Observation(
            doc,
            [
                ("ssh.banner", banner_raw, binary, meta),
                ("ssh.kexinit.packet", kexinit_packet, binary, meta),
            ],
        )
        if capture_host_key:
            captured = _capture_ssh_host_key(sock, reader, parsed)
            if captured is None:
                observation.unmeasured.append("host_key")
            else:
                doc["host_key"], blob = captured
                observation.evidence.append(("ssh.hostkey.blob", blob, binary, meta))
        return observation
    finally:
        try:
            sock.close()
        except Exception:  # noqa: BLE001
            pass


def _known_host_key(doc: dict[str, Any]) -> tuple[dict[str, Any] | None, bool]:
    """Last captured host key of a document, and whether it was carried forward."""
    if isinstance(doc.get("host_key"), dict):
        return doc["host_key"], False
    carried = (doc.get("carried_forward") or {}).get("host_key") or {}
    return carried.get("value"), bool(carried)


def _ssh_carry_forward(prev_snap: Snapshot, doc: dict[str, Any]) -> None:
    """Keep the last captured host key when this check did not capture one.

    It sits under ``carried_forward`` marked ``observed: false`` so the next captured
    key is compared with it; it is never shown as observed now.
    """
    if "host_key" in doc:
        return
    prev_doc = prev_snap.parsed_json or {}
    if isinstance(prev_doc.get("host_key"), dict):
        entry = {
            "value": prev_doc["host_key"],
            "last_observed_at": prev_snap.last_seen_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "observed": False,
        }
    else:
        entry = (prev_doc.get("carried_forward") or {}).get("host_key")
    if entry:
        doc["carried_forward"] = {"host_key": entry}


def _compute_ssh_diff(
    prev_doc: dict[str, Any],
    curr_doc: dict[str, Any],
) -> dict[str, Any]:
    lists_diff: dict[str, dict[str, Any]] = {}
    for field in CRYPTO_DIFF_FIELDS:
        before = list(prev_doc.get(field) or [])
        after = list(curr_doc.get(field) or [])
        if before == after:
            continue
        before_set = set(before)
        after_set = set(after)
        added = [a for a in after if a not in before_set]
        removed = [a for a in before if a not in after_set]
        retained_before = [a for a in before if a in after_set]
        retained_after = [a for a in after if a in before_set]
        top_changed = (before[0] if before else None) != (after[0] if after else None)
        reordered = retained_before != retained_after
        lists_diff[field] = {
            "added": added,
            "removed": removed,
            "top_changed": top_changed,
            "reordered": reordered,
            "before": before,
            "after": after,
        }

    banner_before = prev_doc.get("server_banner")
    banner_after = curr_doc.get("server_banner")
    banner_changed = banner_before != banner_after

    # Compare with the last captured key, looking through checks that captured none.
    prev_hk, carried = _known_host_key(prev_doc)
    curr_hk = curr_doc.get("host_key") if isinstance(curr_doc.get("host_key"), dict) else None
    host_key_changed = bool(
        prev_hk
        and curr_hk
        and prev_hk.get("fingerprint_sha256") != curr_hk.get("fingerprint_sha256")
    )
    host_key = None
    if host_key_changed:
        host_key = {"before": prev_hk, "after": curr_hk}
        if carried:
            host_key["before_carried_forward"] = True

    return {
        "lists": lists_diff,
        "banner_changed": banner_changed,
        "banner": {"before": banner_before, "after": banner_after} if banner_changed else None,
        "host_key_changed": host_key_changed,
        "host_key": host_key,
        "has_changes": bool(lists_diff or host_key_changed),
    }


def _host_key_fingerprint(diff: dict[str, Any], side: str) -> str | None:
    return ((diff.get("host_key") or {}).get(side) or {}).get("fingerprint_sha256")


def _ssh_signature(diff: dict[str, Any]) -> dict[str, Any]:
    """Changed fields and the values they changed to, for comparing two probes."""
    signature = {name: change["after"] for name, change in (diff.get("lists") or {}).items()}
    if diff.get("host_key_changed"):
        signature["host_key"] = _host_key_fingerprint(diff, "after")
    return signature


def _ssh_is_reverse(earlier: dict[str, Any], later: dict[str, Any]) -> bool:
    """True when ``later`` moves everything ``earlier`` changed back to where it was."""
    first, second = earlier.get("lists") or {}, later.get("lists") or {}
    lists_flip = first.keys() == second.keys() and all(
        first[name]["before"] == second[name]["after"]
        and first[name]["after"] == second[name]["before"]
        for name in first
    )
    key_flips = _host_key_fingerprint(earlier, "before") == _host_key_fingerprint(
        later, "after"
    ) and _host_key_fingerprint(earlier, "after") == _host_key_fingerprint(later, "before")
    changed = bool(first or earlier.get("host_key_changed"))
    return changed and lists_flip and key_flips


def _ssh_baseline_summary(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "baseline": True,
        "kex_top": (doc.get("kex_algorithms") or [None])[0],
        "hostkey_top": (doc.get("server_host_key_algorithms") or [None])[0],
        "has_changes": False,
    }


def _get_or_create_snapshot(
    source: Source,
    canonical_doc: dict[str, Any],
    now: datetime,
) -> Snapshot:
    raw_body = canonical_json(canonical_doc)
    sha = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    snap = Snapshot.query.filter_by(source_id=source.id, kind="ssh_kex", sha256=sha).first()
    if snap is not None:
        snap.last_seen_at = now
        return snap

    kex_count = len(canonical_doc.get("kex_algorithms") or [])
    snap = Snapshot(
        source_id=source.id,
        kind="ssh_kex",
        sha256=sha,
        raw_body=raw_body,
        parsed_json=canonical_doc,
        key_count=kex_count,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.session.add(snap)
    db.session.flush()
    return snap


def _build_ssh_draft_event(
    source: Source,
    fetch_run: FetchRun,
    prev_snapshot: Snapshot,
    curr_snapshot: Snapshot,
    diff: dict[str, Any],
    now: datetime,
) -> Event:
    detector_codes: set[str] = set()
    significance, reasons, announced_ref = assess_ssh_kex_change(
        source, diff, now, detector_codes=detector_codes
    )

    changed_lists = sorted((diff.get("lists") or {}).keys())
    short_names = [
        name.replace("_algorithms", "").replace("_", " ") for name in changed_lists
    ]
    if short_names:
        title = f"{source.name} updated SSH {', '.join(short_names[:3])}"
    else:
        title = f"{source.name} changed its SSH host key"
    summary = (
        reasons[0]
        if reasons
        else f"{source.name} changed its advertised SSH KEXINIT algorithm lists."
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
        links.append(
            {"label": f"{source.operator} SSH documentation", "url": source.reference_url}
        )
    if announced_ref and announced_ref.get("reference_url"):
        links.append({"label": announced_ref["title"], "url": announced_ref["reference_url"]})

    body_lines = [
        f"Detected automatically via unauthenticated SSH_MSG_KEXINIT probe during check "
        f"#{fetch_run.id} at {now.strftime('%Y-%m-%d %H:%M UTC')}.",
    ]
    if reasons:
        body_lines.append("")
        body_lines.append("Automated detector notes:")
        for r in reasons:
            body_lines.append(f"- {r}")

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
            "Automated observation pending human review. SSH KEXINIT reflects one edge "
            "endpoint's advertised suite; verify across a follow-up check to rule out a "
            "rolling deployment flap."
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


SSH_POLICY = ChangePolicy(
    kind="ssh",
    carry_forward=_ssh_carry_forward,
    diff=_compute_ssh_diff,
    signature=_ssh_signature,
    baseline=_ssh_baseline_summary,
    snapshot=_get_or_create_snapshot,
    draft_event=_build_ssh_draft_event,
    is_reverse=_ssh_is_reverse,
)


def collect_ssh_kex_source(
    source: Source,
    *,
    force: bool = False,
    now: datetime | None = None,
    connect_fn: Callable[[tuple[str, int], float], Any] | None = None,
    capture_host_key: bool | None = None,
) -> FetchRun | None:
    """Run one SSH KEXINIT probe for a source and persist Snapshot, FetchRun, and draft Event."""
    now = now or utcnow()
    if not is_due(source, now, force=force):
        return None

    target_url = source.discovery_url or ""
    should_capture_hk = (connect_fn is None) if capture_host_key is None else capture_host_key
    start = time.monotonic()
    try:
        host, port = parse_ssh_target(target_url)
        budget = ProbeBudget(
            float(current_app.config.get("COLLECT_TIMEOUT_SECONDS", 15.0)),
            check_deadline(),
        )

        def probe() -> Observation:
            return probe_ssh_kexinit(
                host,
                port,
                budget=budget,
                connect_fn=connect_fn,
                capture_host_key=should_capture_hk,
            )

        run = record_check(source, now, probe, SSH_POLICY)
        db.session.commit()
        return run
    except Exception as exc:  # noqa: BLE001 — record failures transparently in fetch_runs
        latency_ms = int((time.monotonic() - start) * 1000)
        run = record_error_run(source, now, target_url, exc, latency_ms=latency_ms)
        current_app.logger.warning("SSH KEXINIT collection failed for %s: %s", source.slug, exc)
        return run
