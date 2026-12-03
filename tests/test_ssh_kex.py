import struct
import time
from datetime import datetime, timedelta

import pytest

from apps.collector.common import Deadline, DeadlineExceeded
from apps.collector.detectors import assess_ssh_kex_change
from apps.collector.probe import ProbeBudget
from apps.collector.ssh_kex import (
    CLIENT_BANNER,
    SSH_MSG_KEX_ECDH_REPLY,
    SSH_MSG_KEXINIT,
    collect_ssh_kex_source,
    parse_kexinit_payload,
    parse_ssh_host_key_blob,
    parse_ssh_target,
    probe_ssh_kexinit,
)
from apps.models import Event, FetchRun, Snapshot, Source


def _encode_name_list(items: list[str]) -> bytes:
    raw = ",".join(items).encode("ascii")
    return struct.pack(">I", len(raw)) + raw


def build_kexinit_payload(
    *,
    kex: list[str],
    host_keys: list[str],
    ciphers: list[str],
    macs: list[str],
    compression: list[str] | None = None,
    languages: list[str] | None = None,
    cookie: bytes = b"\xaa" * 16,
    first_kex_packet_follows: bool = False,
) -> bytes:
    comp = compression if compression is not None else ["none"]
    lang = languages if languages is not None else []
    parts = [
        bytes([SSH_MSG_KEXINIT]),
        cookie,
        _encode_name_list(kex),
        _encode_name_list(host_keys),
        _encode_name_list(ciphers),
        _encode_name_list(ciphers),
        _encode_name_list(macs),
        _encode_name_list(macs),
        _encode_name_list(comp),
        _encode_name_list(comp),
        _encode_name_list(lang),
        _encode_name_list(lang),
        bytes([1 if first_kex_packet_follows else 0]),
        struct.pack(">I", 0),
    ]
    return b"".join(parts)


def build_ssh_packet(payload: bytes, padding_len: int = 8) -> bytes:
    packet_length = 1 + len(payload) + padding_len
    return (
        struct.pack(">I", packet_length)
        + bytes([padding_len])
        + payload
        + (b"\x00" * padding_len)
    )


def build_kexinit_packet(**kwargs) -> bytes:
    return build_ssh_packet(build_kexinit_payload(**kwargs))


class FakeSSHSocket:
    """In-memory TCP socket stub that simulates arbitrary chunked reads."""

    def __init__(self, incoming: bytes, chunk_size: int = 4096):
        self._incoming = incoming
        self._pos = 0
        self._chunk_size = chunk_size
        self.sent = bytearray()
        self.closed = False
        self.timeout = None

    def settimeout(self, t: float) -> None:
        self.timeout = t

    def recv(self, n: int) -> bytes:
        if self._pos >= len(self._incoming):
            return b""
        take = min(n, self._chunk_size, len(self._incoming) - self._pos)
        out = self._incoming[self._pos : self._pos + take]
        self._pos += take
        return out

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def getpeername(self) -> tuple[str, int]:
        return ("192.0.2.22", 22)

    def close(self) -> None:
        self.closed = True


def test_parse_ssh_target_and_kexinit_payload():
    assert parse_ssh_target("ssh://github.com:22") == ("github.com", 22)
    assert parse_ssh_target("ssh://gitlab.com:2222") == ("gitlab.com", 2222)
    with pytest.raises(ValueError):
        parse_ssh_target("https://github.com")

    payload = build_kexinit_payload(
        kex=["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
        host_keys=["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"],
        ciphers=[
            "chacha20-poly1305@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com",
        ],
        macs=["hmac-sha2-256-etm@openssh.com"],
        first_kex_packet_follows=True,
    )
    parsed = parse_kexinit_payload(payload)
    assert parsed["kex_algorithms"][0] == "mlkem768x25519-sha256"
    assert parsed["server_host_key_algorithms"] == ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"]
    assert parsed["encryption_algorithms_client_to_server"][1] == "aes128-gcm@openssh.com"
    assert parsed["compression_algorithms_server_to_client"] == ["none"]
    assert parsed["languages_client_to_server"] == []
    assert parsed["first_kex_packet_follows"] is True

    with pytest.raises(ValueError):
        parse_kexinit_payload(b"\x15" + b"\x00" * 30)  # wrong msg type
    with pytest.raises(ValueError):
        parse_kexinit_payload(payload[:25])  # truncated


def test_probe_handles_fragmented_tcp_and_pre_banner_lines():
    # Include a pre-banner notice line, an SSH_MSG_IGNORE packet, and tiny 7-byte TCP chunks
    ignore_pkt = build_ssh_packet(bytes([2]) + b"\x00\x00\x00\x02hi")
    kex_pkt = build_kexinit_packet(
        kex=["mlkem768x25519-sha256", "curve25519-sha256"],
        host_keys=["ssh-ed25519", "rsa-sha2-512"],
        ciphers=["aes256-gcm@openssh.com"],
        macs=["hmac-sha2-256-etm@openssh.com"],
    )
    wire = b"Welcome notice\r\nSSH-2.0-OpenSSH_9.9\r\n" + ignore_pkt + kex_pkt
    sock = FakeSSHSocket(wire, chunk_size=7)

    result = probe_ssh_kexinit(
        "gitlab.com",
        22,
        connect_fn=lambda addr, timeout: sock,
    )
    assert bytes(sock.sent) == CLIENT_BANNER
    assert sock.closed is True
    assert result.doc["server_banner"] == "SSH-2.0-OpenSSH_9.9"
    assert result.doc["kex_algorithms"] == ["mlkem768x25519-sha256", "curve25519-sha256"]
    # Raw artefacts are the bytes as received: pre-banner line, CRLFs, and the whole packet
    evidence = {label: data for label, data, _, _ in result.evidence}
    assert evidence["ssh.banner"] == b"Welcome notice\r\nSSH-2.0-OpenSSH_9.9\r\n"
    assert evidence["ssh.kexinit.packet"] == kex_pkt
    assert result.evidence[0][3] == {"peer_ip": "192.0.2.22", "port": 22}


def test_ssh_kex_collector_baseline_rollbacks_drops_and_announced_migration(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    assert source is not None

    wire_state = {
        "banner": b"SSH-2.0-babeld-v1\r\n",
        "kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
        "host_keys": ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"],
        "ciphers": [
            "chacha20-poly1305@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com",
        ],
        "macs": ["hmac-sha2-256-etm@openssh.com"],
        "cookie": b"\x01" * 16,
        "fail": False,
    }

    def connect_fn(addr, timeout):
        if wire_state["fail"]:
            raise OSError("connection refused")
        pkt = build_kexinit_packet(
            kex=wire_state["kex"],
            host_keys=wire_state["host_keys"],
            ciphers=wire_state["ciphers"],
            macs=wire_state["macs"],
            cookie=wire_state["cookie"],
        )
        return FakeSSHSocket(wire_state["banner"] + pkt)

    t0 = datetime(2026, 6, 1, 10, 0, 0)
    # 1. Baseline
    run1 = collect_ssh_kex_source(source, force=True, now=t0, connect_fn=connect_fn)
    assert run1.outcome == "ok_baseline"
    assert Snapshot.query.filter_by(source_id=source.id, kind="ssh_kex").count() == 1
    assert Event.query.count() == 0

    # 2. Different random cookie -> exact same canonical snapshot -> ok_unchanged
    wire_state["cookie"] = b"\x02" * 16
    t1 = t0 + timedelta(hours=1)
    run2 = collect_ssh_kex_source(source, force=True, now=t1, connect_fn=connect_fn)
    assert run2.outcome == "ok_unchanged"
    assert run2.snapshot_id == run1.snapshot_id
    assert Event.query.count() == 0

    # 3. Banner-only deploy bump with identical crypto lists -> ok_unchanged (no noisy event)
    wire_state["banner"] = b"SSH-2.0-babeld-v2\r\n"
    t2 = t1 + timedelta(hours=1)
    run3 = collect_ssh_kex_source(source, force=True, now=t2, connect_fn=connect_fn)
    assert run3.outcome == "ok_unchanged"
    assert Event.query.count() == 0

    # 4. ML-KEM rollback -> L2 watch draft Event
    wire_state["kex"] = ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]
    t3 = t2 + timedelta(hours=1)
    run4 = collect_ssh_kex_source(source, force=True, now=t3, connect_fn=connect_fn)
    assert run4.outcome == "ok_changed"
    ev_rollback = Event.query.filter_by(fetch_run_id=run4.id).first()
    assert ev_rollback is not None
    assert ev_rollback.significance == "watch"
    assert ev_rollback.diff_data["announced"] is False

    # 5. Re-adding ML-KEM matches announced_migrations.yaml -> downgraded to routine (L1)
    wire_state["kex"] = [
        "sntrup761x25519-sha512@openssh.com",
        "mlkem768x25519-sha256",
        "curve25519-sha256",
    ]
    t4 = t3 + timedelta(hours=1)
    run5 = collect_ssh_kex_source(source, force=True, now=t4, connect_fn=connect_fn)
    assert run5.outcome == "ok_changed"
    ev_announced = Event.query.filter_by(fetch_run_id=run5.id).first()
    assert ev_announced is not None
    assert ev_announced.significance == "routine"
    assert ev_announced.diff_data["announced"] is True
    assert ev_announced.diff_data["announced_ref"]["id"] == "openssh-mlkem-hybrid-rollout-2025-2026"

    # 6. Drop RSA host keys and AES-128 ciphers -> watch Event
    wire_state["host_keys"] = ["ssh-ed25519"]
    wire_state["ciphers"] = ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]
    t5 = t4 + timedelta(hours=1)
    run6 = collect_ssh_kex_source(source, force=True, now=t5, connect_fn=connect_fn)
    assert run6.outcome == "ok_changed"
    ev_drop = Event.query.filter_by(fetch_run_id=run6.id).first()
    assert ev_drop is not None
    assert ev_drop.significance == "watch"
    joined_reasons = " ".join(ev_drop.diff_data["detector_reasons"]).lower()
    assert "host-key family dropped" in joined_reasons
    assert "aes-128" in joined_reasons

    # 7. Network failure logged transparently
    wire_state["fail"] = True
    t6 = t5 + timedelta(hours=1)
    run7 = collect_ssh_kex_source(source, force=True, now=t6, connect_fn=connect_fn)
    assert run7.outcome == "error"
    assert "OSError" in run7.error_message
    assert FetchRun.query.filter_by(source_id=source.id).count() == 7


def test_ssh_host_key_capture_wire_archive_and_flap_guard(app):
    ed_blob = _encode_name_list(["ssh-ed25519"]) + struct.pack(">I", 32) + (b"\x11" * 32)
    hk = parse_ssh_host_key_blob(ed_blob)
    assert hk["key_type"] == "ssh-ed25519"
    assert hk["key_bits"] == 256
    assert hk["fingerprint_sha256"].startswith("SHA256:")

    # RSA-2048 host key blob bit-length check
    rsa_n = b"\x00\x80" + (b"\x01" * 255)
    rsa_blob = (
        struct.pack(">I", 7)
        + b"ssh-rsa"
        + struct.pack(">I", 3)
        + b"\x01\x00\x01"
        + struct.pack(">I", len(rsa_n))
        + rsa_n
    )
    rsa_hk = parse_ssh_host_key_blob(rsa_blob)
    assert rsa_hk["key_type"] == "ssh-rsa"
    assert rsa_hk["key_bits"] == 2048

    # End-to-end probe with SSH_MSG_KEX_ECDH_REPLY captures host key + wire KEXINIT lists
    kex_pkt = build_kexinit_packet(
        kex=["mlkem768x25519-sha256", "curve25519-sha256"],
        host_keys=["ssh-ed25519"],
        ciphers=["aes128-gcm@openssh.com"],
        macs=["hmac-sha2-256"],
    )
    reply_payload = (
        bytes([SSH_MSG_KEX_ECDH_REPLY])
        + struct.pack(">I", len(ed_blob))
        + ed_blob
        + struct.pack(">I", 32)
        + (b"\x22" * 32)
        + struct.pack(">I", 4)
        + b"sig!"
    )
    wire = b"SSH-2.0-OpenSSH_9.9\r\n" + kex_pkt + build_ssh_packet(reply_payload)
    res = probe_ssh_kexinit(
        "github.com",
        22,
        connect_fn=lambda addr, timeout: FakeSSHSocket(wire),
        capture_host_key=True,
    )
    assert res.doc["raw_kexinit_lists_b64"]
    assert res.doc["host_key"]["fingerprint_sha256"] == hk["fingerprint_sha256"]
    assert res.unmeasured == []
    assert {label: data for label, data, _, _ in res.evidence}["ssh.hostkey.blob"] == ed_blob

    # Flap guard suppresses transient single-poll SSH PQ rollback
    source = Source.query.filter_by(slug="github-ssh").first()
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    kex_seq = iter(
        [
            ["mlkem768x25519-sha256", "curve25519-sha256"],
            ["curve25519-sha256"],
            ["mlkem768x25519-sha256", "curve25519-sha256"],
        ]
    )

    def flap_connect(addr, timeout):
        pkt = build_kexinit_packet(
            kex=next(kex_seq),
            host_keys=["ssh-ed25519"],
            ciphers=["aes128-gcm@openssh.com"],
            macs=["hmac-sha2-256"],
        )
        return FakeSSHSocket(b"SSH-2.0-OpenSSH_9.9\r\n" + pkt)

    t0 = datetime(2026, 6, 15, 12, 0, 0)
    r1 = collect_ssh_kex_source(source, force=True, now=t0, connect_fn=flap_connect)
    assert r1.outcome == "ok_baseline"
    r2 = collect_ssh_kex_source(
        source, force=True, now=t0 + timedelta(hours=1), connect_fn=flap_connect
    )
    assert r2.outcome == "ok_unchanged"
    assert r2.diff_summary["flap_suppressed"] is True
    assert Event.query.count() == 0


def _ed25519_blob(fill: bytes) -> bytes:
    return _encode_name_list(["ssh-ed25519"]) + struct.pack(">I", 32) + (fill * 32)


def _ecdh_reply_packet(host_key_blob: bytes) -> bytes:
    payload = (
        bytes([SSH_MSG_KEX_ECDH_REPLY])
        + struct.pack(">I", len(host_key_blob))
        + host_key_blob
        + struct.pack(">I", 32)
        + (b"\x22" * 32)
        + struct.pack(">I", 4)
        + b"sig!"
    )
    return build_ssh_packet(payload)


def _wire(
    *,
    kex: list[str] | None = None,
    host_keys: list[str] | None = None,
    cookie: bytes = b"\xaa" * 16,
    host_key_blob: bytes | None = None,
) -> bytes:
    pkt = build_kexinit_packet(
        kex=kex or ["mlkem768x25519-sha256", "curve25519-sha256"],
        host_keys=host_keys or ["ssh-ed25519", "rsa-sha2-512"],
        ciphers=["aes256-gcm@openssh.com"],
        macs=["hmac-sha2-256"],
        cookie=cookie,
    )
    reply = _ecdh_reply_packet(host_key_blob) if host_key_blob else b""
    return b"SSH-2.0-OpenSSH_9.9\r\n" + pkt + reply


def _collect_wires(source, wires, hour: int, **kwargs):
    def connect_fn(addr, timeout):
        item = next(wires)
        if isinstance(item, Exception):
            raise item
        return FakeSSHSocket(item)

    return collect_ssh_kex_source(
        source,
        force=True,
        now=datetime(2026, 6, 15, 12, 0, 0) + timedelta(hours=hour),
        connect_fn=connect_fn,
        **kwargs,
    )


def _evidence_by_label(run: FetchRun) -> dict[str, list]:
    grouped: dict[str, list] = {}
    for item in run.evidence_items:
        grouped.setdefault(item.label, []).append(item)
    return grouped


def test_host_key_change_detected_across_failed_capture(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    key_a, key_b = _ed25519_blob(b"\x11"), _ed25519_blob(b"\x33")
    wires = iter(
        [
            _wire(host_key_blob=key_a),
            _wire(),  # server never answers the ECDH init: capture fails
            _wire(),
            _wire(host_key_blob=key_b),
        ]
    )
    runs = [_collect_wires(source, wires, hour, capture_host_key=True) for hour in range(4)]
    assert [r.outcome for r in runs] == [
        "ok_baseline",
        "ok_unchanged",
        "ok_unchanged",
        "ok_changed",
    ]
    fp_a = parse_ssh_host_key_blob(key_a)["fingerprint_sha256"]
    fp_b = parse_ssh_host_key_blob(key_b)["fingerprint_sha256"]

    gap = runs[1]
    assert gap.diff_summary == {"partial": True, "unmeasured": ["host_key"]}
    gap_doc = gap.snapshot.parsed_json
    # The gap stays visible: no host key is presented as observed in this check
    assert "host_key" not in gap_doc
    carried = gap_doc["carried_forward"]["host_key"]
    assert carried["value"]["fingerprint_sha256"] == fp_a
    assert carried["observed"] is False
    assert runs[2].snapshot_id == gap.snapshot_id

    changed = runs[3].diff_summary
    assert changed["host_key_changed"] is True
    assert changed["host_key"]["before"]["fingerprint_sha256"] == fp_a
    assert changed["host_key"]["after"]["fingerprint_sha256"] == fp_b
    assert changed["host_key"]["before_carried_forward"] is True
    event = Event.query.filter_by(fetch_run_id=runs[3].id).one()
    assert event.significance == "watch"
    assert "ssh_hostkey_changed" in event.diff_data["detector_codes"]
    assert "host key" in event.title


def test_host_key_change_is_assessed_as_watch(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    diff = {
        "lists": {},
        "host_key_changed": True,
        "host_key": {
            "before": {"key_type": "ssh-ed25519", "fingerprint_sha256": "SHA256:aaa"},
            "after": {"key_type": "ssh-ed25519", "fingerprint_sha256": "SHA256:bbb"},
        },
    }
    codes: set[str] = set()
    significance, reasons, _ = assess_ssh_kex_change(
        source, diff, datetime(2026, 6, 15, 12, 0, 0), migrations=[], detector_codes=codes
    )
    assert significance == "watch"
    assert codes == {"ssh_hostkey_changed"}
    assert "SHA256:aaa" in reasons[0] and "SHA256:bbb" in reasons[0]


def test_reprobe_disagreeing_with_first_probe_is_suppressed_and_both_kept(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    wires = iter(
        [
            _wire(kex=["mlkem768x25519-sha256", "curve25519-sha256"]),
            _wire(kex=["curve25519-sha256"]),
            # A third state: differs from the baseline AND from the first probe
            _wire(kex=["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]),
        ]
    )
    baseline = _collect_wires(source, wires, 0)
    flap = _collect_wires(source, wires, 1)

    assert flap.outcome == "ok_unchanged"
    assert flap.snapshot_id == baseline.snapshot_id
    assert flap.diff_summary["flap_suppressed"] is True
    seen = {
        o["probe"]: o["diff"]["lists"]["kex_algorithms"]["after"]
        for o in flap.diff_summary["observations"]
    }
    assert seen == {
        "first": ["curve25519-sha256"],
        "reprobe": ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
    }
    assert Event.query.count() == 0

    evidence = _evidence_by_label(flap)
    assert {i.meta["probe"] for i in evidence["ssh.kexinit.packet"]} == {"first", "reprobe"}
    assert len({i.blob.sha256 for i in evidence["ssh.kexinit.packet"]}) == 2
    assert {i.meta["probe"] for i in evidence["ssh.observation.json"]} == {"first", "reprobe"}


def test_reprobe_agreeing_with_first_probe_confirms_the_change(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    wires = iter([_wire(), _wire(kex=["curve25519-sha256"]), _wire(kex=["curve25519-sha256"])])
    _collect_wires(source, wires, 0)
    run = _collect_wires(source, wires, 1)
    assert run.outcome == "ok_changed"
    assert run.diff_summary["confirmed_by_reprobe"] is True
    assert "unconfirmed" not in run.diff_summary


def test_reprobe_failure_marks_change_unconfirmed(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    wires = iter([_wire(), _wire(kex=["curve25519-sha256"]), OSError("connection refused")])
    _collect_wires(source, wires, 0)
    run = _collect_wires(source, wires, 1)

    assert run.outcome == "ok_changed"
    assert run.diff_summary["unconfirmed"] is True
    assert "confirmed_by_reprobe" not in run.diff_summary
    event = Event.query.filter_by(fetch_run_id=run.id).one()
    assert event.status == "draft"
    assert event.diff_data["unconfirmed"] is True
    assert "OSError" in event.diff_data["reprobe_error"]


def test_raw_evidence_stored_and_snapshot_hash_ignores_cookie(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    key = _ed25519_blob(b"\x11")
    wire1 = _wire(cookie=b"\x01" * 16, host_key_blob=key)
    wire2 = _wire(cookie=b"\x02" * 16, host_key_blob=key)
    wires = iter([wire1, wire2])
    run1 = _collect_wires(source, wires, 0, capture_host_key=True)
    run2 = _collect_wires(source, wires, 1, capture_host_key=True)

    assert run2.outcome == "ok_unchanged"
    assert run2.snapshot_id == run1.snapshot_id
    assert run2.diff_summary is None
    assert run1.vantage == "primary"

    first, second = _evidence_by_label(run1), _evidence_by_label(run2)
    assert set(first) == {"ssh.banner", "ssh.kexinit.packet", "ssh.hostkey.blob"}
    assert first["ssh.banner"][0].blob.data == b"SSH-2.0-OpenSSH_9.9\r\n"
    packet = first["ssh.kexinit.packet"][0].blob.data
    assert packet in wire1
    assert b"\x01" * 16 in packet  # the cookie is part of the archived packet
    assert packet != second["ssh.kexinit.packet"][0].blob.data
    assert first["ssh.hostkey.blob"][0].blob.data == key
    assert first["ssh.kexinit.packet"][0].meta == {
        "peer_ip": "192.0.2.22",
        "port": 22,
        "probe": "first",
    }


def test_consecutive_errors_back_off_and_are_honoured(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    wires = iter([OSError("connection refused"), OSError("connection refused")])
    first = _collect_wires(source, wires, 0)
    second = _collect_wires(source, wires, 1)

    assert first.outcome == second.outcome == "error"
    assert second.next_due_at - second.checked_at > first.next_due_at - first.checked_at
    not_due = second.checked_at + timedelta(seconds=1)
    assert collect_ssh_kex_source(source, now=not_due, connect_fn=lambda a, t: None) is None


def test_removal_that_flips_back_within_two_checks_is_linked(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    wires = iter(
        [
            _wire(host_keys=["ssh-ed25519", "rsa-sha2-512"]),
            _wire(host_keys=["ssh-ed25519"]),
            _wire(host_keys=["ssh-ed25519", "rsa-sha2-512"]),
        ]
    )
    runs = [_collect_wires(source, wires, hour) for hour in range(3)]
    removal = Event.query.filter_by(fetch_run_id=runs[1].id).one()
    restore = Event.query.filter_by(fetch_run_id=runs[2].id).one()

    assert removal.diff_data["reverted"] is True
    assert removal.diff_data["reverted_by_event_id"] == restore.id
    assert restore.diff_data["reverts_event_id"] == removal.id


def test_change_reversed_after_more_than_two_checks_is_not_linked(app):
    source = Source.query.filter_by(slug="github-ssh").first()
    dropped = _wire(host_keys=["ssh-ed25519"])
    wires = iter([_wire(), dropped, dropped, dropped, _wire()])
    runs = [_collect_wires(source, wires, hour) for hour in range(5)]
    removal = Event.query.filter_by(fetch_run_id=runs[1].id).one()
    restore = Event.query.filter_by(fetch_run_id=runs[4].id).one()
    assert "reverted" not in removal.diff_data
    assert "reverts_event_id" not in restore.diff_data


class SlowBannerSocket(FakeSSHSocket):
    """Drips one pre-banner line per recv, each within the per-recv timeout."""

    def recv(self, n: int) -> bytes:
        time.sleep(0.02)
        return b"notice\r\n"


def test_whole_exchange_is_bounded_by_the_check_deadline():
    started = time.monotonic()
    with pytest.raises(DeadlineExceeded):
        probe_ssh_kexinit(
            "github.com",
            budget=ProbeBudget(5.0, Deadline(0.1)),
            connect_fn=lambda addr, timeout: SlowBannerSocket(b""),
        )
    # 32 banner lines at 20 ms each would take far longer than the 100 ms budget
    assert time.monotonic() - started < 0.5
