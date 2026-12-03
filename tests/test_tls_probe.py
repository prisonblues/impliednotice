import ssl
from datetime import datetime, timedelta, timezone
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from apps import db
from apps.collector.detectors import assess_tls_change, detect_cross_operator_corroboration
from apps.collector.tls_probe import (
    OPENSSL_CLASSICAL_TLS_GROUPS,
    OPENSSL_TLS13_CIPHERSUITES,
    OPENSSL_TLS_GROUPS,
    PROFILE_SCLIENT_CLASSICAL,
    PROFILE_SCLIENT_PQ,
    SClientCapture,
    collect_tls_probe_source,
    parse_leaf_certificate,
    parse_openssl_kex_group,
    parse_tls_target,
    probe_tls_endpoint,
    run_openssl_sclient,
)
from apps.models import Event, FetchRun, Snapshot, Source


def _make_cert_der(
    *,
    cn: str = "api.anthropic.com",
    issuer_cn: str = "WE1",
    issuer_org: str = "Google Trust Services",
    key_kind: str = "ec_p256",
    not_before: datetime | None = None,
    validity_days: int = 90,
) -> bytes:
    if key_kind == "ec_p256":
        key = ec.generate_private_key(ec.SECP256R1())
        sig_hash = hashes.SHA256()
    elif key_kind == "ec_p384":
        key = ec.generate_private_key(ec.SECP384R1())
        sig_hash = hashes.SHA384()
    elif key_kind == "rsa_2048":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        sig_hash = hashes.SHA256()
    elif key_kind == "rsa_3072":
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        sig_hash = hashes.SHA384()
    elif key_kind == "ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
        sig_hash = None
    else:
        raise ValueError(key_kind)

    nb = not_before or datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    na = nb + timedelta(days=validity_days)

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer_org),
            x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .sign(private_key=key, algorithm=sig_hash)
    )
    return cert.public_bytes(serialization.Encoding.DER)


class FakeTLSSocket:
    def __init__(self, version: str, cipher: tuple[str, str, int], cert_der: bytes):
        self._version = version
        self._cipher = cipher
        self._cert_der = cert_der
        self.closed = False

    def version(self) -> str:
        return self._version

    def cipher(self) -> tuple[str, str, int]:
        return self._cipher

    def getpeercert(self, binary_form: bool = False) -> bytes:
        assert binary_form is True
        return self._cert_der

    def close(self) -> None:
        self.closed = True


def test_parse_tls_target_and_openssl_kex_group():
    assert parse_tls_target("tls://api.anthropic.com:443") == ("api.anthropic.com", 443)
    assert parse_tls_target("tls://www.google.com") == ("www.google.com", 443)
    with pytest.raises(ValueError):
        parse_tls_target("https://api.anthropic.com")

    assert (
        parse_openssl_kex_group("Server Temp Key: X25519MLKEM768, 1216 bits\n")
        == "X25519MLKEM768"
    )
    assert parse_openssl_kex_group("Server Temp Key: X25519, 253 bits\n") == "X25519"
    assert parse_openssl_kex_group("Server Temp Key: ECDH, prime256v1, 256 bits\n") == "P-256"
    assert parse_openssl_kex_group("Negotiated TLS1.3 group: X25519MLKEM768\n") == "X25519MLKEM768"
    assert parse_openssl_kex_group("no key info here") is None

    with patch("apps.collector.tls_probe.subprocess.run", side_effect=FileNotFoundError):
        assert run_openssl_sclient("api.anthropic.com", 443, timeout=1.0) is None

    seen_cmds: list[list[str]] = []

    def fake_ok_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return CompletedProcess(
            cmd, 0, stdout=b"Negotiated TLS1.3 group: X25519MLKEM768\n", stderr=b""
        )

    with patch("apps.collector.tls_probe.subprocess.run", side_effect=fake_ok_run):
        ok = run_openssl_sclient("api.anthropic.com", 443, timeout=1.0)
    assert ok.returncode == 0
    assert ok.client_profile == PROFILE_SCLIENT_PQ
    assert parse_openssl_kex_group(ok.transcript.decode()) == "X25519MLKEM768"
    assert "-groups" in seen_cmds[0]
    assert seen_cmds[0][seen_cmds[0].index("-groups") + 1] == OPENSSL_TLS_GROUPS
    # The offered TLS 1.3 suites are pinned, not inherited from the base image
    assert (
        seen_cmds[0][seen_cmds[0].index("-ciphersuites") + 1] == OPENSSL_TLS13_CIPHERSUITES
    )
    assert "-showcerts" in seen_cmds[0]
    assert "-verify_return_error" in seen_cmds[0]
    assert "-verify_hostname" in seen_cmds[0]
    assert seen_cmds[0][seen_cmds[0].index("-verify_hostname") + 1] == "api.anthropic.com"

    # Non-zero exit (e.g. certificate verification failure) must never become an observation
    def fake_verify_fail(cmd, **kwargs):
        return CompletedProcess(
            cmd,
            1,
            stdout=b"Negotiated TLS1.3 group: X25519MLKEM768\n",
            stderr=b"Verify return code: 18 (self-signed certificate)\n",
        )

    cert_der = _make_cert_der()

    def connect_fn(addr, timeout, ctx):
        return FakeTLSSocket("TLSv1.3", ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128), cert_der)

    with patch("apps.collector.tls_probe.subprocess.run", side_effect=fake_verify_fail):
        unverified = probe_tls_endpoint(
            "api.anthropic.com",
            connect_fn=connect_fn,
            openssl_fn=lambda h, p, t: run_openssl_sclient(h, p, timeout=t),
        )
    assert unverified.doc["kex_group"] is None
    assert unverified.unmeasured == ["kex_group"]
    rejected = [e for e in unverified.evidence if e[0] == "tls.sclient.transcript"]
    assert rejected[0][3]["used_for_snapshot"] is False
    assert rejected[0][3]["returncode"] == 1

    # Older OpenSSL without ML-KEM groups falls back cleanly to pinned classical groups
    fallback_cmds: list[list[str]] = []

    def fake_old_openssl(cmd, **kwargs):
        fallback_cmds.append(cmd)
        if len(fallback_cmds) == 1:
            return CompletedProcess(cmd, 1, stdout=b"", stderr=b"Error setting groups\n")
        return CompletedProcess(cmd, 0, stdout=b"Negotiated TLS1.3 group: X25519\n", stderr=b"")

    with patch("apps.collector.tls_probe.subprocess.run", side_effect=fake_old_openssl):
        old = run_openssl_sclient("api.anthropic.com", 443, timeout=1.0)
    assert parse_openssl_kex_group(old.transcript.decode()) == "X25519"
    assert old.client_profile == PROFILE_SCLIENT_CLASSICAL
    assert len(fallback_cmds) == 2
    assert fallback_cmds[1][fallback_cmds[1].index("-groups") + 1] == OPENSSL_CLASSICAL_TLS_GROUPS


def test_parse_leaf_certificate_key_families():
    ec_info = parse_leaf_certificate(_make_cert_der(key_kind="ec_p256", validity_days=90))
    assert ec_info["public_key_type"] == "EC"
    assert ec_info["public_key_bits"] == 256
    assert ec_info["public_key_curve"] == "P-256"
    assert ec_info["signature_hash_algorithm"] == "sha256"
    assert ec_info["validity_days"] == 90
    assert "Google Trust Services" in ec_info["issuer"]

    rsa_info = parse_leaf_certificate(_make_cert_der(key_kind="rsa_3072", validity_days=47))
    assert rsa_info["public_key_type"] == "RSA"
    assert rsa_info["public_key_bits"] == 3072
    assert rsa_info["public_key_curve"] is None
    assert rsa_info["signature_hash_algorithm"] == "sha384"
    assert rsa_info["validity_days"] == 47

    ed_info = parse_leaf_certificate(_make_cert_der(key_kind="ed25519", validity_days=30))
    assert ed_info["public_key_type"] == "Ed25519"
    assert ed_info["public_key_bits"] == 256


def test_tls_probe_collector_renewal_rollback_cipher_flip_and_leaf_jump(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    assert source is not None
    assert source.kind == "tls_probe"

    t_cert_1 = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    state = {
        "version": "TLSv1.3",
        "cipher": ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128),
        "kex_group": "X25519MLKEM768",
        "cert_der": _make_cert_der(key_kind="ec_p256", not_before=t_cert_1),
        "fail": False,
    }

    def connect_fn(addr, timeout, ctx):
        assert ctx.check_hostname is True
        if state["fail"]:
            raise OSError("connection timed out")
        return FakeTLSSocket(state["version"], state["cipher"], state["cert_der"])

    def openssl_fn(host, port, timeout):
        return state["kex_group"]

    t0 = datetime(2026, 6, 10, 12, 0, 0)
    # 1. Baseline
    run1 = collect_tls_probe_source(
        source, force=True, now=t0, connect_fn=connect_fn, openssl_fn=openssl_fn
    )
    assert run1.outcome == "ok_baseline"
    snap1 = db.session.get(Snapshot, run1.snapshot_id)
    assert snap1.kind == "tls"
    assert snap1.parsed_json["kex_group"] == "X25519MLKEM768"
    assert Event.query.count() == 0

    # 2. Routine cert renewal with identical key type/curve/issuer -> ok_unchanged (no event!)
    state["cert_der"] = _make_cert_der(
        key_kind="ec_p256", not_before=t_cert_1 + timedelta(days=60)
    )
    t1 = t0 + timedelta(hours=1)
    run2 = collect_tls_probe_source(
        source, force=True, now=t1, connect_fn=connect_fn, openssl_fn=openssl_fn
    )
    assert run2.outcome == "ok_unchanged"
    assert Event.query.count() == 0

    # 3. ML-KEM rollback (X25519MLKEM768 -> X25519) -> watch draft Event
    state["kex_group"] = "X25519"
    t2 = t1 + timedelta(hours=1)
    run3 = collect_tls_probe_source(
        source, force=True, now=t2, connect_fn=connect_fn, openssl_fn=openssl_fn
    )
    assert run3.outcome == "ok_changed"
    ev_pq = Event.query.filter_by(fetch_run_id=run3.id).first()
    assert ev_pq is not None
    assert ev_pq.significance == "watch"
    assert any("rolled back" in r.lower() for r in ev_pq.diff_data["detector_reasons"])

    # 4. AES-128 -> AES-256 cipher flip -> watch draft Event
    state["cipher"] = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    t3 = t2 + timedelta(hours=1)
    run4 = collect_tls_probe_source(
        source, force=True, now=t3, connect_fn=connect_fn, openssl_fn=openssl_fn
    )
    assert run4.outcome == "ok_changed"
    ev_cipher = Event.query.filter_by(fetch_run_id=run4.id).first()
    assert ev_cipher is not None
    assert ev_cipher.significance == "watch"
    assert any("aes-128 to aes-256" in r.lower() for r in ev_cipher.diff_data["detector_reasons"])

    # 5. Leaf ECDSA P-256 -> P-384 jump -> watch draft Event
    state["cert_der"] = _make_cert_der(key_kind="ec_p384", not_before=t_cert_1 + timedelta(days=61))
    t4 = t3 + timedelta(hours=1)
    run5 = collect_tls_probe_source(
        source, force=True, now=t4, connect_fn=connect_fn, openssl_fn=openssl_fn
    )
    assert run5.outcome == "ok_changed"
    ev_leaf = Event.query.filter_by(fetch_run_id=run5.id).first()
    assert ev_leaf is not None
    assert ev_leaf.significance == "watch"
    joined = " ".join(ev_leaf.diff_data["detector_reasons"]).lower()
    assert "384" in joined

    # 6. Network failure recorded transparently
    state["fail"] = True
    t5 = t4 + timedelta(hours=1)
    run6 = collect_tls_probe_source(
        source, force=True, now=t5, connect_fn=connect_fn, openssl_fn=openssl_fn
    )
    assert run6.outcome == "error"
    assert "OSError" in run6.error_message
    assert FetchRun.query.filter_by(source_id=source.id).count() == 6


def test_cloudflare_tls_cluster_deduplication_prevents_false_l3(app):
    now = datetime(2026, 6, 25, 12, 0, 0)
    anth = Source.query.filter_by(slug="anthropic-tls").first()
    oai = Source.query.filter_by(slug="openai-tls").first()
    cf = Source.query.filter_by(slug="cloudflare-tls").first()
    goog = Source.query.filter_by(slug="google-tls").first()

    # Anthropic + OpenAI + Cloudflare share infra_cluster='cloudflare-edge' -> 1 cluster -> NO L3!
    for idx, src in enumerate((anth, oai, cf)):
        db.session.add(
            Event(
                slug=f"2026-06-25-cf-{idx}",
                source_id=src.id,
                feed="secure-connections",
                status="draft",
                significance="watch",
                title=f"{src.name} ML-KEM rollback",
                summary="ML-KEM rollback",
                diff_data={"announced": False, "detector_codes": ["tls_pq_rollback"]},
                observed_at=now - timedelta(hours=1),
            )
        )
    db.session.commit()

    assert detect_cross_operator_corroboration(now=now, window_hours=72) == []

    # Independent Google Front End ('google-edge') also rolls back -> NOW 2 clusters -> L3 urgent!
    db.session.add(
        Event(
            slug="2026-06-25-google-tls-l2",
            source_id=goog.id,
            feed="secure-connections",
            status="draft",
            significance="watch",
            title="Google Front End ML-KEM rollback",
            summary="ML-KEM rollback",
            diff_data={"announced": False, "detector_codes": ["tls_pq_rollback"]},
            observed_at=now - timedelta(minutes=20),
        )
    )
    db.session.commit()

    l3 = detect_cross_operator_corroboration(now=now, window_hours=72)
    assert len(l3) == 1
    assert l3[0].significance == "urgent"
    assert l3[0].diff_data["independent_cluster_count"] == 2


def test_tls_probe_archives_leaf_pem_and_suppresses_single_poll_flap(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    cert_der = _make_cert_der(key_kind="ec_p256")
    parsed = parse_leaf_certificate(cert_der)
    assert parsed["leaf_pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert x509.load_pem_x509_certificate(parsed["leaf_pem"].encode("ascii"))

    app.config["COLLECT_CONFIRM_CHANGES"] = True
    kex_sequence = iter(["X25519MLKEM768", "X25519", "X25519MLKEM768", "X25519", "X25519"])

    def connect_fn(addr, timeout, ctx):
        return FakeTLSSocket("TLSv1.3", ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128), cert_der)

    def openssl_fn(host, port, timeout):
        return next(kex_sequence)

    t0 = datetime(2026, 6, 10, 12, 0, 0)
    r1 = collect_tls_probe_source(
        source, force=True, now=t0, connect_fn=connect_fn, openssl_fn=openssl_fn
    )
    assert r1.outcome == "ok_baseline"
    leaf_pem = r1.snapshot.parsed_json["leaf_cert"]["leaf_pem"]
    assert leaf_pem.startswith("-----BEGIN CERTIFICATE-----")

    # Poll 2 sees X25519, confirmation re-probe returns X25519MLKEM768 -> suppressed flap!
    r2 = collect_tls_probe_source(
        source,
        force=True,
        now=t0 + timedelta(hours=1),
        connect_fn=connect_fn,
        openssl_fn=openssl_fn,
    )
    assert r2.outcome == "ok_unchanged"
    assert r2.diff_summary["flap_suppressed"] is True
    assert Event.query.count() == 0

    # Poll 3 sees X25519 and confirmation re-probe agrees -> confirmed rollback!
    r3 = collect_tls_probe_source(
        source,
        force=True,
        now=t0 + timedelta(hours=2),
        connect_fn=connect_fn,
        openssl_fn=openssl_fn,
    )
    assert r3.outcome == "ok_changed"
    assert r3.diff_summary["confirmed_by_reprobe"] is True
    assert Event.query.count() == 1


def _sclient_capture(
    chain_der: list[bytes],
    *,
    group: str | None = "X25519MLKEM768",
    cipher: str = "TLS_AES_256_GCM_SHA384",
    session_id: str = "027712054BBA5F4E",
    profile: str = PROFILE_SCLIENT_PQ,
) -> SClientCapture:
    """Build a transcript shaped like OpenSSL 3.6 ``s_client -showcerts`` output."""
    lines = ["Connecting to 203.0.113.10", "CONNECTED(00000003)", "---", "Certificate chain"]
    for idx, der in enumerate(chain_der):
        lines.append(f" {idx} s:CN=example")
        lines.append(ssl.DER_cert_to_PEM_cert(der).strip())
    lines += ["---", "Server certificate", "subject=CN=example", "---"]
    if group:
        lines.append(f"Negotiated TLS1.3 group: {group}")
    lines += [
        "---",
        "Verification: OK",
        f"New, TLSv1.3, Cipher is {cipher}",
        "Protocol: TLSv1.3",
        "Verify return code: 0 (ok)",
        "---",
        "SSL-Session:",
        f"    Session-ID: {session_id}",
    ]
    transcript = ("\n".join(lines) + "\n").encode("ascii")
    return SClientCapture(transcript, 0, profile, openssl_version="OpenSSL 3.6.2 7 Apr 2026")


def _evidence_by_label(run: FetchRun) -> dict[str, list]:
    grouped: dict[str, list] = {}
    for item in run.evidence_items:
        grouped.setdefault(item.label, []).append(item)
    return grouped


def test_pq_rollback_detected_across_unmeasured_gap(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    leaf, issuer = _make_cert_der(), _make_cert_der(cn="WE1")
    captures = iter(
        [
            _sclient_capture([leaf, issuer], group="X25519MLKEM768"),
            None,  # OpenSSL unavailable: Python fallback cannot see the group
            None,
            _sclient_capture([leaf, issuer], group="X25519"),
        ]
    )

    def connect_fn(addr, timeout, ctx):
        # A different cipher than s_client negotiated: another client profile, not a change
        return FakeTLSSocket("TLSv1.3", ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128), leaf)

    def collect(hours: int) -> FetchRun:
        return collect_tls_probe_source(
            source,
            force=True,
            now=datetime(2026, 6, 10, 12, 0, 0) + timedelta(hours=hours),
            connect_fn=connect_fn,
            openssl_fn=lambda h, p, t: next(captures),
        )

    baseline = collect(0)
    assert baseline.outcome == "ok_baseline"
    assert baseline.snapshot.parsed_json["kex_group"] == "X25519MLKEM768"

    gap = collect(1)
    assert gap.outcome == "ok_unchanged"
    assert gap.diff_summary == {"partial": True, "unmeasured": ["kex_group"]}
    gap_doc = gap.snapshot.parsed_json
    # The gap stays visible: nothing is presented as observed in this check
    assert gap_doc["kex_group"] is None
    carried = gap_doc["carried_forward"]["kex_group"]
    assert carried["value"] == "X25519MLKEM768"
    assert carried["observed"] is False
    assert carried["last_observed_at"] == "2026-06-10T12:00:00Z"

    # A second unmeasured check is the same partial snapshot, not a new baseline
    gap2 = collect(2)
    assert gap2.snapshot_id == gap.snapshot_id
    assert Event.query.count() == 0

    rollback = collect(3)
    assert rollback.outcome == "ok_changed"
    change = rollback.diff_summary["changes"]
    assert change["kex_group"] == {
        "before": "X25519MLKEM768",
        "after": "X25519",
        "before_carried_forward": True,
    }
    assert "cipher_suite" not in change
    event = Event.query.filter_by(fetch_run_id=rollback.id).one()
    assert event.significance == "watch"
    assert "tls_pq_rollback" in event.diff_data["detector_codes"]
    assert "carried_forward" not in rollback.snapshot.parsed_json


def test_pq_rollback_across_gap_with_group_only_openssl_fn(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    cert_der = _make_cert_der()
    groups = iter(["X25519MLKEM768", None, "X25519"])

    def connect_fn(addr, timeout, ctx):
        return FakeTLSSocket("TLSv1.3", ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128), cert_der)

    t0 = datetime(2026, 6, 10, 12, 0, 0)
    runs = [
        collect_tls_probe_source(
            source,
            force=True,
            now=t0 + timedelta(hours=hour),
            connect_fn=connect_fn,
            openssl_fn=lambda h, p, t: next(groups),
        )
        for hour in range(3)
    ]
    assert [r.outcome for r in runs] == ["ok_baseline", "ok_unchanged", "ok_changed"]
    assert runs[1].diff_summary["unmeasured"] == ["kex_group"]
    event = Event.query.filter_by(fetch_run_id=runs[2].id).one()
    assert "tls_pq_rollback" in event.diff_data["detector_codes"]


def _collect_with_captures(source, captures, hour: int) -> FetchRun:
    def openssl_fn(host, port, timeout):
        item = next(captures)
        if isinstance(item, Exception):
            raise item
        return item

    return collect_tls_probe_source(
        source,
        force=True,
        now=datetime(2026, 6, 10, 12, 0, 0) + timedelta(hours=hour),
        openssl_fn=openssl_fn,
    )


def test_reprobe_disagreeing_with_first_probe_is_suppressed_and_both_kept(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    chain = [_make_cert_der()]
    captures = iter(
        [
            _sclient_capture(chain, group="X25519MLKEM768"),
            _sclient_capture(chain, group="X25519", session_id="AA"),
            # A third state: differs from the baseline AND from the first probe
            _sclient_capture(chain, group="secp256r1", session_id="BB"),
        ]
    )
    baseline = _collect_with_captures(source, captures, 0)
    flap = _collect_with_captures(source, captures, 1)

    assert flap.outcome == "ok_unchanged"
    assert flap.snapshot_id == baseline.snapshot_id
    assert flap.diff_summary["flap_suppressed"] is True
    assert "confirmed_by_reprobe" not in flap.diff_summary
    seen = {
        o["probe"]: o["diff"]["changes"]["kex_group"]["after"]
        for o in flap.diff_summary["observations"]
    }
    assert seen == {"first": "X25519", "reprobe": "P-256"}
    assert Event.query.count() == 0

    evidence = _evidence_by_label(flap)
    assert {i.meta["probe"] for i in evidence["tls.sclient.transcript"]} == {"first", "reprobe"}
    kept = {i.meta["probe"]: i.blob.data for i in evidence["tls.observation.json"]}
    assert b'"kex_group":"X25519"' in kept["first"]
    assert b'"kex_group":"P-256"' in kept["reprobe"]


def test_reprobe_failure_marks_change_unconfirmed(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    chain = [_make_cert_der()]
    captures = iter(
        [
            _sclient_capture(chain, group="X25519MLKEM768"),
            _sclient_capture(chain, group="X25519"),
            OSError("connection reset during re-probe"),
        ]
    )
    _collect_with_captures(source, captures, 0)
    run = _collect_with_captures(source, captures, 1)

    assert run.outcome == "ok_changed"
    assert run.diff_summary["unconfirmed"] is True
    assert "confirmed_by_reprobe" not in run.diff_summary
    assert "OSError" in run.diff_summary["reprobe_error"]
    event = Event.query.filter_by(fetch_run_id=run.id).one()
    assert event.status == "draft"
    assert event.diff_data["unconfirmed"] is True


def test_reprobe_that_cannot_measure_the_changed_field_is_unconfirmed(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    chain = [_make_cert_der()]
    captures = iter(
        [
            _sclient_capture(chain, group="X25519MLKEM768"),
            _sclient_capture(chain, group="X25519"),
            _sclient_capture(chain, group=None),
        ]
    )
    _collect_with_captures(source, captures, 0)
    run = _collect_with_captures(source, captures, 1)
    assert run.outcome == "ok_changed"
    assert run.diff_summary["unconfirmed"] is True
    assert "kex_group" in run.diff_summary["reprobe_error"]


def test_raw_evidence_stored_and_snapshot_hash_ignores_per_connection_values(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    leaf, issuer = _make_cert_der(), _make_cert_der(cn="WE1")
    captures = iter(
        [
            _sclient_capture([leaf, issuer], session_id="1111"),
            _sclient_capture([leaf, issuer], session_id="2222"),
        ]
    )
    run1 = _collect_with_captures(source, captures, 0)
    run2 = _collect_with_captures(source, captures, 1)

    assert run2.outcome == "ok_unchanged"
    assert run2.snapshot_id == run1.snapshot_id
    assert run1.vantage == "primary"

    first, second = _evidence_by_label(run1), _evidence_by_label(run2)
    assert set(first) == {"tls.chain.pem", "tls.sclient.transcript"}
    assert first["tls.sclient.transcript"][0].blob.sha256 != (
        second["tls.sclient.transcript"][0].blob.sha256
    )
    assert first["tls.chain.pem"][0].blob.sha256 == second["tls.chain.pem"][0].blob.sha256

    chain_pem = first["tls.chain.pem"][0].blob.data.decode("ascii")
    assert chain_pem.count("-----BEGIN CERTIFICATE-----") == 2
    assert ssl.PEM_cert_to_DER_cert(chain_pem.split("\n-----BEGIN")[0]) == leaf
    assert b"Session-ID: 1111" in first["tls.sclient.transcript"][0].blob.data

    meta = first["tls.sclient.transcript"][0].meta
    assert meta["peer_ip"] == "203.0.113.10"
    assert meta["port"] == 443
    assert meta["openssl_version"] == "OpenSSL 3.6.2 7 Apr 2026"
    assert meta["offered"]["groups"] == OPENSSL_TLS_GROUPS

    doc = run1.snapshot.parsed_json
    assert doc["client_profile"] == PROFILE_SCLIENT_PQ
    assert doc["offered_groups"] == OPENSSL_TLS_GROUPS
    assert doc["tls_version"] == "TLSv1.3"
    assert doc["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert len(doc["chain_sha256"]) == 2
    raw = run1.snapshot.raw_body
    assert "OpenSSL 3.6.2" not in raw
    assert "1111" not in raw


def test_openssl_36_group_error_falls_back_to_classical_groups():
    cert_der = _make_cert_der()
    cmds: list[list[str]] = []

    def fake_openssl_36(cmd, **kwargs):
        cmds.append(cmd)
        if len(cmds) == 1:
            message = f"Call to SSL_CONF_cmd(-groups, {OPENSSL_TLS_GROUPS}) failed\n"
            return CompletedProcess(cmd, 1, stdout=message.encode("ascii"), stderr=None)
        ok = _sclient_capture([cert_der], group="X25519")
        return CompletedProcess(cmd, 0, stdout=ok.transcript, stderr=None)

    with patch("apps.collector.tls_probe.subprocess.run", side_effect=fake_openssl_36):
        observation = probe_tls_endpoint(
            "api.anthropic.com",
            openssl_fn=lambda h, p, t: run_openssl_sclient(h, p, timeout=t),
        )

    assert len(cmds) == 2
    assert cmds[1][cmds[1].index("-groups") + 1] == OPENSSL_CLASSICAL_TLS_GROUPS
    assert observation.doc["kex_group"] == "X25519"
    # The snapshot records what was actually offered, not the PQ list that was rejected
    assert observation.doc["offered_groups"] == OPENSSL_CLASSICAL_TLS_GROUPS
    assert observation.doc["client_profile"] == PROFILE_SCLIENT_CLASSICAL


def test_classical_only_client_does_not_report_a_pq_rollback(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    chain = [_make_cert_der()]
    captures = iter(
        [
            _sclient_capture(chain, group="X25519MLKEM768"),
            # Our own OpenSSL lost the hybrids: X25519 here says nothing about the server
            _sclient_capture(chain, group="X25519", profile=PROFILE_SCLIENT_CLASSICAL),
            _sclient_capture(chain, group="X25519MLKEM768"),
        ]
    )
    runs = [_collect_with_captures(source, captures, hour) for hour in range(3)]
    assert [r.outcome for r in runs] == ["ok_baseline", "ok_unchanged", "ok_unchanged"]
    carried = runs[1].snapshot.parsed_json["carried_forward"]["kex_group"]
    assert carried["value"] == "X25519MLKEM768"
    assert carried["client_profile"] == PROFILE_SCLIENT_PQ
    assert Event.query.count() == 0


def _with_unsupported_algorithms(ed25519_cert_der: bytes) -> bytes:
    """Rewrite the Ed25519 OID (1.3.101.112) to the unassigned 1.3.101.127 throughout."""
    return ed25519_cert_der.replace(b"\x06\x03\x2b\x65\x70", b"\x06\x03\x2b\x65\x7f")


def test_unsupported_leaf_key_algorithm_is_recorded_and_watched(app):
    known_der = _make_cert_der(key_kind="ed25519")
    unknown = parse_leaf_certificate(_with_unsupported_algorithms(known_der))

    assert unknown["public_key_type"] == "unrecognised:1.3.101.127"
    assert unknown["public_key_algorithm_oid"] == "1.3.101.127"
    assert unknown["signature_algorithm_oid"] == "1.3.101.127"
    assert unknown["signature_hash_algorithm"] == "1.3.101.127"
    assert unknown["public_key_bits"] is None
    assert len(unknown["spki_sha256"]) == 64

    # The raw SPKI slice agrees with the library's encoding for a key it can load
    known = parse_leaf_certificate(known_der)
    assert known["public_key_algorithm_oid"] == "1.3.101.112"
    cert = x509.load_der_x509_certificate(known_der)
    from apps.collector.tls_probe import _raw_spki_der

    assert _raw_spki_der(cert.tbs_certificate_bytes) == cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    source = Source.query.filter_by(slug="anthropic-tls").first()
    codes: set[str] = set()
    diff = {
        "changes": {},
        "leaf_changes": {
            "public_key_type": {"before": "EC", "after": unknown["public_key_type"]}
        },
    }
    significance, reasons, _ = assess_tls_change(
        source, diff, datetime(2026, 6, 10, 12, 0, 0), migrations=[], detector_codes=codes
    )
    assert significance == "watch"
    assert "tls_leaf_key_unrecognised" in codes
    assert any("1.3.101.127" in r for r in reasons)


def test_consecutive_errors_back_off_and_are_honoured(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()

    def connect_fn(addr, timeout, ctx):
        raise OSError("connection timed out")

    t0 = datetime(2026, 6, 10, 12, 0, 0)
    first = collect_tls_probe_source(source, force=True, now=t0, connect_fn=connect_fn)
    t1 = t0 + timedelta(hours=1)
    second = collect_tls_probe_source(source, force=True, now=t1, connect_fn=connect_fn)

    assert first.outcome == second.outcome == "error"
    assert second.next_due_at - second.checked_at > first.next_due_at - first.checked_at
    # Without force the backoff of the failed check is respected
    not_due = second.checked_at + timedelta(seconds=1)
    assert collect_tls_probe_source(source, now=not_due, connect_fn=connect_fn) is None


def test_rollback_that_flips_back_within_two_checks_is_linked(app):
    source = Source.query.filter_by(slug="anthropic-tls").first()
    chain = [_make_cert_der()]
    captures = iter(
        [
            _sclient_capture(chain, group="X25519MLKEM768"),
            _sclient_capture(chain, group="X25519"),
            _sclient_capture(chain, group="X25519MLKEM768"),
        ]
    )
    runs = [_collect_with_captures(source, captures, hour) for hour in range(3)]
    rollback = Event.query.filter_by(fetch_run_id=runs[1].id).one()
    restore = Event.query.filter_by(fetch_run_id=runs[2].id).one()

    assert rollback.diff_data["reverted"] is True
    assert rollback.diff_data["reverted_by_event_id"] == restore.id
    assert restore.diff_data["reverts_event_id"] == rollback.id
