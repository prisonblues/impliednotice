"""Tests for chart data, public verification guides, and the live signal rollup."""

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from apps import db
from apps.models import Event, FetchRun, ObservedKey, Snapshot, Source, utcnow


def _make_x5c_b64(not_before: datetime, not_after: datetime) -> str:
    """Create a real self-signed DER X.509 cert encoded as base64 for JWK x5c tests."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "entra-test.example")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before.replace(tzinfo=timezone.utc))
        .not_valid_after(not_after.replace(tzinfo=timezone.utc))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return base64.b64encode(der).decode("ascii")


def _add_snapshot(source: Source, kind: str, payload: dict, now: datetime) -> Snapshot:
    raw = json.dumps(payload, sort_keys=True)
    snap = Snapshot(
        source_id=source.id,
        kind=kind,
        sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        raw_body=raw,
        parsed_json=payload,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.session.add(snap)
    db.session.flush()
    return snap


def test_empty_db_shows_awaiting_and_clean_charts_schema(app, client):
    resp = client.get("/api/charts.json")
    assert resp.status_code == 200
    data = resp.get_json()

    assert data["brand"] == app.config["BRAND_NAME"]
    assert data["generated_at"].endswith("Z")

    matrix = data["posture_matrix"]
    assert len(matrix["feeds"]) >= 1
    assert len(matrix["operators"]) >= 1
    assert len(matrix["cells"]) >= 1
    github_cells = [cell for cell in matrix["cells"] if cell["operator"] == "GitHub"]
    assert len({cell["x"] for cell in github_cells}) == 1
    assert {cell["slug"] for cell in github_cells} == {"github-ssh", "github-actions-oidc"}
    for cell in matrix["cells"]:
        assert cell["level"] is None
        assert cell["collection_status"] == "awaiting"
        assert cell["status_badge"] == "awaiting"

    assert data["key_gantt"]["bars"] == []
    assert data["onecrl_history"]["total_records"] == 0
    assert data["algorithm_posture"]["transport_total"] == 0
    assert data["algorithm_posture"]["asymmetric_authorities"] == 0
    assert data["ping_latency"]["recent_runs"] == []

    # A fresh database has no evidence for a numbered signal.
    enabled_count = Source.query.filter_by(enabled=True).count()
    status_json = client.get("/api/status.json").get_json()
    assert status_json["overall_signal"]["name"] == "Awaiting Initial Checks"
    assert status_json["overall_signal"]["badge"] == "awaiting"
    assert status_json["overall_signal"]["code"] is None
    assert status_json["collection_health"] == {
        "current": 0,
        "overdue": 0,
        "failing": 0,
        "awaiting": enabled_count,
    }

    home = client.get("/").get_data(as_text=True)
    assert "Awaiting Initial Checks" in home
    assert "level-awaiting" in home
    assert f"{enabled_count} awaiting" in home
    assert "If cryptography weakens, this is your" in home
    assert (
        "We track changes to the cryptography behind sign-ins, websites and DNS, "
        "and publish the evidence." in home
    )
    assert "See what changed" in home
    assert 'href="#change-timeline">See who changed, and when' in home
    assert "Fig 01 · Change Timeline" in home
    assert "Did Independent Operators Move Together?" in home
    assert 'href="/checks?outcome=ok_changed">View as table' in home
    assert "Fig 02 · Live Posture" in home
    assert "Fig 03 · Signing-Key Rotation Cadence" in home
    assert 'id="rotation-baseline-note"' in home
    assert "Fig 04 · Post-Quantum Key Exchange" in home
    assert "Fig 05 · Algorithm Mix" in home
    assert "Fig 06" not in home
    assert 'data-posture-feed="secure-connections"' in home
    assert '<div class="posture-matrix" id="posture-matrix"' in home
    assert "Compare all operators" not in home
    assert "Are Sign-In Providers Rotating Faster?" in home
    assert "Latest comparable interval by provider" in home
    assert 'id="chart-live-rotation-trend"' in home
    assert "Post-Quantum Key Exchange Over Time" in home
    assert "Cryptographic Family &amp; Key-Size Mix" in home
    assert "Is Cryptographic Strength Rising?" not in home
    assert "Average Estimated Strength by Category" not in home
    assert "strength_history" not in data
    timeline = data["change_timeline"]
    assert timeline["history_days"] is None
    assert timeline["totals"] == {
        "sources": enabled_count,
        "clusters": len(timeline["clusters"]),
        "changes": 0,
        "events": 0,
    }
    assert sum(len(cluster["rows"]) for cluster in timeline["clusters"]) == enabled_count


def test_algorithm_history_keeps_each_endpoint_state_and_gaps(client, monkeypatch):
    now = datetime(2026, 12, 1, 13, 30)
    monkeypatch.setattr("apps.public.charts_api.utcnow", lambda: now)
    start = now.replace(hour=11, minute=0)
    tls = Source.query.filter_by(slug="cloudflare-tls").one()
    ssh = Source.query.filter_by(slug="github-ssh").one()
    carried_tls = Source.query.filter_by(slug="google-tls").one()
    classical = _add_snapshot(tls, "tls", {"kex_group": "X25519"}, start)
    carried = _add_snapshot(carried_tls, "tls", {
        "kex_group": None,
        "carried_forward": {"kex_group": {"value": "X25519MLKEM768", "observed": False}},
    }, start)
    hybrid = _add_snapshot(tls, "tls", {"kex_group": "X25519MLKEM768"}, start)
    offered = _add_snapshot(ssh, "ssh_kex", {"kex_algorithms": ["sntrup761x25519-sha512"]}, start)

    for source, offset, snapshot in (
        (tls, 1, classical), (tls, 5, hybrid), (ssh, 10, offered),
        (tls, 125, classical), (ssh, 128, offered), (ssh, 130, None),
        (carried_tls, 126, carried),
    ):
        db.session.add(
            FetchRun(
                source_id=source.id,
                target_url=source.discovery_url,
                checked_at=start + timedelta(minutes=offset),
                outcome="ok_unchanged" if snapshot else "error",
                snapshot_id=snapshot.id if snapshot else None,
            )
        )
    db.session.commit()

    payload = client.get("/api/charts.json").get_json()
    history = payload["algorithm_history"]
    assert len(history["hourly"]["times"]) == 48
    assert len(history["daily"]["times"]) == 30
    endpoints = {endpoint["slug"]: endpoint for endpoint in history["endpoints"]}
    assert endpoints["cloudflare-tls"]["protocol"] == "tls"
    assert endpoints["cloudflare-tls"]["hourly"][-3:] == ["hybrid", None, "classical"]
    assert endpoints["github-ssh"]["hourly"][-3:] == ["hybrid", None, "not_measured"]
    assert endpoints["cloudflare-tls"]["daily"][-1] == "classical"
    assert endpoints["github-ssh"]["daily"][-1] == "not_measured"
    # A carried-forward group is the last known value, never the measured state.
    assert endpoints["google-tls"]["hourly"][-3:] == [None, None, "not_measured"]
    assert set(endpoints["google-tls"]["daily"][:-1]) == {None}
    views = {view["key"]: view for view in payload["algorithm_mix"]["views"]}
    assert views["tls_kex"]["series"][0]["name"] == "X25519"
    assert views["tls_kex"]["series"][0]["values"][-1] == 100
    assert views["ssh_kex"]["series"] == []


def test_public_oidc_cadence_counts_batches_and_preserves_gaps(client, monkeypatch):
    source = Source.query.filter_by(slug="google-oidc").one()
    source.baseline_days_required = 1
    start = datetime(2026, 11, 29, 12)
    now = start + timedelta(days=3)
    monkeypatch.setattr("apps.public.charts_api.utcnow", lambda: now)
    batches = {0: 1, 6: 1, 18: 2, 30: 1, 42: 1, 54: 1, 60: 1, 72: 1}
    changed = set(batches) | {24, 36}
    check_ids = {}
    for hour in range(0, 73, 6):
        stamp = start + timedelta(hours=hour)
        snapshot = _add_snapshot(source, "jwks", {"keys": [], "test_hour": hour}, stamp)
        outcome = "error" if hour == 66 else "ok_baseline" if not hour else (
            "ok_changed" if hour in changed else "ok_unchanged"
        )
        check = FetchRun(
            source_id=source.id, checked_at=stamp, target_url=source.discovery_url,
            outcome=outcome, snapshot_id=snapshot.id if outcome != "error" else None,
            next_due_at=stamp + timedelta(hours=6),
        )
        db.session.add(check)
        for key_number in range(batches.get(hour, 0)):
            db.session.add(ObservedKey(
                source_id=source.id, thumbprint=f"key-{hour}-{key_number}", kty="RSA",
                use="sig", first_seen_at=stamp, last_seen_at=now, jwk_public_json={},
            ))
        db.session.flush()
        check_ids[hour] = check.id
    db.session.commit()

    payload = client.get("/api/charts.json").get_json()["rotation_cadence"]
    issuer = next(item for item in payload["sources"] if item["slug"] == "google-oidc")
    assert issuer["introductions"] == 7
    points = issuer["intervals"]
    assert [point["check_id"] for point in points] == [
        check_ids[hour] for hour in (18, 30, 42, 54, 60, 72)
    ]
    assert points[0]["key_count"] == 2
    assert [point["pace"] for point in points] == [None, None, None, None, 2.0, None]
    assert points[-2]["seconds"] == 6 * 3600
    assert points[-2]["baseline_seconds"] == 12 * 3600
    assert points[-1]["seconds"] is None


def test_dnssec_algorithm_mix_uses_endpoint_weights_and_keeps_unscored_keys(client, monkeypatch):
    now = datetime(2026, 12, 2, 12)
    monkeypatch.setattr("apps.public.charts_api.utcnow", lambda: now)
    mil = Source.query.filter_by(slug="dnssec-mil").one()
    il = Source.query.filter_by(slug="dnssec-il").one()
    root = Source.query.filter_by(slug="dnssec-root").one()
    initial = now - timedelta(days=2)
    earlier = initial - timedelta(days=1)
    overlap = _add_snapshot(mil, "dnssec", {
        "zsk_algorithms": ["RSASHA256", "ECDSAP256SHA256", "RSASHA512"],
        "rsa_key_sizes": [1024, 2048],
    }, earlier)
    root_legacy = _add_snapshot(root, "dnssec", {"zsk_count": 1, "algorithm_ids": [8]}, initial)
    il_initial = _add_snapshot(il, "dnssec", {"zsk_algorithms": ["ECDSAP256SHA256"]}, initial)
    elliptic = _add_snapshot(mil, "dnssec", {"zsk_algorithms": ["ECDSAP256SHA256"]}, now)
    for source, when, snapshot in (
        (mil, earlier, overlap), (mil, initial, overlap), (root, initial, root_legacy),
        (il, initial, il_initial),
        (mil, now, elliptic),
        (root, now - timedelta(hours=1), root_legacy), (root, now, None),
    ):
        db.session.add(FetchRun(
            source_id=source.id, target_url=source.discovery_url, checked_at=when,
            outcome="ok_unchanged" if snapshot else "error",
            snapshot_id=snapshot.id if snapshot else None,
        ))
    db.session.commit()

    payload = client.get("/api/charts.json").get_json()
    views = {view["key"]: view for view in payload["algorithm_mix"]["views"]}
    mix = views["dnssec_published"]
    assert mix["observed"][-3:] == [3, 0, 1]
    assert {line["name"]: line["values"][-3:] for line in mix["series"]} == {
        "RSA": [50, None, 0], "ECDSA": [50, None, 100],
    }
    size_view = views["signing_key_sizes"]
    assert size_view["observed"][-4:] == [1, 2, 0, 1]
    assert size_view["coverage_changed"][-4:] == [False, True, False, False]
    assert [item["slug"] for item in size_view["missing_sizes"][-3]] == ["dnssec-root"]
    sizes = {line["name"]: line["values"][-3] for line in size_view["series"]}
    assert sizes == pytest.approx({
        "RSA-1024": 100 / 6, "RSA-2048": 100 / 6, "ECDSA": 200 / 3,
    })


def test_charts_api_populated_algorithm_posture_onecrl_and_replicate_guides(app, client):
    now = utcnow()
    entra = Source.query.filter_by(slug="microsoft-entra-oidc").first()
    google = Source.query.filter_by(slug="google-oidc").first()
    onecrl_src = Source.query.filter_by(slug="mozilla-onecrl").first()
    ssh_src = Source.query.filter_by(slug="github-ssh").first()
    classical_tls = Source.query.filter_by(slug="google-tls").first()

    # 1. Entra active key with real x5c certificate backdated 180 days
    cert_start = now - timedelta(days=180)
    cert_end = now + timedelta(days=185)
    x5c_b64 = _make_x5c_b64(cert_start, cert_end)
    entra_key = ObservedKey(
        source_id=entra.id,
        thumbprint="entra-thumbprint-x5c-0001",
        kid="ms-kid-180d",
        kty="RSA",
        alg="RS256",
        use="sig",
        key_size=2048,
        status="active",
        first_seen_at=now - timedelta(hours=4),
        last_seen_at=now,
        jwk_public_json={
            "kty": "RSA",
            "kid": "ms-kid-180d",
            "alg": "RS256",
            "n": "uN_example_modulus_base64url_payload_for_entra_test",
            "e": "AQAB",
            "x5c": [x5c_b64],
        },
    )
    # 2. Google active EC P-256 + retired RSA-2048 keys
    google_active = ObservedKey(
        source_id=google.id,
        thumbprint="google-thumbprint-active-01",
        kid="g-active-1",
        kty="EC",
        alg="ES256",
        use="sig",
        key_size=256,
        curve="P-256",
        status="active",
        first_seen_at=now - timedelta(days=10),
        last_seen_at=now,
        jwk_public_json={
            "kty": "EC",
            "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        },
    )
    google_retired = ObservedKey(
        source_id=google.id,
        thumbprint="google-thumbprint-retired-01",
        kid="g-old-0",
        kty="RSA",
        alg="RS256",
        use="sig",
        key_size=2048,
        status="retired",
        first_seen_at=now - timedelta(days=40),
        last_seen_at=now - timedelta(days=6),
        retired_at=now - timedelta(days=5),
        jwk_public_json={"kty": "RSA", "n": "old_modulus", "e": "AQAB"},
    )
    db.session.add_all([entra_key, google_active, google_retired])

    # 3. Mozilla OneCRL historical snapshot spanning multiple years
    onecrl_payload = {
        "webpki_kind": "mozilla-onecrl",
        "record_count": 4,
        "enabled_count": 3,
        "records": {
            "r1": {"id": "r1", "created": "2020-04-12T10:00:00Z", "enabled": True},
            "r2": {"id": "r2", "created": "2022-09-01T15:30:00Z", "enabled": True},
            "r3": {"id": "r3", "created": "2022-11-18T08:00:00Z", "enabled": True},
            "r4": {"id": "r4", "created": "2025-02-05T12:00:00Z", "enabled": False},
        },
    }
    onecrl_snap = _add_snapshot(onecrl_src, "webpki", onecrl_payload, now)

    # 4. TLS (PQ hybrid + classical) & SSH & DNSSEC snapshots
    tls_src = Source.query.filter_by(slug="cloudflare-tls").first()
    assert tls_src is not None
    dnssec_src = Source.query.filter_by(slug="dnssec-root").first()
    assert dnssec_src is not None

    tls_snap = _add_snapshot(
        tls_src,
        "tls",
        {
            "tls_version": "TLSv1.3",
            "kex_group": "X25519MLKEM768",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "leaf_cert": {
                "public_key_type": "ECDSA",
                "public_key_bits": 256,
                "public_key_curve": "P-256",
            },
        },
        now,
    )
    classical_snap = _add_snapshot(
        classical_tls,
        "tls",
        {"tls_version": "TLSv1.3", "kex_group": "X25519"},
        now,
    )
    dnssec_snap = _add_snapshot(
        dnssec_src,
        "dnssec",
        {
            "zone": ".",
            "algorithms": ["RSASHA256", "ECDSAP256SHA256"],
            "algorithm_ids": [8, 13],
            "ksk_count": 1,
            "zsk_count": 2,
            "min_ttl": 172800,
        },
        now,
    )

    # 5. FetchRuns covering current, overdue, error, 200, 304, TCP, ok_changed
    db.session.add_all(
        [
            FetchRun(
                source_id=entra.id,
                checked_at=now - timedelta(hours=6),
                target_url="https://login.microsoftonline.com/common/discovery/v2.0/keys",
                http_status=200,
                latency_ms=120,
                outcome="ok_baseline",
                next_due_at=now + timedelta(minutes=30),
            ),
            FetchRun(
                source_id=entra.id,
                checked_at=now - timedelta(hours=1),
                target_url="https://login.microsoftonline.com/common/discovery/v2.0/keys",
                http_status=304,
                latency_ms=48,
                outcome="ok_not_modified",
                next_due_at=now + timedelta(minutes=30),
            ),
            FetchRun(
                source_id=google.id,
                checked_at=now - timedelta(days=12),
                target_url="https://www.googleapis.com/oauth2/v3/certs",
                http_status=200,
                latency_ms=80,
                outcome="ok_baseline",
                next_due_at=now - timedelta(hours=2),
            ),
            FetchRun(
                source_id=google.id,
                checked_at=now - timedelta(days=2),
                target_url="https://www.googleapis.com/oauth2/v3/certs",
                http_status=200,
                latency_ms=95,
                outcome="ok_changed",
                # Overdue by >15m to verify overdue collection_health bucket
                next_due_at=now - timedelta(minutes=45),
            ),
            FetchRun(
                source_id=onecrl_src.id,
                checked_at=now - timedelta(minutes=30),
                target_url=onecrl_src.discovery_url,
                http_status=200,
                latency_ms=140,
                outcome="ok_unchanged",
                snapshot_id=onecrl_snap.id,
                next_due_at=now + timedelta(minutes=30),
            ),
            FetchRun(
                source_id=tls_src.id,
                checked_at=now - timedelta(minutes=15),
                target_url=tls_src.discovery_url,
                http_status=None,
                latency_ms=34,
                outcome="ok_baseline",
                snapshot_id=tls_snap.id,
                next_due_at=now + timedelta(minutes=30),
            ),
            FetchRun(
                source_id=classical_tls.id,
                checked_at=now - timedelta(minutes=12),
                target_url=classical_tls.discovery_url,
                http_status=None,
                latency_ms=44,
                outcome="ok_baseline",
                snapshot_id=classical_snap.id,
                next_due_at=now + timedelta(minutes=30),
            ),
            FetchRun(
                source_id=dnssec_src.id,
                checked_at=now - timedelta(minutes=10),
                target_url=dnssec_src.discovery_url,
                http_status=200,
                latency_ms=26,
                outcome="ok_baseline",
                snapshot_id=dnssec_snap.id,
                next_due_at=now + timedelta(minutes=30),
            ),
            FetchRun(
                source_id=ssh_src.id,
                checked_at=now - timedelta(minutes=5),
                target_url=ssh_src.discovery_url,
                http_status=None,
                latency_ms=210,
                outcome="error",
                error_message="connection timeout",
            ),
        ]
    )
    db.session.commit()

    resp = client.get("/api/charts.json?source=google-oidc")
    assert resp.status_code == 200
    data = resp.get_json()

    # A failed first check gets a coverage state without a numbered signal.
    cells_by_slug = {c["slug"]: c for c in data["posture_matrix"]["cells"]}
    assert cells_by_slug["github-ssh"]["level"] is None
    assert cells_by_slug["github-ssh"]["collection_status"] == "failing"
    assert cells_by_slug["github-ssh"]["status_badge"] == "error"
    assert "TLSv1.3 · X25519MLKEM768" in cells_by_slug["cloudflare-tls"]["metric"]
    assert "RSASHA256" in cells_by_slug["dnssec-root"]["metric"]
    assert "1 KSK · 2 ZSK" in cells_by_slug["dnssec-root"]["metric"]

    # Algorithm Posture: PQ hybrid vs classical KEX + asymmetric key families
    alg = data["algorithm_posture"]
    kex_map = {k["key"]: k for k in alg["transport_kex"]}
    assert kex_map["pq_hybrid"]["count"] == 1
    assert "cloudflare-tls" in kex_map["pq_hybrid"]["slugs"]
    assert kex_map["classical"]["count"] == 1
    assert "google-tls" in kex_map["classical"]["slugs"]
    assert alg["pq_transport_pct"] == 50.0

    asym_map = {a["label"]: a for a in alg["asymmetric_keys"]}
    assert "microsoft-entra-oidc" in asym_map["RSA-2048"]["slugs"]
    assert "dnssec-root" in asym_map["RSA (size unknown)"]["slugs"]
    assert "google-oidc" in asym_map["ECDSA P-256"]["slugs"]
    assert "cloudflare-tls" in asym_map["ECDSA P-256"]["slugs"]
    assert "dnssec-root" in asym_map["ECDSA P-256"]["slugs"]

    # Key Gantt x5c notBefore parsing
    gantt_bars = {b["kid"]: b for b in data["key_gantt"]["bars"]}
    assert gantt_bars["ms-kid-180d"]["from_x5c"] is True
    assert gantt_bars["ms-kid-180d"]["start_ms"] < gantt_bars["ms-kid-180d"]["first_seen_ms"]
    assert gantt_bars["g-active-1"]["from_x5c"] is False
    assert gantt_bars["g-old-0"]["status"] == "retired"
    assert gantt_bars["g-old-0"]["last_seen_ms"] < gantt_bars["g-old-0"]["end_ms"]

    # OneCRL historical revocations & ping_latency source_history
    assert data["onecrl_history"]["total_records"] == 4
    assert {b["period"]: b["count"] for b in data["onecrl_history"]["by_year"]} == {
        "2020": 1,
        "2022": 2,
        "2025": 1,
    }
    assert data["ping_latency"]["source_history"]["slug"] == "google-oidc"
    assert data["ping_latency"]["source_history"]["avg_latency_ms"] == 88

    # Collection health counts (current, overdue, failing, awaiting)
    status_json = client.get("/api/status.json").get_json()
    ch = status_json["collection_health"]
    assert ch["current"] == 5
    assert ch["overdue"] == 1
    assert ch["failing"] == 1

    # Homepage: Fig 03/04 present, client filters, NO OneCRL card
    home = client.get("/").get_data(as_text=True)
    assert 'id="chart-live-rotation-interval"' in home
    assert 'id="chart-live-algorithms"' in home
    assert 'id="card-live-onecrl"' not in home
    assert 'id="authority-filter-bar"' in home
    assert 'data-feed-group="dnssec"' in home
    assert "Self-Check Control" in home
    assert "5 current" in home
    assert "1 overdue" in home
    assert "1 failing" in home
    assert "No further change observed" in home
    assert 'popovertarget="keys-microsoft-entra-oidc"' in home
    assert "First seen 4h ago" in home
    assert "uN_example_modulus_base64url_payload_for_entra_test" in home

    # Mozilla OneCRL detail page now hosts the OneCRL Historical Revocations chart + replicate box
    onecrl_page = client.get("/sources/mozilla-onecrl").get_data(as_text=True)
    assert 'id="card-source-onecrl"' in onecrl_page
    assert 'id="chart-live-onecrl"' in onecrl_page
    assert "Verify this check independently" in onecrl_page
    assert "curl -sS" in onecrl_page

    # Replicate guide commands tailored per source kind
    tls_page = client.get("/sources/cloudflare-tls").get_data(as_text=True)
    assert "openssl s_client -connect" in tls_page

    ssh_page = client.get("/sources/github-ssh").get_data(as_text=True)
    assert "ssh -vv -o BatchMode=yes" in ssh_page

    dns_page = client.get("/sources/dnssec-root").get_data(as_text=True)
    assert "dig +dnssec +multi . DNSKEY" in dns_page

    control_page = client.get("/sources/impliednotice-tls").get_data(as_text=True)
    assert "Self-Check Control" in control_page


def test_published_cross_operator_major_shift_escalates_homepage(app, client):
    now = utcnow()
    # Cross-operator alerts have no source_id.
    ev = Event(
        slug="2026-12-01-corroborated-l3-mlkem-rollback",
        source_id=None,
        feed="secure-connections",
        status="published",
        significance="urgent",
        title="Corroborated ML-KEM rollback across independent TLS & SSH operators",
        summary="Two independent infrastructure clusters dropped ML-KEM within 24 hours.",
        diff_data={"independent_cluster_count": 2},
        observed_at=now - timedelta(hours=2),
        published_at=now - timedelta(hours=1),
    )
    db.session.add(ev)
    db.session.commit()

    status_json = client.get("/api/status.json").get_json()
    assert status_json["overall_signal"]["code"] == "2"
    assert status_json["overall_signal"]["badge"] == "major"

    home = client.get("/").get_data(as_text=True)
    assert "posture-hero level-major" in home
    assert "Major shift" in home
    assert "/events/2026-12-01-corroborated-l3-mlkem-rollback" in home
    assert "Active published alert:" in home

    # Methodology: wide-breakout matrix + Possible Explanations evidentiary humility
    meth = client.get("/methodology").get_data(as_text=True)
    assert 'class="section wide-breakout" id="crypto-family-matrix"' in meth
    assert "<th>Possible Explanations</th>" in meth
    assert "What Failure Mode It Diagnoses" not in meth
    for family in (
        "RSA",
        "ECDSA / EdDSA",
        "ML-KEM (PQ KEX)",
        "ML-DSA / SLH-DSA (PQ Signatures)",
        "Symmetric Ciphers",
        "Cryptographic Hashes",
        "WebPKI / CAs",
        "DNSSEC",
    ):
        assert family in meth


def test_stale_coverage_and_confirmed_notice_are_independent_from_shifts(app, client):
    now = utcnow()
    source = Source.query.filter_by(slug="microsoft-entra-oidc").one()
    source_id = source.id
    db.session.add(
        FetchRun(
            source_id=source_id,
            target_url=source.discovery_url,
            checked_at=now - timedelta(hours=2),
            next_due_at=now - timedelta(hours=1),
            outcome="ok_baseline",
        )
    )
    db.session.add(
        Event(
            slug="confirmed-provider-notice",
            feed="sign-ins",
            source_id=source_id,
            status="published",
            significance="confirmed",
            title="Provider discloses theft of a signing key",
            summary="The operator's public notice identifies the affected signing key.",
            official_links=[{"label": "Operator disclosure", "url": "https://example.com/notice"}],
            observed_at=now,
            published_at=now,
        )
    )
    db.session.commit()

    status = client.get("/api/status.json").get_json()
    assert status["overall_signal"]["code"] is None
    assert status["overall_signal"]["name"] == "No current checks"
    assert status["collection_health"]["overdue"] == 1
    assert status["confirmed_notices"][0]["slug"] == "confirmed-provider-notice"

    home = client.get("/").get_data(as_text=True)
    assert "No current checks" in home
    assert "Confirmed compromise" in home
    assert "/events/confirmed-provider-notice" in home
    event = client.get("/events/confirmed-provider-notice").get_data(as_text=True)
    assert 'class="badge badge-confirmed"' in event
    assert "Operator disclosure" in event

    db.session.add(
        Event(
            slug="unexpected-rotation",
            feed="sign-ins",
            source_id=source_id,
            status="published",
            significance="notable",
            title="Unexpected signing key rotation",
            summary="The observed signing key changed.",
            observed_at=now - timedelta(minutes=10),
            published_at=now,
        )
    )
    db.session.commit()
    source_page = client.get("/sources/microsoft-entra-oidc").get_data(as_text=True)
    assert 'class="badge badge-notable"' in source_page
    assert 'class="badge badge-baseline"' in source_page
    assert "Check overdue" in source_page
    assert "Unexpected signing key rotation" in source_page
    assert "/events/unexpected-rotation" in source_page

    # Non-OIDC event with key_count=None renders diff cleanly without '(None keys)'
    tls_src = Source.query.filter_by(slug="cloudflare-tls").one()
    before_tls = _add_snapshot(tls_src, "tls", {"kex_group": "X25519MLKEM768"}, now)
    after_tls = _add_snapshot(tls_src, "tls", {"kex_group": "X25519"}, now)
    tls_ev = Event(
        slug="cloudflare-kex-rollback-test",
        feed="secure-connections",
        source_id=tls_src.id,
        status="published",
        significance="notable",
        title="Cloudflare TLS KEX changed",
        summary="Negotiated KEX switched from X25519MLKEM768 to X25519.",
        before_snapshot_id=before_tls.id,
        after_snapshot_id=after_tls.id,
        diff_data={
            "detector_reasons": ["ML-KEM hybrid group removed."],
            "changes": {"kex_group": {"before": "X25519MLKEM768", "after": "X25519"}},
        },
        observed_at=now,
        published_at=now,
    )
    db.session.add(tls_ev)
    db.session.commit()
    tls_ev_html = client.get("/events/cloudflare-kex-rollback-test").get_data(as_text=True)
    assert "(None keys)" not in tls_ev_html
    assert "ML-KEM hybrid group removed." in tls_ev_html
    assert "X25519MLKEM768" in tls_ev_html
