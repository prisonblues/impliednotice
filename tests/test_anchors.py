"""Offline tests for point-in-time Merkle anchoring, drand, RFC 3161 TSA, OTS, and /authenticity."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta

import httpx

from apps import db
from apps.collector.anchors import (
    OTS_UPGRADE_MIN_AGE,
    anchor_leaf_digests,
    build_checklog_bytes,
    build_rfc3161_request,
    compute_commitment_sha256,
    compute_merkle_proof,
    compute_merkle_root,
    create_daily_anchor,
    entry_leaf_sha256,
    fetch_drand_pulse,
    new_rfc3161_nonce,
    ots_has_bitcoin_attestation,
    parse_ots_proof,
    parse_rfc3161_status,
    retry_pending_witnesses,
    rfc3161_token_covers,
    upgrade_opentimestamps,
    verify_drand_signature,
    verify_merkle_proof,
)
from apps.collector.common import store_evidence
from apps.models import EvidenceAnchor, FetchRun, Snapshot, Source

# A real drand quicknet pulse, captured 2026-12-02 from api.drand.sh.
DRAND_ROUND = 34472215
DRAND_SIGNATURE = (
    "8ae81cbddcbad6de25d94f91f4d7e08ec973b1789131622eadaf6406c05bc3a6"
    "f75ce34d094d30560b43ef74b06a0209"
)
DRAND_RANDOMNESS = "098f15c82d36cc9d82cd160dc4e3558f2e1ce344b846c889ae097dfe9f0f026a"

# examples/incomplete.txt.ots from the OpenTimestamps client: a pending calendar receipt.
OTS_PENDING = bytes.fromhex(
    "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294010805c4f616a8e5310d19d938"
    "cfd769864d7f4ccdc2ca8b479b10af83564b097af9f010e754bf93806a7ebaa680ef7bd0114bf408f010b573"
    "e8850cfd9e63d1f043fbb6fc250e08f10457cfa5c4f0086fb1ac8d4e4eb0e70083dfe30d2ef90c8e2e2d6874"
    "7470733a2f2f616c6963652e6274632e63616c656e6461722e6f70656e74696d657374616d70732e6f7267"
)
OTS_COMMITMENT = (
    "57cfa5c46716df9bd9e83595bce439c58108d8fcc1678f30d4c6731c3f1fa6c79ed712c66fb1ac8d4e4eb0e7"
)
# What alice.btc.calendar.opentimestamps.org returns for /timestamp/<OTS_COMMITMENT>.
OTS_CALENDAR_UPGRADE = bytes.fromhex(
    "08f1206563bb432a829ac8d6c54d1a9330d2240664cad8338dd05e63eec12a18a68d5008f020ba83ddbe2bd6"
    "772b4584b46eaed23606b712dd740a89e99e927571f77f64aa2108f120193c81e70e4472b52811fe7837ce12"
    "93b1d3542b244f27f44182af8287fc9f4e08f120c6c57696fcd39b4d992477889d04e6882829f5fe556304a2"
    "81dce258b78a1f0708f1ae010100000001b592ca038eaa9c1b698a049b09be8ee8972b5d0eca29c19946027b"
    "a9248acb03000000004847304402200f992d5dbec6edb143f76c14e4538e0a50d66bae27c683cf4291e47528"
    "7ec6af022010bae9443390aadbd2e2b8b9f757beea26d3f5c345f7e6b4d81b3d390edd381801fdffffff022e"
    "b142000000000023210338b2490eaa949538423737cd83449835d1061dca88f4ffaca7181bcac67d2095ac00"
    "00000000000000226a20f004678a06000808f120977ac39d89bb8b879d4a2c38fca48a040c82637936707fc4"
    "52c9db1390b515c80808f02074268b23e614997d18c7c063d8d82d7e1db57b5fc4346cc47ac2c46d54168d71"
    "0808f120560c45b854f8507c8bfacf2662fef269c208a7e5df5c3145cbce417ecacc595e0808f1200dba8721"
    "b9cd4ac7c2fcc7e15ba2cb9f2906bfc577c212747cd352d61b5d7fdb0808f12081107a010d527d18baa874bc"
    "99c19a3a7a25dfe110a4c8985bf30f6c3e77baed0808f020ca3cdcd7093498b3f180b38a9773207e52fca992"
    "c2db1d660fdfa1b329500c390808f020ca6c6464dd02ced64c9c82246ccfc626caa78d9e624cc11013e3b4bb"
    "c09e98910808f0201c7ae0feac018fa19bd8459a4ae971b3e6c816a87254317e0a9f0ec9425ba7610808f120"
    "90263a73e415a975dc07706772dbb6200ef0d0a23006218e65d4a5d8112067300808f12079530163b0d91224"
    "9438628bd791ac9402fa707eb314c6237b0ef90271625c840808000588960d73d7190103e8941a"
)
# SHA-256 of the file the reference python-opentimestamps library writes for this upgrade.
OTS_REFERENCE_UPGRADED_SHA256 = "965b5f4090439cc3f4a79576d48c93cb0b372176c76fccbb8e910afac5ac3413"
BITCOIN_TAG = bytes.fromhex("0588960d73d71901")


def _fake_tsr(status: int = 0) -> bytes:
    """Build a minimal valid DER TimeStampResp with the given PKIStatus integer."""
    pki_status_info = bytes([0x30, 0x03, 0x02, 0x01, status])
    fake_token = b"\x30\x04\x04\x02ok"
    body = pki_status_info + fake_token
    return bytes([0x30, len(body)]) + body


def test_merkle_tree_and_inclusion_proofs():
    digests = [hashlib.sha256(f"snap-{i}".encode()).hexdigest() for i in range(5)]
    root = compute_merkle_root(digests)
    assert len(root) == 64

    for idx, digest in enumerate(digests):
        proof = compute_merkle_proof(digests, idx)
        assert verify_merkle_proof(digest, proof, root) is True

    # Tampering with a single leaf fails verification
    bad_digest = hashlib.sha256(b"tampered").hexdigest()
    assert verify_merkle_proof(bad_digest, compute_merkle_proof(digests, 0), root) is False


def test_rfc3161_request_and_status_parser():
    digest_hex = hashlib.sha256(b"implied-notice-test").hexdigest()
    tsq = build_rfc3161_request(digest_hex)
    assert len(tsq) == 59
    assert tsq[0] == 0x30
    assert bytes.fromhex(digest_hex) in tsq

    nonce = new_rfc3161_nonce()
    with_nonce = build_rfc3161_request(digest_hex, nonce)
    assert len(with_nonce) == 69
    assert with_nonce[1] == len(with_nonce) - 2
    token = _fake_tsr(0) + with_nonce
    assert rfc3161_token_covers(token, digest_hex, nonce) is True
    assert rfc3161_token_covers(token, hashlib.sha256(b"other").hexdigest(), nonce) is False
    assert rfc3161_token_covers(token, digest_hex, new_rfc3161_nonce()) is False

    assert parse_rfc3161_status(_fake_tsr(0)) == 0
    assert parse_rfc3161_status(_fake_tsr(1)) == 1
    assert parse_rfc3161_status(_fake_tsr(2)) == 2
    assert parse_rfc3161_status(b"<html>error</html>") is None


def test_daily_anchor_chaining_and_public_endpoints(app, client):
    source = Source.query.filter_by(slug="google-oidc").first()
    assert source is not None
    # This test's beacon is a stand-in, so no key is pinned for it.
    app.config["ANCHOR_DRAND_PUBLIC_KEY"] = ""

    t1 = datetime(2026, 12, 1, 12, 0, 0)
    t2 = datetime(2026, 12, 2, 12, 0, 0)

    body1 = '{"keys":[{"kid":"k1"}]}'
    body2 = '{"keys":[{"kid":"k2"}]}'
    s1 = Snapshot(
        source_id=source.id,
        kind="jwks",
        sha256=hashlib.sha256(body1.encode()).hexdigest(),
        raw_body=body1,
        first_seen_at=t1 - timedelta(hours=1),
        last_seen_at=t1 - timedelta(hours=1),
    )
    db.session.add(s1)
    db.session.commit()

    drand_round = {"n": 24000001}
    seen_tsa_digests: list[bytes] = []
    seen_ots_digests: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "drand.sh" in url:
            r = drand_round["n"]
            signature = f"{r:096x}"
            return httpx.Response(
                200,
                json={
                    "round": r,
                    "randomness": hashlib.sha256(bytes.fromhex(signature)).hexdigest(),
                    "signature": signature,
                },
            )
        if "freetsa.org" in url or "digicert.com" in url:
            seen_tsa_digests.append(request.content[-45:-13])
            # A real token embeds the request's message imprint and nonce.
            return httpx.Response(200, content=_fake_tsr(0) + request.content)
        if "opentimestamps.org" in url:
            seen_ots_digests.append(request.content)
            return httpx.Response(200, content=b"\xf0\x10" + b"\x42" * 16)
        raise AssertionError(f"Unexpected anchor URL: {url}")

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        a1 = create_daily_anchor(now=t1, client=mock_client)
        assert a1 is not None
        assert a1.anchor_date == "2026-12-01"
        assert a1.snapshot_count == 1
        assert a1.prev_commitment_sha256 is None
        assert a1.drand_round == 24000001
        assert a1.drand_verified is False
        assert a1.tsa_status == "granted"
        assert a1.tsa_url == "https://freetsa.org/tsr"
        assert [w["status"] for w in a1.tsa_witnesses] == ["granted", "granted"]
        assert a1.tsa_granted_count == 2
        assert a1.ots_status == "submitted"
        assert [d.hex() for d in seen_tsa_digests] == [a1.commitment_sha256] * 2
        assert seen_ots_digests[0].hex() == a1.commitment_sha256

        # Recompute commitment independently from stored fields
        recomputed = compute_commitment_sha256(
            anchor_date=a1.anchor_date,
            merkle_root=a1.merkle_root,
            prev_commitment_sha256=a1.prev_commitment_sha256,
            drand_chain_hash=a1.drand_chain_hash,
            drand_round=a1.drand_round,
            drand_randomness=a1.drand_randomness,
        )
        assert recomputed == a1.commitment_sha256

        # Day 2 chains to Day 1's commitment and commits only Day 2's new snapshot
        s2 = Snapshot(
            source_id=source.id,
            kind="jwks",
            sha256=hashlib.sha256(body2.encode()).hexdigest(),
            raw_body=body2,
            first_seen_at=t2 - timedelta(hours=1),
            last_seen_at=t2 - timedelta(hours=1),
        )
        db.session.add(s2)
        db.session.commit()
        drand_round["n"] = 24028801

        a2 = create_daily_anchor(now=t2, client=mock_client)
        assert a2 is not None
        assert a2.anchor_date == "2026-12-02"
        assert a2.snapshot_count == 1
        assert a2.prev_commitment_sha256 == a1.commitment_sha256
        assert a2.commitment_version == "impliednotice-pit-v2"
        assert [e["type"] for e in a2.leaf_entries] == ["snapshot", "checklog"]
        assert a2.leaf_entries[0]["payload_sha256"] == s2.payload_sha256
        assert a2.merkle_root == compute_merkle_root(anchor_leaf_digests(a2))
        assert all(e["leaf_sha256"] == entry_leaf_sha256(e) for e in a2.leaf_entries)
        assert a2.checklog_blob.sha256 == a2.leaf_entries[1]["sha256"]
        assert create_daily_anchor(now=t1 + timedelta(minutes=1)).id == a1.id
        assert a2.prev_commitment_sha256 == a1.commitment_sha256

    # Public /authenticity HTML page + proof endpoints
    page = client.get("/authenticity")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Point-in-Time" in html
    assert "drand" in html
    assert "OpenTimestamps" in html
    assert "2026-12-02" in html
    assert "DigiCert Trusted Root G4" in html
    assert "/anchors/2026-12-02.2.tsr" in html
    assert "\u2014" not in html.split("<h1>")[1].split("</section>")[0]
    assert "https://github.com/prisonblues/impliednotice" in html

    api = client.get("/api/anchors.json")
    assert api.status_code == 200
    data = api.get_json()
    assert data["count"] == 2
    assert data["anchors"][0]["anchor_date"] == "2026-12-02"

    bundle = client.get("/anchors/2026-12-02.json")
    assert bundle.status_code == 200
    bjson = bundle.get_json()
    assert bjson["prev_commitment_sha256"] == a1.commitment_sha256
    assert [leaf["type"] for leaf in bjson["leaves"]] == ["snapshot", "checklog"]
    assert bjson["commitment_version"] == "impliednotice-pit-v2"
    assert hashlib.sha256(bjson["commitment_preimage"].encode("utf-8")).hexdigest() == (
        bjson["commitment_sha256"]
    )

    assert bjson["drand"]["verified"] is False
    witnesses = bjson["tsa"]["witnesses"]
    assert [(w["index"], w["name"], w["status"]) for w in witnesses] == [
        (1, "FreeTSA", "granted"),
        (2, "DigiCert", "granted"),
    ]
    assert witnesses[1]["tsr_url"] == "/anchors/2026-12-02.2.tsr"
    assert witnesses[1]["ca_url"].startswith("https://cacerts.digicert.com/")
    assert all("token_b64" not in w for w in witnesses)

    tsr = client.get("/anchors/2026-12-02.tsr")
    assert tsr.status_code == 200
    assert parse_rfc3161_status(tsr.data) == 0
    assert client.get("/anchors/2026-12-02.1.tsr").data == tsr.data
    second = client.get("/anchors/2026-12-02.2.tsr")
    assert second.status_code == 200
    assert second.data == base64.b64decode(a2.tsa_witnesses[1]["token_b64"])
    assert second.data != tsr.data
    assert client.get("/anchors/2026-12-02.3.tsr").status_code == 404
    assert client.get("/anchors/2026-12-02.0.tsr").status_code == 404

    ots = client.get("/anchors/2026-12-02.ots")
    assert ots.status_code == 200
    assert ots.data.startswith(b"\x00OpenTimestamps\x00\x00Proof\x00")

    assert client.get("/anchors/1999-01-01.json").status_code == 404
    assert client.get("/anchors/1999-01-01.tsr").status_code == 404
    assert client.get("/anchors/1999-01-01.ots").status_code == 404


def test_checklog_binds_check_outcomes_and_evidence(app):
    source = Source.query.filter_by(slug="google-oidc").first()
    now = datetime(2026, 12, 3, 9, 0, 0)
    run = FetchRun(
        source_id=source.id,
        checked_at=now - timedelta(minutes=5),
        target_url="https://example.test/jwks",
        outcome="ok_unchanged",
        vantage="primary",
    )
    db.session.add(run)
    db.session.flush()
    store_evidence(run, "http.body", b"raw bytes")
    db.session.commit()

    data, count = build_checklog_bytes(None, now)
    assert count == 1
    line = json.loads(data.decode("utf-8"))
    assert line["outcome"] == "ok_unchanged"
    assert line["evidence"] == [
        {"label": "http.body", "sha256": hashlib.sha256(b"raw bytes").hexdigest()}
    ]


def test_unavailable_witness_is_retried_later(app):
    source = Source.query.filter_by(slug="google-oidc").first()
    app.config["ANCHOR_DRAND_PUBLIC_KEY"] = ""
    app.config["ANCHOR_TSA_URLS"] = ("https://freetsa.org/tsr",)
    t0 = datetime(2026, 12, 4, 8, 0, 0)
    db.session.add(
        Snapshot(
            source_id=source.id,
            kind="jwks",
            sha256=hashlib.sha256(b"{}").hexdigest(),
            raw_body="{}",
            first_seen_at=t0 - timedelta(hours=1),
            last_seen_at=t0 - timedelta(hours=1),
        )
    )
    db.session.commit()
    tsa_up = {"ok": False}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "freetsa.org" in url and tsa_up["ok"]:
            return httpx.Response(200, content=_fake_tsr(0) + request.content)
        if "opentimestamps.org" in url:
            return httpx.Response(200, content=b"\xf0\x10" + b"\x42" * 16)
        return httpx.Response(503)

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        anchor = create_daily_anchor(now=t0, client=mock_client)
        assert anchor.tsa_status == "error"
        assert anchor.ots_status == "submitted"

        assert retry_pending_witnesses(now=t0 + timedelta(minutes=5), client=mock_client) == 0
        tsa_up["ok"] = True
        assert retry_pending_witnesses(now=t0 + timedelta(hours=2), client=mock_client) == 1
        assert anchor.tsa_status == "granted"
        assert anchor.tsa_token_b64
        commitment = anchor.commitment_sha256
        assert retry_pending_witnesses(now=t0 + timedelta(hours=4), client=mock_client) == 0
        assert anchor.commitment_sha256 == commitment


def test_drand_signature_is_verified_against_the_pinned_key(app):
    key = app.config["ANCHOR_DRAND_PUBLIC_KEY"]
    assert verify_drand_signature(DRAND_ROUND, DRAND_SIGNATURE, key) is True
    assert verify_drand_signature(DRAND_ROUND + 1, DRAND_SIGNATURE, key) is False
    flipped = DRAND_SIGNATURE[:-1] + ("8" if DRAND_SIGNATURE[-1] != "8" else "9")
    assert verify_drand_signature(DRAND_ROUND, flipped, key) is False
    assert verify_drand_signature(DRAND_ROUND, "00" * 48, key) is False

    pulses = {
        "real": {
            "round": DRAND_ROUND,
            "randomness": DRAND_RANDOMNESS,
            "signature": DRAND_SIGNATURE,
        },
        # Internally consistent (randomness is the hash of the signature) but signed
        # for a different round.
        "replayed": {
            "round": DRAND_ROUND + 1,
            "randomness": DRAND_RANDOMNESS,
            "signature": DRAND_SIGNATURE,
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=pulses[request.url.path.strip("/")])

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        chain = app.config["ANCHOR_DRAND_CHAIN_HASH"]
        real = fetch_drand_pulse(mock_client, "https://drand.test/real", chain, key)
        assert real["round"] == DRAND_ROUND
        assert real["verified"] is True
        assert fetch_drand_pulse(mock_client, "https://drand.test/replayed", chain, key) is None
        unpinned = fetch_drand_pulse(mock_client, "https://drand.test/replayed", chain)
        assert unpinned["verified"] is False


def _anchor_with_one_snapshot(now: datetime, mock_client: httpx.Client) -> EvidenceAnchor:
    source = Source.query.filter_by(slug="google-oidc").first()
    db.session.add(
        Snapshot(
            source_id=source.id,
            kind="jwks",
            sha256=hashlib.sha256(b"{}").hexdigest(),
            raw_body="{}",
            first_seen_at=now - timedelta(hours=1),
            last_seen_at=now - timedelta(hours=1),
        )
    )
    db.session.commit()
    return create_daily_anchor(now=now, client=mock_client)


def test_verified_pulse_is_recorded_and_bad_pulse_is_left_out(app, client):
    signature = {"hex": DRAND_SIGNATURE}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "drand.sh" in url:
            randomness = hashlib.sha256(bytes.fromhex(signature["hex"])).hexdigest()
            return httpx.Response(
                200,
                json={
                    "round": DRAND_ROUND,
                    "randomness": randomness,
                    "signature": signature["hex"],
                },
            )
        return httpx.Response(503)

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        good = _anchor_with_one_snapshot(datetime(2026, 12, 5, 8, 0, 0), mock_client)
        assert good.drand_round == DRAND_ROUND
        assert good.drand_verified is True
        assert client.get("/anchors/2026-12-05.json").get_json()["drand"]["verified"] is True

        signature["hex"] = f"{DRAND_ROUND:096x}"
        bad = create_daily_anchor(now=datetime(2026, 12, 6, 8, 0, 0), client=mock_client)
        assert bad.drand_round is None
        assert bad.drand_verified is False


def test_each_tsa_is_retried_until_it_grants(app, client):
    app.config["ANCHOR_DRAND_URL"] = ""
    t0 = datetime(2026, 12, 7, 8, 0, 0)
    up = {"freetsa.org": False, "digicert.com": True}
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        for host, ok in up.items():
            if host in url:
                asked.append(host)
                if ok:
                    return httpx.Response(200, content=_fake_tsr(0) + request.content)
        if "opentimestamps.org" in url:
            return httpx.Response(200, content=b"\xf0\x10" + b"\x42" * 16)
        return httpx.Response(503)

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        anchor = _anchor_with_one_snapshot(t0, mock_client)
        assert [w["status"] for w in anchor.tsa_witnesses] == ["error", "granted"]
        # The single-TSA columns describe the first token that was granted.
        assert anchor.tsa_status == "granted"
        assert anchor.tsa_url == "http://timestamp.digicert.com"
        digicert_token = anchor.tsa_token_b64
        assert client.get("/anchors/2026-12-07.1.tsr").status_code == 404
        assert client.get("/anchors/2026-12-07.2.tsr").status_code == 200
        # A request ends the session, so pick the row up again.
        anchor = EvidenceAnchor.query.filter_by(anchor_date="2026-12-07").one()

        asked.clear()
        assert retry_pending_witnesses(now=t0 + timedelta(hours=2), client=mock_client) == 1
        assert asked == ["freetsa.org"]
        assert anchor.tsa_granted_count == 1

        up["freetsa.org"] = True
        assert retry_pending_witnesses(now=t0 + timedelta(hours=4), client=mock_client) == 1
        assert [w["status"] for w in anchor.tsa_witnesses] == ["granted", "granted"]
        assert anchor.tsa_witnesses[0]["obtained_at"] == "2026-12-07T12:00:00Z"
        assert anchor.tsa_witnesses[1]["obtained_at"] == "2026-12-07T08:00:00Z"
        assert anchor.tsa_token_b64 == digicert_token
        assert client.get("/anchors/2026-12-07.1.tsr").status_code == 200
        assert retry_pending_witnesses(now=t0 + timedelta(hours=5, minutes=30)) == 0


def test_anchor_from_before_witness_lists_gets_the_new_tsa(app, client):
    app.config["ANCHOR_DRAND_URL"] = ""
    app.config["ANCHOR_TSA_URLS"] = ("https://freetsa.org/tsr",)
    t0 = datetime(2026, 12, 8, 8, 0, 0)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "freetsa.org" in url or "digicert.com" in url:
            return httpx.Response(200, content=_fake_tsr(0) + request.content)
        if "opentimestamps.org" in url:
            return httpx.Response(200, content=b"\xf0\x10" + b"\x42" * 16)
        return httpx.Response(503)

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        anchor = _anchor_with_one_snapshot(t0, mock_client)
        original_token = anchor.tsa_token_b64
        # The shape of a row written before tsa_witnesses existed.
        anchor.tsa_witnesses = None
        anchor.tsa_granted_count = 0
        db.session.commit()
        legacy = client.get("/anchors/2026-12-08.json").get_json()["tsa"]["witnesses"]
        assert [(w["index"], w["status"], w["obtained_at"]) for w in legacy] == [
            (1, "granted", None)
        ]
        anchor = EvidenceAnchor.query.filter_by(anchor_date="2026-12-08").one()

        app.config["ANCHOR_TSA_URLS"] = (
            "https://freetsa.org/tsr",
            "http://timestamp.digicert.com",
        )
        assert retry_pending_witnesses(now=t0 + timedelta(hours=2), client=mock_client) == 1
        assert [w["url"] for w in anchor.tsa_witnesses] == list(app.config["ANCHOR_TSA_URLS"])
        assert anchor.tsa_witnesses[0]["token_b64"] == original_token
        assert anchor.tsa_token_b64 == original_token
        assert anchor.tsa_granted_count == 2


def test_ots_parser_and_upgrade_match_the_reference_client():
    pending = parse_ots_proof(OTS_PENDING)
    assert len(pending) == 1
    assert pending[0].message.hex() == OTS_COMMITMENT
    assert ots_has_bitcoin_attestation(OTS_PENDING) is False
    calendar = {"body": b"Pending confirmation in Bitcoin blockchain", "status": 404}
    requested: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(request)
        return httpx.Response(calendar["status"], content=calendar["body"])

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        assert upgrade_opentimestamps(mock_client, OTS_PENDING) is None
        assert str(requested[0].url) == (
            f"https://alice.btc.calendar.opentimestamps.org/timestamp/{OTS_COMMITMENT}"
        )
        assert requested[0].headers["Accept"] == "application/vnd.opentimestamps.v1"

        # A 200 that is not a timestamp, or one cut short, leaves the receipt alone.
        calendar["status"] = 200
        assert upgrade_opentimestamps(mock_client, OTS_PENDING) is None
        calendar["body"] = OTS_CALENDAR_UPGRADE[:-5]
        assert upgrade_opentimestamps(mock_client, OTS_PENDING) is None

        calendar["body"] = OTS_CALENDAR_UPGRADE
        upgraded = upgrade_opentimestamps(mock_client, OTS_PENDING)

    assert hashlib.sha256(upgraded).hexdigest() == OTS_REFERENCE_UPGRADED_SHA256
    attestations = parse_ots_proof(upgraded)
    bitcoin = [att for att in attestations if att.tag == BITCOIN_TAG]
    assert len(attestations) == 2 and len(bitcoin) == 1
    # Block 428648: the payload is the height, the message its Merkle root (byte-reversed).
    assert bitcoin[0].payload == bytes.fromhex("e8941a")
    assert bitcoin[0].message[::-1].hex() == (
        "078cdde9c89f2e3c58c96b1658627fd9298c63c6618954ea24ac3b5a13fe18da"
    )


def test_ots_upgrade_never_asks_an_unknown_calendar():
    tail = b"https://alice.btc.calendar.opentimestamps.org"
    lookalike = b"https://calendar.opentimestamps.org.evil.test"
    for other in (lookalike, b"http" + tail[5:] + b"/"):
        assert len(other) == len(tail)
        proof = OTS_PENDING.replace(tail, other)

        def handler(request: httpx.Request) -> httpx.Response:
            raise AssertionError(f"Unexpected calendar request: {request.url}")

        with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
            assert upgrade_opentimestamps(mock_client, proof) is None


def test_pending_ots_receipt_is_upgraded_once_bitcoin_confirms(app, client):
    app.config["ANCHOR_DRAND_URL"] = ""
    app.config["ANCHOR_TSA_URLS"] = ()
    t0 = datetime(2026, 12, 9, 8, 0, 0)
    confirmed = {"yes": False}
    calendar_gets: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, content=OTS_PENDING[-len(OTS_PENDING) + 63 :])
        calendar_gets.append(str(request.url))
        if confirmed["yes"]:
            return httpx.Response(200, content=OTS_CALENDAR_UPGRADE)
        return httpx.Response(404, content=b"Pending confirmation in Bitcoin blockchain")

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        anchor = _anchor_with_one_snapshot(t0, mock_client)
        assert anchor.ots_status == "submitted"
        # Stand in the captured receipt, whose calendar answer is known.
        anchor.ots_proof_b64 = base64.b64encode(OTS_PENDING).decode("ascii")
        db.session.commit()

        early = t0 + OTS_UPGRADE_MIN_AGE - timedelta(minutes=1)
        assert retry_pending_witnesses(now=early, client=mock_client) == 0
        assert calendar_gets == []

        due = t0 + OTS_UPGRADE_MIN_AGE
        assert retry_pending_witnesses(now=due, client=mock_client) == 1
        assert len(calendar_gets) == 1
        assert anchor.ots_status == "submitted"
        assert base64.b64decode(anchor.ots_proof_b64) == OTS_PENDING
        assert anchor.witness_attempts == 1

        confirmed["yes"] = True
        assert retry_pending_witnesses(now=due + timedelta(hours=2), client=mock_client) == 1
        assert anchor.ots_status == "confirmed"
        assert ots_has_bitcoin_attestation(base64.b64decode(anchor.ots_proof_b64))
        assert retry_pending_witnesses(now=due + timedelta(hours=4), client=mock_client) == 0

    served = client.get("/anchors/2026-12-09.ots")
    assert hashlib.sha256(served.data).hexdigest() == OTS_REFERENCE_UPGRADED_SHA256
    assert client.get("/anchors/2026-12-09.json").get_json()["opentimestamps"]["status"] == (
        "confirmed"
    )
