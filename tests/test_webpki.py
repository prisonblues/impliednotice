import hashlib
import json
import time
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest

from apps import db
from apps.collector.webpki import (
    WEBPKI_NORMALISERS,
    ccadb_counts_as_of,
    collect_webpki_source,
    normalise_ccadb_csv,
)
from apps.models import Event, EvidenceItem, FetchRun, Snapshot, Source
from apps.models.registry import load_source_definitions


@pytest.mark.parametrize(("slug", "limit"), [
    ("mozilla-onecrl", "MAX_JSON_BYTES"), ("ccadb-ca-records", "MAX_CSV_BYTES"),
])
def test_webpki_rejects_oversized_responses(app, monkeypatch, slug, limit):
    source = Source.query.filter_by(slug=slug).one()
    monkeypatch.setattr(f"apps.collector.webpki.{limit}", 3)
    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=b"data"))
    with httpx.Client(transport=transport) as client:
        run = collect_webpki_source(source, client=client, force=True)
    assert run.outcome == "error"
    assert "size limit" in run.error_message
    assert Snapshot.query.count() == 0


def test_mozilla_onecrl_baseline_304_and_revocation_event(app):
    source = Source.query.filter_by(slug="mozilla-onecrl").first()
    assert source is not None

    state = {
        "etag": '"onecrl-1"',
        "data": [
            {
                "id": "rec-1",
                "issuerName": "CN=Root A",
                "serialNumber": "01",
                "details": {
                    "name": "Old Intermediate",
                    "bug": "https://bugzilla.mozilla.org/show_bug.cgi?id=1001",
                    "why": "routine compliance retirement",
                    "created": "2026-01-01T00:00:00Z",
                },
                "enabled": True,
            }
        ],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("If-None-Match") == state["etag"]:
            return httpx.Response(
                304, headers={"ETag": state["etag"], "Cache-Control": "max-age=3600"}
            )
        return httpx.Response(
            200,
            text=json.dumps({"data": state["data"]}),
            headers={"ETag": state["etag"], "Cache-Control": "max-age=3600"},
        )

    t0 = datetime(2026, 6, 1, 10, 0, 0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        run1 = collect_webpki_source(source, client=mock_client, force=True, now=t0)
        assert run1.outcome == "ok_baseline"
        snap1 = db.session.get(Snapshot, run1.snapshot_id)
        assert snap1.kind == "webpki"
        assert snap1.parsed_json["record_count"] == 1

        # 304 Not Modified
        t1 = t0 + timedelta(hours=2)
        run2 = collect_webpki_source(source, client=mock_client, force=False, now=t1)
        assert run2.outcome == "ok_not_modified"
        assert run2.http_status == 304

        # New intermediate revocation citing key compromise -> watch Event
        state["etag"] = '"onecrl-2"'
        state["data"].append(
            {
                "id": "rec-2",
                "issuerName": "CN=Root B",
                "serialNumber": "02",
                "details": {
                    "name": "Compromised SubCA",
                    "bug": "https://bugzilla.mozilla.org/show_bug.cgi?id=9999",
                    "why": "Emergency private key compromise",
                    "created": "2026-06-01T12:00:00Z",
                },
                "enabled": True,
            }
        )
        t2 = t1 + timedelta(hours=2)
        run3 = collect_webpki_source(source, client=mock_client, force=False, now=t2)
        assert run3.outcome == "ok_changed"
        assert len(run3.diff_summary["added"]) == 1

        ev = Event.query.filter_by(fetch_run_id=run3.id).first()
        assert ev is not None
        assert ev.significance == "watch"
        assert ev.feed == "certificates"


def test_chrome_ct_logs_timestamp_churn_and_rejected_log_escalation(app):
    source = Source.query.filter_by(slug="chrome-ct-logs").first()
    assert source is not None

    state = {
        "version": "3.1",
        "log_list_timestamp": "2026-06-01T00:00:00Z",
        "operators": [
            {
                "name": "ExampleCT",
                "logs": [
                    {
                        "description": "ExampleCT Log 2026",
                        "log_id": "log-id-1",
                        "url": "https://ct.example.test/2026/",
                        "state": {"usable": {"timestamp": "2026-01-01T00:00:00Z"}},
                    },
                    {
                        "description": "ExampleCT Log 2025",
                        "log_id": "log-id-2",
                        "url": "https://ct.example.test/2025/",
                        "state": {"readonly": {"timestamp": "2025-12-31T00:00:00Z"}},
                    },
                ],
            }
        ],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=json.dumps(state))

    t0 = datetime(2026, 6, 1, 10, 0, 0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        run1 = collect_webpki_source(source, client=mock_client, force=True, now=t0)
        assert run1.outcome == "ok_baseline"
        snap1 = db.session.get(Snapshot, run1.snapshot_id)
        assert snap1.parsed_json["state_counts"]["usable"] == 1
        assert snap1.parsed_json["state_counts"]["readonly"] == 1

        # Timestamp-only refresh must stay ok_unchanged (zero noise)
        state["log_list_timestamp"] = "2026-06-01T11:00:00Z"
        t1 = t0 + timedelta(hours=1)
        run2 = collect_webpki_source(source, client=mock_client, force=True, now=t1)
        assert run2.outcome == "ok_unchanged"
        assert run2.snapshot_id == run1.snapshot_id
        assert Event.query.count() == 0

        # Log moves to 'rejected' -> watch draft Event
        state["operators"][0]["logs"][0]["state"] = {
            "rejected": {"timestamp": "2026-06-01T12:00:00Z"}
        }
        t2 = t1 + timedelta(hours=1)
        run3 = collect_webpki_source(source, client=mock_client, force=True, now=t2)
        assert run3.outcome == "ok_changed"
        ev = Event.query.filter_by(fetch_run_id=run3.id).first()
        assert ev is not None
        assert ev.significance == "watch"
        assert "rejected" in ev.title.lower()


def test_letsencrypt_acme_ignores_random_keys_and_tracks_profiles(app):
    source = Source.query.filter_by(slug="letsencrypt-acme").first()
    assert source is not None

    state = {
        "random_entry_1": "https://community.letsencrypt.org/t/adding-random-entries/33417",
        "newAccount": "https://acme-v02.api.letsencrypt.org/acme/new-acct",
        "newNonce": "https://acme-v02.api.letsencrypt.org/acme/new-nonce",
        "newOrder": "https://acme-v02.api.letsencrypt.org/acme/new-order",
        "meta": {
            "caaIdentities": ["letsencrypt.org"],
            "profiles": {
                "classic": "https://letsencrypt.org/docs/profiles#classic",
            },
            "termsOfService": "https://letsencrypt.org/documents/LE-SA-v1.5.pdf",
        },
        "fail": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if state["fail"]:
            return httpx.Response(502, text="bad gateway")
        body = {k: v for k, v in state.items() if k != "fail"}
        return httpx.Response(200, text=json.dumps(body))

    t0 = datetime(2026, 6, 1, 10, 0, 0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        run1 = collect_webpki_source(source, client=mock_client, force=True, now=t0)
        assert run1.outcome == "ok_baseline"

        # Change random anti-hardcoding key -> still ok_unchanged!
        del state["random_entry_1"]
        state["random_entry_2"] = "https://community.letsencrypt.org/t/adding-random-entries/33417"
        t1 = t0 + timedelta(hours=2)
        run2 = collect_webpki_source(source, client=mock_client, force=True, now=t1)
        assert run2.outcome == "ok_unchanged"
        assert run2.snapshot_id == run1.snapshot_id

        # Add announced 'shortlived' profile -> matches announced_migrations.yaml -> routine (L1)
        state["meta"]["profiles"]["shortlived"] = (
            "https://letsencrypt.org/docs/profiles#shortlived"
        )
        t2 = t1 + timedelta(hours=2)
        run3 = collect_webpki_source(source, client=mock_client, force=True, now=t2)
        assert run3.outcome == "ok_changed"
        ev_add = Event.query.filter_by(fetch_run_id=run3.id).first()
        assert ev_add is not None
        assert ev_add.significance == "routine"
        assert ev_add.diff_data["announced"] is True

        # Remove 'classic' profile (unannounced) -> notable (L2)
        del state["meta"]["profiles"]["classic"]
        t3 = t2 + timedelta(hours=2)
        run4 = collect_webpki_source(source, client=mock_client, force=True, now=t3)
        assert run4.outcome == "ok_changed"
        ev_rem = Event.query.filter_by(fetch_run_id=run4.id).first()
        assert ev_rem is not None
        assert ev_rem.significance == "notable"
        assert ev_rem.diff_data["announced"] is False

        # Error logged cleanly
        state["fail"] = True
        t4 = t3 + timedelta(hours=2)
        run5 = collect_webpki_source(source, client=mock_client, force=True, now=t4)
        assert run5.outcome == "error"
        assert run5.http_status == 502


def test_apple_ct_logs_gts_acme_and_zerossl_generalized_routing(app):
    # 1. Apple CT Log List (including tiled_logs)
    apple_src = Source.query.filter_by(slug="apple-ct-logs").first()
    assert apple_src is not None

    apple_payload = {
        "version": "1.0",
        "operators": [
            {
                "name": "AppleCT",
                "logs": [
                    {
                        "description": "Apple Classic Log",
                        "log_id": "apple-log-1",
                        "url": "https://ct.apple.example/classic/",
                        "state": {"usable": {"timestamp": "2026-01-01T00:00:00Z"}},
                    }
                ],
                "tiled_logs": [
                    {
                        "description": "Apple Static CT Tile",
                        "log_id": "apple-tiled-1",
                        "submission_url": "https://ct.apple.example/tiled/",
                        "state": {"usable": {"timestamp": "2026-02-01T00:00:00Z"}},
                    }
                ],
            }
        ],
    }

    t0 = datetime(2026, 6, 1, 10, 0, 0)
    with httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=apple_payload))
    ) as client:
        run1 = collect_webpki_source(apple_src, client=client, force=True, now=t0)
        assert run1.outcome == "ok_baseline"
        snap = db.session.get(Snapshot, run1.snapshot_id)
        assert snap.parsed_json["webpki_kind"] == "ct_log_list"
        assert snap.parsed_json["log_count"] == 2
        assert snap.parsed_json["state_counts"]["usable"] == 2

    # 2. GTS and Let's Encrypt ACME directories
    for slug, caa in (
        ("gts-acme", "pki.goog"),
        ("letsencrypt-acme", "letsencrypt.org"),
    ):
        src = Source.query.filter_by(slug=slug).first()
        assert src is not None
        dir_state = {
            "newAccount": f"https://{caa}/acme/new-acct",
            "newNonce": f"https://{caa}/acme/new-nonce",
            "newOrder": f"https://{caa}/acme/new-order",
            "meta": {
                "caaIdentities": [caa],
                "externalAccountRequired": True,
                "termsOfService": f"https://{caa}/tos",
            },
        }
        with httpx.Client(
            transport=httpx.MockTransport(lambda req, d=dir_state: httpx.Response(200, json=d))
        ) as client:
            r1 = collect_webpki_source(src, client=client, force=True, now=t0)
            assert r1.outcome == "ok_baseline"
            snap = db.session.get(Snapshot, r1.snapshot_id)
            assert snap.parsed_json["webpki_kind"] == "acme_directory"
            assert snap.parsed_json["caa_identities"] == [caa]

            # CAA identity shift triggers L2 notable draft event
            dir_state["meta"]["caaIdentities"] = [caa, "backup-ca.example"]
            r2 = collect_webpki_source(src, client=client, force=True, now=t0 + timedelta(hours=2))
            assert r2.outcome == "ok_changed"
            ev = Event.query.filter_by(fetch_run_id=r2.id).first()
            assert ev is not None
            assert ev.significance == "notable"
            assert src.name in ev.title


def test_ccadb_csv_streaming_summary_and_revocation_detection(app):
    source = Source.query.filter_by(slug="ccadb-ca-records").first()
    assert source is not None
    assert source.kind == "webpki_csv"

    header = (
        "CA Owner,Certificate Record Type,Revocation Status,Valid To (GMT),"
        "Apple Status,Chrome Status,Microsoft Status,Mozilla Status,Public Key Algorithm\n"
    )
    inc = "Included,Included,Included,Included"
    base_rows = [
        f"DigiCert,Root Certificate,Not Revoked,2038.01.01,{inc},RSA 4096 bits",
        f"Sectigo,Root Certificate,Not Revoked,2038.01.01,{inc},ECDSA P-384",
        "GlobalSign,Intermediate Certificate,Not Revoked,2030.01.01,,,,,RSA 2048 bits",
        f"Amazon Trust Services,Root Certificate,Not Revoked,2040.01.01,{inc},RSA 2048 bits",
        "Google Trust Services LLC,Intermediate Certificate,Not Revoked,2029.01.01,,,,,ECDSA P-256",
        "Internet Security Research Group,Root Certificate,"
        f"Not Revoked,2035.01.01,{inc},ECDSA P-384",
        f"China Financial Certification Authority (CFCA),Root Certificate,"
        f"Not Revoked,2035.01.01,{inc},RSA 4096 bits",
        f'"iTrusChina Co., Ltd. (vTrus)",Root Certificate,Not Revoked,2035.01.01,{inc},ECDSA P-384',
        '"Guang Dong Certificate Authority Co., Ltd. (GDCA)",Intermediate Certificate,'
        "Not Revoked,2029.01.01,,,,,RSA 2048 bits",
        # Expired revoked intermediate must NOT inflate revoked_unexpired_intermediates
        "DigiCert,Intermediate Certificate,Revoked,2020.01.01,,,,,RSA 2048 bits",
    ]
    state = {"etag": '"ccadb-1"', "rows": list(base_rows)}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("If-None-Match") == state["etag"]:
            return httpx.Response(304, headers={"ETag": state["etag"]})
        csv_body = header + "\n".join(state["rows"]) + "\n"
        return httpx.Response(
            200,
            text=csv_body,
            headers={"ETag": state["etag"], "Content-Type": "text/csv; charset=utf-8"},
        )

    t0 = datetime(2026, 6, 1, 10, 0, 0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        run1 = collect_webpki_source(source, client=mock_client, force=True, now=t0)
        assert run1.outcome == "ok_baseline"
        snap1 = db.session.get(Snapshot, run1.snapshot_id)
        assert snap1.kind == "webpki"
        # Raw CSV must NOT be persisted in raw_body — only compact canonical JSON
        assert "CA Owner,Certificate Record Type" not in snap1.raw_body
        parsed = json.loads(snap1.raw_body)
        assert parsed["webpki_kind"] == "ccadb_csv"
        assert parsed["total_active_roots"] == 6
        assert parsed["total_active_intermediates"] == 3
        # Listed as revoked, but already expired: counted as listed, not as unexpired
        assert parsed["total_revoked_intermediates"] == 1
        live = ccadb_counts_as_of(parsed, t0.date())
        assert live["total_revoked_unexpired_intermediates"] == 0
        assert run1.diff_summary["counts_as_of"] == live
        assert parsed["tracked_owners"]["DigiCert"]["active_roots"] == 1
        assert parsed["tracked_owners"]["CFCA"]["active_roots"] == 1
        assert parsed["tracked_owners"]["vTrus"]["active_roots"] == 1
        assert parsed["tracked_owners"]["GDCA"]["active_intermediates"] == 1
        assert parsed["tracked_owners"]["Let's Encrypt"]["active_roots"] == 1
        assert parsed["tracked_owners"]["Google Trust Services"]["active_intermediates"] == 1

        # 304 Not Modified works on streaming CSV
        t1 = t0 + timedelta(days=2)
        run2 = collect_webpki_source(source, client=mock_client, force=False, now=t1)
        assert run2.outcome == "ok_not_modified"
        assert run2.http_status == 304

        # Unexpired intermediate revoked for DigiCert + root removed for CFCA -> watch Event
        state["etag"] = '"ccadb-2"'
        state["rows"].append(
            "DigiCert,Intermediate Certificate,Revoked,2029.06.01,,,,,RSA 2048 bits"
        )
        state["rows"] = [r for r in state["rows"] if "CFCA" not in r]
        t2 = t1 + timedelta(days=2)
        run3 = collect_webpki_source(source, client=mock_client, force=False, now=t2)
        assert run3.outcome == "ok_changed"
        ev = Event.query.filter_by(fetch_run_id=run3.id).first()
        assert ev is not None
        assert ev.significance == "watch"
        joined = " ".join(ev.diff_data["detector_reasons"]).lower()
        assert "cfca" in joined
        assert "digicert" in joined


CT_LIST = {
    "version": "3.1",
    "log_list_timestamp": "2026-06-01T00:00:00Z",
    "operators": [
        {
            "name": "ExampleCT",
            "logs": [
                {
                    "description": "ExampleCT Log 2026",
                    "log_id": "log-id-1",
                    "url": "https://ct.example.test/2026/",
                    "state": {"usable": {"timestamp": "2026-01-01T00:00:00Z"}},
                }
            ],
        }
    ],
}
ACME_DIRECTORY = {
    "newAccount": "https://acme.example.test/new-acct",
    "newNonce": "https://acme.example.test/new-nonce",
    "newOrder": "https://acme.example.test/new-order",
    "meta": {"caaIdentities": ["example.test"]},
}
CCADB_HEADER = (
    "CA Owner,Certificate Record Type,Revocation Status,Valid To (GMT),"
    "Mozilla Status,Public Key Algorithm\n"
)
T0 = datetime(2026, 6, 1, 10, 0, 0)


def _source(slug: str) -> Source:
    return Source.query.filter_by(slug=slug).one()


def _evidence(run: FetchRun) -> EvidenceItem:
    return EvidenceItem.query.filter_by(fetch_run_id=run.id).one()


def test_raw_body_is_stored_as_evidence_and_ct_snapshot_ignores_timestamp(app):
    source = _source("chrome-ct-logs")
    state = dict(CT_LIST)
    headers = {"ETag": '"ct-1"', "Date": "Mon, 01 Jun 2026 10:00:00 GMT"}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=json.dumps(state).encode(), headers=headers)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        body1 = json.dumps(state).encode()
        run1 = collect_webpki_source(source, client=client, force=True, now=T0)
        state["log_list_timestamp"] = "2026-06-01T11:00:00Z"
        body2 = json.dumps(state).encode()
        run2 = collect_webpki_source(
            source, client=client, force=True, now=T0 + timedelta(hours=1)
        )

    assert (run1.outcome, run2.outcome) == ("ok_baseline", "ok_unchanged")
    assert run1.snapshot_id == run2.snapshot_id
    assert run1.vantage == "primary"
    snap = db.session.get(Snapshot, run1.snapshot_id)
    assert "source_sha256" not in snap.parsed_json

    for run, body in ((run1, body1), (run2, body2)):
        item = _evidence(run)
        assert item.label == "http.body"
        assert item.blob.data == body
        assert item.blob.sha256 == hashlib.sha256(body).hexdigest()
        assert item.meta["final_url"] == source.discovery_url
        assert item.meta["status"] == 200
        assert item.meta["etag"] == '"ct-1"'
        assert item.meta["date"] == headers["Date"]
    assert _evidence(run1).blob_id != _evidence(run2).blob_id


def test_stable_bodies_carry_their_raw_hash_in_the_snapshot(app):
    source = _source("mozilla-onecrl")
    body = json.dumps({"data": [{"id": "rec-1", "enabled": True}]}).encode()
    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=body))
    with httpx.Client(transport=transport) as client:
        run1 = collect_webpki_source(source, client=client, force=True, now=T0)
        run2 = collect_webpki_source(
            source, client=client, force=True, now=T0 + timedelta(hours=1)
        )
    snap = db.session.get(Snapshot, run1.snapshot_id)
    assert snap.parsed_json["source_sha256"] == hashlib.sha256(body).hexdigest()
    assert snap.parsed_json["source_bytes"] == len(body)
    assert run2.snapshot_id == run1.snapshot_id
    assert _evidence(run1).blob_id == _evidence(run2).blob_id


def test_ccadb_summary_depends_only_on_the_bytes(app):
    source = _source("ccadb-ca-records")
    body = (
        CCADB_HEADER
        + "DigiCert,Root Certificate,Not Revoked,2026.06.10,Included,RSA 4096 bits\n"
        + "Sectigo,Root Certificate,Not Revoked,2038.01.01,Included,ECDSA P-384\n"
    ).encode()
    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=body))
    with httpx.Client(transport=transport) as client:
        before = collect_webpki_source(source, client=client, force=True, now=T0)
        after = collect_webpki_source(
            source, client=client, force=True, now=T0 + timedelta(days=30)
        )

    assert after.snapshot_id == before.snapshot_id
    assert after.outcome == "ok_unchanged"
    assert Snapshot.query.count() == 1
    assert Event.query.count() == 0
    doc = db.session.get(Snapshot, before.snapshot_id).parsed_json
    assert doc["source_sha256"] == hashlib.sha256(body).hexdigest()
    assert doc["total_active_roots"] == 2
    assert doc["not_after"]["roots"]["DigiCert"] == {"2026-06-10": 1}
    assert ccadb_counts_as_of(doc, T0.date())["total_active_roots"] == 2
    assert ccadb_counts_as_of(doc, datetime(2026, 7, 1).date())["total_active_roots"] == 1
    assert normalise_ccadb_csv(body.decode()) == {
        k: v for k, v in doc.items() if k not in ("source_sha256", "source_bytes")
    }


def test_ccadb_root_expiry_is_not_blamed_on_a_later_unrelated_edit(app):
    source = _source("ccadb-ca-records")
    rows = [
        "DigiCert,Root Certificate,Not Revoked,2026.06.10,Included,RSA 4096 bits",
        "Sectigo,Root Certificate,Not Revoked,2038.01.01,Included,ECDSA P-384",
    ]
    state = {"etag": '"v1"', "rows": rows}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("If-None-Match") == state["etag"]:
            return httpx.Response(304, headers={"ETag": state["etag"]})
        body = CCADB_HEADER + "\n".join(state["rows"]) + "\n"
        return httpx.Response(200, text=body, headers={"ETag": state["etag"]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        baseline = collect_webpki_source(source, client=client, now=T0)
        # The DigiCert root expires while the server keeps answering 304.
        quiet = collect_webpki_source(source, client=client, now=T0 + timedelta(days=20))
        # An unrelated row appears afterwards: no root event may be raised for the expiry.
        state["etag"] = '"v2"'
        state["rows"] = rows + ["Example CA,Intermediate Certificate,Not Revoked,2031.01.01,,RSA"]
        edited = collect_webpki_source(source, client=client, now=T0 + timedelta(days=40))
        # A real removal of the still-valid Sectigo root is an upstream change.
        state["etag"] = '"v3"'
        state["rows"] = rows[:1]
        removed = collect_webpki_source(source, client=client, now=T0 + timedelta(days=60))

    assert (baseline.outcome, quiet.outcome) == ("ok_baseline", "ok_not_modified")
    assert edited.outcome == "ok_unchanged"
    assert edited.snapshot_id != baseline.snapshot_id
    assert Event.query.filter_by(fetch_run_id=edited.id).count() == 0
    assert removed.outcome == "ok_changed"
    assert removed.diff_summary["tracked_owner_changes"] == {
        "Sectigo": {
            "active_roots_before": 1,
            "active_roots_after": 0,
            "revoked_unexpired_before": 0,
            "revoked_unexpired_after": 0,
        }
    }
    assert Event.query.filter_by(fetch_run_id=removed.id).one().status == "draft"


# First rows of two live CCADB reports, fetched 2026-12-02.
CCADB_RS_REPORT = (Path(__file__).parent / "fixtures" / "ccadb_roots_included_by_rs_sample.csv")
CCADB_INCLUDED_ROOTS_REPORT = (
    '"CA Owner","Certificate Name","Apple Status","Apple Trust Bits","Google Chrome Status",'
    '"Microsoft Status","Microsoft EKUs","Mozilla Status","Mozilla Trust Bits",'
    '"SHA-256 Fingerprint"\n'
    '"A-Trust","A-Trust-Root-07","Not Included","","Not Included","Included",'
    '"Server Authentication","Not Included","",'
    '"8AC552AD577E37AD2C6808D72AA331D6A96B4B3FEBFF34CE9BC0578E08055EC3"\n'
    '"China Financial Certification Authority (CFCA)","CFCA Identity CA","Not Included","",'
    '"Not Included","Included","Document Signing","Not Included","",'
    '"FFB85C26308A961351249EA641F659D49F639E91DAED9C92D046CCDCECC93D2F"\n'
    '"Internet Security Research Group","ISRG Root X2","Included","serverAuth;clientAuth",'
    '"Included","Included","Server Authentication;Client Authentication","Included","Websites",'
    '"69729B8E15A86EFC177A57AFB7171DFC64ADD28C2FCA8CF1507E34453CCB1470"\n'
)


def test_ccadb_report_with_embedded_certificates_supplies_expiry_and_key_family():
    doc = normalise_ccadb_csv(CCADB_RS_REPORT.read_text(encoding="utf-8"))

    assert doc["unavailable"] == ["intermediates", "revocation"]
    assert doc["total_rows"] == 4
    # The CT monitoring root is included by no root store and is not counted.
    assert doc["total_active_roots"] == 3
    assert doc["root_key_algorithms"] == {"ECDSA": 2, "RSA": 1}
    assert doc["tracked_owners"]["Amazon"]["active_roots"] == 2
    assert doc["not_after"]["roots"]["Let's Encrypt"] == {"2040-09-17": 1}
    assert doc["total_active_intermediates"] is None
    assert doc["total_revoked_intermediates"] is None
    assert doc["tracked_owners"]["Amazon"]["revoked_intermediates"] is None
    live = ccadb_counts_as_of(doc, datetime(2041, 1, 1).date())
    assert (live["expiry_applied"], live["total_active_roots"]) == (True, 0)
    assert live["total_revoked_unexpired_intermediates"] is None


def test_ccadb_report_without_the_columns_marks_measurements_unavailable():
    doc = normalise_ccadb_csv(CCADB_INCLUDED_ROOTS_REPORT)

    assert doc["unavailable"] == ["expiry", "intermediates", "revocation", "root_key_algorithms"]
    assert doc["total_active_roots"] == 3
    assert doc["root_key_algorithms"] is None
    assert doc["total_active_intermediates"] is None
    assert doc["tracked_owners"]["CFCA"] == {
        "active_roots": 1,
        "active_intermediates": None,
        "revoked_intermediates": None,
    }
    live = ccadb_counts_as_of(doc, datetime(2099, 1, 1).date())
    assert (live["expiry_applied"], live["total_active_roots"]) == (False, 3)
    assert live["total_active_intermediates"] is None


def test_ccadb_unreadable_embedded_certificate_is_counted_as_unparsed():
    body = (
        '"CA Owner","X.509 Certificate (PEM)","Mozilla Status"\n'
        '"Example CA","-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----","Included"\n'
    )
    doc = normalise_ccadb_csv(body)
    assert doc["root_key_algorithms"] == {"unparsed certificate": 1}
    assert doc["not_after"]["roots"]["_other"] == {"": 1}


def test_ccadb_change_of_report_is_a_new_starting_point_not_an_event(app):
    source = _source("ccadb-ca-records")
    state = {"body": CCADB_INCLUDED_ROOTS_REPORT}
    transport = httpx.MockTransport(lambda _: httpx.Response(200, text=state["body"]))
    rs_report = CCADB_RS_REPORT.read_text(encoding="utf-8")
    with httpx.Client(transport=transport) as client:
        collect_webpki_source(source, client=client, force=True, now=T0)
        state["body"] = rs_report
        switched = collect_webpki_source(
            source, client=client, force=True, now=T0 + timedelta(days=1)
        )
        # Dropping the last record (ISRG Root X2) from the same report is a real change.
        state["body"] = rs_report[: rs_report.rindex('"CN=ISRG Root X2')]
        removed = collect_webpki_source(
            source, client=client, force=True, now=T0 + timedelta(days=2)
        )

    assert switched.diff_summary["report_format_changed"] is True
    assert Event.query.filter_by(fetch_run_id=switched.id).count() == 0
    assert removed.outcome == "ok_changed"
    assert removed.diff_summary["total_active_roots_delta"] == -1
    assert "Let's Encrypt" in removed.diff_summary["tracked_owner_changes"]
    assert Event.query.filter_by(fetch_run_id=removed.id).one().status == "draft"


@pytest.mark.parametrize(
    "location",
    [
        "https://169.254.169.254/latest/meta-data/",
        "https://internal.example.test/log_list.json",
        "http://www.gstatic.com/ct/log_list/v3/log_list.json",
    ],
)
def test_redirect_outside_the_approved_https_host_is_an_error_run(app, location):
    source = _source("chrome-ct-logs")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if len(seen) == 1:
            return httpx.Response(302, headers={"Location": location})
        return httpx.Response(200, json=CT_LIST)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        run = collect_webpki_source(source, client=client, force=True, now=T0)

    assert seen == [source.discovery_url]
    assert run.outcome == "error"
    assert "approved HTTPS endpoints" in run.error_message
    assert Snapshot.query.count() == 0
    assert EvidenceItem.query.count() == 0


def test_same_host_redirect_is_followed_and_validator_not_replayed_elsewhere(app):
    source = _source("chrome-ct-logs")
    moved = "https://www.gstatic.com/ct/log_list/v4/log_list.json"
    conditional: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == source.discovery_url:
            return httpx.Response(301, headers={"Location": moved})
        conditional.append(request.headers.get("If-None-Match"))
        return httpx.Response(200, json=CT_LIST, headers={"ETag": '"moved"'})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        run1 = collect_webpki_source(source, client=client, force=True, now=T0)
        run2 = collect_webpki_source(
            source, client=client, force=True, now=T0 + timedelta(hours=1)
        )

    assert run1.target_url == moved
    assert _evidence(run1).meta["final_url"] == moved
    assert run2.outcome == "ok_unchanged"
    assert conditional == [None, None]


def test_retry_after_is_honoured_and_backoff_blocks_the_next_check(app):
    source = _source("letsencrypt-acme")
    transport = httpx.MockTransport(
        lambda _: httpx.Response(429, headers={"Retry-After": "7200"})
    )
    with httpx.Client(transport=transport) as client:
        run = collect_webpki_source(source, client=client, now=T0)
        skipped = collect_webpki_source(source, client=client, now=T0 + timedelta(hours=1))

    assert run.outcome == "error"
    assert run.http_status == 429
    assert run.next_due_at == T0 + timedelta(seconds=7200)
    assert skipped is None


def test_unsolicited_304_is_an_error(app):
    source = _source("mozilla-onecrl")
    transport = httpx.MockTransport(lambda _: httpx.Response(304, headers={"ETag": '"x"'}))
    with httpx.Client(transport=transport) as client:
        run = collect_webpki_source(source, client=client, force=True, now=T0)

    assert run.outcome == "error"
    assert run.http_status == 304
    assert "without a matching validator" in run.error_message
    assert run.snapshot_id is None


def test_slow_csv_body_is_cut_off_by_the_bulk_deadline(app):
    source = _source("ccadb-ca-records")
    app.config["COLLECT_BULK_DEADLINE_SECONDS"] = 0.05

    def drip():
        yield CCADB_HEADER.encode()
        for _ in range(3):
            time.sleep(0.04)
            yield b"x" * (80 * 1024)

    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=drip()))
    with httpx.Client(transport=transport) as client:
        run = collect_webpki_source(source, client=client, force=True, now=T0)

    assert run.outcome == "error"
    assert "DeadlineExceeded" in run.error_message
    assert Snapshot.query.count() == 0


WEBPKI_ENTRIES = [
    entry
    for entry in load_source_definitions()
    if entry.get("kind") in ("webpki_json", "webpki_csv") and entry.get("enabled", True)
]
SAMPLE_BODIES = {
    "mozilla-onecrl": json.dumps({"data": [{"id": "rec-1"}]}),
    "ct_log_list": json.dumps(CT_LIST),
    "acme_directory": json.dumps(ACME_DIRECTORY),
    "ccadb_csv": CCADB_HEADER + "DigiCert,Root Certificate,Not Revoked,2038.01.01,Included,RSA\n",
}


EXPECTED_KINDS = {
    "mozilla-onecrl": "mozilla-onecrl",
    "chrome-ct-logs": "ct_log_list",
    "apple-ct-logs": "ct_log_list",
    "letsencrypt-acme": "acme_directory",
    "gts-acme": "acme_directory",
    "ccadb-ca-records": "ccadb_csv",
}


def test_every_enabled_webpki_source_dispatches(app):
    assert set(SAMPLE_BODIES) == set(WEBPKI_NORMALISERS)
    assert {entry["slug"] for entry in WEBPKI_ENTRIES} == set(EXPECTED_KINDS)
    for slug, kind in EXPECTED_KINDS.items():
        body = SAMPLE_BODIES[kind]
        transport = httpx.MockTransport(lambda _, b=body: httpx.Response(200, text=b))
        with httpx.Client(transport=transport) as client:
            run = collect_webpki_source(_source(slug), client=client, force=True, now=T0)
        assert run.outcome == "ok_baseline", (slug, run.error_message)
        assert db.session.get(Snapshot, run.snapshot_id).parsed_json["webpki_kind"] == kind


def test_registry_format_overrides_shape_detection(app, monkeypatch):
    source = _source("gts-acme")
    monkeypatch.setattr(
        "apps.collector.webpki.load_source_map",
        lambda: {"gts-acme": {"webpki_format": "ct_log_list", "approved_hosts": []}},
    )
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json=ACME_DIRECTORY))
    with httpx.Client(transport=transport) as client:
        run = collect_webpki_source(source, client=client, force=True, now=T0)
    assert run.outcome == "error"
    assert "operators" in run.error_message
