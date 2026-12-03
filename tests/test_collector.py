import base64
import json
from datetime import datetime, timedelta

import httpx
import pytest

from apps.collector.oidc import collect_oidc_source, compute_next_due, registry_max_interval
from apps.models import Event, FetchRun, ObservedKey, Snapshot, Source


def _fake_rsa_jwk(kid: str, seed_byte: int, bits: int = 2048, alg: str = "RS256") -> dict:
    # Build a modulus with the exact requested bit length (MSB = 1)
    byte_len = bits // 8
    modulus = bytes([0x80 | (seed_byte & 0x7F)]) + bytes([seed_byte & 0xFF]) * (byte_len - 1)
    n_b64 = base64.urlsafe_b64encode(modulus).rstrip(b"=").decode("ascii")
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": alg, "e": "AQAB", "n": n_b64}


@pytest.mark.parametrize("where", ["discovery", "redirect"])
def test_oidc_refuses_unapproved_hosts(app, where):
    source = Source.query.filter_by(slug="google-oidc").one()
    rejected = "https://unlisted.example/jwks"
    approved = "https://www.googleapis.com/oauth2/v3/certs"
    requests = []

    def handler(request: httpx.Request):
        requests.append(str(request.url))
        if requests[-1] == source.discovery_url:
            uri = rejected if where == "discovery" else approved
            return httpx.Response(200, json={"jwks_uri": uri})
        assert requests[-1] == approved
        return httpx.Response(302, headers={"Location": rejected})

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
        run = collect_oidc_source(source, client=client, force=True)
    assert run.outcome == "error"
    assert "approved HTTPS endpoints" in run.error_message
    assert requests == ([source.discovery_url] + ([approved] if where == "redirect" else []))
    assert Snapshot.query.count() == 0


def test_oidc_does_not_archive_private_key_fields(app):
    source = Source.query.filter_by(slug="google-oidc").one()
    key = {**_fake_rsa_jwk("k1", 1), "d": "synthetic-private-field"}

    def handler(request: httpx.Request):
        if str(request.url) == source.discovery_url:
            return httpx.Response(200, json={"jwks_uri": "https://www.googleapis.com/oauth2/v3/certs"})
        return httpx.Response(200, json={"keys": [key]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        run = collect_oidc_source(source, client=client, force=True)
    assert run.outcome == "error"
    assert "private key material" in run.error_message
    assert "synthetic-private-field" not in run.error_message
    assert Snapshot.query.count() == ObservedKey.query.count() == 0


def test_oidc_baseline_304_rotation_and_retirement(app):
    app.config["COLLECT_OIDC_CONFIRM_POLLS"] = 1  # single-poll reporting is the subject here
    source = Source.query.filter_by(slug="google-oidc").first()
    assert source is not None

    key1 = _fake_rsa_jwk("k1", 1, bits=2048)
    key2 = _fake_rsa_jwk("k2", 2, bits=2048)
    key3 = _fake_rsa_jwk("k3", 3, bits=3072, alg="RS384")

    state = {
        "jwks": {"keys": [key1, key2]},
        "etag": '"v1"',
        "cache_control": "public, max-age=1800",
        "force_500": False,
    }
    jwks_url = "https://www.googleapis.com/oauth2/v3/certs"

    def handler(request: httpx.Request) -> httpx.Response:
        if state["force_500"]:
            return httpx.Response(503, text="upstream unavailable")
        if str(request.url) == source.discovery_url:
            return httpx.Response(
                200,
                json={"issuer": "https://accounts.google.com", "jwks_uri": jwks_url},
            )
        if str(request.url) == jwks_url:
            if request.headers.get("If-None-Match") == state["etag"]:
                return httpx.Response(
                    304,
                    headers={"ETag": state["etag"], "Cache-Control": state["cache_control"]},
                )
            return httpx.Response(
                200,
                text=json.dumps(state["jwks"]),
                headers={"ETag": state["etag"], "Cache-Control": state["cache_control"]},
            )
        return httpx.Response(404)

    t0 = datetime(2026, 12, 1, 10, 0, 0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        # 1. Baseline fetch
        run1 = collect_oidc_source(source, client=mock_client, force=True, now=t0)
        assert run1 is not None
        assert run1.outcome == "ok_baseline"
        assert run1.http_status == 200
        assert run1.cache_max_age == 1800
        assert ObservedKey.query.filter_by(source_id=source.id, status="active").count() == 2
        assert Event.query.count() == 0  # baseline does not open a noisy change draft

        # 2. Respects Cache-Control max-age when force=False
        skipped = collect_oidc_source(
            source, client=mock_client, force=False, now=t0 + timedelta(minutes=5)
        )
        assert skipped is None

        # 3. Conditional GET -> 304 Not Modified after max-age expires
        t1 = t0 + timedelta(minutes=35)
        run2 = collect_oidc_source(source, client=mock_client, force=False, now=t1)
        assert run2 is not None
        assert run2.outcome == "ok_not_modified"
        assert run2.http_status == 304
        assert run2.snapshot_id == run1.snapshot_id
        assert Snapshot.query.filter_by(source_id=source.id, kind="jwks").count() == 1

        # 4. Key rotation: add RSA-3072 key3, remove key1, keep key2 -> creates draft Event
        state["jwks"] = {"keys": [key2, key3]}
        state["etag"] = '"v2"'
        t2 = t1 + timedelta(minutes=35)
        run3 = collect_oidc_source(source, client=mock_client, force=False, now=t2)
        assert run3 is not None
        assert run3.outcome == "ok_changed"
        assert run3.diff_summary is not None
        assert len(run3.diff_summary["added"]) == 1
        assert len(run3.diff_summary["removed"]) == 1
        assert run3.diff_summary["retained_count"] == 1

        active_keys = ObservedKey.query.filter_by(source_id=source.id, status="active").all()
        retired_keys = ObservedKey.query.filter_by(source_id=source.id, status="retired").all()
        assert len(active_keys) == 2
        assert len(retired_keys) == 1
        assert retired_keys[0].kid == "k1"
        assert retired_keys[0].retired_at == t2

        draft = Event.query.filter_by(status="draft").first()
        assert draft is not None
        assert draft.significance == "notable"  # algorithm/size changed from RSA-2048 to RSA-3072
        assert draft.before_snapshot_id == run1.snapshot_id
        assert draft.after_snapshot_id == run3.snapshot_id

        # 5. Error is logged transparently as a FetchRun without crashing
        state["force_500"] = True
        t3 = t2 + timedelta(minutes=35)
        run4 = collect_oidc_source(source, client=mock_client, force=True, now=t3)
        assert run4 is not None
        assert run4.outcome == "error"
        assert run4.http_status == 503
        assert FetchRun.query.filter_by(source_id=source.id).count() == 4


def test_seed_sources_phase_1_5_and_signal_profiles(app):
    from apps.models.seed import seed_sources
    from apps.public.signals import SOURCE_PROFILES, get_source_dependency_tags

    # Idempotent re-seed adds 0
    assert seed_sources() == 0

    expected_slugs = {
        "google-oidc": ("sign-ins", "oidc_jwks"),
        "microsoft-entra-oidc": ("sign-ins", "oidc_jwks"),
        "apple-oidc": ("sign-ins", "oidc_jwks"),
        "govuk-one-login": ("sign-ins", "oidc_jwks"),
        "uk-open-banking": ("sign-ins", "oidc_jwks"),
        "github-actions-oidc": ("sign-ins", "oidc_jwks"),
        "github-ssh": ("secure-connections", "ssh_kex"),
        "fastly-tls": ("secure-connections", "tls_probe"),
        "aws-tls": ("secure-connections", "tls_probe"),
        "impliednotice-tls": ("secure-connections", "tls_probe"),
        "mozilla-onecrl": ("certificates", "webpki_json"),
        "chrome-ct-logs": ("certificates", "webpki_json"),
        "letsencrypt-acme": ("certificates", "webpki_json"),
    }
    for slug, (feed, kind) in expected_slugs.items():
        src = Source.query.filter_by(slug=slug).first()
        assert src is not None, f"Missing seeded source {slug}"
        assert src.feed == feed
        assert src.kind == kind
        assert slug in SOURCE_PROFILES
        tags = get_source_dependency_tags(slug)
        assert tags["operator_org"]
        assert tags["infra_cluster"]

    ukob = Source.query.filter_by(slug="uk-open-banking").first()
    assert ukob.discovery_url is None
    assert ukob.jwks_url == "https://keystore.openbanking.org.uk/keystore/openbanking.jwks"


def test_jwks_only_source_uk_open_banking_and_short_overlap(app):
    app.config["COLLECT_OIDC_CONFIRM_POLLS"] = 1
    source = Source.query.filter_by(slug="uk-open-banking").first()
    assert source is not None
    assert source.discovery_url is None

    k1 = _fake_rsa_jwk("ob-1", 10, bits=2048, alg="PS256")
    k2 = _fake_rsa_jwk("ob-2", 11, bits=2048, alg="PS256")
    state = {"keys": [k1], "etag": '"ob-v1"'}

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == source.jwks_url
        if request.headers.get("If-None-Match") == state["etag"]:
            return httpx.Response(
                304, headers={"ETag": state["etag"], "Cache-Control": "public, max-age=3600"}
            )
        return httpx.Response(
            200,
            text=json.dumps({"keys": state["keys"]}),
            headers={"ETag": state["etag"], "Cache-Control": "public, max-age=3600"},
        )

    t0 = datetime(2026, 12, 1, 10, 0, 0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        run1 = collect_oidc_source(source, client=mock_client, force=True, now=t0)
        assert run1.outcome == "ok_baseline"
        assert run1.discovery_snapshot_id is None

        # Add k2 at t1
        t1 = t0 + timedelta(hours=2)
        state["keys"] = [k1, k2]
        state["etag"] = '"ob-v2"'
        run2 = collect_oidc_source(source, client=mock_client, force=True, now=t1)
        assert run2.outcome == "ok_changed"

        # Retire k1 only 10 minutes later (< cache_max_age 3600s) -> short overlap watch
        t2 = t1 + timedelta(minutes=10)
        state["keys"] = [k2]
        state["etag"] = '"ob-v3"'
        run3 = collect_oidc_source(source, client=mock_client, force=True, now=t2)
        assert run3.outcome == "ok_changed"
        assert run3.diff_summary["co_publication_seconds"] == 600.0
        assert run3.diff_summary["cache_max_age"] == 3600

        ev = Event.query.filter_by(fetch_run_id=run3.id).first()
        assert ev is not None
        assert ev.significance == "watch"
        assert any("overlap" in r.lower() for r in ev.diff_data["detector_reasons"])


def test_oidc_discovery_alg_diff_opens_draft_event_even_on_jwks_304(app):
    source = Source.query.filter_by(slug="govuk-one-login").first()
    assert source is not None

    k1 = _fake_rsa_jwk("gov-1", 21, bits=2048, alg="RS256")
    disc_state = {
        "issuer": "https://oidc.account.gov.uk/",
        "jwks_uri": "https://oidc.account.gov.uk/.well-known/jwks.json",
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
        "dpop_signing_alg_values_supported": ["ES256"],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == source.discovery_url:
            return httpx.Response(200, text=json.dumps(disc_state))
        if str(request.url) == disc_state["jwks_uri"]:
            if request.headers.get("If-None-Match") == '"gov-jwks-1"':
                return httpx.Response(304, headers={"ETag": '"gov-jwks-1"'})
            return httpx.Response(
                200,
                text=json.dumps({"keys": [k1]}),
                headers={"ETag": '"gov-jwks-1"', "Cache-Control": "max-age=900"},
            )
        return httpx.Response(404)

    t0 = datetime(2026, 12, 1, 10, 0, 0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        run1 = collect_oidc_source(source, client=mock_client, force=True, now=t0)
        assert run1.outcome == "ok_baseline"
        assert Event.query.count() == 0

        # Discovery drops RS256 and adds ES384 while JWKS stays 304 Not Modified
        disc_state["id_token_signing_alg_values_supported"] = ["ES256", "ES384"]
        t1 = t0 + timedelta(minutes=30)
        run2 = collect_oidc_source(source, client=mock_client, force=True, now=t1)
        assert run2.outcome == "ok_changed"
        assert run2.http_status == 304
        assert run2.diff_summary is not None
        disc_diff = run2.diff_summary["discovery_diff"]
        assert disc_diff["has_changes"] is True
        id_tok_change = disc_diff["fields"]["id_token_signing_alg_values_supported"]
        assert id_tok_change["removed"] == ["RS256"]
        assert id_tok_change["added"] == ["ES384"]

        ev = Event.query.filter_by(fetch_run_id=run2.id).first()
        assert ev is not None
        assert ev.significance == "watch"  # dropped entire RSA family from discovery
        assert ev.before_snapshot_id == run1.discovery_snapshot_id
        assert ev.after_snapshot_id == run2.discovery_snapshot_id


def test_runner_dispatches_all_source_kinds_and_corroboration(app):
    from apps.collector.runner import collect_sources
    from tests.test_ssh_kex import FakeSSHSocket, build_kexinit_packet

    # Enable only one of each kind for this dispatch test
    for s in Source.query.all():
        s.enabled = s.slug in ("uk-open-banking", "github-ssh", "letsencrypt-acme")

    k1 = _fake_rsa_jwk("ob-run-1", 31, bits=2048, alg="PS256")
    acme_payload = {
        "newAccount": "https://acme-v02.api.letsencrypt.org/acme/new-acct",
        "newNonce": "https://acme-v02.api.letsencrypt.org/acme/new-nonce",
        "newOrder": "https://acme-v02.api.letsencrypt.org/acme/new-order",
        "meta": {"profiles": {"classic": "https://letsencrypt.org/docs/profiles#classic"}},
    }

    def http_handler(request: httpx.Request) -> httpx.Response:
        if "openbanking" in str(request.url):
            return httpx.Response(200, text=json.dumps({"keys": [k1]}))
        if "letsencrypt" in str(request.url):
            return httpx.Response(200, text=json.dumps(acme_payload))
        return httpx.Response(404)

    ssh_wire = b"SSH-2.0-babeld-test\r\n" + build_kexinit_packet(
        kex=["mlkem768x25519-sha256", "curve25519-sha256"],
        host_keys=["ssh-ed25519", "rsa-sha2-512"],
        ciphers=["chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"],
        macs=["hmac-sha2-256-etm@openssh.com"],
    )

    def connect_fn(addr, timeout):
        return FakeSSHSocket(ssh_wire)

    t0 = datetime(2026, 12, 1, 12, 0, 0)
    with httpx.Client(transport=httpx.MockTransport(http_handler)) as mock_client:
        runs = collect_sources(force=True, client=mock_client, now=t0, connect_fn=connect_fn)

    assert len(runs) == 3
    outcomes_by_slug = {r.source.slug: r.outcome for r in runs}
    assert outcomes_by_slug == {
        "uk-open-banking": "ok_baseline",
        "github-ssh": "ok_baseline",
        "letsencrypt-acme": "ok_baseline",
    }


T0 = datetime(2026, 12, 1, 10, 0, 0)


def test_next_due_honours_max_age_within_the_minimum_and_the_registry_cap():
    hour = timedelta(hours=1)
    # Without a registry cap a long cache lifetime is honoured up to six hours.
    assert compute_next_due(T0, 900, 86400) == T0 + 6 * hour
    assert compute_next_due(T0, 900, 86400, 3600) == T0 + hour
    assert compute_next_due(T0, 900, 1800, 3600) == T0 + timedelta(minutes=30)
    # Never faster than the minimum, whatever the cache header or the cap says.
    assert compute_next_due(T0, 900, 60, 3600) == T0 + timedelta(minutes=15)
    assert compute_next_due(T0, 7200, 86400, 3600) == T0 + 2 * hour
    assert compute_next_due(T0, 900, None, 3600) == T0 + timedelta(minutes=15)


def test_large_identity_provider_with_a_long_cache_lifetime_is_polled_hourly(app):
    source = Source.query.filter_by(slug="google-oidc").one()
    assert registry_max_interval(source) == 3600
    endpoint = _JwksEndpoint([_fake_rsa_jwk("k1", 1)])
    endpoint.source = source
    source.discovery_url, source.jwks_url = None, "https://www.googleapis.com/oauth2/v3/certs"

    run = endpoint.poll(0)
    assert run.cache_max_age == 21600
    assert run.next_due_at == T0 + timedelta(hours=1)
    assert endpoint.poll(30, force=False) is None
    endpoint.status = 304
    again = endpoint.poll(61, force=False)
    assert (again.outcome, again.http_status) == ("ok_not_modified", 304)
    # A source with no registry cap keeps the six-hour default.
    assert registry_max_interval(Source.query.filter_by(slug="uk-open-banking").one()) is None


class _JwksEndpoint:
    """Offline JWKS-only endpoint whose published key set a test can change between polls."""

    def __init__(self, keys: list[dict], cache_control: str = "public, max-age=21600"):
        self.keys = keys
        self.headers = {"Cache-Control": cache_control}
        self.status = 200
        self.source = Source.query.filter_by(slug="uk-open-banking").one()
        self.client = httpx.Client(transport=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if self.status != 200:
            return httpx.Response(self.status, headers=self.headers)
        return httpx.Response(200, json={"keys": self.keys}, headers=self.headers)

    def poll(self, minutes: int, keys: list[dict] | None = None, force: bool = True):
        if keys is not None:
            self.keys = keys
        return collect_oidc_source(
            self.source, client=self.client, force=force, now=T0 + timedelta(minutes=minutes)
        )

    def key(self, kid: str) -> ObservedKey:
        return ObservedKey.query.filter_by(source_id=self.source.id, kid=kid).one()


def test_key_seen_in_one_poll_only_is_transient_without_event_or_retirement(app):
    k1, k2 = _fake_rsa_jwk("k1", 1), _fake_rsa_jwk("k2", 2)
    endpoint = _JwksEndpoint([k1])
    endpoint.poll(0)

    sighting = endpoint.poll(60, [k1, k2])
    assert sighting.outcome == "ok_changed"
    assert sighting.diff_summary["added"] == []
    assert [k["kid"] for k in sighting.diff_summary["pending_added"]] == ["k2"]
    assert endpoint.key("k2").status == "pending"

    gone = endpoint.poll(120, [k1])
    assert [k["kid"] for k in gone.diff_summary["transient"]] == ["k2"]
    assert gone.diff_summary["added"] == gone.diff_summary["removed"] == []
    assert endpoint.key("k2").status == "transient"
    assert endpoint.key("k2").retired_at is None
    assert endpoint.key("k1").status == "active"
    assert Event.query.count() == 0


def test_removal_is_confirmed_on_second_consecutive_absence(app):
    k1, k2 = _fake_rsa_jwk("k1", 1), _fake_rsa_jwk("k2", 2)
    endpoint = _JwksEndpoint([k1, k2])
    baseline = endpoint.poll(0)

    first_absence = endpoint.poll(60, [k2])
    assert first_absence.diff_summary["removed"] == []
    assert [k["kid"] for k in first_absence.diff_summary["pending_removed"]] == ["k1"]
    assert endpoint.key("k1").status == "active"
    assert endpoint.key("k1").missing_since == T0 + timedelta(minutes=60)
    assert Event.query.count() == 0

    confirmed = endpoint.poll(120)
    assert confirmed.outcome == "ok_changed"
    assert [k["kid"] for k in confirmed.diff_summary["removed"]] == ["k1"]
    retired = endpoint.key("k1")
    assert retired.status == "retired"
    assert retired.retired_at == T0 + timedelta(minutes=60)
    assert retired.missing_since is None
    event = Event.query.one()
    assert event.status == "draft"
    assert event.fetch_run_id == confirmed.id
    assert event.observed_at == T0 + timedelta(minutes=60)
    assert event.before_snapshot_id == baseline.snapshot_id
    assert event.after_snapshot_id == confirmed.snapshot_id
    # Overlap is measured to the first absence, from confirmed state.
    assert confirmed.diff_summary["co_publication_seconds"] == 3600.0


def test_key_reappearing_before_confirmation_clears_missing_state(app):
    k1, k2 = _fake_rsa_jwk("k1", 1), _fake_rsa_jwk("k2", 2)
    endpoint = _JwksEndpoint([k1, k2])
    endpoint.poll(0)
    endpoint.poll(60, [k2])

    back = endpoint.poll(120, [k1, k2])
    flap = back.diff_summary["flap_suppressed"]
    assert [(f["kid"], f["change"]) for f in flap] == [("k1", "removal")]
    assert back.diff_summary["added"] == back.diff_summary["removed"] == []
    key = endpoint.key("k1")
    assert (key.status, key.missing_since, key.missing_count) == ("active", None, 0)
    assert key.retired_at is None
    assert Event.query.count() == 0


def test_pending_change_shortens_next_due_and_304_confirms_addition(app):
    k1, k2 = _fake_rsa_jwk("k1", 1), _fake_rsa_jwk("k2", 2)
    endpoint = _JwksEndpoint([k1])
    interval = timedelta(seconds=endpoint.source.min_interval_seconds)
    baseline = endpoint.poll(0)
    assert baseline.next_due_at == T0 + timedelta(hours=6)

    sighting = endpoint.poll(60, [k1, k2])
    assert sighting.next_due_at == T0 + timedelta(minutes=60) + interval
    assert endpoint.poll(60, force=False) is None

    endpoint.status = 304
    confirmed = endpoint.poll(120)
    assert (confirmed.outcome, confirmed.http_status) == ("ok_changed", 304)
    assert [k["kid"] for k in confirmed.diff_summary["added"]] == ["k2"]
    assert confirmed.next_due_at == T0 + timedelta(minutes=120) + timedelta(hours=6)
    key = endpoint.key("k2")
    assert (key.status, key.seen_count) == ("active", 2)
    assert key.first_seen_at == T0 + timedelta(minutes=60)
    event = Event.query.one()
    assert event.before_snapshot_id == baseline.snapshot_id
    assert event.after_snapshot_id == sighting.snapshot_id
    assert event.diff_data["first_observed_at"] == "2026-12-01T11:00:00Z"


def test_retired_key_reappearing_is_recorded_and_not_a_new_introduction(app):
    app.config["COLLECT_OIDC_CONFIRM_POLLS"] = 1
    k1, k2 = _fake_rsa_jwk("k1", 1), _fake_rsa_jwk("k2", 2)
    endpoint = _JwksEndpoint([k1, k2])
    endpoint.poll(0)
    endpoint.poll(60, [k2])
    assert endpoint.key("k1").status == "retired"

    back = endpoint.poll(120, [k1, k2])
    assert back.diff_summary["added"] == []
    (reappeared,) = back.diff_summary["reappeared"]
    assert reappeared["kid"] == "k1"
    assert reappeared["previous_retired_at"] == "2026-12-01T11:00:00Z"
    key = endpoint.key("k1")
    assert (key.status, key.first_seen_at) == ("active", T0)
    event = Event.query.filter_by(fetch_run_id=back.id).one()
    assert event.significance == "notable"
    assert "retired_key_reappeared" in event.diff_data["detector_codes"]


def test_unknown_and_malformed_keys_are_archived_and_tracked(app):
    app.config["COLLECT_OIDC_CONFIRM_POLLS"] = 1
    k1 = _fake_rsa_jwk("k1", 1)
    malformed = {"kty": "RSA", "kid": "no-modulus", "e": "AQAB"}
    endpoint = _JwksEndpoint([k1, malformed])
    assert endpoint.poll(0).outcome == "ok_baseline"

    novel = {"kty": "XYZ-KEM", "kid": "novel", "alg": "XYZ-1", "blob": ["not", "a", "string"]}
    run = endpoint.poll(60, [k1, malformed, novel])
    assert run.outcome == "ok_changed"
    assert "XYZ-KEM" in Snapshot.query.filter_by(id=run.snapshot_id).one().raw_body
    key = endpoint.key("novel")
    assert key.thumbprint.startswith("unrec:")
    assert (key.kty, key.status) == ("XYZ-KEM", "active")
    assert "blob" not in key.jwk_public_json
    assert endpoint.key("no-modulus").thumbprint.startswith("unrec:")
    event = Event.query.one()
    assert event.significance in ("notable", "watch", "urgent")
    assert "unrecognised_key_type" in event.diff_data["detector_codes"]
    assert event.diff_data["added"][0]["unrecognised"] is True


def test_akp_private_key_is_rejected_and_public_akp_key_is_tracked(app):
    akp = {"kty": "AKP", "kid": "pq-1", "alg": "ML-DSA-65", "pub": "cHVibGljLWtleQ"}
    endpoint = _JwksEndpoint([{**akp, "priv": "synthetic-seed"}])
    leaked = endpoint.poll(0)
    assert leaked.outcome == "error"
    assert "private key material" in leaked.error_message
    assert Snapshot.query.count() == ObservedKey.query.count() == 0

    assert endpoint.poll(60, [akp]).outcome == "ok_baseline"
    key = endpoint.key("pq-1")
    assert (key.kty, key.alg, len(key.thumbprint)) == ("AKP", "ML-DSA-65", 43)
    assert key.jwk_public_json["pub"] == "cHVibGljLWtleQ"


def test_duplicate_thumbprints_are_order_independent(app):
    base = _fake_rsa_jwk("b-kid", 7)
    twin = {**base, "kid": "a-kid", "alg": "PS256"}
    endpoint = _JwksEndpoint([base, twin])
    baseline = endpoint.poll(0)
    (entry,) = baseline.diff_summary["added"]
    assert (entry["kid"], entry["alg"], entry["kids"]) == ("a-kid", "PS256", ["a-kid", "b-kid"])

    reordered = endpoint.poll(60, [twin, base])
    assert reordered.snapshot_id != baseline.snapshot_id
    assert reordered.outcome == "ok_unchanged"
    assert endpoint.key("a-kid").alg == "PS256"
    assert Event.query.count() == 0


def test_error_backoff_grows_honours_retry_after_and_gates_the_next_check(app):
    endpoint = _JwksEndpoint([_fake_rsa_jwk("k1", 1)])
    endpoint.status = 503
    first = endpoint.poll(0)
    assert first.outcome == "error"
    assert first.http_status == 503
    assert first.vantage == "primary"
    assert first.next_due_at == T0 + timedelta(minutes=5)
    assert endpoint.poll(3, force=False) is None

    second = endpoint.poll(5, force=False)
    assert second.next_due_at == T0 + timedelta(minutes=5 + 10)

    endpoint.headers = {"Retry-After": "7200"}
    third = endpoint.poll(15, force=False)
    assert third.next_due_at == T0 + timedelta(minutes=15 + 120)


def test_check_deadline_bounds_the_whole_fetch(app):
    app.config["COLLECT_DEADLINE_SECONDS"] = 0
    run = _JwksEndpoint([_fake_rsa_jwk("k1", 1)]).poll(0)
    assert run.outcome == "error"
    assert "DeadlineExceeded" in run.error_message


def _google_discovery_client(state: dict) -> httpx.Client:
    source = Source.query.filter_by(slug="google-oidc").one()
    jwks_url = "https://www.googleapis.com/oauth2/v3/certs"

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == source.discovery_url:
            return httpx.Response(
                200,
                content=json.dumps({"issuer": state["issuer"], "jwks_uri": jwks_url}).encode(),
                headers={"Date": "Tue, 01 Dec 2026 10:00:00 GMT"},
            )
        if request.headers.get("If-None-Match") == '"v1"':
            return httpx.Response(304, headers={"ETag": '"v1"'})
        return httpx.Response(200, content=state["jwks"], headers={"ETag": '"v1"'})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_issuer_mismatch_is_recorded_and_only_an_issuer_change_drafts_an_event(app):
    source = Source.query.filter_by(slug="google-oidc").one()
    jwks = json.dumps({"keys": [_fake_rsa_jwk("k1", 1)]}).encode()
    state = {"issuer": "https://accounts.google.com/", "jwks": jwks}
    with _google_discovery_client(state) as client:
        matching = collect_oidc_source(source, client=client, force=True, now=T0)
        assert "issuer_mismatch" not in matching.diff_summary

        state["issuer"] = "https://login.example/{tenantid}/v2.0"
        changed = collect_oidc_source(
            source, client=client, force=True, now=T0 + timedelta(hours=1)
        )
        assert changed.outcome == "ok_changed"
        assert changed.diff_summary["issuer_mismatch"] == {
            "expected": "https://accounts.google.com",
            "observed": "https://login.example/{tenantid}/v2.0",
        }
        event = Event.query.one()
        assert event.significance == "notable"
        assert "discovery_issuer_changed" in event.diff_data["detector_codes"]
        assert event.diff_data["discovery_diff"]["issuer"] == {
            "before": "https://accounts.google.com/",
            "after": "https://login.example/{tenantid}/v2.0",
        }

        # A standing mismatch is noted on every check without another event.
        steady = collect_oidc_source(
            source, client=client, force=True, now=T0 + timedelta(hours=2)
        )
        assert steady.outcome == "ok_not_modified"
        assert steady.diff_summary["issuer_mismatch"]["observed"] == state["issuer"]
        assert Event.query.count() == 1


def test_response_bodies_are_stored_as_evidence_only_when_received(app):
    source = Source.query.filter_by(slug="google-oidc").one()
    jwks = b'{"keys": [],  "note": "bytes exactly as served"}'
    state = {"issuer": "https://accounts.google.com", "jwks": jwks}
    with _google_discovery_client(state) as client:
        first = collect_oidc_source(source, client=client, force=True, now=T0)
        second = collect_oidc_source(
            source, client=client, force=True, now=T0 + timedelta(hours=1)
        )

    assert [item.label for item in first.evidence_items] == [
        "http.discovery.body",
        "http.jwks.body",
    ]
    jwks_item = first.evidence_items[1]
    assert jwks_item.blob.data == jwks
    assert jwks_item.meta == {
        "url": "https://www.googleapis.com/oauth2/v3/certs",
        "status": 200,
        "headers": {"ETag": '"v1"'},
    }
    assert first.evidence_items[0].meta["headers"] == {"Date": "Tue, 01 Dec 2026 10:00:00 GMT"}
    assert second.http_status == 304
    assert [item.label for item in second.evidence_items] == ["http.discovery.body"]
