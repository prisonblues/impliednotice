import base64
import hashlib
import importlib
import re
import zlib
from datetime import timedelta
from xml.etree import ElementTree

from sqlalchemy import event

from apps import config as config_module
from apps import db
from apps.models import (
    Event,
    EvidenceBlob,
    EvidenceItem,
    FetchRun,
    ObservedKey,
    Snapshot,
    Source,
    utcnow,
)
from apps.public import evidence_routes


def test_public_pages_render_and_respect_brand_config(app, client):
    app.config["BRAND_NAME"] = "CustomBrandWatch"
    app.config["SITE_DOMAIN"] = "customwatch.example"

    for path in (
        "/",
        "/sources/google-oidc",
        "/checks",
        "/events",
        "/methodology",
        "/authenticity",
        "/glossary",
        "/about",
        "/feed.xml",
        "/api/status.json",
        "/api/anchors.json",
        "/api/glossary.json",
        "/health",
    ):
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"

    home = client.get("/").get_data(as_text=True)
    assert "CustomBrandWatch" in home
    assert "Legal Readiness" not in home
    assert "https://github.com/prisonblues/impliednotice" in home

    assert client.get("/readiness").status_code == 404
    assert client.get("/design-lab/").status_code == 404
    assert client.get("/static/js/design-lab-charts.js").status_code == 404

    about = client.get("/about").get_data(as_text=True)
    assert "https://github.com/prisonblues/impliednotice" in about
    assert "/authenticity" in about
    assert "https://fo.ls" in about
    assert "as available" in about
    assert "/readiness" not in about

    methodology = client.get("/methodology").get_data(as_text=True)
    assert "/authenticity" in methodology

    glossary_html = client.get("/glossary").get_data(as_text=True)
    assert 'id="ml-kem"' in glossary_html
    assert 'id="jwks"' in glossary_html
    assert 'id="nums"' in glossary_html
    assert 'id="opaque-seed"' in glossary_html
    assert 'id="secp256k1"' in glossary_html
    assert 'id="dual-ec-drbg"' in glossary_html
    assert 'id="structured-lattice"' in glossary_html
    assert 'id="sha-3"' in glossary_html
    assert "Symmetric Cipher" in glossary_html
    assert "NUMS / Rigid" in glossary_html
    assert "Opaque seed" in glossary_html

    glossary_api = client.get("/api/glossary.json")
    assert glossary_api.status_code == 200
    assert glossary_api.headers.get("Cache-Control") == "public, max-age=3600"
    g_data = glossary_api.get_json()
    assert len(g_data["categories"]) == 8
    assert len(g_data["tags"]) == 6
    by_slug = {e["slug"]: e for e in g_data["entries"]}
    assert by_slug["ml-kem"]["url"] == "/glossary#ml-kem"
    assert "pqc" in by_slug["ml-kem"]["tags"]
    assert "structured-lattice" in by_slug["ml-kem"]["tags"]
    assert "nums" in by_slug["ml-kem"]["tags"]
    assert "opaque-seed" in by_slug["ecdsa"]["tags"]
    assert "nums" in by_slug["x25519"]["tags"]
    assert "nums" in by_slug["eddsa"]["tags"]
    assert "nums" in by_slug["aes-gcm"]["tags"]
    assert "nums" in by_slug["secp256k1"]["tags"]
    assert "hash-based" in by_slug["slh-dsa"]["tags"]
    assert by_slug["bits"]["category"] == "concept"

    state_only = client.get("/?sector=state").get_data(as_text=True)
    assert "GOV.UK One Login" in state_only
    assert "GitLab SSH" not in state_only

    non_western = client.get("/?region=non-western").get_data(as_text=True)
    assert "GOV.UK One Login" not in non_western
    assert "Singapore" in non_western or "Alibaba" in non_western or "Israel" in non_western

    empty_combo = client.get("/?sector=research&region=non-western").get_data(as_text=True)
    assert "No live authorities match this filter combination yet." in empty_combo


def test_review_edge_auth_and_publish_flow(app, client):
    # Enforced edge-auth rejects missing/wrong headers
    resp = client.get("/review/", headers={"X-Enforce-Edge-Auth": "1"})
    assert resp.status_code == 403

    resp = client.get(
        "/review/",
        headers={
            "X-Enforce-Edge-Auth": "1",
            "Remote-User": "rich",
            "X-Edge-Auth": "wrong-secret",
        },
    )
    assert resp.status_code == 403

    # Valid proof header + Remote-User succeeds
    resp = client.get(
        "/review/",
        headers={
            "X-Enforce-Edge-Auth": "1",
            "Remote-User": "rich",
            "X-Edge-Auth": "test-edge-secret",
        },
    )
    assert resp.status_code == 200
    assert "rich" in resp.get_data(as_text=True)

    # Create a draft event and publish it
    src = Source.query.filter_by(slug="google-oidc").first()
    ev = Event(
        slug="2026-12-01-google-test",
        source_id=src.id,
        feed="sign-ins",
        status="draft",
        significance="routine",
        title="Google published a new RSA-2048 signing key",
        summary="Google published a new RSA-2048 signing key and retained the existing key.",
        uncertainty_note="History is still too short to judge the rotation schedule.",
        observed_at=utcnow(),
    )
    db.session.add(ev)
    db.session.commit()

    # Draft is not visible publicly
    assert client.get(f"/events/{ev.slug}").status_code == 404

    # Routine drafts stay out of the main review queue (collapsed separately)
    review_html = client.get(
        "/review/",
        headers={
            "X-Enforce-Edge-Auth": "1",
            "Remote-User": "rich",
            "X-Edge-Auth": "test-edge-secret",
        },
    ).get_data(as_text=True)
    assert "Drafts Awaiting Review (0)" in review_html
    assert "Routine observations not queued for review (1)" in review_html

    # Publish via review endpoint
    pub = client.post(
        f"/review/events/{ev.id}",
        data={
            "title": ev.title,
            "summary": ev.summary,
            "body": "Verified via RFC 7638 thumbprints.",
            "uncertainty_note": ev.uncertainty_note,
            "legal_angle": "Routine rotation; no supplier action needed.",
            "feed": "sign-ins",
            "significance": "routine",
            "official_links": "Google Guidance | https://developers.google.com/identity/gsi/web/guides/verify-google-id-token",
            "action": "publish",
        },
        follow_redirects=True,
    )
    assert pub.status_code == 200

    # Now publicly visible and present in Atom feed
    card = client.get(f"/events/{ev.slug}")
    assert card.status_code == 200
    card_html = card.get_data(as_text=True)
    assert "Google published a new RSA-2048 signing key" in card_html
    assert "Routine rotation; no supplier action needed." in card_html
    assert "/readiness" not in card_html

    feed = client.get("/feed.xml").get_data(as_text=True)
    assert ev.slug in feed


def _published_event(slug: str, **fields) -> Event:
    event = Event(
        slug=slug,
        feed="sign-ins",
        status="published",
        significance="notable",
        title=fields.pop("title", f"Card {slug}"),
        summary=fields.pop("summary", "Summary."),
        observed_at=utcnow(),
        published_at=utcnow(),
        **fields,
    )
    db.session.add(event)
    db.session.commit()
    return event


def test_listing_pages_reject_out_of_range_pages(client):
    assert client.get("/checks").status_code == 200
    assert client.get("/checks?page=1").status_code == 200
    for query in ("page=0", "page=2", "page=10001", "page=-1", "page=x", "outcome=bogus",
                  "source=no-such-source"):
        assert client.get(f"/checks?{query}").status_code == 404, query
    assert client.get("/sources/google-oidc?page=2").status_code == 404
    assert client.get("/events?page=2").status_code == 404
    assert client.get("/events?feed=bogus").status_code == 404


def test_published_event_listings_are_paginated(client):
    for n in range(27):
        _published_event(f"card-{n:02d}")
    first = client.get("/events")
    assert first.headers["Cache-Control"] == "public, max-age=60"
    assert first.text.count('<article class="event-card') == 25
    assert "Page 1 of 2" in first.text
    assert client.get("/events?page=2").text.count('<article class="event-card') == 2
    assert client.get("/events?page=3").status_code == 404

    api = client.get("/api/events.json?limit=10").get_json()
    assert (api["count"], api["total"], api["limit"]) == (10, 27, 10)
    assert api["next_url"].endswith("/api/events.json?page=2&limit=10")
    assert client.get("/api/events.json?limit=99999").get_json()["limit"] == 200
    assert client.get("/api/events.json?page=4&limit=10").status_code == 404
    assert client.get("/api/events.json?limit=0").status_code == 400


def test_atom_feed_is_valid_and_edited_cards_resurface(client):
    atom = "{http://www.w3.org/2005/Atom}"
    older = _published_event("older-card", title="Keys & <tags> \x0b\x1f rotated")
    newer = _published_event("newer-card")
    older.published_at = utcnow() - timedelta(days=3)
    newer.published_at = utcnow() - timedelta(days=1)
    db.session.commit()
    edited_at = utcnow().replace(microsecond=0) + timedelta(hours=1)
    db.session.execute(
        db.update(Event).where(Event.id == older.id).values(updated_at=edited_at)
    )
    db.session.commit()

    root = ElementTree.fromstring(client.get("/feed.xml").data)
    assert root.find(f"{atom}author/{atom}name").text == "Rich Folsom"
    entries = root.findall(f"{atom}entry")
    assert [entry.find(f"{atom}id").text.rsplit("/", 1)[1] for entry in entries] == [
        "older-card",
        "newer-card",
    ]
    assert entries[0].find(f"{atom}title").text == "Keys & <tags>  rotated"
    assert entries[0].find(f"{atom}updated").text == edited_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert root.find(f"{atom}updated").text == entries[0].find(f"{atom}updated").text


def test_snapshot_prefix_ambiguity_and_shared_addresses(client):
    google = Source.query.filter_by(slug="google-oidc").one()
    other = Source.query.filter(Source.id != google.id).first()
    first, second = "abcdef12" + "0" * 56, "abcdef12" + "f" * 56
    db.session.add_all(
        [
            Snapshot(source_id=google.id, kind="jwks", sha256=first, raw_body='{"n":1}'),
            Snapshot(source_id=google.id, kind="jwks", sha256=second, raw_body='{"n":2}'),
            Snapshot(source_id=other.id, kind="jwks", sha256=second, raw_body='{"n":2}'),
        ]
    )
    db.session.commit()

    ambiguous = client.get("/snapshots/abcdef12")
    assert ambiguous.status_code == 300
    assert first in ambiguous.text and second in ambiguous.text
    conflict = client.get("/snapshots/abcdef12.json")
    assert conflict.status_code == 409
    assert {item["sha256"] for item in conflict.get_json()["candidates"]} == {first, second}
    assert client.get("/snapshots/abcdef13").status_code == 404
    assert client.get("/snapshots/abcdef12f.json").data == b'{"n":2}'

    shared = client.get(f"/snapshots/{second}")
    assert shared.status_code == 200
    assert "Same address also archived under" in shared.text
    assert other.name in shared.text
    assert client.get(f"/snapshots/{second}?source={other.slug}").status_code == 200
    assert client.get(f"/snapshots/{second}?source=no-such-source").status_code == 404

    raw = client.get(f"/snapshots/{first}.json")
    assert raw.data == b'{"n":1}'
    assert raw.headers["Cache-Control"] == "public, max-age=31536000, immutable"
    assert "immutable" not in client.get("/snapshots/abcdef120.json").headers["Cache-Control"]
    revalidated = client.get(
        f"/snapshots/{first}.json", headers={"If-None-Match": raw.headers["ETag"]}
    )
    assert revalidated.status_code == 304
    page = client.get(f"/snapshots/{first}")
    assert client.get(
        f"/snapshots/{first}", headers={"If-None-Match": page.headers["ETag"]}
    ).status_code == 304


def test_large_snapshot_is_truncated_inline(client, monkeypatch):
    monkeypatch.setattr(evidence_routes, "SNAPSHOT_INLINE_LIMIT", 40)
    source = Source.query.filter_by(slug="google-oidc").one()
    body = '{"tail": "' + "x" * 200 + 'END-OF-DOCUMENT"}'
    address = hashlib.sha256(body.encode()).hexdigest()
    db.session.add(Snapshot(source_id=source.id, kind="jwks", sha256=address, raw_body=body))
    db.session.commit()
    page = client.get(f"/snapshots/{address}").text
    assert "END-OF-DOCUMENT" not in page
    assert "Download the complete JSON" in page
    assert client.get(f"/snapshots/{address}.json").data == body.encode()


def test_homepage_never_shows_raw_exception_text(client):
    source = Source.query.filter_by(slug="google-oidc").one()
    messages = {
        "gaierror: [Errno -2] internal-resolver.lan": "Name resolution failed",
        "DeadlineExceeded: budget for 10.0.0.7": "Check exceeded its time budget",
        "OSError: [Errno 113] route to 10.0.0.8": "Network error",
        "SomeNewError: secret-token-abc": "Collection failed",
    }
    for message in messages:
        db.session.add(
            FetchRun(
                source_id=source.id,
                target_url=source.discovery_url,
                outcome="error",
                error_message=message,
            )
        )
    db.session.commit()
    home = client.get("/").text
    for message, label in messages.items():
        assert label in home
        assert message.partition(": ")[2] not in home
    for path in ("/api/status.json", "/api/charts.json", "/llms-full.txt",
                 "/sources/google-oidc.md", "/sources/google-oidc.json"):
        assert "internal-resolver" not in client.get(path).text, path


def test_markdown_mirror_neutralises_a_hostile_kid(client):
    source = Source.query.filter_by(slug="google-oidc").one()
    hostile = "k`id|[click](https://evil.example)<script>\n## Injected heading\n| a | b |"
    db.session.add(
        ObservedKey(
            source_id=source.id,
            thumbprint="t" * 43,
            kid=hostile + "x" * 150,
            kty="RSA",
            jwk_public_json={},
        )
    )
    db.session.commit()
    markdown = client.get(f"/sources/{source.slug}.md").text
    row = next(line for line in markdown.splitlines() if "t" * 43 in line)
    assert "## Injected heading" not in markdown.replace(row, "")
    assert not any(line.startswith("## Injected") for line in markdown.splitlines())
    assert r"k\`id\|\[click\](https://evil.example)\<script\>" in row
    assert len(re.findall(r"(?<!\\)\|", row)) == 8
    assert "x" * 100 not in row


def test_check_page_lists_evidence_and_download_carries_digest(client):
    source = Source.query.filter_by(slug="google-oidc").one()
    payload = b"<html><script>alert(1)</script>\x00\xff raw bytes"
    address = hashlib.sha256(payload).hexdigest()
    run = FetchRun(
        source_id=source.id, target_url=source.discovery_url, outcome="ok_baseline",
        vantage="lon-1",
    )
    blob = EvidenceBlob(sha256=address, size_bytes=len(payload), data_zlib=zlib.compress(payload))
    db.session.add_all([run, blob])
    db.session.flush()
    db.session.add(
        EvidenceItem(
            fetch_run_id=run.id, source_id=source.id, blob_id=blob.id, label="http.body",
            content_type="text/html", meta={"request_url": "https://accounts.example/jwks"},
        )
    )
    db.session.commit()

    check = client.get(f"/checks/{run.id}").text
    assert "http.body" in check and address in check and "lon-1" in check
    assert "https://accounts.example/jwks" in check

    download = client.get(f"/evidence/{address}")
    assert download.data == payload
    digest = base64.b64encode(hashlib.sha256(payload).digest()).decode()
    assert download.headers["Content-Digest"] == f"sha-256=:{digest}:"
    assert download.headers["Content-Type"] == "application/octet-stream"
    assert download.headers["Content-Disposition"].startswith("attachment")
    assert "immutable" in download.headers["Cache-Control"]
    assert client.get(f"/evidence/{address[:32]}").status_code == 404
    assert client.get(f"/evidence/{'0' * 64}").status_code == 404
    assert "Disallow: /evidence/" in client.get("/robots.txt").text
    assert "/evidence/" not in client.get("/sitemap.xml").text


def test_hot_endpoints_use_a_fixed_number_of_queries(app, client):
    source = Source.query.filter_by(slug="google-oidc").one()
    for outcome in ("ok_baseline", "ok_unchanged", "error"):
        db.session.add(
            FetchRun(source_id=source.id, target_url=source.discovery_url, outcome=outcome)
        )
    db.session.commit()
    statements = []
    event.listen(db.engine, "before_cursor_execute", lambda *args: statements.append(args[2]))
    assert client.get("/api/status.json").status_code == 200
    assert Source.query.filter_by(enabled=True).count() > 20
    assert len(statements) < 15, len(statements)
    assert not any("raw_body" in statement for statement in statements)


def test_payload_cache_ignores_unknown_query_parameters(app, client):
    app.config["PAYLOAD_CACHE_SECONDS"] = 60
    for query in ("", "?utm_source=a", "?utm_source=b&x=1", "?sector=bogus1", "?sector=bogus2"):
        assert client.get(f"/{query}").status_code == 200
        assert client.get(f"/api/status.json{query}").status_code == 200
        assert client.get(f"/api/charts.json{query}").status_code == 200
    keys = {key for key in app.extensions["payload_cache"] if key[0] != "count"}
    assert keys == {
        ("index", ("", "", "")),
        ("index", ("unknown", "", "")),
        ("status", ()),
        ("charts", (None,)),
        ("totals", ()),
    }
    assert client.get("/api/charts.json?source=no-such-source").status_code == 404

    first = client.get("/api/status.json").get_json()["generated_at"]
    db.session.add(Source(slug="late", name="Late", operator="Late", feed="dnssec", kind="x"))
    db.session.commit()
    cached = client.get("/api/status.json").get_json()
    assert cached["generated_at"] == first
    assert "late" not in {item["slug"] for item in cached["sources"]}


def test_brand_and_repo_settings_follow_the_environment(app, client, monkeypatch):
    monkeypatch.setenv("BASE_URL", "http://preview.lan:8074/")
    monkeypatch.setenv("SITE_DOMAIN", "preview.lan")
    monkeypatch.setenv("BRAND_NAME", "Preview Notice")
    monkeypatch.delenv("REPO_URL", raising=False)
    reloaded = importlib.reload(config_module)
    try:
        assert reloaded.Config.BASE_URL == "http://preview.lan:8074"
        assert reloaded.Config.SITE_DOMAIN == "preview.lan"
        assert reloaded.Config.BRAND_NAME == "Preview Notice"
        assert reloaded.Config.REPO_URL == "https://github.com/prisonblues/impliednotice"
    finally:
        monkeypatch.undo()
        importlib.reload(config_module)

    app.config["REPO_URL"] = ""
    for path in ("/", "/about", "/authenticity", "/llms.txt"):
        page = client.get(path).text
        assert "github.com/prisonblues" not in page, path
        assert "View the source repository" not in page
