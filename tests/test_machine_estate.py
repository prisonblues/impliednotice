"""Guard tests for Implied Notice's machine-facing estate (SEO, LLM-O, JSON-LD, OG cards)."""

from __future__ import annotations

import io
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from pathlib import Path

from PIL import Image

from apps import db
from apps.models import Event, FetchRun, ObservedKey, Snapshot, Source

TEMPLATES_ROOT = Path(__file__).resolve().parent.parent / "apps" / "templates"
STATIC_IMG_ROOT = Path(__file__).resolve().parent.parent / "apps" / "static" / "img"


def _seed_sample_evidence(app):
    """Create a deterministic snapshot, fetch run, key, and published/draft/archived events."""
    source = Source.query.filter_by(slug="google-oidc").first()
    assert source is not None

    t0 = datetime(2026, 11, 1, 12, 0, 0)
    t1 = datetime(2026, 11, 15, 14, 30, 0)
    t2 = datetime(2026, 11, 15, 16, 0, 0)

    before_snap = Snapshot(
        source_id=source.id,
        kind="jwks",
        sha256="a" * 64,
        raw_body='{"keys": [{"kty": "RSA", "kid": "k1"}]}',
        parsed_json={"keys": [{"kty": "RSA", "kid": "k1"}]},
        key_count=1,
        key_thumbprints=["thumb-before-1"],
        first_seen_at=t0,
        last_seen_at=t1,
    )
    after_snap = Snapshot(
        source_id=source.id,
        kind="jwks",
        sha256="b" * 64,
        raw_body='{"keys": [{"kty": "RSA", "kid": "k1"}, {"kty": "RSA", "kid": "k2"}]}',
        parsed_json={"keys": [{"kty": "RSA", "kid": "k1"}, {"kty": "RSA", "kid": "k2"}]},
        key_count=2,
        key_thumbprints=["thumb-before-1", "thumb-after-2"],
        first_seen_at=t1,
        last_seen_at=t1,
    )
    db.session.add_all([before_snap, after_snap])
    db.session.flush()

    run = FetchRun(
        source_id=source.id,
        checked_at=t1,
        target_url=source.discovery_url or "https://accounts.google.com/.well-known/openid-configuration",
        http_status=200,
        latency_ms=42,
        outcome="ok_changed",
        snapshot_id=after_snap.id,
    )
    key = ObservedKey(
        source_id=source.id,
        thumbprint="thumb-after-2",
        kid="k2",
        kty="RSA",
        alg="RS256",
        use="sig",
        key_size=3072,
        status="active",
        first_seen_at=t1,
        last_seen_at=t1,
        first_snapshot_id=after_snap.id,
        last_snapshot_id=after_snap.id,
        jwk_public_json={"kty": "RSA", "kid": "k2", "alg": "RS256", "use": "sig"},
    )
    published = Event(
        slug="2026-11-15-google-rsa-3072-shift",
        source_id=source.id,
        feed="sign-ins",
        status="published",
        significance="notable",
        title="Google introduced an unannounced RSA-3072 signing key",
        summary="Google added an RSA-3072 signing key alongside existing RSA-2048 keys.",
        body="Observed via RFC 7638 thumbprint diff against prior JWKS baseline.",
        uncertainty_note="No public release note has explained the key-size jump yet.",
        legal_angle="Review token verification limits in supplier identity integrations.",
        official_links=[
            {
                "label": "Google OIDC Docs",
                "url": "https://developers.google.com/identity/openid-connect/openid-connect",
            }
        ],
        before_snapshot_id=before_snap.id,
        after_snapshot_id=after_snap.id,
        observed_at=t1,
        published_at=t1,
        updated_at=t2,
        reviewed_by="secret-reviewer-handle",
    )
    draft = Event(
        slug="2026-11-15-secret-draft-event",
        source_id=source.id,
        feed="sign-ins",
        status="draft",
        significance="urgent",
        title="INTERNAL DRAFT DO NOT LEAK",
        summary="Draft summary that must never appear publicly.",
        observed_at=t1,
        reviewed_by="secret-reviewer-handle",
    )
    archived = Event(
        slug="2026-11-15-secret-archived-event",
        source_id=source.id,
        feed="sign-ins",
        status="archived",
        significance="watch",
        title="ARCHIVED EVENT DO NOT LEAK",
        summary="Archived summary that must never appear publicly.",
        observed_at=t1,
        reviewed_by="secret-reviewer-handle",
    )
    db.session.add_all([run, key, published, draft, archived])
    db.session.commit()
    for row in (source, published, draft, archived):
        db.session.refresh(row)
    return source, published, draft, archived


def _extract_jsonld(html: str) -> dict:
    matches = re.findall(
        r'<script type="application/ld\+json">(.*?)</script>', html, flags=re.DOTALL
    )
    assert len(matches) == 1, f"Expected 1 JSON-LD script block, found {len(matches)}"
    return json.loads(matches[0])


def _assert_no_none_values(obj, path="root"):
    assert obj is not None, f"Unexpected None at {path}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert v is not None, f"Unexpected None value for key {path}.{k}"
            _assert_no_none_values(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_none_values(item, f"{path}[{idx}]")


def _parse_link_headers(resp) -> list[tuple[str, dict[str, str]]]:
    parsed: list[tuple[str, dict[str, str]]] = []
    for raw in resp.headers.getlist("Link"):
        m = re.match(r"^\s*<([^>]+)>(.*)$", raw)
        assert m, f"Malformed Link header: {raw!r}"
        href, rest = m.group(1), m.group(2)
        params = dict(re.findall(r';\s*([a-zA-Z0-9_-]+)="([^"]*)"', rest))
        parsed.append((href, params))
    return parsed


def test_machine_endpoints_status_and_content_types(app, client):
    source, published, _draft, _archived = _seed_sample_evidence(app)

    cases = [
        ("/robots.txt", "text/plain; charset=utf-8"),
        ("/sitemap.xml", "application/xml; charset=utf-8"),
        ("/llms.txt", "text/plain; charset=utf-8"),
        ("/llms-full.txt", "text/plain; charset=utf-8"),
        ("/api/events.json", "application/json; charset=utf-8"),
        ("/favicon.ico", "image/x-icon"),
        (f"/sources/{source.slug}.md", "text/markdown; charset=utf-8"),
        (f"/sources/{source.slug}.json", "application/json; charset=utf-8"),
        (f"/events/{published.slug}.md", "text/markdown; charset=utf-8"),
        (f"/events/{published.slug}.json", "application/json; charset=utf-8"),
    ]

    for path, expected_ct in cases:
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"
        assert resp.content_type == expected_ct, (
            f"{path} content-type was {resp.content_type!r}, expected {expected_ct!r}"
        )

    # Alternate renderings carry noindex and rel="canonical"
    for alt_path, expected_canon in [
        (f"/sources/{source.slug}.md", f"https://impliednotice.com/sources/{source.slug}"),
        (f"/sources/{source.slug}.json", f"https://impliednotice.com/sources/{source.slug}"),
        (f"/events/{published.slug}.md", f"https://impliednotice.com/events/{published.slug}"),
        (f"/events/{published.slug}.json", f"https://impliednotice.com/events/{published.slug}"),
    ]:
        resp = client.get(alt_path)
        assert resp.headers.get("X-Robots-Tag") == "noindex"
        links = _parse_link_headers(resp)
        assert any(
            href == expected_canon and params.get("rel") == "canonical" for href, params in links
        )

    # Missing source / event alternates return 404
    assert client.get("/sources/nonexistent-slug.md").status_code == 404
    assert client.get("/sources/nonexistent-slug.json").status_code == 404
    assert client.get("/events/nonexistent-slug.md").status_code == 404
    assert client.get("/events/nonexistent-slug.json").status_code == 404


def test_http_link_headers_match_target_content_types(app, client):
    source, published, _draft, _archived = _seed_sample_evidence(app)

    for page in ("/", f"/sources/{source.slug}", f"/events/{published.slug}"):
        resp = client.get(page)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        links = _parse_link_headers(resp)
        assert links, f"Expected Link headers on {page}"

        # Every advertised Link header target serves the exact advertised media type
        for href, params in links:
            advertised_type = params.get("type")
            assert advertised_type, f"Missing type param on {href} from {page}"
            target_resp = client.get(href)
            assert target_resp.status_code == 200, f"Link target {href} failed on {page}"
            assert target_resp.mimetype == advertised_type, (
                f"Link target {href} advertised {advertised_type!r} "
                f"but served {target_resp.mimetype!r}"
            )
            # And the same hint appears in <head>
            assert f'href="{href}"' in html

        assert '<a href="/llms.txt" rel="alternate" type="text/plain">Agent guide</a>' in html

    # Source & event detail pages advertise their own .md and .json alternates
    src_hrefs = {href for href, _ in _parse_link_headers(client.get(f"/sources/{source.slug}"))}
    assert f"/sources/{source.slug}.md" in src_hrefs
    assert f"/sources/{source.slug}.json" in src_hrefs

    ev_hrefs = {href for href, _ in _parse_link_headers(client.get(f"/events/{published.slug}"))}
    assert f"/events/{published.slug}.md" in ev_hrefs
    assert f"/events/{published.slug}.json" in ev_hrefs


def test_draft_archived_and_reviewer_never_leak(app, client, tmp_path):
    app.config["OG_IMAGE_CACHE_DIR"] = str(tmp_path)
    _source, published, draft, archived = _seed_sample_evidence(app)

    # Draft & archived events return 404 on every public surface
    for hidden in (draft, archived):
        for url in (
            f"/events/{hidden.slug}",
            f"/events/{hidden.slug}.md",
            f"/events/{hidden.slug}.json",
            f"/og/events/{hidden.slug}.png",
        ):
            assert client.get(url).status_code == 404, f"{url} leaked non-published event"

    # Never present in sitemap, llms.txt, llms-full.txt, api/events.json, or feed.xml
    for index_url in (
        "/sitemap.xml",
        "/llms.txt",
        "/llms-full.txt",
        "/api/events.json",
        "/feed.xml",
    ):
        body = client.get(index_url).get_data(as_text=True)
        assert draft.slug not in body, f"Draft slug leaked in {index_url}"
        assert archived.slug not in body, f"Archived slug leaked in {index_url}"
        assert "INTERNAL DRAFT DO NOT LEAK" not in body
        assert "ARCHIVED EVENT DO NOT LEAK" not in body
        assert "secret-reviewer-handle" not in body

    # Published event JSON & Markdown exclude reviewed_by
    ev_json = client.get(f"/events/{published.slug}.json").get_json()
    assert "reviewed_by" not in ev_json
    assert ev_json["schema_version"] == "impliednotice.event/1"
    assert ev_json["signal_level"] == "1"
    assert ev_json["confirmed_compromise"] is False
    assert ev_json["before_snapshot"]["sha256"] == "a" * 64
    assert ev_json["after_snapshot"]["sha256"] == "b" * 64

    ev_md = client.get(f"/events/{published.slug}.md").get_data(as_text=True)
    assert "secret-reviewer-handle" not in ev_md
    assert published.title in ev_md
    assert "b" * 64 in ev_md

    api_events = client.get("/api/events.json").get_json()
    assert api_events["schema_version"] == "impliednotice.events/1"
    assert api_events["count"] == 1
    assert api_events["events"][0]["slug"] == published.slug
    assert "reviewed_by" not in api_events["events"][0]


def test_robots_and_sitemap_boundaries(app, client):
    source, published, draft, archived = _seed_sample_evidence(app)

    robots = client.get("/robots.txt").get_data(as_text=True)
    assert "Allow: /" in robots
    assert "Disallow: /review/" in robots
    assert "Disallow: /health" in robots
    assert "Disallow: /checks/" in robots
    assert "https://impliednotice.com/llms.txt" in robots
    assert "Sitemap: https://impliednotice.com/sitemap.xml" in robots

    sitemap_resp = client.get("/sitemap.xml")
    root = ET.fromstring(sitemap_resp.get_data(as_text=True))
    ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = [el.text for el in root.findall("sm:url/sm:loc", ns)]

    assert "https://impliednotice.com/" in locs
    assert "https://impliednotice.com/events" in locs
    assert "https://impliednotice.com/methodology" in locs
    assert "https://impliednotice.com/readiness" not in locs
    assert "https://impliednotice.com/about" in locs
    assert f"https://impliednotice.com/sources/{source.slug}" in locs
    assert f"https://impliednotice.com/events/{published.slug}" in locs

    for forbidden in ("/review", "/design-lab", "/checks", "/snapshots", draft.slug, archived.slug):
        assert not any(forbidden in loc for loc in locs), f"Forbidden URL in sitemap: {forbidden}"

    # Verify /events has no fabricated lastmod when there are zero published events
    Event.query.delete()
    db.session.commit()
    root_empty = ET.fromstring(client.get("/sitemap.xml").get_data(as_text=True))
    for url_el in root_empty.findall("sm:url", ns):
        if url_el.find("sm:loc", ns).text == "https://impliednotice.com/events":
            assert url_el.find("sm:lastmod", ns) is None


def test_llms_txt_and_llms_full_facts(app, client):
    source, published, _draft, _archived = _seed_sample_evidence(app)

    llms = client.get("/llms.txt").get_data(as_text=True)
    assert "/api/status.json" in llms
    assert "/api/charts.json" in llms
    assert "/api/events.json" in llms
    assert "/sources/<slug>.md" in llms
    assert "/events/<slug>.md" in llms
    assert "/snapshots/<sha256_prefix>.json" in llms
    assert "/feed.xml" in llms
    assert "Building baseline" in llms
    assert "Confirmed compromise" in llms
    assert "/readiness" not in llms
    assert "/authenticity" in llms
    assert "/glossary" in llms
    assert "/api/anchors.json" in llms
    assert "/api/glossary.json" in llms
    assert "github.com/prisonblues/impliednotice" in llms
    assert "proven secure" in llms.lower()

    llms_full = client.get("/llms-full.txt").get_data(as_text=True)
    assert source.slug in llms_full
    assert published.slug in llms_full
    assert published.title in llms_full


def test_canonical_url_og_and_no_twitter_shadowing(app, client):
    source, published, _draft, _archived = _seed_sample_evidence(app)

    # Canonical & og:url match and strip all query strings
    for raw_url, expected in [
        ("/?sector=state&utm_source=x", "https://impliednotice.com/"),
        (
            f"/sources/{source.slug}?page=1&utm_medium=social",
            f"https://impliednotice.com/sources/{source.slug}",
        ),
        (
            f"/events/{published.slug}?utm_campaign=launch",
            f"https://impliednotice.com/events/{published.slug}",
        ),
    ]:
        html = client.get(raw_url).get_data(as_text=True)
        assert f'<link rel="canonical" href="{expected}">' in html
        assert f'<meta property="og:url" content="{expected}">' in html
        assert '<html lang="en-GB">' in html
        assert '<meta name="theme-color" content="#f7f5f0">' in html
        assert '<meta name="twitter:card" content="summary_large_image">' in html
        assert '<meta property="og:image:type" content="image/png">' in html
        assert "twitter:title" not in html
        assert "twitter:description" not in html
        assert "twitter:image" not in html

    # Event detail sets article OG tags & timestamps
    ev_html = client.get(f"/events/{published.slug}").get_data(as_text=True)
    assert '<meta property="og:type" content="article">' in ev_html
    assert '<meta property="article:published_time" content="2026-11-15T14:30:00Z">' in ev_html
    assert '<meta property="article:modified_time" content="2026-11-15T16:00:00Z">' in ev_html
    assert f"https://impliednotice.com/og/events/{published.slug}.png?v=" in ev_html

    # Optional twitter:site only appears when configured
    assert "twitter:site" not in ev_html
    app.config["TWITTER_SITE"] = "@impliednotice"
    ev_html_with_site = client.get(f"/events/{published.slug}").get_data(as_text=True)
    assert '<meta name="twitter:site" content="@impliednotice">' in ev_html_with_site

    # Static audit: zero templates anywhere emit twitter:title / description / image
    for tpl in TEMPLATES_ROOT.rglob("*.html"):
        text = tpl.read_text(encoding="utf-8")
        for forbidden in ("twitter:title", "twitter:description", "twitter:image"):
            assert forbidden not in text, f"{forbidden} found in {tpl}"


def test_jsonld_graphs_valid_and_clean(app, client):
    source, published, _draft, _archived = _seed_sample_evidence(app)

    # Homepage: WebSite + Person + Dataset
    home_graph = _extract_jsonld(client.get("/").get_data(as_text=True))
    _assert_no_none_values(home_graph)
    assert home_graph["@context"] == "https://schema.org"
    home_types = {node["@type"] for node in home_graph["@graph"]}
    assert {"WebSite", "Person", "Dataset"} <= home_types
    assert "Service" not in home_types
    dataset = next(n for n in home_graph["@graph"] if n["@type"] == "Dataset")
    assert "DORA Article 6" not in dataset["keywords"]
    assert dataset["subjectOf"] == {
        "@type": "SoftwareSourceCode",
        "codeRepository": "https://github.com/prisonblues/impliednotice",
    }
    website = next(n for n in home_graph["@graph"] if n["@type"] == "WebSite")
    assert website["name"] == app.config["BRAND_NAME"]
    assert "alternateName" not in website
    assert website["inLanguage"] == "en-GB"

    # Source page: WebSite + Person + Dataset + BreadcrumbList
    src_graph = _extract_jsonld(client.get(f"/sources/{source.slug}").get_data(as_text=True))
    _assert_no_none_values(src_graph)
    src_types = {node["@type"] for node in src_graph["@graph"]}
    assert {"WebSite", "Person", "Dataset", "BreadcrumbList"} <= src_types

    # Event page: WebSite + Person + TechArticle + BreadcrumbList
    ev_graph = _extract_jsonld(client.get(f"/events/{published.slug}").get_data(as_text=True))
    _assert_no_none_values(ev_graph)
    ev_types = {node["@type"] for node in ev_graph["@graph"]}
    assert {"WebSite", "Person", "TechArticle", "BreadcrumbList"} <= ev_types
    article = next(n for n in ev_graph["@graph"] if n["@type"] == "TechArticle")
    assert article["headline"] == published.title
    assert article["isAccessibleForFree"] is True
    assert article["datePublished"] == "2026-11-15T14:30:00Z"
    assert article["dateModified"] == "2026-11-15T16:00:00Z"
    assert len(article["citation"]) >= 3

def test_pillow_og_cards_and_favicons(app, client, tmp_path):
    app.config["OG_IMAGE_CACHE_DIR"] = str(tmp_path)
    source, published, _draft, _archived = _seed_sample_evidence(app)

    og_urls = [
        "/og/brand.png",
        "/og/methodology.png",
        f"/og/sources/{source.slug}.png",
        f"/og/events/{published.slug}.png",
    ]
    for url in og_urls:
        resp = client.get(url)
        assert resp.status_code == 200, f"{url} returned {resp.status_code}"
        assert resp.mimetype == "image/png"
        assert "max-age=86400" in resp.headers.get("Cache-Control", "")
        with Image.open(io.BytesIO(resp.data)) as img:
            assert img.size == (1200, 630), f"{url} had dimensions {img.size}"

    # Verify disk cache hit works cleanly on second fetch
    second = client.get(f"/og/events/{published.slug}.png")
    assert second.status_code == 200
    assert len(second.data) > 1000

    assert client.get("/og/sources/does-not-exist.png").status_code == 404
    assert client.get("/og/readiness.png").status_code == 404

    # Generated favicons have exact expected sizes
    with Image.open(STATIC_IMG_ROOT / "favicon-32.png") as fav32:
        assert fav32.size == (32, 32)
    with Image.open(STATIC_IMG_ROOT / "apple-touch-icon.png") as apple:
        assert apple.size == (180, 180)
    with Image.open(STATIC_IMG_ROOT / "favicon.ico") as ico:
        assert ico.format == "ICO"

    # Also test event with no modified > published omits article:modified_time cleanly
    pub2 = Event(
        slug="2026-11-16-same-time-event",
        source_id=source.id,
        feed="sign-ins",
        status="published",
        significance="routine",
        title="Routine rotation with equal timestamps",
        summary="Routine rollover observed.",
        observed_at=datetime(2026, 11, 16, 10, 0, 0),
        published_at=datetime(2026, 11, 16, 10, 0, 0),
        updated_at=datetime(2026, 11, 16, 10, 0, 0) - timedelta(seconds=1),
    )
    db.session.add(pub2)
    db.session.commit()
    html2 = client.get(f"/events/{pub2.slug}").get_data(as_text=True)
    assert "article:published_time" in html2
    assert "article:modified_time" not in html2


def test_confirmed_notice_remains_separate_from_signal(app, client):
    event = Event(
        slug="provider-disclosed-compromise",
        feed="sign-ins",
        status="published",
        significance="confirmed",
        title="Provider disclosed signing-key theft",
        summary="A public provider disclosure describes the affected signing key.",
        official_links=[{"label": "Disclosure", "url": "https://example.org/disclosure"}],
    )
    db.session.add(event)
    db.session.commit()
    slug = event.slug

    mirror = client.get(f"/events/{slug}.json").get_json()
    assert mirror["signal_level"] is None
    assert mirror["confirmed_compromise"] is True
    assert "Confirmed compromise" in client.get(f"/events/{slug}.md").text
    assert "Confirmed compromise" in client.get("/llms-full.txt").text
    assert client.get("/api/events.json").get_json()["events"][0]["signal_level"] is None
