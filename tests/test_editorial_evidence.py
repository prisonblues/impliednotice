import base64
from hashlib import sha256

from apps import db
from apps.models import Event, FetchRun, Snapshot, Source


def test_confirmed_compromise_requires_a_disclosure_to_publish(client):
    title = "Provider discloses theft of a signing key"
    created = client.post(
        "/review/events/new",
        data={"title": title, "summary": "A signing key was stolen.", "significance": "confirmed"},
    )
    assert created.status_code == 302
    event = Event.query.filter_by(title=title).one()
    public_path = f"/events/{event.slug}"
    assert client.get(public_path).status_code == 404

    edit_path = created.location
    rejected = client.post(edit_path, data={"action": "publish", "official_links": "https://"})
    assert rejected.status_code == 400
    assert "Provide an official disclosure URL" in rejected.get_data(as_text=True)
    assert client.get(public_path).status_code == 404

    published = client.post(
        edit_path,
        data={
            "action": "publish",
            "official_links": "Provider disclosure | https://operator.example/security/advisory",
        },
    )
    assert published.status_code == 302
    assert client.get(public_path).status_code == 200
    assert 'term="confirmed-compromise"' in client.get("/feed.xml").get_data(as_text=True)
    assert client.post(edit_path, data={"action": "save", "official_links": ""}).status_code == 400


def test_legacy_snapshot_download_uses_the_digest_of_its_bytes(client):
    source = Source.query.filter_by(kind="dnssec_doh").first()
    data = '{"zone":"example","note":"résolveur"}'
    address = "f" * 64
    snap = Snapshot(source_id=source.id, kind="dnssec", sha256=address, raw_body=data)
    db.session.add(snap)
    db.session.commit()

    expected = sha256(data.encode("utf-8"))
    path = f"/snapshots/{address}"
    raw = client.get(f"{path}.json")
    assert raw.status_code == 200
    assert raw.data == data.encode("utf-8")
    digest = base64.b64encode(expected.digest()).decode("ascii")
    assert raw.headers["Content-Digest"] == f"sha-256=:{digest}:"

    detail = client.get(path).get_data(as_text=True)
    assert "Legacy archive address" in detail
    assert address in detail
    assert expected.hexdigest() in detail
    assert client.get("/snapshots/________.json").status_code == 404


def test_public_checks_show_failure_category_without_internal_details(client):
    source = Source.query.filter_by(slug="google-oidc").one()
    run = FetchRun(
        source_id=source.id,
        target_url=source.discovery_url,
        outcome="error",
        error_message="ReadTimeout: private upstream error details",
    )
    db.session.add(run)
    db.session.commit()
    for path in (f"/checks/{run.id}", "/checks", f"/sources/{source.slug}"):
        page = client.get(path)
        assert page.status_code == 200
        assert "Response timed out" in page.text
        assert "private upstream error details" not in page.text
