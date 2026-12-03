"""Editorial console: validation, revision history and queued collection requests."""

from apps import db
from apps.models import CollectorRequest, Event, EventRevision, FetchRun, Source

VALID = {
    "title": "Operator rotated its signing key",
    "summary": "A carefully written summary the reviewer must not lose.",
    "feed": "sign-ins",
    "significance": "notable",
}


def _create(client, **overrides) -> Event:
    response = client.post("/review/events/new", data={**VALID, **overrides})
    assert response.status_code == 302
    return Event.query.order_by(Event.id.desc()).first()


def test_new_event_rejects_invalid_input_and_keeps_the_text(client):
    source_count = Source.query.count()
    bad_inputs = {
        "feed": ("not-a-feed", "Choose a valid feed."),
        "significance": ("apocalyptic", "Choose a valid significance."),
        "title": ("t" * 257, "Title must be 256 characters or fewer."),
        "source_id": (str(source_count + 9999), "Choose an existing source."),
        "official_links": ("Exploit | javascript:alert(1)", "Official links must be http(s) URLs."),
    }
    for field, (value, message) in bad_inputs.items():
        response = client.post("/review/events/new", data={**VALID, field: value})
        assert response.status_code == 400, field
        assert message in response.text
        assert VALID["summary"] in response.text
    assert Event.query.count() == 0
    assert EventRevision.query.count() == 0


def test_edit_rejects_unknown_action_and_blank_title(client):
    event = _create(client)
    path = f"/review/events/{event.id}"
    assert client.post(path, data={"action": "explode"}).status_code == 400
    blank = client.post(path, data={"action": "save", "title": " ", "body": "Kept body text"})
    assert blank.status_code == 400
    assert "Kept body text" in blank.text
    assert db.session.get(Event, event.id).title == VALID["title"]


def test_every_review_change_writes_a_revision(client):
    event = _create(client)
    path = f"/review/events/{event.id}"
    headers = {"Remote-User": "first-reviewer"}
    assert client.post(path, data={"action": "save", "body": "Draft note"}).status_code == 302
    assert client.post(path, data={"action": "publish"}, headers=headers).status_code == 302

    public = client.get(f"/events/{event.slug}").text
    assert "Last revised" not in public

    unconfirmed = client.post(path, data={"action": "save", "title": "Silently changed"})
    assert unconfirmed.status_code == 400
    assert "Tick the confirmation box" in unconfirmed.text
    assert db.session.get(Event, event.id).title == VALID["title"]

    confirmed = client.post(
        path,
        data={"action": "save", "title": "Corrected title", "confirm_published": "1"},
        headers={"Remote-User": "second-reviewer"},
    )
    assert confirmed.status_code == 302

    revisions = EventRevision.query.filter_by(event_id=event.id).order_by(EventRevision.id).all()
    assert [rev.action for rev in revisions] == ["create", "edit", "publish", "edit"]
    assert [rev.revised_by for rev in revisions[2:]] == ["first-reviewer", "second-reviewer"]
    assert revisions[2].data["title"] == VALID["title"]
    assert revisions[3].data["title"] == "Corrected title"
    assert revisions[3].data["status"] == "published"

    public = client.get(f"/events/{event.slug}").text
    assert "Corrected title" in public
    assert "Last revised" in public
    assert "Revision History" in public
    assert "second-reviewer" not in public
    mirror = client.get(f"/events/{event.slug}.json").get_json()
    assert [item["action"] for item in mirror["revisions"]] == ["edit"]
    assert "second-reviewer" not in str(mirror)

    form = client.get(path).text
    assert "Save changes to published card" in form
    assert "Save Draft" not in form
    assert "second-reviewer" in form


def test_collect_request_is_queued_not_run(client):
    response = client.post("/review/collect", headers={"Remote-User": "rich"})
    assert response.status_code == 302
    request_row = CollectorRequest.query.one()
    assert request_row.requested_by == "rich"
    assert request_row.source_slug is None
    assert request_row.handled_at is None
    assert FetchRun.query.count() == 0

    scoped = client.post("/review/collect", data={"source_slug": "google-oidc"})
    assert scoped.status_code == 302
    assert CollectorRequest.query.filter_by(source_slug="google-oidc").count() == 1
    client.post("/review/collect", data={"source_slug": "no-such-source"})
    assert CollectorRequest.query.count() == 2

    dashboard = client.get("/review/").text
    assert "Recent Collection Requests" in dashboard
    assert "pending" in dashboard
