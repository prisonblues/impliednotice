"""Editorial review console protected by trusted proxy identity and an edge proof header."""

import hmac
import re
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from apps import db, limiter
from apps.models import CollectorRequest, Event, EventRevision, Source, utcnow
from apps.public.helpers import FEED_LABELS
from apps.public.signals import CONFIRMED_COMPROMISE
from apps.storage_stats import format_bytes, storage_stats

blueprint = Blueprint("review", __name__, url_prefix="/review")

limiter.limit(lambda: current_app.config["RATELIMIT_REVIEW"])(blueprint)

TITLE_MAX_LENGTH = 256
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9-]+")
_EVENT_SIGNIFICANCE_LABELS = {
    "routine": "Routine observation",
    "notable": "1 · Notable shift",
    "watch": "1 · Notable shift (watch)",
    "urgent": "2 · Major shift",
    CONFIRMED_COMPROMISE: "Confirmed compromise",
}
_TEXT_FIELDS = ("title", "summary", "body", "uncertainty_note", "legal_angle")
# Form action -> the status it moves the card to (``save`` keeps the current status).
_ACTION_STATUS = {"save": None, "publish": "published", "unpublish": "draft", "archive": "archived"}
_REVISION_FIELDS = (*_TEXT_FIELDS, "feed", "significance", "official_links", "status", "source_id")


def _slugify(value: str) -> str:
    slug = _SLUG_CLEAN_RE.sub("-", value.lower().strip()).strip("-")
    return slug[:110] or "event"


def _socket_peer() -> str:
    """Address of the socket peer as the WSGI server saw it, before ProxyFix rewrote it."""
    original = request.environ.get("werkzeug.proxy_fix.orig") or {}
    return original.get("REMOTE_ADDR") or request.environ.get("REMOTE_ADDR") or ""


def _is_direct_loopback_request() -> bool:
    # A forwarding header means a proxy on this host relayed someone else's request.
    if request.headers.get("X-Forwarded-For") or request.headers.get("Forwarded"):
        return False
    try:
        return ip_address(_socket_peer()).is_loopback
    except ValueError:
        return False


def _insecure_reviewer() -> str | None:
    """Reviewer name when edge auth is deliberately skipped, else None."""
    config = current_app.config
    if config.get("TESTING"):
        if request.headers.get("X-Enforce-Edge-Auth") == "1":
            return None
        return request.headers.get("Remote-User") or "dev-reviewer"
    if (
        config.get("DEBUG")
        and config.get("REVIEW_ALLOW_INSECURE_LOCAL")
        and _is_direct_loopback_request()
    ):
        return "local-dev"
    return None


@blueprint.before_request
def require_edge_auth():
    reviewer = _insecure_reviewer()
    if reviewer is not None:
        g.reviewer = reviewer
        return None

    expected = (current_app.config.get("EDGE_AUTH_SECRET") or "").strip()
    provided = request.headers.get("X-Edge-Auth", "")
    remote_user = (request.headers.get("Remote-User") or "").strip()
    allowed = current_app.config.get("REVIEW_ALLOWED_USERS") or ()

    if not expected or not remote_user or not hmac.compare_digest(
        provided.encode(), expected.encode(),
    ):
        abort(403)
    if allowed and remote_user not in allowed:
        abort(403)

    g.reviewer = remote_user
    return None


@blueprint.get("")
@blueprint.get("/")
def dashboard():
    drafts = (
        Event.query.filter(
            Event.status == "draft",
            Event.significance != "routine",
        )
        .order_by(Event.observed_at.desc(), Event.id.desc())
        .all()
    )
    routine_count = Event.query.filter_by(status="draft", significance="routine").count()
    routine_drafts = (
        Event.query.filter_by(status="draft", significance="routine")
        .order_by(Event.observed_at.desc(), Event.id.desc())
        .limit(25)
        .all()
    )
    published = (
        Event.query.filter_by(status="published")
        .order_by(Event.published_at.desc(), Event.id.desc())
        .limit(25)
        .all()
    )
    sources = Source.query.order_by(Source.id.asc()).all()
    collector_requests = (
        CollectorRequest.query.order_by(CollectorRequest.id.desc()).limit(8).all()
    )
    return render_template(
        "review/dashboard.html",
        drafts=drafts,
        routine_drafts=routine_drafts,
        routine_count=routine_count,
        published=published,
        sources=sources,
        collector_requests=collector_requests,
        storage=storage_stats(),
        format_bytes=format_bytes,
        reviewer=g.reviewer,
        significance_labels=_EVENT_SIGNIFICANCE_LABELS,
    )


@blueprint.post("/collect")
def trigger_collect():
    """Queue a forced collection for the collector loop. The web worker never collects."""
    source_slug = (request.form.get("source_slug") or "").strip() or None
    if source_slug and Source.query.filter_by(slug=source_slug).first() is None:
        flash("Unknown source.", "error")
        return redirect(url_for("review.dashboard"))
    db.session.add(CollectorRequest(requested_by=g.reviewer, source_slug=source_slug))
    db.session.commit()
    flash(
        f"Collection requested for {source_slug or 'all sources'}. "
        "The collector picks it up on its next wake.",
        "info",
    )
    return redirect(url_for("review.dashboard"))


def _links_text(links: list[dict[str, str]] | None) -> str:
    return "\n".join(f"{link.get('label', '')} | {link.get('url', '')}" for link in links or [])


def _form_values(event: Event | None) -> dict[str, Any]:
    """Editorial fields as submitted, falling back to the stored card for absent fields."""
    form = request.form
    values: dict[str, Any] = {}
    for field in _TEXT_FIELDS:
        stored = (getattr(event, field) or "") if event else ""
        # PostgreSQL text cannot hold NUL, which a paste can carry.
        values[field] = form[field].replace("\x00", "").strip() if field in form else stored
    values["feed"] = (form.get("feed") or (event.feed if event else "sign-ins")).strip()
    # A blank new form preselects "routine". A post without the field stays "notable".
    new_default = "notable" if request.method == "POST" else "routine"
    values["significance"] = (
        form.get("significance") or (event.significance if event else new_default)
    ).strip()
    values["official_links_text"] = (
        form["official_links"]
        if "official_links" in form
        else _links_text(event.official_links if event else [])
    )
    values["source_id"] = (form.get("source_id") or "").strip()
    return values


def _validate_event(values: dict[str, Any], event: Event | None, action: str) -> list[str]:
    """Check the submitted card; parsed links and source land in ``values``."""
    errors = []
    if action not in _ACTION_STATUS or (event is None and action != "save"):
        errors.append("Unknown action.")
    if not values["title"] or not values["summary"]:
        errors.append("Title and summary are required.")
    if len(values["title"]) > TITLE_MAX_LENGTH:
        errors.append(f"Title must be {TITLE_MAX_LENGTH} characters or fewer.")
    if values["feed"] not in FEED_LABELS:
        errors.append("Choose a valid feed.")
    if values["significance"] not in _EVENT_SIGNIFICANCE_LABELS:
        errors.append("Choose a valid significance.")

    values["source"] = None
    if event is None and values["source_id"]:
        raw = values["source_id"]
        values["source"] = db.session.get(Source, int(raw)) if raw.isdigit() else None
        if values["source"] is None:
            errors.append("Choose an existing source.")

    values["official_links"], rejected = _parse_links(values["official_links_text"])
    if rejected:
        errors.append(f"Official links must be http(s) URLs. Rejected: {rejected[0][:80]}")

    published = event is not None and event.status == "published"
    stays_public = action == "publish" or (published and action == "save")
    if (
        values["significance"] == CONFIRMED_COMPROMISE
        and stays_public
        and not values["official_links"]
    ):
        errors.append(
            "Provide an official disclosure URL before publishing a confirmed compromise."
        )
    if published and stays_public and request.form.get("confirm_published") != "1":
        errors.append("Tick the confirmation box to change a published card.")
    return errors


def _record_revision(event: Event, action: str) -> None:
    """Append the card's editorial state after this change, in the caller's transaction."""
    db.session.add(
        EventRevision(
            event=event,
            revised_by=g.reviewer,
            action=action,
            data={field: getattr(event, field) for field in _REVISION_FIELDS},
        )
    )


def _event_form(event: Event | None, values: dict[str, Any], errors: tuple | list = ()):
    for message in errors:
        flash(message, "error")
    revisions = (
        EventRevision.query.filter_by(event_id=event.id).order_by(EventRevision.id.desc()).all()
        if event
        else []
    )
    body = render_template(
        "review/event_form.html",
        event=event,
        values=values,
        revisions=revisions,
        sources=Source.query.order_by(Source.id.asc()).all(),
        feeds=list(FEED_LABELS),
        significance_labels=_EVENT_SIGNIFICANCE_LABELS,
    )
    return body, 400 if errors else 200


def _unique_slug(title: str, now) -> str:
    base_slug = f"{now.strftime('%Y-%m-%d')}-{_slugify(title)}"
    slug = base_slug
    n = 2
    while Event.query.filter_by(slug=slug).first() is not None:
        slug = f"{base_slug}-{n}"
        n += 1
    return slug


def _apply_values(event: Event, values: dict[str, Any]) -> None:
    for field in _TEXT_FIELDS:
        setattr(event, field, values[field])
    event.feed = values["feed"]
    event.significance = values["significance"]
    event.official_links = values["official_links"]
    event.reviewed_by = g.reviewer


@blueprint.route("/events/new", methods=["GET", "POST"])
def new_event():
    values = _form_values(None)
    if request.method == "GET":
        return _event_form(None, values)
    errors = _validate_event(values, None, request.form.get("action", "save"))
    if errors:
        return _event_form(None, values, errors)

    now = utcnow()
    event = Event(
        slug=_unique_slug(values["title"], now),
        source_id=values["source"].id if values["source"] else None,
        status="draft",
        observed_at=now,
    )
    _apply_values(event, values)
    db.session.add(event)
    _record_revision(event, "create")
    db.session.commit()
    flash("Created draft event card.", "info")
    return redirect(url_for("review.edit_event", event_id=event.id))


@blueprint.route("/events/<int:event_id>", methods=["GET", "POST"])
def edit_event(event_id: int):
    event = db.get_or_404(Event, event_id)
    values = _form_values(event)
    if request.method == "GET":
        return _event_form(event, values)

    action = request.form.get("action", "save")
    errors = _validate_event(values, event, action)
    if errors:
        return _event_form(event, values, errors)

    was_published = event.status == "published"
    _apply_values(event, values)
    event.status = _ACTION_STATUS[action] or event.status
    if action == "publish" and event.published_at is None:
        event.published_at = utcnow()
    republish = action == "publish" and was_published
    revision_action = "edit" if action == "save" or republish else action
    _record_revision(event, revision_action)
    db.session.commit()

    flash(
        {
            "publish": "Event card published.",
            "unpublish": "Event card moved back to draft.",
            "archive": "Event card archived.",
        }.get(revision_action)
        or ("Published card updated." if was_published else "Draft saved."),
        "info",
    )
    return redirect(url_for("review.edit_event", event_id=event.id))


def _is_http_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme in {"https", "http"}
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and not any(char.isspace() for char in url)
        )
    except ValueError:
        return False


def _parse_links(raw: str) -> tuple[list[dict[str, str]], list[str]]:
    """Parse one `Label | https://...` per line into (links, rejected lines)."""
    links: list[dict[str, str]] = []
    rejected: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        if "|" in line:
            label, url = [part.strip() for part in line.split("|", 1)]
        else:
            label, url = line, line
        if _is_http_url(url):
            links.append({"label": label or url, "url": url})
        else:
            rejected.append(line)
    return links, rejected
