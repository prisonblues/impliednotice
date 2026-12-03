"""Atom feed of published events."""

import re
from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape

from flask import Response, current_app

from apps.models import Event, utcnow
from apps.public.helpers import _dt_to_iso
from apps.public.routes import blueprint
from apps.public.signals import CONFIRMED_COMPROMISE

_XML_ILLEGAL = re.compile("[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _xml_text(value: Any) -> str:
    """Escape for XML text or a double-quoted attribute, dropping XML-illegal characters."""
    return escape(_XML_ILLEGAL.sub("", str(value or "")), {'"': "&quot;"})


def _event_updated_at(event: Event) -> datetime:
    """Later of publication and last edit, so an edited card resurfaces in feed readers."""
    return max(dt for dt in (event.published_at, event.updated_at, event.observed_at) if dt)


def _atom_entry(event: Event, base_url: str) -> str:
    link = _xml_text(f"{base_url}/events/{event.slug}")
    category = ""
    if event.significance == CONFIRMED_COMPROMISE:
        category = '    <category term="confirmed-compromise" label="Confirmed compromise" />\n'
    return f"""  <entry>
    <id>{link}</id>
    <title>{_xml_text(event.title)}</title>
    <link href="{link}" />
    <published>{_dt_to_iso(event.published_at or event.observed_at)}</published>
    <updated>{_dt_to_iso(_event_updated_at(event))}</updated>
{category}    <summary>{_xml_text(event.summary)}</summary>
  </entry>"""


@blueprint.get("/feed.xml")
def atom_feed():
    config = current_app.config
    base_url = _xml_text(config["BASE_URL"])
    brand, digest = config["BRAND_NAME"], config["DIGEST_NAME"]
    feed_title = f"{brand} | {digest}" if digest != brand else brand
    events = (
        Event.query.filter_by(status="published")
        .order_by(Event.updated_at.desc(), Event.id.desc())
        .limit(30)
        .all()
    )
    events.sort(key=_event_updated_at, reverse=True)
    updated = _dt_to_iso(_event_updated_at(events[0]) if events else utcnow())
    entries = "\n".join(_atom_entry(event, config["BASE_URL"]) for event in events)

    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>{base_url}/feed.xml</id>
  <title>{_xml_text(feed_title)}</title>
  <subtitle>Public cryptographic change log and plain-English event cards.</subtitle>
  <link href="{base_url}/feed.xml" rel="self" />
  <link href="{base_url}/" />
  <updated>{updated}</updated>
  <author>
    <name>{_xml_text(config["AUTHOR_NAME"])}</name>
    <uri>{_xml_text(config["AUTHOR_URL"])}</uri>
  </author>
{entries}
</feed>
"""
    response = Response(xml, mimetype="application/atom+xml; charset=utf-8")
    response.headers["Cache-Control"] = "public, max-age=300"
    return response
