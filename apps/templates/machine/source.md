# {{ data.name }}

- Schema: `{{ data.schema_version }}`
- Generated (UTC): {{ data.generated_at }}
- Canonical HTML: {{ data.canonical_url }}
- Structured JSON: {{ data.json_url }}
- Operator: {{ data.operator }}
- Feed: {{ data.feed_label }} (`{{ data.feed }}`)
- Collector kind: `{{ data.kind }}`
- Taxonomy: sector=`{{ data.sector }}`, region=`{{ data.region }}`{% if data.roles %}, roles={{ data.roles | join(", ") }}{% endif %}
{%- if data.operator_org or data.infra_cluster %}
- Cluster tags: operator_org=`{{ data.operator_org or data.slug }}`, infra_cluster=`{{ data.infra_cluster or data.slug }}`
{%- endif %}

## Current Observed Posture

- Signal level: **{% if data.signal_level is not none %}{{ data.signal_level }} · {% endif %}{{ data.signal_name }}**
- Signal meaning: {{ data.signal_summary }}
- Collection health: `{{ data.collection_status }}`
- Baseline maturity: {{ data.history_days }} / {{ data.baseline_days_required }} days ({% if data.baseline_mature %}established{% elif data.baseline_building %}Building baseline{% else %}inactive{% endif %})
- Checks logged: {{ data.total_checks }} ({{ data.error_checks }} errors, {{ data.change_count }} observed changes)
{%- if data.first_observed_at %}
- First observed (UTC): {{ data.first_observed_at }}
- Last successfully observed (UTC): {{ data.last_observed_at }}
- Current observed state since (UTC): {{ data.state_since }}
- Last observed change (UTC): {{ data.last_changed_at or "None in the observation record" }}
{%- endif %}
{%- if data.latest_check %}
- Latest check (UTC): {{ data.latest_check.checked_at }} (outcome=`{{ data.latest_check.outcome }}`{% if data.latest_check.http_status %}, HTTP {{ data.latest_check.http_status }}{% endif %}{% if data.latest_check.latency_ms is not none %}, {{ data.latest_check.latency_ms }}ms{% endif %})
{%- else %}
- Latest check (UTC): pending first check
{%- endif %}
{%- if data.latest_snapshot_sha256 %}
- Latest snapshot SHA-256: `{{ data.latest_snapshot_sha256 }}`
{%- if data.latest_snapshot_payload_sha256 != data.latest_snapshot_sha256 %}
- Download SHA-256: `{{ data.latest_snapshot_payload_sha256 }}`
{%- endif %}
- Raw snapshot JSON: {{ data.latest_snapshot_url }}
{%- endif %}

## Monitored Endpoints

{%- if data.discovery_url %}
- Discovery / target URL: {{ data.discovery_url }}
{%- endif %}
{%- if data.jwks_url %}
- Active JWKS URL: {{ data.jwks_url }}
{%- endif %}
{%- if data.reference_url %}
- Operator reference: {{ data.reference_url }}
{%- endif %}

## What We Watch & Escalation Criteria

- What it means: {{ data.what_it_means }}
- What we watch: {{ data.what_we_watch }}
- 0 · Normal: {{ data.triggers['0'] }}
- 1 · Notable shift: {{ data.triggers['1'] }}
- 2 · Major shift: {{ data.triggers['2'] }}
{%- if data.coverage_note %}
- Coverage note: {{ data.coverage_note }}
{%- endif %}
{% if data.active_keys %}
## Active Public Keys ({{ data.active_keys | length }})

| RFC 7638 Thumbprint | Key ID (`kid`) | Type | Algorithm | Size / Curve | First Seen (UTC) | Last Seen (UTC) |
| --- | --- | --- | --- | --- | --- | --- |
{%- for k in data.active_keys %}
| `{{ k.thumbprint | md_inline }}` | {{ (k.kid or "—") | md_inline }} | {{ k.kty | md_inline(32) }} | {{ (k.alg or "—") | md_inline(32) }} | {{ (k.curve or (k.key_size ~ "-bit" if k.key_size else "—")) | md_inline(32) }} | {{ k.first_seen_at }} | {{ k.last_seen_at }} |
{%- endfor %}
{% endif -%}
{% if data.published_events %}
## Published Event Cards ({{ data.published_events | length }})
{% for ev in data.published_events %}
- {{ ev.observed_at }} · {% if ev.confirmed_compromise %}**Confirmed compromise**{% else %}**Signal {{ ev.signal_level }}** (`{{ ev.significance }}`){% endif %} · {{ ev.title }} · {{ ev.canonical_url }} (Markdown: {{ ev.markdown_url }}, JSON: {{ ev.json_url }})
{%- endfor %}
{% endif %}
## Coverage Limits

{{ data.coverage_limits }}
