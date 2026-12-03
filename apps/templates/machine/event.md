# {{ data.title }}

- Schema: `{{ data.schema_version }}`
- Generated (UTC): {{ data.generated_at }}
- Canonical HTML: {{ data.canonical_url }}
- Structured JSON: {{ data.json_url }}
- Slug: `{{ data.slug }}`
{% if data.confirmed_compromise -%}
- Editorial notice: **Confirmed compromise**
{%- else -%}
- Signal / significance: **{{ data.signal_level }}** (`{{ data.significance }}`)
{%- endif %}
- Feed: `{{ data.feed }}`
- Observed (UTC): {{ data.observed_at }}
{%- if data.published_at %}
- Published (UTC): {{ data.published_at }}
{%- endif %}
{%- if data.last_revised_at %}
- Last revised (UTC): {{ data.last_revised_at }} ({{ data.revisions | length }} change{{ "" if data.revisions | length == 1 else "s" }} since first publication)
{%- endif %}
{%- if data.source %}
- Authority: {{ data.source.name }} ({{ data.source.operator }}) · {{ data.source.canonical_url }}
{%- endif %}

## Summary

{{ data.summary }}
{% if data.body %}
## Details

{{ data.body }}
{% endif -%}
{% if data.uncertainty_note %}
## What Remains Uncertain

{{ data.uncertainty_note }}
{% endif -%}
{% if data.before_snapshot or data.after_snapshot %}
## Archived SHA-256 Evidence
{% if data.before_snapshot %}
- Before snapshot: `{{ data.before_snapshot.sha256 }}`{% if data.before_snapshot.key_count is not none %} ({{ data.before_snapshot.key_count }} keys){% endif %} · {{ data.before_snapshot.url }}
{%- if data.before_snapshot.payload_sha256 != data.before_snapshot.sha256 %}
- Before download SHA-256: `{{ data.before_snapshot.payload_sha256 }}`
{%- endif %}
{%- endif %}
{% if data.after_snapshot %}
- After snapshot: `{{ data.after_snapshot.sha256 }}`{% if data.after_snapshot.key_count is not none %} ({{ data.after_snapshot.key_count }} keys){% endif %} · {{ data.after_snapshot.url }}
{%- if data.after_snapshot.payload_sha256 != data.after_snapshot.sha256 %}
- After download SHA-256: `{{ data.after_snapshot.payload_sha256 }}`
{%- endif %}
{%- endif %}
{% endif -%}
{% if data.official_links %}
## Official Notices & References
{% for link in data.official_links %}
- {{ link.label }}: {{ link.url }}
{%- endfor %}
{% endif -%}
{% if data.legal_angle %}
## Operational Resilience & Contract Angle

{{ data.legal_angle }}
{% endif %}
## Coverage Limits

{{ data.coverage_limits }}
