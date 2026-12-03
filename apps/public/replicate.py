"""Copy-paste commands that let a reader reproduce a source's check."""

from shlex import quote
from typing import Any
from urllib.parse import parse_qs, urlparse

from apps.models import Source


def _parse_host_port(url: str | None, default_port: int) -> tuple[str, int]:
    parsed = urlparse(url or "")
    host = parsed.hostname or (url or "").replace("tls://", "").replace("ssh://", "").split(":")[0]
    port = parsed.port or default_port
    return (host or "example.com", port)


def _parse_dnssec_zone(url: str | None) -> str:
    raw = (url or "").strip()
    if raw.startswith("dnssec://"):
        zone = raw[len("dnssec://") :].strip()
        return zone or "."
    parsed = urlparse(raw)
    qs = parse_qs(parsed.query)
    if qs.get("name"):
        return qs["name"][0]
    return "."


def _build_replicate_guide(source: Source) -> dict[str, Any]:
    """Build safe, copyable CLI commands and direct public links to verify this source."""
    commands: list[dict[str, str]] = []
    links: list[tuple[str, str]] = []
    disc = source.discovery_url or ""

    if disc.startswith(("http://", "https://")):
        links.append(("Direct Public Endpoint", disc))
    if source.jwks_url and source.jwks_url.startswith(("http://", "https://")):
        links.append(("Live JWKS Endpoint", source.jwks_url))
    if source.reference_url and source.reference_url.startswith(("http://", "https://")):
        links.append(("Operator Documentation", source.reference_url))

    if source.kind == "oidc_jwks":
        subtitle = (
            "Fetch the public OIDC discovery metadata and JWKS verification keys directly with "
            "curl and jq."
        )
        if disc:
            commands.append(
                {
                    "label": "OIDC Discovery Metadata",
                    "command": (
                        f"curl -sS {quote(disc)} | "
                        "jq '{issuer, jwks_uri, algs: .id_token_signing_alg_values_supported}'"
                    ),
                }
            )
        if source.jwks_url:
            commands.append(
                {
                    "label": "Live JWKS Public Keys",
                    "command": (
                        f"curl -sS {quote(source.jwks_url)} | "
                        "jq '.keys | map({kid, kty, alg, crv})'"
                    ),
                }
            )
    elif source.kind == "tls_probe":
        host, port = _parse_host_port(disc, 443)
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        subtitle = (
            "Run a verified TLS 1.3 handshake with OpenSSL to inspect the negotiated group "
            "(e.g. X25519MLKEM768), cipher suite, and leaf certificate."
        )
        commands.append(
            {
                "label": "OpenSSL TLS 1.3 Handshake",
                "command": (
                    f"openssl s_client -connect {quote(target)} -servername {quote(host)} "
                    f"-verify_hostname {quote(host)} -verify_return_error -tls1_3 "
                    "</dev/null 2>/dev/null | "
                    'grep -E "Protocol|Cipher|Negotiated TLS1\\.3 group|Server Temp Key|'
                    'subject=|issuer="'
                ),
            }
        )
    elif source.kind == "ssh_kex":
        host, port = _parse_host_port(disc, 22)
        port_flag = f" -p {port}" if port != 22 else ""
        subtitle = (
            "Inspect the unauthenticated RFC 4253 SSH banner and server KEXINIT proposal "
            "without logging in."
        )
        commands.append(
            {
                "label": "SSH KEXINIT Probe",
                "command": (
                    f"ssh -vv -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes "
                    f"-o PreferredAuthentications=none{port_flag} {quote(f'git@{host}')} 2>&1 | "
                    'grep -E "Remote protocol version|peer server KEXINIT"'
                ),
            }
        )
    elif source.kind == "webpki_json":
        subtitle = "Fetch the machine-readable public WebPKI JSON feed directly with curl and jq."
        if disc:
            commands.append(
                {
                    "label": "Fetch Public WebPKI JSON",
                    "command": f"curl -sS {quote(disc)} | jq . | head -n 40",
                }
            )
    elif source.kind == "webpki_csv":
        subtitle = "Stream the public CSV header and first records directly with curl."
        if disc:
            commands.append(
                {
                    "label": "Inspect CCADB CSV Header",
                    "command": f"curl -sS {quote(disc)} | head -n 5",
                }
            )
    elif source.kind == "dnssec_doh":
        zone = _parse_dnssec_zone(disc)
        dig = f"dig +dnssec +multi {quote(zone)}"
        subtitle = (
            "Query published keys, delegation records, and the signature on the zone's SOA record."
        )
        commands.append(
            {
                "label": f"DNSSEC DNSKEY, DS & signed SOA lookup ({zone})",
                "command": f"{dig} DNSKEY && {dig} DS && {dig} SOA",
            }
        )
    else:
        subtitle = "Inspect this public endpoint directly from your own terminal."
        if disc:
            commands.append({"label": "Fetch Endpoint", "command": f"curl -sS {quote(disc)}"})

    return {
        "title": "Verify this check independently",
        "subtitle": subtitle,
        "command": commands[0]["command"] if commands else "",
        "commands": commands,
        "links": links,
    }
