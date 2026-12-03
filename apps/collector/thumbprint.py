"""RFC 7638 JSON Web Key (JWK) thumbprints and key metadata extraction."""

import base64
import hashlib
import json
from typing import Any

# Required public-key members per RFC 7638 / RFC 8037, in lexicographic order. AKP
# (ML-DSA and other algorithm key pairs) follows the JOSE post-quantum signature draft.
REQUIRED_MEMBERS: dict[str, tuple[str, ...]] = {
    "RSA": ("e", "kty", "n"),
    "EC": ("crv", "kty", "x", "y"),
    "OKP": ("crv", "kty", "x"),
    "AKP": ("alg", "kty", "pub"),
    "oct": ("k", "kty"),
}

# Members that carry private or symmetric key material in any registered key type.
PRIVATE_JWK_FIELDS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"})

# Identifier prefix for keys that have no RFC 7638 thumbprint. The colon is outside the
# base64url alphabet, so a fallback identifier can never collide with a real thumbprint.
UNRECOGNISED_PREFIX = "unrec:"

CURVE_BITS: dict[str, int] = {
    "P-256": 256,
    "P-384": 384,
    "P-521": 521,
    "secp256k1": 256,
    "Ed25519": 256,
    "Ed448": 448,
    "X25519": 256,
    "X448": 448,
}

# Only keep public / metadata fields when persisting JWKs.
PUBLIC_JWK_FIELDS = {
    "kty",
    "use",
    "key_ops",
    "alg",
    "kid",
    "x5u",
    "x5c",
    "x5t",
    "x5t#S256",
    "n",
    "e",
    "crv",
    "x",
    "y",
    "pub",
}


def _b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """Compute the RFC 7638 SHA-256 JWK thumbprint (base64url without padding)."""
    kty = jwk.get("kty")
    if not isinstance(kty, str) or kty not in REQUIRED_MEMBERS:
        raise ValueError(f"Unsupported JWK kty for thumbprint: {kty!r}")

    members = REQUIRED_MEMBERS[kty]
    canonical_obj = {}
    for key in members:
        if not isinstance(jwk.get(key), str) or not jwk[key]:
            raise ValueError(f"JWK missing required string member {key!r} for kty={kty!r}")
        canonical_obj[key] = jwk[key]

    canonical_json = json.dumps(
        canonical_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical_json).digest()
    return _b64url_encode(digest)


def extract_key_size(jwk: dict[str, Any]) -> int | None:
    """Return key bit-length (e.g. 2048 for RSA-2048, 256 for P-256)."""
    kty = jwk.get("kty")
    if kty == "RSA" and jwk.get("n"):
        raw_n = _b64url_decode(jwk["n"])
        return int.from_bytes(raw_n, byteorder="big").bit_length()
    if kty in ("EC", "OKP") and jwk.get("crv"):
        return CURVE_BITS.get(jwk["crv"])
    return None


def fallback_identifier(jwk: dict[str, Any]) -> str:
    """Deterministic identifier for a key with no RFC 7638 thumbprint.

    Hashes every member except known private ones: for an unknown key type there is no
    way to tell key material from metadata, so any change yields a new identifier.
    """
    public = {k: v for k, v in jwk.items() if k not in PRIVATE_JWK_FIELDS}
    canonical_json = json.dumps(public, sort_keys=True, separators=(",", ":")).encode("ascii")
    return UNRECOGNISED_PREFIX + _b64url_encode(hashlib.sha256(canonical_json).digest())


def _text_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def describe_jwk(jwk: dict[str, Any]) -> dict[str, Any]:
    """Extract normalised, public-only key metadata and an identifier; never raises.

    A key type outside ``REQUIRED_MEMBERS`` or a malformed key is identified by
    ``fallback_identifier`` and flagged ``unrecognised`` so it is tracked, not dropped.
    """
    try:
        thumbprint = jwk_thumbprint(jwk)
        key_size = extract_key_size(jwk)
        unrecognised = False
    except ValueError:
        thumbprint = fallback_identifier(jwk)
        key_size = None
        unrecognised = True
    public_jwk = {k: v for k, v in jwk.items() if k in PUBLIC_JWK_FIELDS}
    return {
        "thumbprint": thumbprint,
        "kid": _text_or_none(jwk.get("kid")),
        "kty": _text_or_none(jwk.get("kty")) or "unknown",
        "alg": _text_or_none(jwk.get("alg")),
        "use": _text_or_none(jwk.get("use")),
        "key_size": key_size,
        "curve": _text_or_none(jwk.get("crv")),
        "unrecognised": unrecognised,
        "public_jwk": public_jwk,
    }


def format_key_label(info: dict[str, Any]) -> str:
    """Human-readable short description like 'RSA-2048 (RS256)' or 'EC P-256 (ES256)'."""
    kty = info.get("kty") or "unknown"
    size = info.get("key_size")
    curve = info.get("curve")
    alg = info.get("alg")

    if kty == "RSA" and size:
        base = f"RSA-{size}"
    elif curve:
        base = f"{kty} {curve}"
    elif size:
        base = f"{kty}-{size}"
    else:
        base = kty

    if alg:
        return f"{base} ({alg})"
    return base
