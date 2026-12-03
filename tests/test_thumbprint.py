import base64
import hashlib

import pytest

from apps.collector.thumbprint import (
    UNRECOGNISED_PREFIX,
    describe_jwk,
    extract_key_size,
    fallback_identifier,
    format_key_label,
    jwk_thumbprint,
)


def test_rfc7638_section_3_1_rsa_vector():
    """Verify exact match against RFC 7638 Section 3.1 official RSA test vector."""
    jwk = {
        "kty": "RSA",
        "n": (
            "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_"
            "BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0"
            "_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWh"
            "AI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
        ),
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29",
    }
    assert jwk_thumbprint(jwk) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    assert extract_key_size(jwk) == 2048


def test_ec_and_okp_thumbprints_and_sizes():
    ec_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        "alg": "ES256",
        "kid": "ec-1",
        "d": "SHOULD_BE_STRIPPED",
    }
    info = describe_jwk(ec_jwk)
    assert len(info["thumbprint"]) == 43
    assert info["key_size"] == 256
    assert info["curve"] == "P-256"
    assert "d" not in info["public_jwk"]
    assert format_key_label(info) == "EC P-256 (ES256)"

    okp_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(b"\x01" * 32).rstrip(b"=").decode("ascii"),
        "alg": "EdDSA",
    }
    okp_info = describe_jwk(okp_jwk)
    assert okp_info["key_size"] == 256
    assert format_key_label(okp_info) == "OKP Ed25519 (EdDSA)"


def test_invalid_jwk_raises():
    with pytest.raises(ValueError):
        jwk_thumbprint({"kty": "RSA", "e": "AQAB"})
    with pytest.raises(ValueError):
        jwk_thumbprint({"kty": "UNKNOWN"})


def test_akp_thumbprint_hashes_alg_kty_pub_in_lexicographic_order():
    jwk = {"kty": "AKP", "alg": "ML-DSA-65", "pub": "cHVibGljLWtleQ", "kid": "pq-1", "use": "sig"}
    canonical = b'{"alg":"ML-DSA-65","kty":"AKP","pub":"cHVibGljLWtleQ"}'
    expected = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode()
    assert jwk_thumbprint(jwk) == expected
    assert jwk_thumbprint({**jwk, "kid": "renamed"}) == expected
    assert jwk_thumbprint({**jwk, "alg": "ML-DSA-87"}) != expected

    info = describe_jwk({**jwk, "priv": "SHOULD_BE_STRIPPED"})
    assert info["unrecognised"] is False
    assert info["public_jwk"]["pub"] == "cHVibGljLWtleQ"
    assert "priv" not in info["public_jwk"]
    assert format_key_label(info) == "AKP (ML-DSA-65)"
    with pytest.raises(ValueError):
        jwk_thumbprint({"kty": "AKP", "pub": "cHVibGljLWtleQ"})


@pytest.mark.parametrize(
    "jwk",
    [
        {"kty": "XYZ-KEM", "kid": "novel", "material": "abc"},
        {"kty": "RSA", "kid": "no-modulus", "e": "AQAB"},
        {"kty": "RSA", "kid": "bad-type", "e": "AQAB", "n": 12345},
        {"kty": ["not", "a", "string"], "kid": 7},
        {},
    ],
)
def test_unknown_or_malformed_keys_get_a_distinct_deterministic_identifier(jwk):
    info = describe_jwk(jwk)
    assert info["unrecognised"] is True
    assert info["thumbprint"].startswith(UNRECOGNISED_PREFIX)
    assert info["thumbprint"] == describe_jwk(dict(reversed(jwk.items())))["thumbprint"]
    assert info["thumbprint"] != describe_jwk({**jwk, "material": "changed"})["thumbprint"]
    assert info["key_size"] is None
    assert isinstance(info["kty"], str)
    assert info["kid"] is None or isinstance(info["kid"], str)


def test_fallback_identifier_ignores_private_members_and_cannot_pass_for_rfc7638():
    jwk = {"kty": "XYZ-KEM", "material": "abc"}
    assert fallback_identifier({**jwk, "d": "secret"}) == fallback_identifier(jwk)
    assert ":" in fallback_identifier(jwk)
    assert len(fallback_identifier(jwk)) <= 64
