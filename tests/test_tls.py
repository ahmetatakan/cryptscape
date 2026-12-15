"""Unit tests that need no network."""

from cryptscape.scanners.tls import (
    _detect_cdn,
    _detect_interception,
    _host_matches,
    parse_target,
)


def test_parse_target_default_port():
    assert parse_target("example.com") == ("example.com", 443)


def test_parse_target_explicit_port():
    assert parse_target("example.com:8443") == ("example.com", 8443)


def test_parse_target_ipv6_bracketed():
    assert parse_target("[::1]:8443") == ("::1", 8443)


def test_parse_target_bad_port_falls_back():
    assert parse_target("example.com:nope") == ("example.com", 443)


def test_host_matches_exact():
    assert _host_matches("example.com", "example.com")


def test_host_matches_is_case_insensitive():
    assert _host_matches("BLOG.example.com", "*.example.com")


def test_wildcard_matches_one_label():
    assert _host_matches("blog.example.com", "*.example.com")


def test_wildcard_does_not_match_apex():
    assert not _host_matches("example.com", "*.example.com")


def test_wildcard_does_not_match_two_labels():
    assert not _host_matches("a.b.example.com", "*.example.com")


def test_detect_cdn_cloudflare():
    assert _detect_cdn("cn=cloudflare inc ecc ca-3,o=cloudflare\\, inc.") == "Cloudflare"


def test_detect_cdn_none_for_normal_ca():
    assert _detect_cdn("cn=sectigo public server authentication ca dv r36") is None


def test_detect_interception_bitdefender():
    assert _detect_interception("o=endpoint,cn=bitdefender ca ssl") == "Bitdefender"


def test_detect_interception_none_for_public_ca():
    assert _detect_interception("cn=globalsign gcc r46 ov tls ca 2025") is None
