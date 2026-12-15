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


# --- Certificate analysis and the legacy-protocol probe ----------------------
# Uses a throwaway self-signed certificate and TLS servers on 127.0.0.1.

import datetime
import socket
import ssl
import threading
import warnings

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cryptscape.scanners import tls


@pytest.fixture(scope="module")
def localhost_cert(tmp_path_factory):
    """(DER cert, cert PEM path, key PEM path) for 'localhost', valid 90 days."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    directory = tmp_path_factory.mktemp("tls")
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return cert.public_bytes(serialization.Encoding.DER), str(cert_path), str(key_path)


def _checks(result):
    return {f.check for f in result.findings}


def test_analyze_cert_flags_accepted_legacy_version(localhost_cert):
    der = localhost_cert[0]
    result = tls.analyze_cert("localhost:443", "localhost", der, "TLSv1.3", "TLSv1.1")
    assert "weak_tls_version" in _checks(result)
    assert result.summary["legacy_tls"].startswith("TLSv1.1 accepted")


@pytest.mark.parametrize("outcome", [tls.LEGACY_REJECTED, tls.LEGACY_UNTESTED])
def test_analyze_cert_no_weak_version_without_evidence(localhost_cert, outcome):
    result = tls.analyze_cert("localhost:443", "localhost", localhost_cert[0], "TLSv1.3", outcome)
    assert "weak_tls_version" not in _checks(result)
    assert result.summary["legacy_tls"].startswith(
        "not accepted" if outcome == tls.LEGACY_REJECTED else "not tested")


def test_analyze_cert_basic_findings(localhost_cert):
    result = tls.analyze_cert("localhost:443", "other.example.com", localhost_cert[0], "TLSv1.3")
    assert {"self_signed", "hostname_coverage"} <= _checks(result)
    assert "cert_expiring_soon" not in _checks(result)


def _serve(localhost_cert, minimum, maximum):
    """Start a TLS server limited to [minimum, maximum]; return (port, close)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = minimum
            ctx.maximum_version = maximum
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pytest.skip("local OpenSSL cannot serve this TLS version")
    ctx.load_cert_chain(localhost_cert[1], localhost_cert[2])

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(conn, server_side=True).close()
            except OSError:
                conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1], listener.close


def _require_legacy_client(result):
    if result.ok and result.summary["legacy_tls"].startswith("not tested"):
        pytest.skip("local OpenSSL cannot speak TLS 1.0/1.1")


def test_scan_flags_server_that_still_accepts_tls11(localhost_cert):
    port, close = _serve(localhost_cert, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_3)
    try:
        result = tls.scan(f"localhost:{port}", timeout=5)
    finally:
        close()
    _require_legacy_client(result)
    assert result.ok
    assert result.summary["tls_version"] == "TLSv1.3"
    assert result.summary["legacy_tls"].startswith("TLSv1.1 accepted")
    assert "weak_tls_version" in _checks(result)


def test_scan_does_not_flag_modern_only_server(localhost_cert):
    port, close = _serve(localhost_cert, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
    try:
        result = tls.scan(f"localhost:{port}", timeout=5)
    finally:
        close()
    assert result.ok
    assert result.summary["legacy_tls"].startswith("not accepted")
    assert "weak_tls_version" not in _checks(result)


def test_scan_reads_cert_from_legacy_only_server(localhost_cert):
    # Regression: a TLS 1.0-only server used to be reported as a handshake error.
    port, close = _serve(localhost_cert, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1)
    try:
        result = tls.scan(f"localhost:{port}", timeout=5)
    finally:
        close()
    if not result.ok:
        pytest.skip("local OpenSSL cannot speak TLS 1.0")
    assert result.summary["tls_version"] == "TLSv1"
    assert "weak_tls_version" in _checks(result)


# --- SAN coverage -------------------------------------------------------------

import ipaddress


def _cert_der(san_entries, days_valid=90):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "legacy.example.com")])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=400))
        .not_valid_after(now + datetime.timedelta(days=days_valid, hours=1))
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _coverage_details(der, hostname):
    result = tls.analyze_cert(f"{hostname}:443", hostname, der, "TLSv1.3")
    return [f.detail for f in result.findings if f.check == "hostname_coverage"]


def test_cert_without_san_is_flagged_even_if_cn_matches():
    details = _coverage_details(_cert_der([]), "legacy.example.com")
    assert len(details) == 1 and "no Subject Alternative Name" in details[0]


def test_ip_target_is_matched_against_ip_san():
    der = _cert_der([x509.IPAddress(ipaddress.ip_address("192.0.2.10"))])
    assert _coverage_details(der, "192.0.2.10") == []
    assert len(_coverage_details(der, "192.0.2.11")) == 1


def test_ip_target_is_not_covered_by_dns_san():
    der = _cert_der([x509.DNSName("192.0.2.10")])
    assert len(_coverage_details(der, "192.0.2.10")) == 1


def test_ip_san_appears_in_summary():
    der = _cert_der([x509.DNSName("a.example.com"),
                     x509.IPAddress(ipaddress.ip_address("192.0.2.10"))])
    result = tls.analyze_cert("a.example.com:443", "a.example.com", der, "TLSv1.3")
    assert result.summary["san"] == ["a.example.com", "192.0.2.10"]


# --- Validity window ----------------------------------------------------------

@pytest.mark.parametrize(
    ("days_valid", "check", "severity"),
    [
        (-3, "cert_expired", "critical"),
        (5, "cert_expiring_soon", "high"),
        (20, "cert_expiring_soon", "medium"),
    ],
)
def test_expiry_findings(days_valid, check, severity):
    der = _cert_der([x509.DNSName("a.example.com")], days_valid=days_valid)
    result = tls.analyze_cert("a.example.com:443", "a.example.com", der, "TLSv1.3")
    found = {f.check: f.severity.value for f in result.findings}
    assert found.get(check) == severity


def test_no_expiry_finding_for_long_lived_cert():
    der = _cert_der([x509.DNSName("a.example.com")], days_valid=90)
    result = tls.analyze_cert("a.example.com:443", "a.example.com", der, "TLSv1.3")
    assert not {"cert_expired", "cert_expiring_soon"} & _checks(result)
    assert result.summary["days_left"] == 90
