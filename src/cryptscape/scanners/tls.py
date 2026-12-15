"""Remote TLS certificate scanner.

Opens a TLS connection to a host and reads the leaf certificate it presents.
Verification is intentionally disabled (CERT_NONE) so that expired, self-signed
or otherwise invalid certificates are still retrieved and inspected -- the whole
point is to report on bad certs, not to reject them.

This scanner is read-only: it performs a single handshake per target and never
sends application data.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from ..models import AssetType, Finding, ScanResult, Severity

DEFAULT_PORT = 443

# Expiry thresholds in days.
EXPIRY_HIGH_DAYS = 7
EXPIRY_MEDIUM_DAYS = 30

# Minimum acceptable RSA modulus size.
RSA_MIN_BITS = 2048

# Negotiated protocol versions we flag as weak.
WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}

# Signature hash algorithms considered broken for certificates.
WEAK_SIG_HASHES = {"md5", "sha1"}

# Issuer substrings for common CDNs / reverse proxies. When one matches, the
# presented certificate is an edge certificate, not the origin server's.
CDN_ISSUER_MARKERS = {
    "cloudflare": "Cloudflare",
    "cloudfront": "Amazon CloudFront",
    "amazon": "Amazon (ACM-managed, e.g. CloudFront/ALB)",
    "akamai": "Akamai",
    "fastly": "Fastly",
}

# Issuer substrings for TLS-inspection / AV / enterprise-proxy products. A
# match means traffic is being decrypted and re-encrypted locally (MITM).
INTERCEPTION_ISSUER_MARKERS = {
    "bitdefender": "Bitdefender",
    "kaspersky": "Kaspersky",
    "eset ssl": "ESET",
    "avast": "Avast",
    "mcafee": "McAfee",
    "sophos": "Sophos",
    "fortinet": "Fortinet",
    "fortigate": "FortiGate",
    "zscaler": "Zscaler",
    "netskope": "Netskope",
    "forcepoint": "Forcepoint",
    "blue coat": "Blue Coat",
    "bluecoat": "Blue Coat",
    "proxysg": "Blue Coat ProxySG",
    "palo alto": "Palo Alto Networks",
    "cisco umbrella": "Cisco Umbrella",
}


def _detect_cdn(issuer_text: str) -> str | None:
    """Return a CDN/proxy label if the (lowercased) issuer names one."""
    for marker, label in CDN_ISSUER_MARKERS.items():
        if marker in issuer_text:
            return label
    return None


def _detect_interception(issuer_text: str) -> str | None:
    """Return a product label if the (lowercased) issuer names a TLS interceptor."""
    for marker, label in INTERCEPTION_ISSUER_MARKERS.items():
        if marker in issuer_text:
            return label
    return None


def parse_target(target: str) -> tuple[str, int]:
    """Split 'host[:port]' into (host, port).

    A bare host defaults to port 443. Bracketed IPv6 literals such as
    '[::1]:8443' are handled; a plain IPv6 address without brackets is
    ambiguous and treated as a host on the default port.
    """
    target = target.strip()
    if target.startswith("["):  # [IPv6]:port or [IPv6]
        host, _, rest = target[1:].partition("]")
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                return host, DEFAULT_PORT
        return host, DEFAULT_PORT
    if target.count(":") == 1:  # host:port (a lone colon, not raw IPv6)
        host, _, port_s = target.partition(":")
        try:
            return host, int(port_s)
        except ValueError:
            # Unparseable port: drop it and use the default.
            return host, DEFAULT_PORT
    return target, DEFAULT_PORT


def _fetch_leaf_cert(host: str, port: int, timeout: float) -> tuple[bytes | None, str | None]:
    """Return (DER-encoded leaf cert, negotiated TLS version).

    Returns (None, None) if the peer presents no certificate.
    """
    ctx = ssl.create_default_context()
    # We want the cert even when it is invalid, so turn verification off.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        # server_hostname sets SNI, so vhosts return the right certificate.
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            version = ssock.version()
    return der, version


def _common_name(name: x509.Name) -> str:
    """Best-effort common name, falling back to the full RFC 4514 string."""
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if attrs:
        return str(attrs[0].value)
    return name.rfc4514_string()


def _subject_alt_names(cert: x509.Certificate) -> list[str]:
    """DNS names from the Subject Alternative Name extension.

    SAN is what a cert actually covers; the Subject CN is only a legacy hint.
    Returns an empty list when the extension is absent.
    """
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    return ext.value.get_values_for_type(x509.DNSName)


def _host_matches(host: str, pattern: str) -> bool:
    """Whether a hostname is covered by a SAN entry (RFC 6125).

    A leftmost '*' wildcard matches exactly one label: '*.example.com' covers
    'blog.example.com' but not the apex 'example.com' nor 'a.b.example.com'.
    """
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if host == pattern:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        first_label, sep, rest = host.partition(".")
        return bool(first_label) and sep == "." and rest == suffix
    return False


def _describe_key(public_key: object) -> tuple[str, int | None]:
    """Return (algorithm label, key size in bits) for a certificate key.

    Every algorithm handled here is classical and therefore breakable by a
    large quantum computer (Shor); PQC certificate algorithms are not yet
    standardised, so we only describe, and flag the quantum risk separately.
    """
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return f"EC-{public_key.curve.name}", public_key.curve.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size
    return type(public_key).__name__, None


def analyze_cert(target: str, hostname: str, der: bytes, tls_version: str | None) -> ScanResult:
    """Parse a DER certificate and build a ScanResult with findings."""
    cert = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)

    fingerprint = "sha256:" + cert.fingerprint(hashes.SHA256()).hex()
    subject_cn = _common_name(cert.subject)
    issuer_cn = _common_name(cert.issuer)
    key_label, key_bits = _describe_key(cert.public_key())
    sig_hash = cert.signature_hash_algorithm
    sig_hash_name = sig_hash.name if sig_hash else "none"
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days

    key_desc = f"{key_label} {key_bits}-bit" if key_bits else key_label
    san = _subject_alt_names(cert)

    summary = {
        "subject": subject_cn,
        "san": san,
        "issuer": issuer_cn,
        "key": key_desc,
        "signature_hash": sig_hash_name,
        "tls_version": tls_version or "unknown",
        "not_before": not_before.date().isoformat(),
        "not_after": not_after.date().isoformat(),
        "days_left": days_left,
        "fingerprint": fingerprint,
    }

    findings: list[Finding] = []

    def add(check: str, severity: Severity, detail: str, recommendation: str) -> None:
        findings.append(
            Finding(
                target=target,
                asset_type=AssetType.TLS_CERT,
                asset_id=fingerprint,
                check=check,
                severity=severity,
                detail=detail,
                recommendation=recommendation,
            )
        )

    # --- Validity window ---
    if not_after < now:
        add(
            "cert_expired",
            Severity.CRITICAL,
            f"Certificate expired on {not_after.date().isoformat()} ({-days_left} days ago)",
            "Renew and redeploy immediately; automate renewal (e.g. cert-manager/ACME).",
        )
    elif days_left <= EXPIRY_HIGH_DAYS:
        add(
            "cert_expiring_soon",
            Severity.HIGH,
            f"Certificate expires in {days_left} days ({not_after.date().isoformat()})",
            "Renew now; set up automated renewal and expiry alerting.",
        )
    elif days_left <= EXPIRY_MEDIUM_DAYS:
        add(
            "cert_expiring_soon",
            Severity.MEDIUM,
            f"Certificate expires in {days_left} days ({not_after.date().isoformat()})",
            "Schedule renewal; automate it to avoid last-minute outages.",
        )

    if not_before > now:
        add(
            "cert_not_yet_valid",
            Severity.MEDIUM,
            f"Certificate not valid until {not_before.date().isoformat()}",
            "Check server clock and certificate issuance; clients will reject it.",
        )

    # --- Key strength ---
    if key_label == "RSA" and key_bits is not None and key_bits < RSA_MIN_BITS:
        add(
            "weak_key_size",
            Severity.HIGH,
            f"RSA key is {key_bits}-bit, below the {RSA_MIN_BITS}-bit minimum",
            "Reissue with a 2048-bit (or 3072-bit) RSA key, or move to an EC key.",
        )
    if key_label == "DSA":
        add(
            "deprecated_key_type",
            Severity.HIGH,
            "DSA certificate key; DSA is obsolete and poorly supported",
            "Reissue with RSA-2048+ or an EC key (P-256/Ed25519).",
        )

    # --- Signature algorithm ---
    if sig_hash and sig_hash.name.lower() in WEAK_SIG_HASHES:
        add(
            "weak_signature_algorithm",
            Severity.HIGH,
            f"Certificate signed with {sig_hash.name.upper()}, which is broken",
            "Reissue from a CA that signs with SHA-256 or stronger.",
        )

    # --- Hostname coverage ---
    if san and not any(_host_matches(hostname, name) for name in san):
        add(
            "hostname_coverage",
            Severity.HIGH,
            f"Scanned host '{hostname}' is not covered by the certificate SAN ({', '.join(san)})",
            "Serve a certificate whose SAN includes this hostname, or fix the endpoint/SNI.",
        )

    # --- Chain / trust hints ---
    if cert.issuer == cert.subject:
        add(
            "self_signed",
            Severity.MEDIUM,
            "Certificate is self-signed (issuer equals subject)",
            "Use a CA-issued certificate for public endpoints; clients will not trust this.",
        )

    issuer_text = cert.issuer.rfc4514_string().lower()

    interceptor = _detect_interception(issuer_text)
    if interceptor:
        add(
            "tls_interception",
            Severity.MEDIUM,
            f"Certificate issued by {interceptor}, a TLS-inspection product; traffic is being decrypted and re-encrypted before it reaches you",
            "Confirm this is intended (corporate policy/AV); otherwise your TLS is being man-in-the-middled.",
        )
    else:
        cdn = _detect_cdn(issuer_text)
        if cdn:
            add(
                "behind_proxy",
                Severity.INFO,
                f"Certificate issued by {cdn}; this is an edge/CDN certificate, not your origin server's",
                "Check the origin separately and require strict origin TLS (e.g. Cloudflare 'Full (strict)').",
            )

    # --- Protocol ---
    if tls_version in WEAK_TLS_VERSIONS:
        add(
            "weak_tls_version",
            Severity.MEDIUM,
            f"Handshake negotiated {tls_version}, a deprecated protocol version",
            "Disable TLS 1.1 and below; require TLS 1.2+ (prefer 1.3).",
        )

    # --- Post-quantum posture (informational) ---
    add(
        "quantum_vulnerable_signature",
        Severity.INFO,
        f"{key_label} is a classical algorithm; a future quantum computer could forge it",
        "Track PQC certificate standards; plan crypto-agility. No action needed today.",
    )

    return ScanResult(target=target, ok=True, summary=summary, findings=findings)


def scan(target: str, timeout: float = 10.0) -> ScanResult:
    """Scan one target of the form 'host[:port]'.

    Never raises for network or TLS errors: those become a ScanResult with
    ok=False and an error message, so a bad host does not abort a batch.
    """
    host, port = parse_target(target)
    label = f"{host}:{port}"
    try:
        der, version = _fetch_leaf_cert(host, port, timeout)
    except (socket.timeout, TimeoutError):
        return ScanResult(label, ok=False, error="connection timed out")
    except socket.gaierror as exc:
        return ScanResult(label, ok=False, error=f"DNS resolution failed: {exc}")
    except ConnectionRefusedError:
        return ScanResult(label, ok=False, error="connection refused")
    except ssl.SSLError as exc:
        return ScanResult(label, ok=False, error=f"TLS handshake failed: {exc}")
    except OSError as exc:
        return ScanResult(label, ok=False, error=f"connection failed: {exc}")

    if der is None:
        return ScanResult(label, ok=False, error="peer presented no certificate")

    return analyze_cert(label, host, der, version)
