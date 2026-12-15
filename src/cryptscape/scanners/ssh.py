"""Local SSH key scanner.

Walks a path (default ~/.ssh), classifies each file as an SSH public key,
an SSH private key, or something to skip, and reports on key algorithm
strength, passphrase protection and duplicate keys.

Read-only and privacy-preserving: an OpenSSH-format private key is classified
from its cleartext header alone; an unencrypted legacy PEM key is loaded only
to derive its public fingerprint. Private material is never stored, logged or
emitted. Only metadata (algorithm, size, public-key fingerprint, comment)
ever leaves this module.
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_ssh_public_key,
)

from ..models import AssetType, Finding, ScanResult, Severity

# Tokens an OpenSSH public key line can start with. known_hosts lines begin
# with a hostname instead, so they are skipped by this test.
PUBLIC_KEY_PREFIXES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-",
    "sk-ssh-ed25519",
    "sk-ecdsa-sha2-",
)

# Options that may precede the key in an authorized_keys line (sshd(8)).
# Checking them keeps known_hosts lines, which start with a hostname, out.
AUTHORIZED_KEYS_OPTIONS = frozenset({
    "agent-forwarding", "cert-authority", "command", "environment", "expiry-time",
    "from", "no-agent-forwarding", "no-port-forwarding", "no-pty", "no-touch-required",
    "no-user-rc", "no-x11-forwarding", "permitlisten", "permitopen", "port-forwarding",
    "principals", "pty", "restrict", "tunnel", "user-rc", "verify-required",
    "x11-forwarding",
})

RSA_MIN_BITS = 2048

# A PEM private-key header on its own line. The captured label tells the
# container format apart: 'OPENSSH ', 'RSA ', 'EC ', 'ENCRYPTED ' or ''.
_PEM_PRIVATE_RE = re.compile(rb"^-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----\s*$", re.MULTILINE)
_OPENSSH_BODY_RE = re.compile(
    rb"-----BEGIN OPENSSH PRIVATE KEY-----(.*?)-----END OPENSSH PRIVATE KEY-----", re.DOTALL
)
_OPENSSH_MAGIC = b"openssh-key-v1\x00"


def _openssh_fingerprint(key_blob: bytes) -> str:
    """OpenSSH SHA256 fingerprint of a raw public-key blob (matches ssh-keygen -l)."""
    digest = hashlib.sha256(key_blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _blob_from_openssh(public_key) -> bytes:
    """Extract the raw key blob from a public key object."""
    wire = public_key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    # wire is b"<algo> <base64-blob> [comment]"
    return base64.b64decode(wire.split()[1])


def _finding(target: str, fingerprint: str, check: str, severity: Severity,
             detail: str, recommendation: str) -> Finding:
    return Finding(
        target=target,
        asset_type=AssetType.SSH_KEY,
        asset_id=fingerprint,
        check=check,
        severity=severity,
        detail=detail,
        recommendation=recommendation,
    )


def _split_options(line: str) -> tuple[str, str] | None:
    """Split 'options rest' at the first whitespace outside double quotes.

    Option values such as command="..." may contain spaces and escaped
    quotes. Returns None if the line has no such split or a quote is left open.
    """
    in_quotes = False
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\" and in_quotes:
            escaped = True
        elif char == '"':
            in_quotes = not in_quotes
        elif char.isspace() and not in_quotes:
            return line[:index], line[index:].lstrip()
    return None


def _option_names(options: str) -> list[str]:
    """Names of the comma-separated options, ignoring commas inside quotes."""
    names: list[str] = []
    current = ""
    in_quotes = False
    escaped = False
    for char in options:
        if escaped:
            escaped = False
        elif char == "\\" and in_quotes:
            escaped = True
        elif char == '"':
            in_quotes = not in_quotes
        elif char == "," and not in_quotes:
            names.append(current)
            current = ""
            continue
        current += char
    names.append(current)
    return [name.split("=", 1)[0].lower() for name in names]


def _public_key_from_line(line: str) -> str | None:
    """Return the '<type> <base64> [comment]' part of a line, or None.

    Accepts a bare public key and an authorized_keys entry with leading
    options (e.g. 'command="backup",no-pty ssh-ed25519 AAAA...'). Anything
    else -- comments, known_hosts entries, config -- is rejected.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith(PUBLIC_KEY_PREFIXES):
        return line
    split = _split_options(line)
    if split is None:
        return None
    options, rest = split
    if not rest.startswith(PUBLIC_KEY_PREFIXES):
        return None
    if not all(name in AUTHORIZED_KEYS_OPTIONS for name in _option_names(options)):
        return None
    return rest


def _scan_public_line(target: str, line: str) -> ScanResult | None:
    """Analyze a single OpenSSH public key line."""
    algo = line.split()[0]
    try:
        key = load_ssh_public_key(line.encode())
    except Exception:
        return None  # not a parseable public key

    fingerprint = _openssh_fingerprint(_blob_from_openssh(key))
    bits = getattr(key, "key_size", None)  # Ed25519 has none
    parts = line.split(maxsplit=2)
    comment = parts[2] if len(parts) == 3 else ""

    summary = {
        "kind": "ssh public key",
        "algorithm": algo,
        "bits": bits if bits is not None else "-",
        "fingerprint": fingerprint,
        "comment": comment or "-",
    }

    findings: list[Finding] = []

    if algo == "ssh-dss":
        findings.append(_finding(
            target, fingerprint, "deprecated_key_type", Severity.HIGH,
            "DSA (ssh-dss) key; removed from modern OpenSSH and unsafe",
            "Replace with an Ed25519 key: ssh-keygen -t ed25519 -a 100.",
        ))
    elif algo == "ssh-rsa":
        if bits is not None and bits < RSA_MIN_BITS:
            findings.append(_finding(
                target, fingerprint, "weak_key_size", Severity.HIGH,
                f"RSA key is {bits}-bit, below the {RSA_MIN_BITS}-bit minimum",
                "Regenerate with >=3072-bit RSA, or switch to Ed25519.",
            ))
    elif algo.startswith("ecdsa-"):
        findings.append(_finding(
            target, fingerprint, "ecdsa_key", Severity.LOW,
            "ECDSA key; its security depends on RNG nonce quality at sign time",
            "Prefer Ed25519 (deterministic nonces, no RNG dependence).",
        ))
    # ssh-ed25519: no finding, this is the recommended type.

    findings.append(_finding(
        target, fingerprint, "quantum_vulnerable_key", Severity.INFO,
        f"{algo} is a classical algorithm; a future quantum computer could derive the private key",
        "Track PQC SSH signature support; plan key rotation. No action needed today.",
    ))

    return ScanResult(target=target, ok=True, summary=summary, findings=findings)


def _parse_openssh_private(data: bytes) -> tuple[bool, bytes] | None:
    """Read the cleartext header of an OpenSSH-format private key.

    Returns (encrypted, public key blob), or None if the container is
    malformed. The header names the cipher and carries the public key in the
    clear, so the private section is never decoded.
    """
    match = _OPENSSH_BODY_RE.search(data)
    if not match:
        return None
    try:
        raw = base64.b64decode(b"".join(match.group(1).split()), validate=True)
    except ValueError:
        return None
    if not raw.startswith(_OPENSSH_MAGIC):
        return None

    pos = len(_OPENSSH_MAGIC)

    def read_string() -> bytes:
        nonlocal pos
        (length,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        if pos + length > len(raw):
            raise ValueError("truncated OpenSSH key")
        value = raw[pos:pos + length]
        pos += length
        return value

    try:
        cipher = read_string()
        read_string()  # kdf name
        read_string()  # kdf options
        (key_count,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        if key_count < 1:
            return None
        public_blob = read_string()
    except (struct.error, ValueError):
        return None
    return cipher != b"none", public_blob


def _pem_fingerprint(data: bytes) -> str | None:
    """Public fingerprint of an unencrypted PEM private key.

    Raises ValueError if the data is not a loadable key. Returns None when the
    key type has no OpenSSH encoding.
    """
    try:
        key = load_pem_private_key(data, password=None)
    except (TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError(str(exc)) from exc
    try:
        return _openssh_fingerprint(_blob_from_openssh(key.public_key()))
    except Exception:
        return None


def _scan_private(target: str, data: bytes, pem_label: str) -> ScanResult | None:
    """Analyze a private key file: is it passphrase-protected?

    pem_label is the text between 'BEGIN' and 'PRIVATE KEY' in the PEM header
    ('OPENSSH', 'RSA', 'EC', 'DSA', 'ENCRYPTED' or '' for PKCS#8). Encryption
    is decided from the file format itself, never by guessing from a failed
    load. Returns None when the file only looks like a key.
    """
    fingerprint: str | None = None

    if pem_label == "OPENSSH":
        parsed = _parse_openssh_private(data)
        if parsed is None:
            return None
        encrypted, public_blob = parsed
        fingerprint = _openssh_fingerprint(public_blob)
        key_format = "openssh"
    elif pem_label == "ENCRYPTED":
        encrypted = True
        key_format = "pkcs8"
    else:
        # Legacy PEM marks encryption with a Proc-Type header line.
        encrypted = b"Proc-Type: 4,ENCRYPTED" in data
        key_format = "pkcs8" if pem_label == "" else "pem"
        if not encrypted:
            try:
                fingerprint = _pem_fingerprint(data)
            except ValueError:
                return None  # a PEM header without a real key behind it

    summary: dict = {"kind": "ssh private key", "format": key_format, "encrypted": encrypted}
    if fingerprint:
        summary["fingerprint"] = fingerprint
    findings: list[Finding] = []

    if not encrypted:
        findings.append(_finding(
            target, fingerprint or target, "no_passphrase", Severity.HIGH,
            "Private key is stored without a passphrase; anyone who reads the file can use it",
            "Add a passphrase: ssh-keygen -p -f <file>.",
        ))

    return ScanResult(target=target, ok=True, summary=summary, findings=findings)


def _scan_file(path: str) -> list[ScanResult]:
    """Classify and scan one file. Returns zero or more results."""
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return [ScanResult(path, ok=False, error=f"cannot read: {exc}")]

    header = _PEM_PRIVATE_RE.search(data)
    if header:
        label = header.group(1).decode("ascii").strip()
        result = _scan_private(path, data, label)
        return [result] if result else []

    text = data.decode("utf-8", "replace")

    key_lines = [key for key in map(_public_key_from_line, text.splitlines()) if key]
    if not key_lines:
        return []  # known_hosts, config, or unrelated file

    multi = len(key_lines) > 1
    results: list[ScanResult] = []
    for i, line in enumerate(key_lines, 1):
        target = f"{path}#{i}" if multi else path
        result = _scan_public_line(target, line)
        if result:
            results.append(result)
    return results


def _collect_files(path: str) -> list[str]:
    """Files to scan: a single file, or the top level of a directory."""
    p = Path(path).expanduser()
    if p.is_file():
        return [str(p)]
    if p.is_dir():
        return [str(f) for f in sorted(p.iterdir()) if f.is_file()]
    return []


def _flag_duplicates(results: list[ScanResult]) -> None:
    """Flag a private key whose material appears in more than one file.

    Only private keys are considered: a duplicated public key is harmless
    (public keys are meant to be shared), but a private key copied across
    several files multiplies the attack surface.
    """
    by_fingerprint: dict[str, list[ScanResult]] = {}
    for result in results:
        if not result.ok or result.summary.get("kind") != "ssh private key":
            continue
        fingerprint = result.summary.get("fingerprint")
        if fingerprint:
            by_fingerprint.setdefault(fingerprint, []).append(result)

    for fingerprint, group in by_fingerprint.items():
        if len(group) < 2:
            continue
        locations = ", ".join(r.target for r in group)
        for result in group:
            result.findings.append(_finding(
                result.target, fingerprint, "duplicate_private_key", Severity.HIGH,
                f"Private key material found in {len(group)} files: {locations}",
                "Keep one copy in a protected location and remove the extras.",
            ))


def scan_paths(paths: list[str]) -> list[ScanResult]:
    """Scan every file under the given paths and flag cross-file duplicates."""
    files: list[str] = []
    for path in paths:
        files.extend(_collect_files(path))

    results: list[ScanResult] = []
    for path in files:
        results.extend(_scan_file(path))

    _flag_duplicates(results)
    return results
