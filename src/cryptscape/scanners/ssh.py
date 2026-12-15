"""Local SSH key scanner.

Walks a path (default ~/.ssh), classifies each file as an SSH public key,
an SSH private key, or something to skip, and reports on key algorithm
strength, passphrase protection and duplicate keys.

Read-only and privacy-preserving: private key material is loaded only to
decide whether it is encrypted, and is never stored, logged or emitted.
Only metadata (algorithm, size, public-key fingerprint, comment) ever
leaves this module.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_ssh_private_key,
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

RSA_MIN_BITS = 2048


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


def _scan_private(target: str, data: bytes) -> ScanResult | None:
    """Analyze a private key: is it passphrase-protected?

    The key is loaded only to answer that question. If unencrypted, we also
    derive its public fingerprint so duplicate copies can be detected. No
    private material is retained.
    """
    try:
        key = load_ssh_private_key(data, password=None)
        encrypted = False
    except (ValueError, TypeError):
        # cryptography raises when a key is encrypted and no password is given.
        key = None
        encrypted = True
    except Exception:
        return None  # not a private key we can interpret

    summary: dict = {"kind": "ssh private key", "encrypted": encrypted}
    findings: list[Finding] = []

    if not encrypted and key is not None:
        fingerprint = _openssh_fingerprint(_blob_from_openssh(key.public_key()))
        summary["fingerprint"] = fingerprint
        findings.append(_finding(
            target, fingerprint, "no_passphrase", Severity.HIGH,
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

    text = data.decode("utf-8", "replace")

    if "PRIVATE KEY" in text:
        result = _scan_private(path, data)
        return [result] if result else []

    key_lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and ln.strip().startswith(PUBLIC_KEY_PREFIXES)
    ]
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
