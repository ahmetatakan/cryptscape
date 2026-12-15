"""SSH scanner tests that need no filesystem fixtures beyond a constant key."""

from cryptscape.models import Severity
from cryptscape.scanners.ssh import _scan_public_line

# A throwaway Ed25519 public key and its reference fingerprint, as produced by
# `ssh-keygen -lf`. Our fingerprint must match OpenSSH exactly.
FIXTURE_PUBKEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIEOvE7PsRcbaCcSByHiZs8AoCfKdJeelpZoZz4jcmf6Y "
    "fixture@test"
)
FIXTURE_FINGERPRINT = "SHA256:pLskHV+21YS8mPd8+R86gy47niczfsVVHk6wqAPT1XA"


def test_fingerprint_matches_openssh():
    result = _scan_public_line("k.pub", FIXTURE_PUBKEY)
    assert result is not None
    assert result.summary["fingerprint"] == FIXTURE_FINGERPRINT


def test_public_key_algorithm_and_comment():
    result = _scan_public_line("k.pub", FIXTURE_PUBKEY)
    assert result.summary["algorithm"] == "ssh-ed25519"
    assert result.summary["comment"] == "fixture@test"


def test_ed25519_has_no_weakness_finding():
    result = _scan_public_line("k.pub", FIXTURE_PUBKEY)
    # Only the informational quantum note, no high/medium/low findings.
    severities = {f.severity for f in result.findings}
    assert severities == {Severity.INFO}


def test_non_key_line_is_ignored():
    assert _scan_public_line("x", "this is not a key") is None


# --- Private keys -----------------------------------------------------------
# Keys are generated per test run; nothing secret is stored in the repo.

import base64
import struct

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from cryptscape.scanners.ssh import _openssh_fingerprint, scan_paths

_PEM = serialization.Encoding.PEM
_NO_PASSWORD = serialization.NoEncryption()
_PASSWORD = serialization.BestAvailableEncryption(b"throwaway")


def _checks(result):
    return {f.check for f in result.findings}


def _public_blob(private_key) -> bytes:
    wire = private_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    return base64.b64decode(wire.split()[1])


def _ssh_string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _encrypted_openssh_container(public_blob: bytes) -> bytes:
    """An OpenSSH private key file whose header declares an encrypted body."""
    raw = (
        b"openssh-key-v1\x00"
        + _ssh_string(b"aes256-ctr")
        + _ssh_string(b"bcrypt")
        + _ssh_string(b"\x00" * 24)
        + struct.pack(">I", 1)
        + _ssh_string(public_blob)
        + _ssh_string(b"\x00" * 64)  # stands in for the encrypted section
    )
    body = base64.encodebytes(raw)
    return b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + b"-----END OPENSSH PRIVATE KEY-----\n"


def _scan_one(tmp_path, name: str, data: bytes):
    (tmp_path / name).write_bytes(data)
    results = scan_paths([str(tmp_path / name)])
    assert len(results) == 1
    return results[0]


def test_openssh_key_without_passphrase_is_flagged(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    data = key.private_bytes(_PEM, serialization.PrivateFormat.OpenSSH, _NO_PASSWORD)
    result = _scan_one(tmp_path, "id_ed25519", data)
    assert result.summary["encrypted"] is False
    assert result.summary["fingerprint"] == _openssh_fingerprint(_public_blob(key))
    assert "no_passphrase" in _checks(result)


def test_encrypted_openssh_key_is_not_flagged_but_fingerprinted(tmp_path):
    blob = _public_blob(ed25519.Ed25519PrivateKey.generate())
    result = _scan_one(tmp_path, "id_ed25519", _encrypted_openssh_container(blob))
    assert result.summary["encrypted"] is True
    assert result.summary["fingerprint"] == _openssh_fingerprint(blob)
    assert "no_passphrase" not in _checks(result)


def test_legacy_pem_key_without_passphrase_is_flagged(tmp_path):
    # Regression: 'BEGIN EC/RSA PRIVATE KEY' files used to be reported as encrypted.
    key = ec.generate_private_key(ec.SECP256R1())
    data = key.private_bytes(_PEM, serialization.PrivateFormat.TraditionalOpenSSL, _NO_PASSWORD)
    result = _scan_one(tmp_path, "id_ecdsa", data)
    assert result.summary["encrypted"] is False
    assert result.summary["fingerprint"] == _openssh_fingerprint(_public_blob(key))
    assert "no_passphrase" in _checks(result)


def test_encrypted_legacy_pem_key_is_not_flagged(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    data = key.private_bytes(_PEM, serialization.PrivateFormat.TraditionalOpenSSL, _PASSWORD)
    result = _scan_one(tmp_path, "id_ecdsa", data)
    assert result.summary["encrypted"] is True
    assert "no_passphrase" not in _checks(result)


def test_pkcs8_key_without_passphrase_is_flagged(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    data = key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, _NO_PASSWORD)
    result = _scan_one(tmp_path, "key.pem", data)
    assert result.summary["encrypted"] is False
    assert "no_passphrase" in _checks(result)


def test_encrypted_pkcs8_key_is_not_flagged(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    data = key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, _PASSWORD)
    result = _scan_one(tmp_path, "key.pem", data)
    assert result.summary["encrypted"] is True
    assert "no_passphrase" not in _checks(result)


def test_text_mentioning_private_key_is_not_a_key(tmp_path):
    # Regression: any file containing the words used to be reported as a key.
    (tmp_path / "note.txt").write_text("remember to rotate the PRIVATE KEY next week\n")
    assert scan_paths([str(tmp_path)]) == []


def test_pem_header_without_a_real_key_is_ignored(tmp_path):
    fake = b"-----BEGIN RSA PRIVATE KEY-----\nbm90IGEga2V5\n-----END RSA PRIVATE KEY-----\n"
    (tmp_path / "fake").write_bytes(fake)
    broken = b"-----BEGIN OPENSSH PRIVATE KEY-----\nbm90IGEga2V5\n-----END OPENSSH PRIVATE KEY-----\n"
    (tmp_path / "broken").write_bytes(broken)
    assert scan_paths([str(tmp_path)]) == []


def test_same_key_in_two_formats_is_a_duplicate(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "a").write_bytes(
        key.private_bytes(_PEM, serialization.PrivateFormat.TraditionalOpenSSL, _NO_PASSWORD))
    (tmp_path / "b").write_bytes(
        key.private_bytes(_PEM, serialization.PrivateFormat.OpenSSH, _NO_PASSWORD))
    results = scan_paths([str(tmp_path)])
    assert len(results) == 2
    assert all("duplicate_private_key" in _checks(r) for r in results)


# --- authorized_keys and known_hosts -------------------------------------------

from cryptscape.scanners.ssh import _public_key_from_line

_KEY = FIXTURE_PUBKEY.rsplit(" ", 1)[0]  # type + base64, no comment


@pytest.mark.parametrize("options", [
    "no-pty",
    "restrict,command=\"/usr/bin/backup --all\"",
    "command=\"echo \\\"hi, there\\\"\",no-port-forwarding",
    "from=\"10.0.0.0/8,192.0.2.1\",No-PTY",
])
def test_authorized_keys_line_with_options_is_recognised(options):
    assert _public_key_from_line(f"{options} {FIXTURE_PUBKEY}") == FIXTURE_PUBKEY


@pytest.mark.parametrize("line", [
    f"github.com {_KEY}",                      # known_hosts
    f"|1|aGFzaA==|c2FsdA== {_KEY}",            # hashed known_hosts
    f"@cert-authority *.example.com {_KEY}",   # known_hosts marker
    f"# {FIXTURE_PUBKEY}",                     # commented-out key
    f"command=\"unterminated {_KEY}",
    "Host example.com",
    "",
])
def test_non_key_lines_are_rejected(line):
    assert _public_key_from_line(line) is None


def test_authorized_keys_file_scans_keys_with_and_without_options(tmp_path):
    path = tmp_path / "authorized_keys"
    path.write_text(f"# deploy keys\n{FIXTURE_PUBKEY}\nrestrict,command=\"backup\" {FIXTURE_PUBKEY}\n")
    results = scan_paths([str(path)])
    assert [r.target for r in results] == [f"{path}#1", f"{path}#2"]
    assert all(r.summary["fingerprint"] == FIXTURE_FINGERPRINT for r in results)


def test_known_hosts_file_is_skipped(tmp_path):
    (tmp_path / "known_hosts").write_text(f"github.com {_KEY}\n")
    assert scan_paths([str(tmp_path)]) == []
