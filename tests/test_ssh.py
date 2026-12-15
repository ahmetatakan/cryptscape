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
