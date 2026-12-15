"""Redaction tests: ids are opaque and stable, sensitive data never leaks."""

import json
import os

from cryptscape.models import AssetType, Finding, ScanResult, Severity
from cryptscape.redact import asset_id, build_report, mask_path

SALT = b"\x00" * 32
OTHER_SALT = b"\x01" * 32


def _ssh_pub(target, comment="user@host", fingerprint="SHA256:abc"):
    return ScanResult(
        target=target,
        ok=True,
        summary={
            "kind": "ssh public key",
            "algorithm": "ssh-ed25519",
            "bits": "-",
            "fingerprint": fingerprint,
            "comment": comment,
        },
        findings=[Finding(target, AssetType.SSH_KEY, fingerprint,
                          "quantum_vulnerable_key", Severity.INFO, "d", "r")],
    )


def test_asset_id_is_deterministic_and_salted():
    assert asset_id(SALT, "x") == asset_id(SALT, "x")
    assert asset_id(SALT, "x") != asset_id(SALT, "y")
    assert asset_id(SALT, "x") != asset_id(OTHER_SALT, "x")
    assert asset_id(SALT, "x").startswith("as_")


def test_asset_id_does_not_reveal_input():
    aid = asset_id(SALT, "SHA256:supersecretfingerprint")
    assert "supersecret" not in aid


def test_mask_path_under_home():
    path = os.path.expanduser("~/.ssh/id_ed25519")
    assert mask_path(path) == "~/.ssh/id_ed25519"


def test_mask_path_outside_home_is_basename():
    assert mask_path("/etc/keys/id_ed25519") == "id_ed25519"


def test_comment_never_emitted():
    report = build_report([_ssh_pub("/home/me/.ssh/id.pub", comment="a.atakan@example.com")],
                          "open", SALT, "ag_test")
    assert "a.atakan@example.com" not in json.dumps(report)


def test_strict_drops_label_and_raw_path():
    report = build_report([_ssh_pub("/home/me/.ssh/id_ed25519.pub")], "strict", SALT, "ag_test")
    asset = report["assets"][0]
    assert "label" not in asset
    assert "/home/me" not in json.dumps(report)


def test_balanced_keeps_masked_label_only():
    path = os.path.expanduser("~/.ssh/id_ed25519.pub")
    report = build_report([_ssh_pub(path)], "balanced", SALT, "ag_test")
    assert report["assets"][0]["label"] == "~/.ssh/id_ed25519.pub"


def test_only_check_and_severity_travel_for_findings():
    report = build_report([_ssh_pub("/home/me/.ssh/id.pub")], "balanced", SALT, "ag_test")
    finding = report["assets"][0]["findings"][0]
    assert set(finding.keys()) == {"check", "severity"}


def test_schema_envelope():
    report = build_report([], "balanced", SALT, "ag_test")
    assert report["schema"] == "cryptscape/agent-report@1"
    assert report["agent"]["id"] == "ag_test"
    assert report["agent"]["policy"] == "balanced"
    assert report["assets"] == []
