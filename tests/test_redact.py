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


# --- TLS assets and policy levels -------------------------------------------

import stat

import pytest

from cryptscape import redact

_TLS_SUMMARY = {
    "subject": "example.com",
    "san": ["example.com", "www.example.com"],
    "issuer": "Example CA",
    "key": "RSA 2048-bit",
    "days_left": 42,
    "fingerprint": "sha256:feedface",
}


def _tls():
    return ScanResult(target="example.com:443", ok=True, summary=dict(_TLS_SUMMARY))


def test_tls_algorithm_and_bits_are_split():
    asset = build_report([_tls()], "balanced", SALT, "ag_test")["assets"][0]
    assert (asset["algorithm"], asset["bits"]) == ("RSA", 2048)


def test_balanced_sends_tls_host_but_no_cert_details():
    asset = build_report([_tls()], "balanced", SALT, "ag_test")["assets"][0]
    assert asset["label"] == "example.com:443"
    assert not {"subject", "san", "issuer", "fingerprint"} & asset.keys()


def test_open_adds_public_cert_details():
    asset = build_report([_tls()], "open", SALT, "ag_test")["assets"][0]
    assert asset["san"] == ["example.com", "www.example.com"]
    assert asset["fingerprint"] == "sha256:feedface"
    assert asset["issuer"] == "Example CA"


def test_strict_tls_reveals_no_host_or_cert_identity():
    dumped = json.dumps(build_report([_tls()], "strict", SALT, "ag_test"))
    assert "example.com" not in dumped and "feedface" not in dumped


def test_open_never_sends_ssh_fingerprint():
    report = build_report([_ssh_pub("/home/me/.ssh/id.pub", fingerprint="SHA256:rawfp")],
                          "open", SALT, "ag_test")
    assert "rawfp" not in json.dumps(report)


# --- Agent config ------------------------------------------------------------

@pytest.fixture
def agent_config(tmp_path, monkeypatch):
    directory = tmp_path / "cfg"
    monkeypatch.setattr(redact, "_CONFIG_DIR", directory)
    monkeypatch.setattr(redact, "_CONFIG_FILE", directory / "agent.json")
    return directory / "agent.json"


def test_agent_config_is_created_owner_only_and_reused(agent_config):
    salt, agent_id = redact.load_agent()
    assert len(salt) == 32 and agent_id.startswith("ag_")
    assert stat.S_IMODE(agent_config.stat().st_mode) == 0o600
    assert redact.load_agent() == (salt, agent_id)


@pytest.mark.parametrize("content", ["not json", "{}", '{"salt": "zz", "agent_id": "ag_1"}',
                                     '{"salt": "00", "agent_id": "ag_1"}'])
def test_corrupt_agent_config_is_not_silently_replaced(agent_config, content):
    agent_config.parent.mkdir()
    agent_config.write_text(content)
    with pytest.raises(redact.AgentConfigError):
        redact.load_agent()
    assert agent_config.read_text() == content


def test_mask_path_does_not_treat_sibling_user_as_home(monkeypatch):
    monkeypatch.setenv("HOME", "/home/al")
    assert mask_path("/home/al/.ssh/id_ed25519") == "~/.ssh/id_ed25519"
    # '/home/alice' merely shares a prefix with the home directory.
    assert mask_path("/home/alice/.ssh/id_ed25519") == "id_ed25519"
