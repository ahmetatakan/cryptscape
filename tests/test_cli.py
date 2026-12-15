"""CLI exit-code tests (scanners are stubbed, so no network is used)."""

import pytest

from cryptscape import cli
from cryptscape.models import AssetType, Finding, ScanResult, Severity


def _result(ok=True, severity=None):
    findings = []
    if severity is not None:
        findings.append(Finding(
            target="example.com:443", asset_type=AssetType.TLS_CERT, asset_id="sha256:aa",
            check="cert_expired", severity=severity, detail="d", recommendation="r",
        ))
    return ScanResult("example.com:443", ok=ok, error=None if ok else "connection refused",
                      findings=findings)


@pytest.mark.parametrize(
    ("results", "expected"),
    [
        ([_result()], 0),
        ([_result(severity=Severity.MEDIUM)], 0),
        ([_result(severity=Severity.HIGH)], 2),
        ([_result(ok=False)], 1),
        # Findings outrank a scan failure.
        ([_result(ok=False), _result(severity=Severity.CRITICAL)], 2),
    ],
)
def test_exit_code(results, expected):
    assert cli._exit_code(results) == expected


def test_tls_command_fails_when_target_cannot_be_scanned(monkeypatch, capsys):
    monkeypatch.setattr(cli.tls, "scan", lambda target, timeout: _result(ok=False))
    assert cli.main(["tls", "example.com", "--json"]) == 1
    capsys.readouterr()


def test_ssh_command_fails_on_unreadable_file(monkeypatch, capsys):
    unreadable = ScanResult("/keys/id_x", ok=False, error="cannot read: permission denied")
    monkeypatch.setattr(cli.ssh, "scan_paths", lambda paths: [unreadable])
    assert cli.main(["ssh", "/keys", "--json"]) == 1
    capsys.readouterr()


def test_emit_report_fails_cleanly_on_corrupt_agent_config(monkeypatch, tmp_path, capsys):
    config = tmp_path / "agent.json"
    config.write_text("not json")
    monkeypatch.setattr(cli.redact, "_CONFIG_DIR", tmp_path)
    monkeypatch.setattr(cli.redact, "_CONFIG_FILE", config)
    monkeypatch.setattr(cli.tls, "scan", lambda target, timeout: _result())
    assert cli.main(["tls", "example.com", "--emit-report"]) == 1
    captured = capsys.readouterr()
    assert "agent config" in captured.err and captured.out == ""
