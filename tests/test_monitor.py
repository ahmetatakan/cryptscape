"""Monitor diff logic tests (pure, no network or filesystem)."""

from cryptscape.monitor import diff_snapshots, needs_alert


def _snap(ok=True, fingerprint="sha256:aaa", days_left=100, findings=None, error=None):
    return {
        "ok": ok,
        "error": error,
        "fingerprint": fingerprint,
        "days_left": days_left,
        "findings": findings or {},
    }


def test_first_time_with_no_findings_is_monitored_only():
    changes = diff_snapshots(None, _snap())
    assert [c["kind"] for c in changes] == ["monitored"]
    assert not needs_alert(changes)


def test_baseline_surfaces_active_findings():
    curr = _snap(findings={"cert_expired": "critical", "quantum_vulnerable_signature": "info"})
    changes = diff_snapshots(None, curr)
    kinds = [c["kind"] for c in changes]
    assert kinds[0] == "monitored"
    assert "baseline_finding" in kinds
    # The informational quantum note is filtered out of the baseline.
    details = [c["detail"] for c in changes if c["kind"] == "baseline_finding"]
    assert details == ["cert_expired"]
    # A critical finding present at baseline is alert-worthy.
    assert needs_alert(changes)


def test_no_change_yields_nothing():
    snap = _snap()
    assert diff_snapshots(snap, snap) == []


def test_cert_swap_is_flagged():
    prev = _snap(fingerprint="sha256:aaa")
    curr = _snap(fingerprint="sha256:bbb")
    kinds = [c["kind"] for c in diff_snapshots(prev, curr)]
    assert "cert_changed" in kinds


def test_new_high_finding_alerts():
    prev = _snap(findings={})
    curr = _snap(findings={"weak_key_size": "high"})
    changes = diff_snapshots(prev, curr)
    assert needs_alert(changes)
    assert changes[0]["kind"] == "new_finding"


def test_quantum_note_is_not_alerted():
    prev = _snap(findings={})
    curr = _snap(findings={"quantum_vulnerable_signature": "info"})
    assert diff_snapshots(prev, curr) == []


def test_expiry_threshold_crossing():
    prev = _snap(days_left=40)
    curr = _snap(days_left=6)
    kinds = [c["kind"] for c in diff_snapshots(prev, curr)]
    # Crosses both 30 and 7.
    assert kinds.count("expiry_threshold") == 2
    assert needs_alert(diff_snapshots(prev, curr))


def test_became_unreachable_alerts():
    prev = _snap(ok=True)
    curr = _snap(ok=False, error="connection refused")
    changes = diff_snapshots(prev, curr)
    assert changes[0]["kind"] == "unreachable"
    assert needs_alert(changes)


def test_resolved_finding_is_info_only():
    prev = _snap(findings={"weak_key_size": "high"})
    curr = _snap(findings={})
    changes = diff_snapshots(prev, curr)
    assert changes[0]["kind"] == "resolved"
    assert not needs_alert(changes)


def test_baseline_alerts_when_target_is_unreachable():
    # A mistyped or down host must not be silently accepted as the baseline.
    curr = _snap(ok=False, fingerprint=None, days_left=None, error="DNS resolution failed")
    changes = diff_snapshots(None, curr)
    assert [c["kind"] for c in changes] == ["monitored", "unreachable"]
    assert changes[1]["detail"] == "DNS resolution failed"
    assert needs_alert(changes)


def test_still_unreachable_after_baseline_does_not_alert_again():
    down = _snap(ok=False, fingerprint=None, days_left=None, error="connection refused")
    assert diff_snapshots(down, down) == []


# --- State file and webhook delivery (filesystem, no network) ---------------

from cryptscape import monitor
from cryptscape.models import ScanResult

_ALERT = [("a.example.com:443", [{"kind": "unreachable", "severity": "high", "detail": "down"}])]
_QUIET = [("a.example.com:443", [])]


def _stub_scan(monkeypatch):
    monkeypatch.setattr(
        monitor.tls, "scan",
        lambda target, timeout: ScanResult(f"{target}:443", ok=True,
                                           summary={"fingerprint": "sha256:aa", "days_left": 90}),
    )


def test_run_keeps_baselines_of_targets_not_in_this_run(tmp_path, monkeypatch):
    _stub_scan(monkeypatch)
    state = str(tmp_path / "state.json")
    monitor.run(["a.example.com"], state)
    monitor.run(["b.example.com"], state)
    assert set(monitor.load_state(state)["targets"]) == {"a.example.com:443", "b.example.com:443"}
    # 'a' still has its baseline, so it is not reported as newly monitored.
    assert monitor.run(["a.example.com"], state) == [("a.example.com:443", [])]


def test_failed_webhook_queues_alert_and_next_run_delivers_it(tmp_path, monkeypatch):
    _stub_scan(monkeypatch)
    state = str(tmp_path / "state.json")
    monitor.run(["a.example.com"], state)
    posted = []

    monkeypatch.setattr(monitor, "_post_alerts", lambda url, alerts, timeout: "boom")
    error = monitor.send_webhook("https://hooks.example.com/x", _ALERT, state_path=state)
    assert "boom" in error and "1 alert(s) queued" in error
    assert len(monitor.load_state(state)["pending"]) == 1

    # Next run has nothing new, but the queued alert must still go out.
    monkeypatch.setattr(monitor, "_post_alerts",
                        lambda url, alerts, timeout: posted.extend(alerts))
    assert monitor.send_webhook("https://hooks.example.com/x", _QUIET, state_path=state) is None
    assert [a["target"] for a in posted] == ["a.example.com:443"]
    assert posted[0]["changes"][0]["kind"] == "unreachable"
    assert monitor.load_state(state)["pending"] == []
    # Delivery bookkeeping must not disturb the baselines.
    assert "a.example.com:443" in monitor.load_state(state)["targets"]


def test_run_preserves_pending_alerts(tmp_path, monkeypatch):
    _stub_scan(monkeypatch)
    state = str(tmp_path / "state.json")
    monitor.save_state(state, {}, [{"target": "x", "changes": []}])
    monitor.run(["a.example.com"], state)
    assert len(monitor.load_state(state)["pending"]) == 1


def test_webhook_not_called_when_nothing_to_send(tmp_path, monkeypatch):
    def fail(*args):
        raise AssertionError("must not POST")
    monkeypatch.setattr(monitor, "_post_alerts", fail)
    assert monitor.send_webhook("https://hooks.example.com/x", _QUIET,
                                state_path=str(tmp_path / "s.json")) is None


def test_old_state_file_without_pending_still_loads(tmp_path):
    path = tmp_path / "state.json"
    path.write_text('{"version": 1, "targets": {"a:443": {"ok": true}}}')
    state = monitor.load_state(str(path))
    assert state["pending"] == [] and "a:443" in state["targets"]
