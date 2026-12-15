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
