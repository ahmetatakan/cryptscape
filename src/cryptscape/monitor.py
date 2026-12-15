"""Scheduled monitoring: scan, diff against a saved baseline, alert on change.

The tool itself runs once per invocation (cron/systemd-timer drive the
schedule). Each run scans the targets, compares them to the snapshot stored
in a state file, reports what changed, updates the state, and optionally
POSTs an alert to a webhook when something actionable changed.

Monitoring covers remote TLS targets, where posture drifts over time
(renewal, expiry, a swapped cert, an endpoint going down).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import ScanResult
from .scanners import tls

STATE_VERSION = 1

# Informational findings that are always present and must not raise alerts.
_INFO_NOISE = {"quantum_vulnerable_signature", "behind_proxy"}

# Day thresholds whose downward crossing is worth an alert.
_EXPIRY_THRESHOLDS = (30, 7, 0)

# Severities that make a change worth alerting on.
_ALERT_SEVERITIES = {"critical", "high", "medium"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_state(path: str) -> dict[str, Any]:
    """Load the state file, or return an empty baseline if absent/unreadable."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {"version": STATE_VERSION, "targets": {}}
    if not isinstance(data, dict) or "targets" not in data:
        return {"version": STATE_VERSION, "targets": {}}
    return data


def save_state(path: str, targets: dict[str, Any]) -> None:
    """Write the new baseline atomically-ish (write temp, then replace)."""
    payload = {"version": STATE_VERSION, "updated_at": _now(), "targets": targets}
    tmp = Path(path).with_suffix(Path(path).suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def snapshot(result: ScanResult) -> dict[str, Any]:
    """Reduce a scan result to the fields monitoring compares across runs."""
    summary = result.summary
    return {
        "ok": result.ok,
        "error": result.error,
        "fingerprint": summary.get("fingerprint"),
        "days_left": summary.get("days_left"),
        "findings": {f.check: f.severity.value for f in result.findings},
        "scanned_at": _now(),
    }


def diff_snapshots(prev: dict[str, Any] | None, curr: dict[str, Any]) -> list[dict[str, str]]:
    """Return the list of changes from a previous snapshot to the current one.

    Each change is {kind, severity, detail}. A severity in _ALERT_SEVERITIES
    marks it as alert-worthy; "info" changes are reported but do not alert.
    """
    if prev is None:
        # First time: record a baseline, but also surface any findings that
        # already exist so the operator sees problems present from day one.
        changes = [{"kind": "monitored", "severity": "info", "detail": "now under monitoring"}]
        if not curr.get("ok"):
            # A target that cannot be scanned on day one is usually a typo or
            # an outage; either way the operator must hear about it.
            changes.append({"kind": "unreachable", "severity": "high",
                            "detail": curr.get("error") or "target is unreachable"})
            return changes
        for check, severity in sorted(curr.get("findings", {}).items()):
            if check in _INFO_NOISE:
                continue
            changes.append({"kind": "baseline_finding", "severity": severity, "detail": check})
        return changes

    changes: list[dict[str, str]] = []

    was_ok, is_ok = prev.get("ok"), curr.get("ok")
    if was_ok and not is_ok:
        return [{"kind": "unreachable", "severity": "high",
                 "detail": curr.get("error") or "target became unreachable"}]
    if not was_ok and is_ok:
        changes.append({"kind": "recovered", "severity": "info", "detail": "reachable again"})
    if not is_ok:
        return changes  # still down; nothing else to compare

    prev_fp, curr_fp = prev.get("fingerprint"), curr.get("fingerprint")
    if prev_fp and curr_fp and prev_fp != curr_fp:
        changes.append({
            "kind": "cert_changed", "severity": "medium",
            "detail": f"certificate replaced ({prev_fp[:23]}… -> {curr_fp[:23]}…)",
        })

    prev_findings = prev.get("findings", {})
    curr_findings = curr.get("findings", {})
    for check in sorted(curr_findings.keys() - prev_findings.keys()):
        if check in _INFO_NOISE:
            continue
        changes.append({"kind": "new_finding", "severity": curr_findings[check], "detail": check})
    for check in sorted(prev_findings.keys() - curr_findings.keys()):
        if check in _INFO_NOISE:
            continue
        changes.append({"kind": "resolved", "severity": "info", "detail": check})

    prev_days, curr_days = prev.get("days_left"), curr.get("days_left")
    if isinstance(prev_days, int) and isinstance(curr_days, int):
        for threshold in _EXPIRY_THRESHOLDS:
            if prev_days > threshold >= curr_days:
                changes.append({
                    "kind": "expiry_threshold",
                    "severity": "high" if threshold <= 7 else "medium",
                    "detail": f"days-left crossed below {threshold} (now {curr_days})",
                })

    return changes


def needs_alert(changes: list[dict[str, str]]) -> bool:
    """Whether any change is severe enough to notify about."""
    return any(c["severity"] in _ALERT_SEVERITIES for c in changes)


def run(targets: list[str], state_path: str, timeout: float = 10.0
        ) -> list[tuple[str, list[dict[str, str]]]]:
    """Scan targets, diff against state, persist the new baseline.

    Returns a (target, changes) pair per target. Does not send alerts; the
    caller decides what to do with alert-worthy changes.
    """
    state = load_state(state_path)
    prev_targets = state.get("targets", {})
    new_targets: dict[str, Any] = {}
    outcomes: list[tuple[str, list[dict[str, str]]]] = []

    for target in targets:
        result = tls.scan(target, timeout=timeout)
        label = result.target
        curr = snapshot(result)
        changes = diff_snapshots(prev_targets.get(label), curr)
        new_targets[label] = curr
        outcomes.append((label, changes))

    save_state(state_path, new_targets)
    return outcomes


def send_webhook(url: str, outcomes: list[tuple[str, list[dict[str, str]]]],
                 timeout: float = 10.0) -> str | None:
    """POST alert-worthy outcomes to a webhook. Returns an error string or None.

    Only targets with alert-worthy changes are included. The payload carries
    infrastructure data only (host names, check ids) -- no secrets.
    """
    alerts = [
        {"target": label, "changes": changes}
        for label, changes in outcomes
        if needs_alert(changes)
    ]
    if not alerts:
        return None

    body = json.dumps({
        "tool": "cryptscape",
        "time": _now(),
        "alerts": alerts,
    }).encode("utf-8")

    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status >= 300:
                return f"webhook returned HTTP {response.status}"
    except (urllib.error.URLError, OSError) as exc:
        return f"webhook POST failed: {exc}"
    return None
