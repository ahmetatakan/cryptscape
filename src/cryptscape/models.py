"""Core data models shared by all scanners.

A scan produces one ScanResult per target. Each result carries a short
human-readable summary and a list of Findings. Findings are the product:
one concrete, verifiable statement about a weakness, with a severity and
a recommendation. The JSON form of these models is the machine-readable
output that CI pipelines and future dashboards consume.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity, most to least urgent."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Sort key: lower rank means more urgent."""
        return _SEVERITY_ORDER[self]


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class AssetType(str, Enum):
    """The kind of crypto asset a finding is about."""

    TLS_CERT = "tls_cert"
    SSH_KEY = "ssh_key"
    SSH_HOST = "ssh_host"
    TLS_CONFIG = "tls_config"


@dataclass
class Finding:
    """One verifiable statement about a crypto weakness."""

    target: str
    asset_type: AssetType
    asset_id: str  # fingerprint, subject or file path
    check: str  # stable machine id, e.g. "cert_expiring_soon"
    severity: Severity
    detail: str  # what was observed
    recommendation: str  # what to do about it

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "asset_type": self.asset_type.value,
            "asset_id": self.asset_id,
            "check": self.check,
            "severity": self.severity.value,
            "detail": self.detail,
            "recommendation": self.recommendation,
        }


@dataclass
class ScanResult:
    """The outcome of scanning a single target."""

    target: str
    ok: bool
    error: str | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    @property
    def worst_severity(self) -> Severity | None:
        """Most urgent severity among findings, or None if there are none."""
        if not self.findings:
            return None
        return min((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict[str, Any]:
        ordered = sorted(self.findings, key=lambda f: f.severity.rank)
        return {
            "target": self.target,
            "ok": self.ok,
            "error": self.error,
            "summary": self.summary,
            "findings": [f.to_dict() for f in ordered],
        }
