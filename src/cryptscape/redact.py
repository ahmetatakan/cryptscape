"""Redaction: turn scan results into a masked report for a hosted backend.

See docs/agent-payload.md. The cloud learns that a finding exists and how
severe it is, never the underlying key, host or person. Natural identifiers
(fingerprints, paths, hosts) become opaque salted ids; comments and raw paths
are dropped according to the chosen policy.

The core is pure (the salt is passed in) so it can be tested without touching
the filesystem; load_agent() is the only side-effecting part.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import ScanResult

SCHEMA = "cryptscape/agent-report@1"
POLICIES = ("strict", "balanced", "open")

# Certificate details sent only under the 'open' policy.
_OPEN_TLS_FIELDS = ("subject", "san", "issuer", "fingerprint")

_CONFIG_DIR = Path(os.path.expanduser("~/.config/cryptscape"))
_CONFIG_FILE = _CONFIG_DIR / "agent.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AgentConfigError(Exception):
    """The local agent config exists but cannot be used."""


def load_agent() -> tuple[bytes, str]:
    """Load (salt, agent_id) from local config, creating them on first use.

    The salt never leaves the machine; it is what makes the opaque ids
    irreversible to anyone (including the backend) who lacks it.

    An existing but unusable config raises AgentConfigError instead of being
    replaced: a new salt silently changes every asset id, which would orphan
    all history on the backend.
    """
    try:
        text = _CONFIG_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _create_agent()
    except OSError as exc:
        raise AgentConfigError(f"cannot read {_CONFIG_FILE}: {exc}") from exc

    try:
        data = json.loads(text)
        salt = bytes.fromhex(data["salt"])
        agent_id = data["agent_id"]
        if len(salt) < 16 or not isinstance(agent_id, str) or not agent_id:
            raise ValueError("salt or agent_id is invalid")
    except (ValueError, KeyError, TypeError) as exc:
        raise AgentConfigError(
            f"{_CONFIG_FILE} is corrupt ({exc}); restore it, or delete it to start "
            "over with new asset ids"
        ) from exc
    return salt, agent_id


def _create_agent() -> tuple[bytes, str]:
    """Create the agent config, readable by the owner only from the start."""
    salt = secrets.token_bytes(32)
    agent_id = "ag_" + secrets.token_hex(4)
    try:
        _CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        # O_EXCL + mode 0600: the salt is never on disk with wider permissions.
        fd = os.open(_CONFIG_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return load_agent()  # another process created it first
    except OSError as exc:
        raise AgentConfigError(f"cannot create {_CONFIG_FILE}: {exc}") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"salt": salt.hex(), "agent_id": agent_id}))
    return salt, agent_id


def asset_id(salt: bytes, natural: str) -> str:
    """Opaque, deterministic id for a natural identifier (HMAC under the salt)."""
    digest = hmac.new(salt, natural.encode("utf-8"), hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return "as_" + token[:16]


def mask_path(path: str) -> str:
    """Home dir -> '~', otherwise just the file name. Drops any '#n' suffix."""
    path = path.split("#", 1)[0]
    home = os.path.expanduser("~").rstrip(os.sep)
    # Compare whole path components: '/home/al' must not match '/home/alice'.
    if home and (path == home or path.startswith(home + os.sep)):
        return "~" + path[len(home):]
    return os.path.basename(path) or path


def _norm_kind(summary: dict) -> str:
    kind = summary.get("kind")
    if kind == "ssh private key":
        return "ssh_private_key"
    if kind == "ssh public key":
        return "ssh_public_key"
    return "tls_cert"


def _algo_bits(summary: dict) -> tuple[str | None, int | None]:
    if "algorithm" in summary:  # ssh public key
        bits = summary.get("bits")
        return summary["algorithm"], (bits if isinstance(bits, int) else None)
    if "key" in summary:  # tls cert (e.g. "EC-secp256r1 256-bit")
        match = re.fullmatch(r"(.+) (\d+)-bit", summary["key"])
        if match:
            return match.group(1), int(match.group(2))
        return summary["key"], None
    return None, None


def _label(kind: str, target: str, policy: str) -> str | None:
    if policy == "strict":
        return None
    if kind.startswith("tls"):
        return target  # host:port is public
    return mask_path(target)  # ssh path -> masked


def build_report(results: list[ScanResult], policy: str, salt: bytes, agent_id: str) -> dict:
    """Build the masked agent-report payload from scan results."""
    ok_results = [r for r in results if r.ok]
    ids = [asset_id(salt, f"{r.target}|{r.summary.get('fingerprint') or ''}") for r in ok_results]
    fps = [r.summary.get("fingerprint") for r in ok_results]

    # fingerprint -> asset ids, so duplicated private keys can reference a group
    fp_to_ids: dict[str, list[str]] = {}
    for result, aid, fingerprint in zip(ok_results, ids, fps):
        if fingerprint and result.summary.get("kind") == "ssh private key":
            fp_to_ids.setdefault(fingerprint, []).append(aid)

    assets = []
    for result, aid, fingerprint in zip(ok_results, ids, fps):
        summary = result.summary
        kind = _norm_kind(summary)
        algorithm, bits = _algo_bits(summary)

        asset: dict = {"id": aid, "kind": kind, "algorithm": algorithm, "bits": bits}
        label = _label(kind, result.target, policy)
        if label is not None:
            asset["label"] = label
        if isinstance(summary.get("days_left"), int):
            asset["days_left"] = summary["days_left"]
        if policy == "open" and kind == "tls_cert":
            # Public handshake data; lets a backend show which cert this is.
            for key in _OPEN_TLS_FIELDS:
                if summary.get(key):
                    asset[key] = summary[key]

        findings = []
        for finding in result.findings:
            item = {"check": finding.check, "severity": finding.severity.value}
            if finding.check == "duplicate_private_key" and fingerprint:
                group = fp_to_ids.get(fingerprint, [])
                if len(group) > 1:
                    item["group"] = group
            findings.append(item)
        asset["findings"] = findings
        assets.append(asset)

    return {
        "schema": SCHEMA,
        "agent": {"id": agent_id, "policy": policy, "version": __version__},
        "scanned_at": _now(),
        "assets": assets,
    }
