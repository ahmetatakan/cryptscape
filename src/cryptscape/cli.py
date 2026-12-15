"""Command-line entry point.

Usage:
    cryptscape tls HOST[:PORT] [HOST ...] [--hosts FILE] [--json] [--timeout N]
    cryptscape ssh [PATH ...] [--json]
    cryptscape monitor HOST[:PORT] [HOST ...] [--state FILE] [--webhook URL]

Exit codes:
    0  every target was scanned, no high/critical findings
    1  usage or input error, or a target could not be scanned
    2  at least one high or critical finding (useful in CI)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

from . import __version__, monitor, redact, report
from .models import ScanResult, Severity
from .scanners import ssh, tls


def _read_hosts_file(path: str) -> list[str]:
    """Read one host[:port] per line, skipping blanks and '#' comments."""
    targets: list[str] = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    return targets


def _has_actionable_findings(results: Sequence[ScanResult]) -> bool:
    """True if any result has a HIGH or CRITICAL finding."""
    actionable = {Severity.CRITICAL, Severity.HIGH}
    return any(
        f.severity in actionable for r in results for f in r.findings
    )


def _exit_code(results: Sequence[ScanResult]) -> int:
    """Exit code for a scan: findings win over scan failures.

    A target that could not be scanned must not look clean, otherwise a
    mistyped host or an unreadable key file passes CI silently.
    """
    if _has_actionable_findings(results):
        return 2
    if any(not r.ok for r in results):
        return 1
    return 0


def _print_agent_report(results: Sequence[ScanResult], policy: str) -> bool:
    """Print the masked agent report. Returns False if the agent config is unusable."""
    try:
        salt, agent_id = redact.load_agent()
    except redact.AgentConfigError as exc:
        print(f"agent config: {exc}", file=sys.stderr)
        return False
    print(json.dumps(redact.build_report(list(results), policy, salt, agent_id),
                     indent=2, ensure_ascii=False))
    return True


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptscape",
        description="Read-only crypto posture scanner for TLS certs and SSH keys.",
    )
    parser.add_argument("--version", action="version", version=f"cryptscape {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    tls_parser = sub.add_parser("tls", help="Scan remote TLS certificates")
    tls_parser.add_argument("targets", nargs="*", metavar="HOST[:PORT]")
    tls_parser.add_argument("--hosts", metavar="FILE", help="File with one host[:port] per line")
    tls_parser.add_argument("--timeout", type=float, default=10.0, help="Per-host timeout in seconds")
    tls_parser.add_argument("--json", action="store_true", help="Emit JSON instead of a table")

    ssh_parser = sub.add_parser("ssh", help="Scan local SSH keys")
    ssh_parser.add_argument("paths", nargs="*", metavar="PATH",
                            help="Files or directories to scan (default: ~/.ssh)")
    ssh_parser.add_argument("--json", action="store_true", help="Emit JSON instead of a table")

    # Masked agent report, available on both scan commands.
    for scan_parser in (tls_parser, ssh_parser):
        scan_parser.add_argument(
            "--emit-report", dest="emit_report", action="store_true",
            help="Emit a masked agent report (for a hosted backend) instead of findings",
        )
        scan_parser.add_argument(
            "--policy", choices=redact.POLICIES, default="balanced",
            help="Redaction level for --emit-report (default: balanced)",
        )

    mon_parser = sub.add_parser("monitor", help="Scan TLS targets and alert on change")
    mon_parser.add_argument("targets", nargs="*", metavar="HOST[:PORT]")
    mon_parser.add_argument("--hosts", metavar="FILE", help="File with one host[:port] per line")
    mon_parser.add_argument("--state", metavar="FILE", default="cryptscape-state.json",
                            help="State file holding the baseline (default: cryptscape-state.json)")
    mon_parser.add_argument("--webhook", metavar="URL",
                            help="POST a JSON alert here when an actionable change is seen")
    mon_parser.add_argument("--timeout", type=float, default=10.0, help="Per-host timeout in seconds")
    mon_parser.add_argument("--json", action="store_true", help="Emit JSON instead of a report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "tls":
        targets = list(args.targets)
        if args.hosts:
            try:
                targets.extend(_read_hosts_file(args.hosts))
            except OSError as exc:
                print(f"cannot read hosts file: {exc}", file=sys.stderr)
                return 1
        if not targets:
            print("no targets given; pass HOST[:PORT] or --hosts FILE", file=sys.stderr)
            return 1

        results = [tls.scan(t, timeout=args.timeout) for t in targets]

        if args.emit_report:
            if not _print_agent_report(results, args.policy):
                return 1
        elif args.json:
            print(report.to_json(results))
        else:
            report.print_results(results)

        return _exit_code(results)

    if args.command == "ssh":
        paths = list(args.paths) or [os.path.expanduser("~/.ssh")]
        results = ssh.scan_paths(paths)
        if not results:
            print("no SSH keys found in the given paths", file=sys.stderr)
            return 0

        if args.emit_report:
            if not _print_agent_report(results, args.policy):
                return 1
        elif args.json:
            print(report.to_json(results))
        else:
            report.print_results(results)

        return _exit_code(results)

    if args.command == "monitor":
        targets = list(args.targets)
        if args.hosts:
            try:
                targets.extend(_read_hosts_file(args.hosts))
            except OSError as exc:
                print(f"cannot read hosts file: {exc}", file=sys.stderr)
                return 1
        if not targets:
            print("no targets given; pass HOST[:PORT] or --hosts FILE", file=sys.stderr)
            return 1

        outcomes = monitor.run(targets, args.state, timeout=args.timeout)

        if args.json:
            print(json.dumps(
                [{"target": label, "changes": changes} for label, changes in outcomes],
                indent=2, ensure_ascii=False,
            ))
        else:
            report.print_monitor(outcomes)

        if args.webhook:
            error = monitor.send_webhook(args.webhook, outcomes, state_path=args.state)
            if error:
                print(f"webhook: {error}", file=sys.stderr)

        alert = any(monitor.needs_alert(changes) for _, changes in outcomes)
        return 2 if alert else 0

    parser.error("unknown command")
    return 1  # unreachable, parser.error exits


if __name__ == "__main__":
    raise SystemExit(main())
