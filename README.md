# cryptscape

A read-only crypto posture scanner for the **TLS certificates** and **SSH keys** across your servers and services. It tells you which assets are weak, expiring, misconfigured or quantum-vulnerable. It never changes anything.

> Status: early MVP. Remote **TLS certificate scanning**, local **SSH key scanning**, and **scheduled monitoring** work today.

## Why

Most teams can't see, from one place, the state of the certificates and keys across their infrastructure: which expires tomorrow, which uses a weak key or algorithm, which still negotiates an old TLS version. `cryptscape` surfaces that with a single command.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Usage

### Scan TLS

```bash
# One target
cryptscape tls example.com:443

# Several targets
cryptscape tls example.com example.org:443

# Hosts from a file (one host[:port] per line, '#' for comments)
cryptscape tls --hosts hosts.txt

# Machine-readable output (for CI)
cryptscape tls example.com --json
```

### Scan SSH keys

```bash
# Default: ~/.ssh
cryptscape ssh
cryptscape ssh /path/to/keys --json
```

### Masked agent report

Emit a redacted report suitable for sending to a hosted backend — opaque asset
ids, no comments, no raw paths or fingerprints. There is no transport yet, so
this doubles as a dry run: you see exactly what *would* leave the machine.

```bash
cryptscape ssh ~/.ssh --emit-report --policy strict      # most private
cryptscape tls example.com --emit-report                 # balanced (default)
cryptscape tls example.com --emit-report --policy open   # adds public cert details (SAN, issuer, fingerprint)
```

See **[docs/agent-payload.md](https://github.com/ahmetatakan/cryptscape/blob/main/docs/agent-payload.md)** for the payload schema, the opaque-id scheme and the redaction policies.

### Monitor (scheduled)

Scan a set of targets, compare them to a saved baseline, and alert on change.
Run it on a schedule (cron / systemd-timer); the tool itself runs once per
invocation.

```bash
# First run establishes the baseline
cryptscape monitor --hosts hosts.txt --state state.json

# Later runs report what changed (cert swapped, expiry threshold crossed,
# new weakness, host down) and update the baseline
cryptscape monitor --hosts hosts.txt --state state.json

# Optionally POST a JSON alert to a webhook when something actionable changes
cryptscape monitor --hosts hosts.txt --state state.json --webhook https://hooks.example.com/...
```

See **[docs/monitoring.md](https://github.com/ahmetatakan/cryptscape/blob/main/docs/monitoring.md)** for the full monitoring model: state file, change types, webhook payload schema, security notes, and cron / systemd-timer setup.

Also runs as a module: `python -m cryptscape tls example.com`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Every target was scanned, no high/critical findings (or, for monitor, no alert-worthy change) |
| 1 | Usage or input error, or a target could not be scanned (unreachable host, unreadable key file) |
| 2 | At least one high/critical finding, or an alert-worthy change (useful in CI) |

## What is checked (TLS)

- Certificate validity: expired / <7 days / <30 days
- Weak key: RSA < 2048-bit, DSA
- Broken signature algorithm: MD5 / SHA-1
- Self-signed certificate
- Hostname coverage: is the scanned host in the certificate SAN (wildcard matching, IP SANs for IP targets; a certificate with no SAN at all is flagged)
- CDN/proxy edge certificate (`behind_proxy`) and local TLS interception / MITM (`tls_interception`)
- Deprecated protocol support: a second handshake capped at TLS 1.1 checks whether the server still accepts TLS 1.0/1.1 (`weak_tls_version`); the summary line `legacy tls` reads `not accepted` (good), `TLSv1.x accepted` (finding) or `not tested`
- Quantum-vulnerable signature algorithm (informational)

## What is checked (SSH)

- Passphrase-less private key (OpenSSH, legacy PEM and PKCS#8 formats)
- Duplicated private key material (same key in several files)
- Weak / dead algorithm: `ssh-dss`, RSA < 2048-bit (also for keys in `authorized_keys`, including entries with options; `known_hosts` is skipped)
- `ecdsa` key (RNG nonce dependence — prefer Ed25519)
- Quantum-vulnerable key algorithm (informational)

> Privacy: private key material is **never** emitted. OpenSSH-format keys are classified from their cleartext header alone; an unencrypted legacy PEM key is loaded only to derive its public fingerprint. The only output is metadata (algorithm, size, fingerprint, comment).

## Out of scope (by design)

- Source code scanning (SAST)
- Automatic remediation / key rotation — **read-only**
- Access to private key contents — **never**

## Roadmap

1. ✅ Remote TLS certificate scanning (CLI, JSON)
2. ✅ Local SSH key scanning (passphrase, duplicates, weak algorithms)
3. ✅ Scheduled monitoring + alerting (baseline diff, webhook)
4. ✅ Masked agent report (opaque ids, redaction policies) — see [docs/agent-payload.md](https://github.com/ahmetatakan/cryptscape/blob/main/docs/agent-payload.md)
5. Hosted backend: `--send` transport + dashboard (the paid layer)
6. Remote SSH host key algorithm scanning
7. Proxy detection via IP ranges (catches CDN-fronted origins issuer alone misses)
8. Local certificate file scanning (`.pem` / `.crt`)
9. CBOM output + quantum-readiness score

## Tests

```bash
pip install -e '.[test]'
pytest
```

## Tech

Python for the fast prototype. The core scanner is intended to move to Rust once distribution matters (single binary, no runtime dependency).
