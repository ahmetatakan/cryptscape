# Agent report payload (masked findings)

When cryptscape runs as a local agent reporting to a hosted backend, the
agent scans in the customer's own environment and sends **only findings** to
the cloud. This document defines what that payload looks like and how it is
masked so that **the cloud can track a finding without being able to identify
the underlying key, host or person.**

Guiding rule: the cloud learns *that* there is a problem and *how severe*,
never *what the secret is* or *who it belongs to*.

## What is sensitive, and what we do with it

### SSH

| Field | Example | Sensitive? | Treatment |
|---|---|---|---|
| file path | `/Users/<user>/.ssh/id_ed25519` | Yes — leaks a username (personal data) | Home dir → `~`; `strict` drops it entirely |
| public-key fingerprint | `SHA256:VGOS…` | Medium — uniquely identifies the key | Converted to an opaque `asset.id`; raw value never sent |
| comment | `user@example.com` | Yes — often an email (KVKK) | **Dropped at every policy level** |
| algorithm / bits | `ssh-ed25519`, `1024` | No | Sent |
| encrypted | `true` / `false` | No | Sent (as the finding itself) |

### TLS

| Field | Example | Sensitive? | Treatment |
|---|---|---|---|
| host:port | `example.com:443` | Low — infra, but already public | `balanced`/`open`: sent as `label`; `strict`: replaced by `asset.id` |
| subject / SAN | `*.example.com` | Low — public in the handshake, but maps your infrastructure | `open` only |
| issuer | `Sectigo … DV R36` | Low — public | `open` only |
| leaf fingerprint | `sha256:17221dd3…` | Low — public | Used to derive `asset.id`; the raw value is sent under `open` only |
| days_left / key / algorithm | `78`, `RSA 2048` | No | Sent |

### Free-text `detail`

The human-readable `detail` of a finding can embed paths, fingerprints or
comments (e.g. `duplicate_private_key` lists file paths; `cert_changed` lists
fingerprints). **Raw `detail` is never sent.** The cloud receives only the
stable `check` id plus safe structured fields (`days_left`, `bits`, …) and
renders its own description from the `check`.

## Masking mechanism: opaque stable ids

Natural identifiers (fingerprint, host, path) are replaced by an opaque id:

```
asset.id = "as_" + base64url( HMAC_SHA256(key = agent_salt, msg = natural_id) )[:16]

natural_id = "<target>|<leaf-or-public-key fingerprint>"
             (per endpoint/file, not per key)
```

- **Per endpoint:** the id is derived from the scanned target plus its
  fingerprint, so the same file or host maps to the same id across runs
  (history/trends), while two copies of one key get two different ids —
  linked only by the duplicate `group`.
- **`agent_salt`** is a 32-byte random value generated on first use, stored
  in `~/.config/cryptscape/agent.json` (created `0600`), and **never sent**.
  If that file is corrupt the agent stops with an error rather than
  generating a new salt, because a new salt changes every `asset.id` and
  would orphan the history on the backend.
- **Opaque:** without the salt, the id cannot be reversed to a fingerprint or
  host — even if the cloud database leaks.
- **Correlation-resistant across tenants:** the salt is per-organization, so
  ids from two customers never collide or compare.

Duplicate detection runs **locally** (fingerprint match). The cloud receives a
`duplicate_private_key` finding whose assets share a `group` of opaque ids —
it learns "these N assets are the same key" but not where they live.

## Policy levels

One `--policy` controls how much context leaves the environment. The comment
is dropped at **all** levels (KVKK: never ship an email/name).

| Field | `strict` | `balanced` (default) | `open` |
|---|---|---|---|
| TLS host:port (`label`) | ✗ (opaque id only) | sent | sent |
| TLS subject / SAN / issuer / leaf fingerprint | ✗ | ✗ | sent |
| SSH path | ✗ | file name + `~` | file name + `~` |
| SSH comment | ✗ | ✗ | ✗ |
| algorithm / bits / days_left | ✓ | ✓ | ✓ |
| check / severity | ✓ | ✓ | ✓ |

`open` differs from `balanced` only for TLS assets: it adds the certificate
details anyone can read from the handshake. SSH assets are identical under
both; raw SSH fingerprints and paths are not sent at any level.

## Payload schema

`schema: cryptscape/agent-report@1`

```json
{
  "schema": "cryptscape/agent-report@1",
  "agent": { "id": "ag_7f3a9c21", "policy": "balanced", "version": "0.0.1" },
  "scanned_at": "2026-12-15T07:00:00Z",
  "assets": [
    {
      "id": "as_a3f29c1b",
      "kind": "ssh_private_key",
      "label": "~/.ssh/id_ed25519",
      "algorithm": "ssh-ed25519",
      "bits": null,
      "findings": [
        { "check": "no_passphrase", "severity": "high" },
        { "check": "duplicate_private_key", "severity": "high", "group": ["as_a3f29c1b", "as_91b2e4d0"] }
      ]
    },
    {
      "id": "as_17221dd3",
      "kind": "tls_cert",
      "label": "example.com:443",
      "algorithm": "EC-secp256r1",
      "bits": 256,
      "days_left": 78,
      "findings": [
        { "check": "quantum_vulnerable_signature", "severity": "info" }
      ]
    }
  ]
}
```

- `agent.id` is an opaque per-install id — not the machine hostname.
- `label` is already masked per policy; under `strict` it is omitted and the
  UI shows the `id`.
- `findings[].check` is a stable id the cloud maps to a description; no
  free-text travels.

## Never sent (hard list)

- Private key material
- Raw comments (emails / names — KVKK)
- Absolute file paths, usernames, machine hostnames
- `agent_salt`
- Raw free-text `detail`
- Raw SSH public-key fingerprints (collapsed into `asset.id`)

## Auditability

Trust is verifiable, not promised:

- The masking code is open source — anyone can read what is emitted.
- `cryptscape <tls|ssh> --emit-report --policy <level>` prints the exact
  payload to stdout. There is no backend transport yet, so this already *is*
  the dry run: nothing is sent anywhere. When a `--send <url>` option is
  added, `--emit-report` remains the way to preview before sending.
- The backend endpoint and auth token will be configured locally; the agent
  sends nowhere else.
