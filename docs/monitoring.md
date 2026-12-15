# Monitoring & alerting

`cryptscape monitor` turns one-off scanning into continuous monitoring: it
scans a set of TLS targets, compares them to a saved baseline, reports what
changed, and optionally POSTs an alert to a webhook.

## How it works

The tool runs **once per invocation**. A scheduler (cron, systemd-timer, CI)
drives the cadence. Each run does four things:

1. **Scan** every target over TLS.
2. **Diff** each result against the snapshot stored in the state file.
3. **Report** the changes (and update the state file with the new snapshot).
4. **Alert** — if `--webhook` is set and any change is alert-worthy, POST it.

Because state is a plain file, the baseline survives between runs; nothing is
kept in memory across invocations.

```
cryptscape monitor --hosts hosts.txt --state state.json [--webhook URL] [--timeout N] [--json]
```

- Targets come from positional `HOST[:PORT]` arguments and/or `--hosts FILE`
  (one `host[:port]` per line, `#` for comments).
- `--state` defaults to `cryptscape-state.json` in the current directory.
  Give it a stable, absolute path for real monitoring.

## The state file

JSON holding one snapshot per target — the minimum needed to detect change:

```json
{
  "version": 1,
  "updated_at": "2026-12-15T07:00:00+00:00",
  "targets": {
    "example.com:443": {
      "ok": true,
      "error": null,
      "fingerprint": "sha256:17221dd3…",
      "days_left": 78,
      "findings": { "quantum_vulnerable_signature": "info" },
      "scanned_at": "2026-12-15T07:00:00+00:00"
    }
  },
  "pending": []
}
```

It is rewritten on every run (write-temp-then-replace, so a crash can't leave
a half-written file). Delete it to reset the baseline.

A run only updates the targets it scanned; baselines of other targets in the
file are kept, so several jobs with different target lists can share one
state file. To stop tracking a target, remove its entry from `targets`.

`pending` holds alerts a webhook has not accepted yet (see
[Failure handling](#failure-handling)). It contains only
infrastructure metadata — no private keys, no secrets.

## Change types

Each change is `{kind, severity, detail}`. A change is **alert-worthy** when
its severity is `critical`, `high` or `medium` (these set exit code 2 and
trigger the webhook). `info` changes are reported but never alert.

| kind | severity | When |
|---|---|---|
| `monitored` | info | First time a target is seen (baseline created) |
| `baseline_finding` | finding's | A finding already present at the first run (so day-one problems are visible) |
| `cert_changed` | medium | Leaf certificate fingerprint changed (renewal, or an unexpected swap) |
| `new_finding` | finding's | A finding appeared that wasn't there last run |
| `resolved` | info | A finding that was there last run is gone |
| `expiry_threshold` | medium / high | `days_left` crossed below 30 (medium), or 7 / 0 (high) |
| `unreachable` | high | Was reachable and now the scan fails, or the target cannot be scanned on its very first run (typo, outage) |
| `recovered` | info | Was unreachable, now reachable again |

The always-present informational notes (`quantum_vulnerable_signature`,
`behind_proxy`) are filtered out of baseline and new/resolved diffs so they
don't create noise.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Ran successfully, no alert-worthy change |
| 1 | Usage / input error (e.g. no targets, unreadable hosts file) |
| 2 | At least one alert-worthy change — use this in cron/CI to decide whether to page |

## Webhook

Pass `--webhook URL` to POST a JSON alert whenever a run produces an
alert-worthy change. If nothing alert-worthy happened, no request is sent.

### Payload

`Content-Type: application/json`, method `POST`:

```json
{
  "tool": "cryptscape",
  "time": "2026-12-15T07:00:12+00:00",
  "alerts": [
    {
      "target": "example.com:443",
      "detected_at": "2026-12-15T07:00:12+00:00",
      "changes": [
        {
          "kind": "cert_changed",
          "severity": "medium",
          "detail": "certificate replaced (sha256:0000…… -> sha256:17221dd3…)"
        },
        {
          "kind": "expiry_threshold",
          "severity": "high",
          "detail": "days-left crossed below 7 (now 5)"
        }
      ]
    }
  ]
}
```

- `alerts` contains **only** targets with alert-worthy changes; quiet targets
  are omitted.
- Each target's `changes` is the full change list for that target (it may
  include `info` changes alongside the alert-worthy ones).
- `detected_at` is when the run saw the change. It is older than `time` for
  alerts that were queued after a failed delivery.

### Security

The payload carries infrastructure data only — host names and check ids. No
private keys, certificates or secrets are ever sent. Still, treat the webhook
URL as a secret (anyone with it can post to your channel): keep it out of
version control, pass it from an environment variable or a secrets manager.

### Failure handling

A webhook that is unreachable or returns an error does not crash the run or
change the exit code: the failure is printed to stderr (`webhook: …`) and the
scan/report/state-update still complete. Monitoring never depends on the
notification channel being up.

An undelivered alert is not lost. The baseline has already moved on, so the
change would never be detected again; instead the alert is stored under
`pending` in the state file and sent ahead of the next run's alerts, until
the webhook accepts it. The stderr message says how many alerts are queued.
At most 200 are kept (oldest dropped first). Queueing only happens on runs
that pass `--webhook`.

### Slack / Teams

The payload is generic JSON, not Slack's message format. To post to Slack or
Teams, point `--webhook` at a small relay (or a tool like an incoming-webhook
proxy) that reshapes this JSON into the chat provider's schema. A native
Slack-formatted option is on the roadmap.

## Scheduling

### cron (daily at 07:00)

```cron
0 7 * * *  cd /opt/cryptscape && .venv/bin/cryptscape monitor \
  --hosts hosts.txt --state state.json --webhook "$CRYPTSCAPE_WEBHOOK"
```

Put `CRYPTSCAPE_WEBHOOK` in the crontab environment or source it from a file;
don't inline the URL.

### systemd timer

`cryptscape.service`:

```ini
[Service]
Type=oneshot
WorkingDirectory=/opt/cryptscape
Environment=CRYPTSCAPE_WEBHOOK=https://hooks.example.com/...
ExecStart=/opt/cryptscape/.venv/bin/cryptscape monitor --hosts hosts.txt --state state.json --webhook ${CRYPTSCAPE_WEBHOOK}
```

`cryptscape.timer`:

```ini
[Timer]
OnCalendar=*-*-* 07:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

## Example session

```console
$ cryptscape monitor --hosts hosts.txt --state state.json
── example.com:443 ──
INFO     monitored: now under monitoring          # first run: baseline
── old.example.com:443 ──
INFO     monitored: now under monitoring
CRITICAL baseline_finding: cert_expired           # a problem present on day one
# exit code: 2  (baseline_finding is critical)

$ cryptscape monitor --hosts hosts.txt --state state.json
── example.com:443 ──
no change
── old.example.com:443 ──
no change
# exit code: 0

# …a certificate is renewed and now expires in 5 days…
$ cryptscape monitor --hosts hosts.txt --state state.json --webhook "$CRYPTSCAPE_WEBHOOK"
── example.com:443 ──
MEDIUM   cert_changed: certificate replaced (…)
HIGH     expiry_threshold: days-left crossed below 7 (now 5)
# exit code: 2, and a JSON alert is POSTed to the webhook
```
