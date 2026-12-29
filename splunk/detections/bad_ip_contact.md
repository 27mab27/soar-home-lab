# Detection: known-bad address contact (`lab_bad_ip_contact`)

**Status: done (session 4, 2026-12-29).** Built and verified by the user in Splunk Web (test D2), captured
into the lab app with one line added at capture (`values(action) AS actions`), the Splunk Web copy removed,
and one definition confirmed before and after a container recreate (test C1).

Milestone M2, session 4. This file is the reference; the authoritative config is
[`../apps/lab_m1/default/savedsearches.conf`](../apps/lab_m1/default/savedsearches.conf), the list is
[`../apps/lab_m1/lookups/lab_bad_ips.csv`](../apps/lab_m1/lookups/lab_bad_ips.csv) and its definition
[`../apps/lab_m1/default/transforms.conf`](../apps/lab_m1/default/transforms.conf).

## What it detects

A lab host sending traffic **to** an address on the known-bad list. One contact is enough: a lab host
reaching for a known-bad address suggests it is already compromised, so the alert is high urgency and a
**blocked** attempt still alerts. The alert says whether the firewall let it through (`actions`).

## Data source

| | |
|---|---|
| Index | `lab_fortigate` |
| Events | the FortiGate's traffic log, `subtype=forward` (traffic through the firewall, allowed or denied) |
| Path | FortiGate syslog, UDP → `tools/lab-relay` on the Mac → `127.0.0.1:5515/tcp` → `lab_fortigate` (M2 session 2) |
| List | `lab_bad_ips` (CSV lookup, exact match): `ip`, `list_source`, `note` |

## Logic

```spl
index=lab_fortigate subtype=forward
| lookup lab_bad_ips ip AS dstip OUTPUT note list_source
| where isnotnull(note)
| stats count AS events values(dstport) AS ports values(action) AS actions values(note) AS threat_note values(list_source) AS list_source earliest(_time) AS first_seen latest(_time) AS last_seen BY srcip dstip
| rename srcip AS src dstip AS dest
| eval rule_name="lab_bad_ip_contact", urgency="high"
| eval event_id=md5(src."|".dest."|".first_seen)
| convert ctime(first_seen) ctime(last_seen)
```

- **Lookup on the destination.** `dstip` is matched exactly against the list's `ip`; a line whose
  destination is not listed gets no `note` and is dropped.
- **One row per host and address.** `stats … BY srcip dstip` counts the lines (one connection attempt can be
  several deny lines — the SYN and its retries; session 1) and collects the ports and the firewall's
  `action` values.
- **`actions`.** `deny` when the firewall dropped every line; `start`/`close` if the traffic was allowed — a
  far more serious case (for example a policy opened by mistake).
- **Reason.** `threat_note` and `list_source` say why the address is listed.
- **`event_id`.** `md5(src|dest|first_seen)`: one id per host, address and first contact in the window.

## Shared output fields

Both lab detections carry `rule_name`, `urgency`, `src`, `dest` and `event_id`
(see [`ssh_bruteforce.md`](ssh_bruteforce.md)). Here: `rule_name=lab_bad_ip_contact`, `urgency=high`,
`src` = the lab host, `dest` = the listed address.

## Schedule and throttle

| Setting | Value |
|---|---|
| `cron_schedule` | `* * * * *` (every minute) |
| window | `dispatch.earliest_time=-5m`, `dispatch.latest_time=now` |
| trigger | number of events greater than 0 |
| suppression | `alert.suppress=1` by `alert.suppress.fields=src,dest` for `alert.suppress.period=60m` — phoning home repeats for hours |
| severity | `alert.severity=4` (error / High) |
| tracking | `alert.track=1`, `alert.digest_mode=0` |

## Validation

[`../../docs/m2/acceptance.md`](../../docs/m2/acceptance.md), session 4:

- **D2** (the user, in Splunk): a contact with `203.0.113.66` gave one alert 35 s later; a repeat two minutes
  later gave none (`scheduler.log`: fired 1, suppressed 6); an unlisted address (`198.51.100.99`) gave none;
  all five shared fields present, with the reason.
- **C1**: one definition, in the lab app, before and after a container recreate; the loaded search reads
  `actions=deny` for the test contacts.
- **LK1, LK2**: the list returns its two addresses from the Search app, and matches exactly.

Evidence: [`../../evidence/M2/session4-bad-ip-contact/`](../../evidence/M2/session4-bad-ip-contact/).

## Limitations

Full list in [`../../docs/m2/limits.md`](../../docs/m2/limits.md). The main ones:

- The list is **small, hand-made and exact-match only** — two documentation-range test addresses, not a feed.
- A **stale or shared** address (reassigned, or a hosting/CDN address) causes false alerts.
- **Only the destination** is checked: inbound contact from a listed address is not matched.
- The firewall's logs **cannot prove their origin** (plain UDP syslog), and UDP can lose a line.
- The list cannot be changed from Splunk (read-only lab app): a change is a commit plus a restart.

## Response

None yet. Acting on the alert (blocking `dest`, isolating `src`) is M3, the SOAR — which should confirm
against the firewall itself before acting, since the log line cannot prove its origin.
