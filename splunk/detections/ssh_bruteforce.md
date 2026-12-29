# Detection: SSH brute force (`lab_ssh_bruteforce`)

**Status: done (session 3b, 2026-12-29).** The three PR #5 follow-up items passed: (1) one definition,
the Splunk-Web copy removed; (2) exactly one definition after a container recreate, scheduled with the
repo's throttle; (3) three spaced bursts each raised exactly one alert from Splunk's own history. See the
summary at the foot of this file.

Milestone M2, sessions 3–3b. Owner of the definition: the user (built in Splunk Web, captured into the
lab app). This file is the reference; the authoritative config is
[`../apps/lab_m1/default/savedsearches.conf`](../apps/lab_m1/default/savedsearches.conf).

## What it detects

One source failing **5 or more SSH password attempts** on the victim within **5 minutes** — password
guessing against `m1-victim`. It does not try to detect key-based abuse, successful logins, or guessing
spread thinly across many sources (see Limitations).

## Data source

| | |
|---|---|
| Index | `lab_victim` |
| Sourcetype | `lab:victim:sshd` |
| Path | `m1-victim` sshd → journald → Splunk universal forwarder → `9997/tcp` (TLS, client certificate) → `lab_victim` (M2 session 1) |
| Event | sshd's `Failed password for … from <ip> port <n> ssh2` line |

## Logic

```spl
index=lab_victim sourcetype="lab:victim:sshd" "Failed password"
| rex field=_raw "^Failed password for (?:invalid user )?(?<user>.*) from (?<src>\S+) port (?<src_port>\d+) ssh2\s*$"
| stats count AS failures dc(user) AS users values(host) AS dest earliest(_time) AS first_seen latest(_time) AS last_seen by src
| where failures>=5
| eval rule_name="lab_ssh_bruteforce", urgency="medium"
| eval event_id=md5(src."|".first_seen)
| convert ctime(first_seen) ctime(last_seen)
```

- **Anchored rex.** The username is attacker-controlled text that sshd logs verbatim *before* its own
  trailing ` from <ip> port <n> ssh2`. The pattern is anchored to the end of the line (`ssh2\s*$`) with a
  greedy `user` capture, so `src`/`src_port` are taken from the suffix sshd writes last — a username that
  forges its own ` from … port … ssh2` cannot move `src` (test T3). `(?:invalid user )?` absorbs sshd's
  prefix for non-existent accounts so `user` is the name alone.
- **Count by source.** `stats … by src` over the 5-minute window sums everything one source did, so a
  guesser rotating usernames from one host still counts once (`users` records how many names).
- **Threshold.** `failures>=5`.
- **`event_id`.** `md5(src|first_seen)` is stable for a burst while its first failure stays in the window,
  so the repeated scheduled runs over that window reconcile to one alert.
- **Shared fields (session 4).** Both lab detections carry `rule_name`, `urgency`, `src`, `dest` and
  `event_id` (see [`bad_ip_contact.md`](bad_ip_contact.md)). Here `urgency=medium` and `dest` is the host that
  logged the failures (`values(host)`, so the grouping by `src` is unchanged). The `event_id` formula did
  not change.

## Schedule and throttle

| Setting | Value |
|---|---|
| `cron_schedule` | `* * * * *` (every minute) |
| window | `dispatch.earliest_time=-5m`, `dispatch.latest_time=now` |
| trigger | number of events greater than 0 (`counttype`/`relation`/`quantity`) |
| suppression | `alert.suppress=1` by `alert.suppress.fields=src` for `alert.suppress.period=10m` |
| severity | `alert.severity=3` (warn / Medium), set explicitly |
| tracking | `alert.track=1`, `alert.digest_mode=0` |

## Definition and provenance

- **Single definition:** [`../apps/lab_m1/default/savedsearches.conf`](../apps/lab_m1/default/savedsearches.conf),
  `[lab_ssh_bruteforce]`, global in app `lab_m1`.
- The copy that building it in Splunk Web left in `etc/apps/search/local/savedsearches.conf` was removed on
  2026-12-29 (session 3b) so the alert is not scheduled twice. Verified by REST
  (`servicesNS/-/-/saved/searches`, one entry) and `btool` (every setting from the lab app) — evidence
  `session3b-*`.

## Driven by

[`../../tools/lab-attack`](../../tools/lab-attack) — the user runs it; it makes real failed logins from
the attacker to the victim only (target hardcoded). See its README.

## Validation

- **Tool tests T1–T4**, **alert tests D1, D4**, and **SF1** (the shared fields, session 4) in
  [`../../docs/m2/acceptance.md`](../../docs/m2/acceptance.md).
- Evidence in [`../../evidence/M2/session3-ssh-brute-force/`](../../evidence/M2/session3-ssh-brute-force/)
  (session 3), [`../../evidence/M2/session3b-ssh-brute-force/`](../../evidence/M2/session3b-ssh-brute-force/)
  (the 3b follow-up) and [`../../evidence/M2/session4-bad-ip-contact/`](../../evidence/M2/session4-bad-ip-contact/)
  (SF1).

## Limitations

Full list in [`../../docs/m2/limits.md`](../../docs/m2/limits.md). The ones that matter most:

- A **slow** attacker under 5 failures / 5 minutes is never seen.
- **Many sources** each under the threshold (distributed guessing) are never seen — the count is per `src`.
- `event_id` is stable only **within a burst's window**; it changes once the first failures age out.
- Attempts that **send no password** (key-only, `BatchMode`, scans) are invisible — they log no
  `Failed password`.
- The detection **trusts sshd's `src`**; the only place the target is constrained to the victim is the
  attack tool. A response that acts on `src` must validate it where it acts (M3).
- The alert is a **global search run by the scheduler** (`nobody`), not a least-privilege service account.
- **Latency can approach a minute**: the search runs once a minute, so it fires at the first minute
  boundary after the 5th failure enters the window. It does **not** wait for the burst to finish — if a
  burst crosses that boundary, the alert fires mid-burst (see D1/D4).

## Response

None yet. Acting on an alert (e.g. blocking `src` at the firewall) is M3, the SOAR (docs/m1/decisions.md: "The SOAR's job in M3 is blocking addresses").

---

### Session 3b validation summary

1. **One definition.** Before: two — the Splunk-Web copy in `etc/apps/search/local` *and* the lab app
   (`btool` showed `search/local` winning). The Web copy was deleted via REST. After: one, in `lab_m1`.
2. **Survives a recreate.** The container was stopped and recreated; REST (`servicesNS/-/-/saved/searches`)
   returns a single `lab_ssh_bruteforce` (app `lab_m1`, global, scheduled, `suppress by src` 10 m,
   `severity` 3), and `btool` sources every setting from the lab app.
3. **One burst → one alert**, from Splunk's own alert history (three bursts, each 8 attempts from
   10.77.10.10, >12 min apart):

   | Burst | End (UTC) | Triggered Alerts | `event_id` | `failures` at fire | Latency from 5th failure | Latency from burst end |
   |---|---|---|---|---|---|---|
   | 1 | 15:41:10 (:10) | 1 | `866284…` | 5 | 3.9 s | −9.5 s (fired mid-burst) |
   | 2 | 15:53:33 (:33) | 1 | `c9fd41…` | 8 | 40.1 s | 26.5 s |
   | 3 | 16:05:54 (:54) | 1 | `e0667f…` | 8 | 17.3 s | 5.7 s |

   `scheduler.log` over the window: **3 fired, 8 suppressed** — each burst fired once, then the following
   in-window minute-runs were suppressed by the 10-minute per-`src` rule. `_audit action=alert_fired`
   agrees: three fired alerts, severity 3, app `lab_m1`. Evidence: `session3b-bursts.txt`,
   `session3b-history-bursts.txt`.
