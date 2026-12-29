# M2 session notes

These notes were written by my reviewer at the end of each session, from that session's results.

## Session 1 - log paths

- **What it does:** the victim's SSH logs reach Splunk through a forwarder with certificates on both ends. The firewall's logs arrive by UDP syslog in their own index.
- **Why it's built this way:** plain syslog can't prove origin. Each sender gets its own certificate for identity, revocation and containment. The firewall's licence can't do strong encryption and its TCP format gets corrupted in Splunk, so it uses UDP with loss measured.
- **What breaks it:** a stolen victim key, since a certificate holder can also choose its index. The firewall's logs remain unproven. And one connection isn't one log line.

## Session 3a - SSH brute-force detection

- **What it does:** a scheduled Splunk search raises one alert when a single source fails five or more SSH passwords on the victim within five minutes. A tool the user runs, `tools/lab-attack`, makes the failed logins that drive it — only ever against the victim.
- **Why it's built this way:** the username is attacker-controlled text, so the search anchors on the real ` from … port … ssh2` that sshd writes last, keeping `src` trustworthy against log injection (T3). Counting by source over a window still catches a guesser who rotates usernames; a stable `event_id` and a 10-minute per-source suppression make one burst one alert. The tool feeds a real wrong password through `SSH_ASKPASS`, because only a real attempt logs a `Failed password` line.
- **What breaks it:** a slow attacker staying under five failures per five minutes, or many sources each under the threshold; attempts that send no password are invisible; and the detection trusts sshd's `src` — only the tool, not the search, constrains the target.

## Session 3b - making the detection the repo's, and proving it fires once

- **What it does:** makes the lab app the single definition of the detection (removing the copy that building it in Splunk Web had left in the search app), states the alert's severity in the config, and proves from Splunk's own alert history that one burst raises exactly one alert.
- **Why it's built this way:** a search defined in two places schedules and fires twice, so the repo must be its one source; severity belongs in the definition, not inherited from a default that could change; and "one burst, one alert" is a claim about the scheduler and the suppression, so it was measured against what actually fired (Triggered Alerts, `_audit`, `scheduler.log`) over three bursts spaced beyond the suppression window and ending at different seconds of the minute.
- **What breaks it:** the `event_id` is stable only within a burst's five-minute window — it changes once the first failures age out; the alert is a global search run by the scheduler (`nobody`), not a least-privilege service account; and latency can approach a minute, because the search runs once a minute — it fires on the fifth failure in the window, not when the burst ends.

## Session 4 - known-bad address contact

- **What it does:** compares the firewall's forwarded traffic against a list of bad addresses, and alerts once per host and address pair per hour. Both detections now share the fields `rule_name`, `urgency`, `src`, `dest` and `event_id`.
- **Why it's built this way:** a single contact is enough, because a lab host reaching for a known-bad address suggests it's already compromised. That's why it's high urgency, and why a blocked attempt still alerts. Phoning home repeats for hours, so the throttle is long.
- **What breaks it:** the list is small, hand-made and exact-match only; a stale or shared address would cause false alerts; only the destination is checked; the firewall's logs can't prove their origin.
