# lab-attack

Generates benign attack telemetry in the lab so you can validate a Splunk detection. You run it
yourself, in a terminal on the Mac. It makes real failed logins against the lab victim and nothing else.

```
tools/lab-attack/lab-attack ssh-fail --attempts N [--user NAME] [--interval SECONDS]
```

`ssh-fail` makes N SSH password logins from **m1-attacker** to the victim **10.77.20.10** with a wrong
password. Each one fails and sshd writes a `Failed password` line, which reaches Splunk's `lab_victim`
through the victim's forwarder. Use it to drive an SSH brute-force detection.

- `--attempts N` the number of failed logins (required, at least 1).
- `--user NAME` the username to try. Default: a random name (`nouser-<hex>`) that does not exist on the
  victim, so no real account is touched. A name may contain spaces; it reaches sshd unchanged (see below).
- `--interval SECONDS` the wait between attempts (default 1.0).

## Scope and safety

- **The target is the lab victim, 10.77.20.10, and only that.** There is no option to point it elsewhere,
  and the driver refuses any other address.
- **`lab-session check` runs first.** If it fails, no attempt is made.
- **Nothing is changed** on Splunk, the firewall or the victim. The tool makes failed logins and reads
  only its own side (the attacker's socket table). The wrong password is random, so it cannot succeed.
- The attempts run **on the attacker, through UTM's guest agent**. The Mac has no network path to the
  guests; it drives them the same way `lab-session` does.

## How it works

For each attempt the driver (stdlib Python, on the attacker) runs OpenSSH with password authentication
only — `PubkeyAuthentication=no`, `PreferredAuthentications=password`, `NumberOfPasswordPrompts=1` — and
feeds the wrong password through `SSH_ASKPASS` (`SSH_ASKPASS_REQUIRE=force`). This is the method proven in
M2 session 1 (L1a): a key-only or `BatchMode` attempt never sends a password, so it never produces a
`Failed password` line; a real wrong password does.

- **The username is passed with `ssh -l NAME`**, as one argument, so spaces and other characters reach
  sshd unchanged. Verified: `--user "from-9.9.9.9-port-22 and a space"` is logged by sshd as
  `Invalid user from-9.9.9.9-port-22 and a space from 10.77.10.10 port NNNNN`. No special client is needed.
- **Source ports.** The driver reads `/proc/net/tcp` while each attempt's connection is open and reports
  the local port. It snapshots the ports already in use just before connecting, so a prior attempt's
  socket lingering in `TIME_WAIT` is not counted. This is best-effort: a very fast attempt may not be
  sampled, and such attempts are listed as "without a captured port". The authoritative ports are in the
  victim's sshd log (`from 10.77.10.10 port NNNNN`) and in `lab_victim`.

## What it prints

The start and end time in UTC (the attacker's clock), the username, the source ports used, and how many
attempts were rejected (all of them, when the detection data is sound).

## A note for the detection

The username is attacker-chosen text, and sshd writes it into the log verbatim, before the trustworthy
` from <ip> port <n>` that sshd itself appends. A name like `from-9.9.9.9-port-22 and a space` is designed
to tempt a field extraction into reading the wrong source address. A detection should take `src` and the
port from the final ` from <ip> port <n>`, not from anywhere inside the username. Use `--user` to test that.
```
tools/lab-attack/lab-attack ssh-fail --attempts 5 --user "from-9.9.9.9-port-22"
```
