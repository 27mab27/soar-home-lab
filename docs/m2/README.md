# M2: telemetry and two detections

The firewall's and the victim's logs flow into Splunk, each by a path whose limits are known. Two
detections follow: SSH brute force, and a lab host talking to a known-bad address. Built in sessions
of about an hour, one pull request per session.

| Document | What it holds |
|---|---|
| [decisions.md](decisions.md) | Each design decision, why, and what was ruled out |
| [acceptance.md](acceptance.md) | Every test with its real result |
| [limits.md](limits.md) | What the lab does not do, and what the logs do not say directly |
| [session-notes.md](session-notes.md) | Three lines per session: what it does, why, what breaks it (how they were written is stated at the top) |

## Sessions

1. **Log paths** (done). The victim's SSH log goes through a universal forwarder to Splunk's 9997, TLS
   with certificates on both ends, into `lab_victim`. The firewall's own logs go by UDP syslog to 5514,
   into `lab_fortigate`. Policy 2 now allows only 9997.
2. Reading the logs in Splunk: first searches.

## Log paths after session 1

```
m1-victim (10.77.20.10)                                   Mac (192.168.64.1)
  sshd -> journal -> universal forwarder ----policy 2, NAT---> 9997/tcp  TLS 1.2, client certificate
                     (victim.lab.internal)                      victim.lab.internal only -> lab_victim
FortiGate (port1, 192.168.64.4)
  its own logs, syslog mode udp, format default ------------> 5514/udp  -> lab_fortigate
                                                                 (host fixed: fgt.lab.internal)
```

## Changes to running the lab (M1 runbook)

- The forwarder starts on its own when the victim boots (`SplunkForwarder.service`). After a Splunk
  restart it waits about 90 s, then reconnects by itself; the journal remembers its place, so no line
  is lost.
- `lab-session splunk-start` also needs the lab root (`~/VMs/lab-ca/root/root.crt`), which Splunk
  uses to check the forwarder's certificate.
- Do not switch branches in the repo while Splunk runs (see decisions).

Related folders:
- [splunk/](../../splunk/): the compose file, the lab app, and the victim's forwarder app.
- [fortigate/](../../fortigate/): the configuration as applied, including M2's.
- [tools/lab-ca/](../../tools/lab-ca/): client certificates (`issue --client`, `--csr`).
- [evidence/M2/](../../evidence/M2/): redacted transcripts.
