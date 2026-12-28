# Splunk for the lab (M1 step 6, M2)

Splunk Enterprise in one container, `m1-splunk`. Started and stopped only by
`tools/lab-session` (VMs first, then the relay, then Splunk; the relay and Splunk first on stop).

| Item | Where |
|---|---|
| Image | `splunk/splunk:10.0`, pinned by digest in `compose.yml`. Published for linux/amd64 only, so it runs under Docker Desktop's x86 emulation on Apple silicon |
| Splunk configuration | `apps/lab_m1/`, mounted read-only. Indexes `lab_victim` and `lab_fortigate`; the victim's forwarder on 9997 (TLS, client certificate `victim.lab.internal` only); the FortiGate's syslog on 5515/tcp from the Mac's relay, one line per message (sourcetype `lab:fortigate`, times from its own date and time fields, UTC); lab certificate on 8000 and 8089, TLS 1.2 only, KV store off, email alerts limited to `lab.internal`. Nothing is set through the web page |
| Usage reporting off | `overrides/splunk_instrumentation/local/app.conf`, mounted read-only: disables Splunk's `splunk_instrumentation` app. A `telemetry.conf` in the lab app does not work: inside that app its own defaults win, and Splunk writes its own keys into its `local/telemetry.conf` |
| KV store | off (`[kvstore] disabled = true` in the lab app). With the lab certificate, mongod rejected splunkd's client certificate; nothing in the lab uses the KV store yet |
| Image provisioning switches | `provisioning/default.yml`, read-only: turns off the plain-text forwarder input 9997 and HEC 8088 that the image would otherwise enable. The image still writes `[splunktcp://9997]` to `system/local/inputs.conf`, with `disabled = 1`; the lab app's TLS input `[splunktcp-ssl:9997]` is a different stanza (M2) |
| Lab root (M2) | `~/VMs/lab-ca/root/root.crt` (public), mounted read-only at `/opt/lab-ca/root.crt`. `server.conf [sslConfig] sslRootCAPath` points at it, splunkd-wide: Splunk checks the forwarder's client certificate against it (see docs/m2/limits.md) |
| The victim's forwarder (M2) | `forwarder/lab_victim_fwd/`: the universal forwarder's app on m1-victim, copied there through the guest agent. SSH service log from the journal to 192.168.64.1:9997, TLS 1.2, verifies Splunk's certificate and name, presents `victim.lab.internal`. Its key was made on the victim and never left it |
| Data, users, licence | named volumes `m1-splunk_etc` and `m1-splunk_var`. Never `docker compose down -v` |
| Certificate and key | `~/VMs/lab-ca/issued/splunk.lab.internal/` (outside the repo). The folder is mounted read-only at `/opt/lab-tls` for Splunk Web (`cert.pem`, `key.pem`). `bundle.pem` (certificate + key, from `tools/lab-ca/lab-ca bundle splunk.lab.internal`) is mounted as one read-only file at `etc/auth/lab_server.pem` for the management port, because Splunk 10.0 writes its helper-process CA (`dp_ca.pem`) into the folder of that certificate on the first start |
| `prep` service | one-shot, same image, no network: creates `etc/apps`, `etc/auth` and `etc/apps/splunk_instrumentation/local` in the etc volume owned by the splunk user, before Splunk starts. Docker would create them as root in a new volume (they hold read-only mounts), and the image's own `chown -R` is off because it fails on read-only mounts |
| Stop | `docker compose stop`; judged by splunkd.log's `Shutdown complete in N seconds`, not by the exit code (the image exits 143 after a clean stop) |
| Admin password | login Keychain, item `soar-lab-splunk-admin`, account `admin`. Generated there on the first start; lab-session hands it to `docker compose` in its environment |
| Licence | `~/VMs/splunk/licence/splunk.lic` (outside the repo), mounted read-only; the image installs it at start |

## Ports

| Port | Published on | Why |
|---|---|---|
| 8000 (web, HTTPS) | 127.0.0.1 only | the Mac's browser |
| 8089 (management, HTTPS) | 127.0.0.1 only | REST API from Mac scripts |
| 5515/tcp (syslog in, from the relay) | 127.0.0.1 only | the FortiGate's own logs, passed on by [tools/lab-relay](../tools/lab-relay/), a process on the Mac that owns 192.168.64.1:5514/udp (M2 session 2). Docker published 5514/udp itself in session 1 (and m1-victim sent over TCP in M1); Docker Desktop loses the Mac side of a published UDP port (docs/m2/limits.md) |
| 9997/tcp (forwarder in, TLS) | 192.168.64.1 only | m1-victim's universal forwarder, through the FortiGate (policy 2, M2) |

192.168.64.1 is the Mac's address on UTM's Shared Network. It exists only while a VM with Shared
Network runs, which is why Splunk and the relay cannot start before the VMs.

## Use

```
tools/lab-session/lab-session start          # VMs, then the relay, then Splunk, then the check
tools/lab-session/lab-session splunk-start   # Splunk alone (the VMs must be running)
tools/lab-session/lab-session splunk-stop    # clean stop; container and volumes stay
tools/lab-session/lab-session stop           # the relay, Splunk, then the VMs
```

Web: https://splunk.lab.internal:8000 needs the name to point at 127.0.0.1 in the client, and the lab
root to be trusted by that client. The lab root is not in any macOS trust store, so a browser shows a
warning; scripts verify against `~/VMs/lab-ca/root/root.crt`.

## Limits

Recorded in step 6, accepted as they are:

- **The licence is applied again at every start.** The image runs `splunk add licenses` each time,
  reports it as a change and restarts splunkd once, which adds 30-40 s to a start. Kept, because a
  rebuild from an empty volume then ends up licensed without a manual step.
- **The admin password is visible to anyone who can inspect the container.** `docker inspect`
  shows `SPLUNK_PASSWORD` in the container's environment, and while the licence is applied the
  image passes `-auth admin:<password>` on a command line inside the container. Both need access to
  Docker on this Mac. The password is not in `docker logs` (`HIDE_PASSWORD=true`), the repo or the image.
- **Splunk cannot tell who sent a syslog line** (test S4). The sender's address cannot help: Docker
  Desktop hands every connection to the container from its own gateway, 192.168.65.1. From M2 the
  victim sends through the forwarder with a client certificate instead, and 5514/udp carries only the
  FortiGate's logs, with `host` fixed to `fgt.lab.internal`; their origin is still unproven. Since M2
  session 2 the relay on the Mac sees the real sender and drops all but the FortiGate's address: an
  address check, not proof of origin. M2's
  limits are in [docs/m2/limits.md](../docs/m2/limits.md).
- **The image is amd64-only** and runs under Rosetta in Docker Desktop: starts take 70-110 s.
- **Stop exit code.** The container exits with 143 after a clean stop (the entrypoint traps SIGTERM
  and runs `splunk stop`). `lab-session` judges a stop by splunkd.log's `Shutdown complete` line,
  written after the stop began. Until M2 session 2 it read the log's size as the image's default
  exec user, which cannot, so the whole log was searched and an old line passed a splunkd that had
  already died (fixed: it now reads it as the splunk user).
- **splunkd stops by itself after about 81 hours of uptime** (found in M2 session 2). Its
  resource-usage helper never closes the files it opens, and at about 4,900 an hour it fills the
  Docker VM's limit of 400,311. The container stays up, marked unhealthy. A restart resets it. See
  [docs/m2/limits.md](../docs/m2/limits.md).
