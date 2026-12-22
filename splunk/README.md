# Splunk for the M1 lab (step 6)

Splunk Enterprise in one container, `m1-splunk`. Started and stopped only by
`tools/lab-session` (VMs first, then Splunk; Splunk first on stop).

| Item | Where |
|---|---|
| Image | `splunk/splunk:10.0`, pinned by digest in `compose.yml`. Published for linux/amd64 only, so it runs under Docker Desktop's x86 emulation on Apple silicon |
| Splunk configuration | `apps/lab_m1/`, mounted read-only. Index `lab_victim`, TCP input 5514, lab certificate on 8000 and 8089, TLS 1.2 only, KV store off, email alerts limited to `lab.internal`. Nothing is set through the web page |
| Usage reporting off | `overrides/splunk_instrumentation/local/app.conf`, mounted read-only: disables Splunk's `splunk_instrumentation` app. A `telemetry.conf` in the lab app does not work: inside that app its own defaults win, and Splunk writes its own keys into its `local/telemetry.conf` |
| KV store | off (`[kvstore] disabled = true` in the lab app). With the lab certificate, mongod rejected splunkd's client certificate; nothing in the lab uses the KV store yet |
| Image provisioning switches | `provisioning/default.yml`, read-only: turns off the forwarder input 9997 and HEC 8088 that the image would otherwise enable. The image still writes `[splunktcp://9997]` to `system/local/inputs.conf`, with `disabled = 1` |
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
| 5514/tcp (syslog in) | 192.168.64.1 only | m1-victim, through the FortiGate (policy 2) |

192.168.64.1 is the Mac's address on UTM's Shared Network. It exists only while a VM with Shared
Network runs, which is why Splunk cannot start before the VMs.

## Use

```
tools/lab-session/lab-session start          # VMs, then Splunk, then the clock check
tools/lab-session/lab-session splunk-start   # Splunk alone (the VMs must be running)
tools/lab-session/lab-session splunk-stop    # clean stop; container and volumes stay
tools/lab-session/lab-session stop           # Splunk, then the VMs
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
- **Splunk cannot tell who sent a syslog line.** With `sourcetype = syslog`, `host` comes from the
  line's own header, so a line sent from the Mac that claims to be from m1-victim looks the same as a
  real one (test S4). The sender's address cannot help either: Docker Desktop hands every connection
  to the container from its own gateway, 192.168.65.1, whether it came from the victim or the Mac.
- **The image is amd64-only** and runs under Rosetta in Docker Desktop: starts take 70-110 s.
- **Stop exit code.** The container exits with 143 after a clean stop (the entrypoint traps SIGTERM
  and runs `splunk stop`). `lab-session` judges a stop by splunkd.log's `Shutdown complete` line.
