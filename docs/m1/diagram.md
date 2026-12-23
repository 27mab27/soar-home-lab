# M1 lab diagram

```
 Mac (Apple Silicon, 16 GB)
 ┌──────────────────────────────────────────────────────────────────────────────────────┐
 │  tools/lab-session   start / check / recover / stop        login Keychain:            │
 │  tools/lab-token     FortiGate API token (old, current)      API tokens, Splunk admin, │
 │  tools/labtls.py     pinned HTTPS, the only path for secrets lab CA passphrase         │
 │  tools/lab-ca        lab CA (files in ~/VMs/lab-ca, outside the repo)                  │
 │                                                                                        │
 │  Docker Desktop (VM limit 4 GB)                                                        │
 │    m1-splunk   127.0.0.1:8000  web  (TLS 1.2, lab certificate)                         │
 │                127.0.0.1:8089  management                                              │
 │                192.168.64.1:5514/tcp  syslog in  → index lab_victim                    │
 │                                                                                        │
 │  bridge100 192.168.64.1  (UTM Shared Network; exists only while the FortiGate VM runs) │
 └──────┬───────────────────────────────────────────────┬───────────────┬─────────────────┘
        │ 192.168.64.0/24                               ┆ UTM guest     ┆ UTM guest
        │                                               ┆ agent         ┆ agent
        │ HTTPS: pinned key, read via lab-ro            ┆ (no network:  ┆
        │ SSH: host key pinned in tools/lab-pins        ┆  clocks, test ┆
        │                                               ┆  commands)    ┆
  port1 │ 192.168.64.4 (DHCP)                           ┆               ┆
 ┌──────┴──────────────────────────────────┐            ┆               ┆
 │ FortiGate-VM 7.6.9, evaluation licence   │            ┆               ┆
 │ admin: port1 only, from 192.168.64.1     │            ┆               ┆
 │ soar-api (REST, address objects only)    │            ┆               ┆
 │ lab-ro   (SSH key, read-only cert check) │            ┆               ┆
 │                                          │            ┆               ┆
 │ policy 1  port2 → port3  SSH, no NAT     │            ┆               ┆
 │ policy 2  port3 → port1  TCP 5514 to     │            ┆               ┆
 │           192.168.64.1, NAT              │            ┆               ┆
 │ all else  implicit deny, logged          │            ┆               ┆
 └──────┬─────────────────────────┬────────┘            ┆               ┆
  port2 │ 10.77.10.1        port3 │ 10.77.20.1           ┆               ┆
        │ QEMU dgram link         │ QEMU dgram link      ┆               ┆
        │ (no Mac interface)      │ (no Mac interface)   ┆               ┆
 ┌──────┴────────────┐     ┌──────┴────────────┐         ┆               ┆
 │ m1-attacker       │     │ m1-victim         │◄┄┄┄┄┄┄┄┄┘               ┆
 │ 10.77.10.10       │     │ 10.77.20.10       │                         ┆
 │ Debian 13         │     │ Debian 13, sshd   │                         ┆
 └───────────────────┘     └───────────────────┘                         ┆
          ▲                                                              ┆
          └┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┘
```

## Paths

| Path | Allowed by | Notes |
|---|---|---|
| attacker → victim TCP 22 | policy 1 | No NAT, so the victim logs the real source (10.77.10.10). This is the brute-force path for M2. |
| victim → 192.168.64.1 TCP 5514 | policy 2 | NAT to 192.168.64.4, because the Mac has no route back to 10.77.20.0/24. |
| Mac → FortiGate HTTPS and SSH | admin access on port1, trusthost 192.168.64.1 | The token is sent only after the HTTPS key is pinned (see decisions). |
| Mac → guests | UTM guest agent | Not a network path. lab-session uses it to read and set guest clocks and to run test commands. |
| anything else | implicit deny | Logged. N1–N5 showed that both VMs reach neither the internet, nor the hotspot, nor the Mac, nor FortiGate management. |

## Why dgram links

UTM's built-in network modes put a host interface on the Mac. In step 1, with vmnet-host, the
attacker could ping the Mac and saw open ports on it. QEMU `-netdev dgram` joins two VMs through a
pair of Unix sockets with no host interface at all, so the FortiGate is the only way between
segments.
