# M2 decisions

Each row gives the decision and the reason. The last column names an alternative only where one was
actually tried or ruled out during M2. Test IDs refer to [acceptance.md](acceptance.md).

## Session 1: log paths

| Decision | Why | Instead of |
|---|---|---|
| The victim's logs reach Splunk through a universal forwarder on 9997, with certificates on both ends | Plain syslog cannot prove who sent a line (M1 test S4). Each sender gets its own certificate: identity, revocation and containment per machine (O1) | Syslog from the victim on 5514, as in M1 |
| Splunk accepts on 9997 only a client certificate that chains to the lab root and names `victim.lab.internal` | A certificate from the lab root alone is not enough: the name is checked separately (O1c) | — |
| The victim generated its own key; the Mac only signed its request (`lab-ca issue --client --csr`) | The key has never left the machine it belongs to. It exists only in `victim.pem` on the victim, mode 400, user `splunkfwd` | A key made on the Mac and copied over, as for the M1 server certificates |
| Client certificates are clientAuth only, with the name and no IP | A client certificate cannot run a server, and a server certificate is refused as a client (O1b). The victim reaches Splunk through NAT, so an address would prove nothing | — |
| The client CA is `server.conf [sslConfig] sslRootCAPath` = the lab root, splunkd-wide | Splunk 10.0 has no per-port CA setting for the forwarder input; the per-input `rootCA` is deprecated. Recorded as a limit | The deprecated `inputs.conf [SSL] rootCA` |
| The forwarder package reached the victim through the guest agent, with its SHA-512 checked against Splunk's published value on the Mac and again on the victim | The victim never gets a network path to the internet | A download on the victim |
| The forwarder's configuration is a repo app, owned by root on the victim; no management port; no admin user | The forwarder cannot change its own configuration, opens no listening port, and has no login | — |
| The SSH log is read from the systemd journal (`journald` input, unit `ssh.service`) | Debian 13 has no rsyslog and no `/var/log/auth.log`. Failed logins stay in `ssh.service` (L1a) | — |
| Port 5514 carries the firewall's own logs only, into its own index `lab_fortigate`, with `host` fixed to `fgt.lab.internal` | Origin over syslog cannot be proven, so one port has one intended sender, and the gap is recorded | — |
| The firewall's logs travel over UDP (reviewer, reversing M1's TCP choice) | FortiGate's TCP ("reliable") mode frames messages by a length prefix with nothing between them. Splunk cannot split that reliably: a message that ends in a digit loses it to the next length. Over a network inside one Mac, possible loss (measured: 0 of 200, L1d) beats certain corruption. A heartbeat alert follows in session 5 | TCP 5514, with an octet-count line breaker and a frame check (built, tested offline only, then removed) |
| Each UDP datagram is kept exactly as sent: no header added by Splunk, `<PRI>` kept | One datagram, one event, with the firewall's own date and time read as UTC | — |
| Raw evidence stays in `~/VMs/m2-evidence`; curated copies go to `evidence/M2/`. One pull request per session | Same rules as M1. Work never sits uncommitted for weeks | — |
| Never switch branches in the repo while Splunk runs | Splunk's configuration is bind-mounted from the working tree. Switching to an old branch removed `splunk/` and left the running container on deleted files (fixed by a restart, no data lost) | — |
