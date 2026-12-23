# M2 evidence

Transcripts and scripts from the M2 tests, copied from the raw evidence folder on the lab Mac
(`~/VMs/m2-evidence`, which stays outside the repo). Same rules as M1:
- Every copy went through a redaction script that replaces personal values with a label.
- The script refuses to copy a file that still matches any scan rule afterwards.
- Apart from the replacements listed below, every file is byte-for-byte the raw one.
- Times are UTC. The test IDs are explained in [docs/m2/acceptance.md](../../docs/m2/acceptance.md).

The FortiGate's hostname and `devid` are its serial. Every script printed them as `<serial>`, so no
file holds the serial. Secrets were never printed: no token, password or private key reaches these
files. The API token went only into the Authorization header of a pinned connection (L1e), and the
victim's private key never left the victim.

## Not copied, and why

| Raw file | Why it is not here |
|---|---|
| curate-m2s1.py | The redaction script itself; it is not evidence |

## Replaced in the copies

| Item | Label in the copies | Why | Count |
|---|---|---|---|
| The Mac's home folder in paths | `~/` | It contains the account name | 6 |

Lab addresses (192.168.64.0/24, 10.77.0.0/16), Docker's addresses (192.168.65.1, 172.21.0.2),
certificate serials and fingerprints, the machine ID in journal fields, and the FortiGate policy
UUIDs are kept. They identify nothing outside this lab.

## Session 1: log paths ([session1-log-paths/](session1-log-paths/))

Two files were recorded at the close of the session, from the state at that time:
`s1-victim-cert-state-*` (the key and request were made on the victim earlier, and their output was
shown on screen only) and `s1-uf-reconnect-*` (the forwarder's own log of the 18:15Z restart).

| File | What it shows |
|---|---|
| s1lib.py | Helpers used by the test scripts: Splunk REST on 127.0.0.1:8089, verified against the lab root and the name; serial masking |
| s1-victim-ports-script.py, s1-victim-ports-before-*, s1-victim-ports-after-* | The victim's connections to 5514 and 9997 before and after the user's policy 2 change |
| s1-splunk-restart1-* | Splunk restarted with the M2 app configuration; 9997 not yet published |
| s1-splunk-config-check-* | Effective configuration after that restart: `sslRootCAPath`, the 9997 and 5514 inputs, and Splunk's own log of the new listeners. The TCP octet-count parsing shown here was removed later (UDP) |
| s1-splunk-health-* | Health green, 0 bulletins, 8000 and 8089 verified against the lab root. The `lab-ca verify --live` line "cannot connect" is expected: 8089 is published on 127.0.0.1 only, not on the lab address |
| s1-victim-cert-state-* | The lab CA index, the victim's client certificate (clientAuth, SAN name only), the key and certificate on the victim |
| s1-uf-push-*, s1-uf-install-*, s1-uf-configure-* | The forwarder package: SHA-512 against Splunk's published value on the Mac and on the victim, the install, the repo app and the certificate put in place |
| s1-splunk-publish-9997-* | 9997 published on 192.168.64.1 only |
| s1-o1-other-cert-*, s1-o1-script.py, s1-o1-* | O1 and the extra O1c, with Splunk's own log lines for each refusal |
| s1-uf-start-*, s1-final-state-* | The forwarder started: its connection, how it reads the journal, its memory use, no new listening port |
| s1-l1a-script.py, s1-l1a-*, s1-l1a-followup-* | L1a: a failed SSH login on the victim, in `lab_victim` |
| s1-splunk-udp-*, s1-uf-reconnect-* | 5514 changed to UDP; the forwarder's quarantine and reconnect after that restart |
| s1-fgt-arrival-* | The first firewall lines in `lab_fortigate` |
| s1-l1b-*, s1-l1c-*, s1-l1d-*, s1-l1e-* (scripts and transcripts, with follow-ups) | L1b to L1e |
| s1-second-half-state-* | Everything in `lab_fortigate` in the first hour, including the forwarder's 30 s reconnect lines |
