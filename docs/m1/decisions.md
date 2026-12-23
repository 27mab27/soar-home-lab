# M1 decisions

Each row gives the decision and the reason. The last column names an alternative only where one was
actually tried or ruled out during M1. Test IDs refer to [acceptance.md](acceptance.md).

## Network (steps 1–3)

| Decision | Why | Instead of |
|---|---|---|
| Lab segments are QEMU `dgram` socket pairs | No host interface, so the Mac is not on the lab network (Probes 2 and 3) | UTM built-in modes and vmnet-host: from vmnet-host the attacker reached the Mac (Probe 1) |
| Three interfaces: port1 management, port2 attacker-net, port3 victim-net | The evaluation licence allows three interfaces and three policies | — |
| Two policies; the third slot is kept for M4 | Least access: one path to attack, one path for logs | A broad port3 → port1 policy, which would expose the FortiGate login page (N5) |
| Policy 1 without NAT | The victim must log the attacker's real address for M2's detections | — |
| Policy 2 with NAT | The Mac has no route back to 10.77.20.0/24 | — |
| Log the implicit deny and local-in denies, in memory until Splunk takes over in M2 | Blocked attempts are invisible otherwise; N5 had no proof until `local-traffic` was on | — |
| Admin only on port1 and only from 192.168.64.1 | Admin access on a lab port would let the attacker reach the login page | — |

## Clocks (step 3e)

| Decision | Why | Instead of |
|---|---|---|
| The Mac is the reference clock; check fails over 3 s and names the machine | M2 detections count events in time windows. After the Mac slept, the FortiGate was 9–10 h behind while its NTP status said "synchronized: yes". | Trusting the NTP status |
| Read the FortiGate clock from its HTTPS `Date` header, labelled "identity not verified, no secret sent" | It needs no credential. A function with no parameters cannot be made to carry one (test S2). | — |
| lab-session holds no FortiGate credential; `stop` and `recover` print the console command for the user | The `lab-ops` account it used could change system settings (K4) | The `lab-ops` admin, deleted at K5 |
| Recovery is stop, then start | A fresh boot has the right time before NTP runs (K3). The `ntpsync` toggle did not fix the clock within 90 s (K2b). | The toggle; `execute time` as a restricted admin, which was silently ignored |
| `start` sets both guests from the Mac; check corrects a guest 1–30 s off and fails over 30 s | The guests have no time source and drift about +0.8 s per hour. More than 30 s means something else is wrong. | The FortiGate serving time to the guests: its clock was the least reliable of the three |
| Every M2 test script calls check first and refuses to run if it fails | A closed lid mid-session would otherwise produce evidence with wrong times | — |

## Trust and identities (steps 4–5)

| Decision | Why | Instead of |
|---|---|---|
| A lab CA with critical name constraints (DNS lab.internal; IP 192.168.64.0/24, 10.77.0.0/16) | A lab root that is trusted cannot vouch for real-world names | An unconstrained root (the first build, destroyed) |
| Root key encrypted, passphrase only in the login Keychain, passed on stdin | The key file alone is useless | — |
| FortiGate identity by key pinning, not by the CA | The evaluation licence refused the lab certificate (RSA 512 only), and the FortiGate makes a new HTTPS key about 30 s after every boot | Trusting the FortiGate's internal CA, which is regenerated too; a pin kept across sessions, which fails after each boot |
| Chain of trust: SSH host key (pinned in tools/lab-pins, stable) → `lab-ro` reads the certificate fingerprint → the HTTPS key is pinned for the session → only then is the token read from the Keychain | The SSH host key is the one stable identity; a wrong host key stops everything before any token use (P1–P4, T1) | — |
| tools/labtls.py is the only path for a call that carries a secret; no unverified fallback | One place to get right, proven by tests S1, S2 and D1–D3, which run in CI | — |
| `soar-api`: address objects and groups only, from the Mac only | The SOAR's job in M3 is blocking addresses, nothing more | — |
| `lab-ro`: SSH key only, get on vpn certificates only | It needs to read one fingerprint | The main admin account (a reviewer constraint) |
| The token lives in the login Keychain, in slots old and current; it is never printed, logged, put in a file or in a URL | Rotation can be tested (T2d) and no evidence can leak it (T2f) | — |

## Splunk (step 6)

| Decision | Why | Instead of |
|---|---|---|
| Image `splunk/splunk:10.0` pinned by digest | Same bytes at every start | — |
| Web and management on 127.0.0.1 only; syslog 5514 on 192.168.64.1 only | Only the victim's path needs to reach Splunk (S2) | Publishing on all addresses |
| All configuration in the read-only lab app in the repo | Reviewable and reproducible | Changes through the web page (a reviewer constraint) |
| Certificate and key mounted read-only from ~/VMs/lab-ca. The bundle is one file in etc/auth. | Splunk 10 writes a helper CA into the folder that holds serverCert, so that folder cannot be read-only | Mounting the certificate folder there, which made start 2 fail |
| Admin password random, generated into the Keychain, passed only in the environment at start | No password in the repo, compose file or image (S6) | — |
| Licence file outside the repo (~/VMs/splunk/licence) | It carries the owner's email | — |
| KV store disabled (D2) | mongod rejected the lab client certificate, which is server-auth only. The reviewer chose to disable it. | — |
| Usage reporting off by disabling the instrumentation app (D1) | Splunk writes its own values into that app's telemetry.conf, so an override file could not be mounted over it | A telemetry.conf in the lab app, which had no effect |
| A one-shot `prep` service creates etc/apps and etc/auth owned by splunk | Docker creates mount parents as root in a new volume, which breaks Splunk's first start | — |
| A stop is judged by "Shutdown complete" in splunkd.log, not by the exit code | The image exits with 143 even after a clean stop | The exit code (a reviewer instruction) |
| Docker Desktop VM 4 GB; the M0 stack (Wazuh, Shuffle, tenzir) is parked with restart=no and its services scaled to 0 | Memory (R1); the M0 lab can be restored with the commands in the lab-session README | — |

## Repository (step 7)

| Decision | Why | Instead of |
|---|---|---|
| Generic scan rules in the repo; personal rules in a file outside it | CI and every clone get the generic rules. Personal values are never published, not even as rules. | A personal rules file that is gitignored inside the repo, which `git add -f` could still commit |
| The hook needs the personal rules file to exist | A missing file must not pass as a clean scan | Skipping personal rules silently |
| CI scans the whole history, not only the latest commit | A secret removed in a later commit is still in the history | Scanning the diff only |
| CI token read-only, no secrets, actions pinned by commit SHA | Nothing in CI can write to the repo or leak a secret, and a moved tag cannot change what runs | Tags such as `@v7` |
| Evidence copied from ~/VMs/m1-evidence through a redaction script; raw files stay outside the repo | Personal values are replaced, and the script refuses to copy a file that still matches a rule | Copying by hand |
