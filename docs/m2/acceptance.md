# M2 acceptance table

Every M2 test, with its result as it actually happened. Evidence paths are relative to
[evidence/M2/](../../evidence/M2/). Every test script runs `lab-session check` first and refuses to
run if it fails.

**Status key**

| Status | Meaning |
|---|---|
| PASS | Passed as designed. |
| PASS (revised) | Passed after the reviewer changed the test, with the reason given. |
| FAIL, accepted | Failed. The reviewer accepted the result as a recorded limit. |
| BLOCKED | Could not be done. The cause is given. |
| REPLACED | Dropped, and another test was run instead. |
| PENDING | Not run yet. |

## Session 1: log paths

Before the tests, the user changed policy 2 from TCP 5514 to TCP 9997 and predicted the result. From
the victim, before the change: 5514 connected, 9997 timed out. After it (nothing listening on 9997
yet): 5514 timed out (the firewall drops it), 9997 was refused at once (the Mac answered). Evidence:
session1-log-paths/s1-victim-ports-before-*, s1-victim-ports-after-*.

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| O1 | From the Mac, a connection to 9997 without the victim's certificate is refused, and nothing reaches `lab_victim` | PASS. The forwarder was stopped during the test; `lab_victim` stayed at 8 events and the marker sent after each handshake was found nowhere. O1a, no client certificate: refused in the handshake ("peer did not return a certificate"). O1a', plain TCP: closed ("wrong version number"). O1b, the splunk.lab.internal certificate: refused in the handshake for its purpose ("unsuitable certificate purpose": it is a server certificate), not for its name. | session1-log-paths/s1-o1-20261223T174630Z.txt |
| O1c (extra, beyond the brief) | A valid lab client certificate under another name is refused | PASS. `o1-other.lab.internal` (lab root, clientAuth) completed the TLS handshake. Splunk then refused its name ("did not match any allowed names (victim.lab.internal)") and closed the connection. Signature and name are separate checks. | same; s1-o1-other-cert-* |
| L1a | One failed SSH login on the victim is searchable in `lab_victim`; the delay is recorded | PASS. A wrong password for a user that does not exist, from the attacker. Searchable 1.0 s after the attempt ended. All three sshd-session lines (Invalid user, Failed password, Connection closed) and the two pam_unix lines arrived. | s1-l1a-*, s1-l1a-followup-* |
| L1b | One SSH attempt attacker → victim: the firewall's lines for it are in `lab_fortigate` with srcip, dstip, dstport, action, policyid and sessionid extracted; the delay is recorded | PASS. Two lines for one connection, same sessionid: `action=start`, then `action=close` with duration and packet counts, policy 1. There is no `accept` line for allowed traffic. The first line was searchable 0.6 s after the attempt ended; each line was indexed within 1 s of its own timestamp. | s1-l1b-20261223T182310Z.txt |
| L1c | One denied attempt (attacker → victim port 80) gives a deny line with policyid 0 | PASS. One line, `action=deny`, policyid 0, searchable 0.4 s after the attempt. | s1-l1c-20261223T182430Z.txt |
| L1d | Loss over UDP: 200 denied connections to 200 different ports, counted as distinct destination ports in Splunk | PASS: 0 of 200 lost. 256 lines in all: 56 ports had two deny lines each (see limits). | s1-l1d-*, s1-l1d-followup-* |
| L1e | Attribution: a test address created and deleted with the API token appears in the event log under `soar-api` | PASS. Two event lines (logid 0100044547), `user=soar-api`, `ui=https(192.168.64.1)`, `action=Add` and `action=Delete`, `cfgobj=soar_m2_test`. The firewall stamped the Delete before the Add (see limits). | s1-l1e-*, s1-l1e-followup-* |
