# M2 limits

What the M2 lab does not do, or does only partly. Each item says why it is accepted and what would
change it.

## Log paths (session 1)

| Limit | Detail | Why accepted / what would change it |
|---|---|---|
| The lab root is splunkd's only trust store | `server.conf [sslConfig] sslRootCAPath` points at the lab root. Splunk 10.0 has no per-port CA setting for the forwarder input (`splunktcp-ssl`), so the setting is splunkd-wide and replaces Splunk's default store (`etc/auth/cacert.pem`). Today it is used only for the victim's client certificate on 9997: the management port asks for no client certificate, and splunkd's own outgoing connections verify no certificate at all (`sslVerifyServerCert` is false, the default). | Nothing else verifies against it yet. If a later step needs splunkd to verify an outside server, that server's CA has to be added to this store on purpose. |
| The forwarder chooses its index | The index (`lab_victim`) is set in the forwarder's own `inputs.conf`. The receiver does not enforce it. The client certificate proves who connects, not where their events go: whoever holds the victim's key can write to any index, including `lab_fortigate` and `_internal`. | One forwarder, one key, kept on the victim (mode 400, user `splunkfwd`). Enforcing the index at the receiver would need an index-time rule keyed on the sender. |
| Firewall logs travel over UDP, with unproven origin | 5514/udp has no proof of origin: Docker hands every datagram to the container from its own gateway (192.168.65.1), so Splunk fixes `host` to `fgt.lab.internal` for anything that arrives. Anything that can send UDP to 192.168.64.1:5514 can write lines that look like the firewall's: processes on the Mac, and the FortiGate itself. The victim and the attacker cannot (policy 2 allows only 9997). UDP can also lose datagrams silently. | TCP was dropped: FortiGate's TCP mode frames messages by a length prefix with nothing between them, which Splunk cannot split reliably. Loss is measured (test L1d), and a heartbeat alert follows in session 5. |
| The forwarder also sends its own logs to `_internal` | Universal-forwarder default: its splunkd, metrics and btool logs go to Splunk's `_internal` index (about 1,165 events in its first 15 minutes, most of them a one-off at startup). Internal indexes do not count against the licence. | Useful for seeing the forwarder's health from the Mac. Can be switched off in the forwarder's `outputs.conf` (`forwardedindex` filters) if it gets in the way. |

## Reading the logs (session 1 findings)

What the logs do not say directly. The detections from session 3 on have to allow for each of these.

| Limit | Detail (evidence) | What it means for detections |
|---|---|---|
| Firewall log order can differ from the order of API calls | L1e: the API created `soar_m2_test`, then deleted it. The FortiGate stamped the Delete line at 18:26:01.962 and the Add line at 18:26:04.354 (its own nanosecond `eventtime`), and sent them in that order. Splunk kept the firewall's order. | Within a few seconds, the sequence of firewall lines cannot be trusted. Anything that checks "this happened, then that" (M4's block verification) needs another way to tell order, such as reading the object's current state. |
| The forwarder's 30 s reconnect is background noise | The victim's forwarder opens a new connection to 9997 about every 30 seconds (its automatic load balancing does this even with one receiver). Each closed connection is a firewall line: policy 2, `action=client-rst`, duration 34 s. That is about 2,500 lines a day. | Detections must stay silent through it. It can be reduced on the forwarder (`autoLBFrequency`) if needed. |
| One connection is not always one deny line | L1d: 200 denied connection attempts gave 256 deny lines. 56 destination ports had two lines each, 0–2 s apart, most likely because the SYN was sent again (not confirmed with a packet capture). | Count what identifies a connection attempt (source, destination, destination port, within a short window), not lines. |
