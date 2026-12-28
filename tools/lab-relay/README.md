# lab-relay

M2 session 2. The FortiGate's syslog no longer goes through Docker's UDP forwarding: a small process on
the Mac receives it and hands it to Splunk over TCP.

```
FortiGate 192.168.64.4 --syslog, UDP--> 192.168.64.1:5514  lab-relay (a process on the Mac)
                                          accepts only 192.168.64.4; drops and counts the rest
                                          bounded queue while Splunk is down
                                        --one line per message, TCP--> 127.0.0.1:5515  Splunk -> lab_fortigate
```

Why: Docker Desktop loses the Mac side of a published UDP port when a sender's second datagram
arrives before the container listens. The FortiGate sends from one source port about every 11 s, and
Splunk opens its input 60–70 s after its container starts, so every Splunk start broke the firewall
path. Reproduction and the other options are in [docs/m2/limits.md](../../docs/m2/limits.md) and
[docs/m2/decisions.md](../../docs/m2/decisions.md). The same shape is common in production: devices send
syslog to a collector, which filters by sender and keeps receiving while the SIEM restarts.

## Use

`lab-session` runs it. Nothing to do by hand in a normal session:

```
tools/lab-session/lab-session start        # VMs, then the relay, then Splunk, then check
tools/lab-session/lab-session check        # also checks the relay: its UDP socket on the Mac (netstat), its status
tools/lab-session/lab-session stop         # the relay first (it hands its queue to Splunk), then Splunk, then the VMs
tools/lab-session/lab-session relay-start  # the relay alone (the VMs must be running: 192.168.64.1 must exist)
tools/lab-session/lab-session relay-stop   # the relay alone
tools/lab-relay/lab-relay status           # the status file, as JSON
```

Files, in `~/.lab-session/`: `relay.pid` and `relay-status.json` (written by the relay; the status every
2 s), and `relay.log` (its output, appended by `lab-session`). They hold counters and the addresses of
dropped senders, never message contents (the messages carry the FortiGate's serial number).

Addresses come from [tools/lab-hosts](../lab-hosts): it listens on `splunk.lab.internal` and accepts
`fgt.lab.internal`. Python standard library only.

## What it does with a datagram

- From any address but the FortiGate's: dropped, counted (`dropped_source`, and per address in the
  status file). The first datagram from each new address is logged once.
- Trailing CR, LF and NUL removed; a CR or LF inside replaced by a space (`newlines_replaced`), so one
  datagram is always one line. Nothing else changes: the `<PRI>` stays, as it did with the UDP input.
- Empty after that: dropped (`dropped_empty`).
- Queue full (10,000 lines or 16 MiB): dropped (`dropped_queue_full`). The lines already queued keep their order.

## When a line counts as delivered

One TCP connection per batch (up to 1,000 lines):

1. Connect, then wait 0.3 s for the connection to stay open. Docker accepts a connection on a published
   TCP port even while nothing listens in the container, and closes it within milliseconds (measured:
   2 ms). Closed in that wait: Splunk's input is not up yet (`not_ready`); try again later.
2. Send the batch, then half-close (FIN).
3. Wait for Splunk to close its side. Docker closes the Mac side only after the container has read up
   to the FIN (measured with a container that waited 1 s before closing: the close reached the Mac
   after 1.0 s, for 100 bytes, 1 MB and 8 MB). So the close means Splunk's input has read the whole
   batch. Only then do its lines leave the queue (`forwarded_lines`).

A failure after sending began (`send_failures`, or `unconfirmed` when no close comes within 10 s) sends
the batch again later. Delivery is therefore at-least-once: a duplicate is possible, a silent loss is
not, as far as the relay can tell. Retries back off from 0.5 s to 5 s.

On stop (SIGTERM, from `lab-session`), the relay stops receiving and spends up to 10 s handing its queue
to Splunk. Whatever is left is reported as lost in the log and the status file.

## Tests

`python3 -I tools/tests/test_lab_relay.py` (also in CI). It runs against throwaway sockets on 127.0.0.1
with a fake Splunk input and touches no lab device: the source filter; one line per datagram; Splunk
down, then up (50 lines, in order, none lost); accepted-then-closed connections, as Docker does while the
container is not listening (20 lines, none counted early, all delivered); no close from Splunk (the
batch is sent again); the queue bound; draining on stop; a port that is taken.

The tests against the lab (a datagram from the Mac's own address, firewall lines arriving, a Splunk
restart while the firewall sends, the 200-connection loss test) are in
[docs/m2/acceptance.md](../../docs/m2/acceptance.md).

## Limits

In [docs/m2/limits.md](../../docs/m2/limits.md). In short:
- The source filter is an address check, not proof of origin. Any process on the Mac can also write to
  127.0.0.1:5515 directly.
- The queue is in memory: it is lost if the relay dies.
- "Delivered" means read by Splunk's input, not indexed.
- The Mac drops datagrams if its receive buffer fills before the relay reads them.
