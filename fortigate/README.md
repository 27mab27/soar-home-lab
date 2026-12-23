# FortiGate configuration (M1, M2)

The configuration applied to the lab FortiGate-VM (7.6.9, ARM64 KVM, permanent evaluation licence)
in M1, as text blocks in the order it was applied. The user typed every block on the console, and the
tests in [docs/m1/acceptance.md](../docs/m1/acceptance.md) checked them.

| File | Step | What it does |
|---|---|---|
| [step2-interfaces-and-admin.conf](step2-interfaces-and-admin.conf) | 2 | port1 management (DHCP from the Mac), port2 attacker-net, port3 victim-net, UTC, admin only from the Mac |
| [step3-objects-and-policies.conf](step3-objects-and-policies.conf) | 3 | three address objects, TCP 5514, policy 1 (attacker → victim SSH, no NAT) and policy 2 (victim → Splunk syslog, NAT) |
| [step3-logging.conf](step3-logging.conf) | 3 | log the implicit deny and denied attempts at the firewall; keep logs in memory |
| [step5-api-accounts.conf](step5-api-accounts.conf) | 5 | `soar-api` (REST, address objects only) and `lab-ro` (SSH key, read-only certificate check). As designed; not compared with the device. |
| [m2-session1-log-paths.conf](m2-session1-log-paths.conf) | M2 session 1 | policy 2 now allows only TCP 9997 (the victim's forwarder); the FortiGate's own logs to Splunk by UDP syslog |

Steps 1, 4 and 6 changed nothing on the FortiGate:
- Step 1 was the VM network.
- Step 4's certificate install was blocked by the licence (see the acceptance table).
- Step 6 was Splunk on the Mac.

## Where the text comes from

These blocks are not a full configuration backup. They are the commands as applied. Policies use
the stored form from `show firewall policy`; the rest uses the commands as typed and checked with
`get`/`show`, except step 5, which is as designed and not compared with the device (that console
session was not captured). To compare with the device, log in as admin and run `show firewall policy`,
`show firewall address`, `show log setting`, `show system api-user` and so on.

## Left out, on purpose

- **The serial number.** The evaluation licence makes it the hostname, so it appears in prompts and
  certificate names.
- **Every `set password ENC …` line and other stored hashes.** They are never shown or committed.
- **The `uuid` lines.** They are generated per device and mean nothing on another one.
- **The `lab-ro` public key.** It is replaced by a placeholder. The private key stays in `~/.ssh` on
  the Mac.
- **Accounts that were removed during M1.** These are the step 3e `lab-ops` admin and its `lab_ops`
  profile (deleted at test K5), plus two temporary admins from the licence troubleshooting on
  2026-12-07 (deleted the same day).

## Limits of this configuration

- The admin GUI and API certificate is the FortiGate's own, and it changes about 30 s after every
  boot. The evaluation licence refused the lab CA certificate (RSA key size), so trust comes from
  pinning through `lab-ro` instead. See [docs/m1/decisions.md](../docs/m1/decisions.md).
- The `soar-api` token can also read some objects outside its profile (interfaces, services,
  certificates without keys), while its writes are refused. Test T2b found this. The reviewer
  accepted it as a limit: the reads are added by FortiOS and cannot be narrowed.
- Logs are in memory only. They are lost at shutdown and are not yet sent to Splunk (M2).
