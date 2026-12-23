# M1 limits

What this lab does not do, or does only partly. Each limit is known and recorded, and none is hidden
by a passing test.

## Memory

- **R1 failed against its 12 GB target, and the reviewer accepted it.**
  - With the user's normal apps open, the Mac used 13.09 and 13.21 GB. The lab's share was 7.63 GB:
    the Docker VM 4.05 GB, and the three QEMU VMs 1.87, 0.78 and 0.64 GB.
  - macOS memory pressure reached level 2 (warn), with no swap.
  - Splunk stayed healthy at a 4 GB Docker limit: not OOM-killed, 0 restarts.
- The M0 lab (Wazuh, Shuffle, tenzir) cannot run at the same time. It is parked; the lab-session
  README has the restore commands, which start by raising Docker's memory.

## FortiGate evaluation licence

- 1 vCPU, 2 GB, three interfaces, three policies. Two policies are used.
- **Low-encryption mode.** Certificate keys are limited to RSA 512, so the lab certificate could not
  be installed (step 4).
- **No stable web identity.** The HTTPS key and the internal CA are regenerated about 30 s after
  every boot. A pin is valid for one session only and is re-established each time through `lab-ro`
  and the SSH host key.
- The licence and NTP need the internet (through the Mac's hotspot) at boot.

## Clocks

- The two Debian guests have no time source and drift about +0.8 s per hour. `start` sets them, and
  `check` corrects 1–30 s.
- The FortiGate clock check reads an HTTPS `Date` header: 1 s resolution, and the FortiGate's
  identity is not verified for that read. It carries no secret.
- After the Mac sleeps or a VM is paused, the FortiGate clock stays behind and NTP may take minutes.
  Recovery is stop, then start.
- `execute time` as a restricted admin had no effect, and the cause is unknown (K2b).

## API identity

- **The `soar-api` token reads more than its profile.** It can read interfaces, services and
  certificates without private keys, and the system status (T2b). Its writes outside address objects
  are refused (403). FortiOS adds these reads, and they cannot be narrowed. The reviewer accepted
  this as a limit.
- **It can change any existing address object** (T2c), including lab_victim_host, the one the
  policies use. That is the cost of address read-write.
- **The trusthost restriction was not tested.** No second host exists on port1 to try from.
- The revoked "old" token is still in its Keychain slot until the user deletes it
  (`tools/lab-token delete old`).

## Logs

- FortiGate logs are kept in memory only. They are lost at shutdown and not yet forwarded (M2).
- **Splunk cannot tell a forged line from the victim's (S4).** Docker Desktop's port publishing
  makes every sender appear as 192.168.65.1, and `sourcetype=syslog` takes the host from the line's
  own header. Anything that can reach 192.168.64.1:5514 can write to lab_victim.

## Splunk

- The image is amd64-only and runs under Rosetta.
- The licence is re-applied at every start, which costs one extra splunkd restart.
- The admin password is visible to anyone on the Mac who can run `docker inspect` or read the
  process list.
- A clean stop exits with code 143. lab-session judges the stop by splunkd.log instead.
- The KV store is disabled, so Splunk features that need it are unavailable.
- 5514 can be published only while 192.168.64.1 exists, that is, while the FortiGate VM runs (S8).
- The developer licence expires on 2027-06-05.

## Repository scanning

- Binary files are checked by file name only, and base64 content is not decoded.
- A secret with no recognisable shape, such as a bare FortiOS token, is not caught by a rule.
  Instead, tokens are kept out of output by design (step 5).
- `git commit --no-verify` skips the hook. CI scans the full history with the generic rules only,
  because the personal rules never leave the Mac.
- GitHub's own secret scanning and push protection were off during C1, so GitHub did not react to
  the planted line. They were turned on afterwards, on 2026-12-22. Push protection refuses pushes
  that contain keys in formats GitHub recognises; our own rules (FortiOS hashes, serials, personal
  values) still depend on the hook and CI.
- Temporary-folder paths were missed at first because no rule covered them. The reviewer found
  them in the pushed branch, and rules for macOS temp and Claude Code scratch paths were added.
