# M1 runbook

Commands run from the repo folder on the Mac. FortiGate console steps are done by hand.

## Before a session

1. Docker Desktop is running (`docker info` answers).
2. The M0 lab is parked. `docker ps` should show no Wazuh, Shuffle or tenzir container. `start`
   checks this too.
3. The hotspot is on: the FortiGate needs the internet at boot for its licence and NTP.

## Start

```sh
tools/lab-session/lab-session start
```

The command does the following, in order:
- keeps the Mac awake;
- boots the FortiGate, then the attacker and the victim;
- sets the guests' clocks from the Mac;
- starts Splunk (the first start generates its admin password into the Keychain);
- runs `check`.

Splunk takes about 70–80 s to become healthy.

## Check, at any time and before every test

```sh
tools/lab-session/lab-session check
```

The check passes when every clock is within 3 s of the Mac. A guest that is 1–30 s off is corrected
and reported. **If check fails mid-session, run `stop`, then `start`.** `recover` does the same for
the FortiGate alone.

## Splunk alone

```sh
tools/lab-session/lab-session splunk-stop    # clean stop; container and volumes stay
tools/lab-session/lab-session splunk-start   # needs the VMs running (192.168.64.1)
```

- Web: port 8000 on 127.0.0.1. The certificate is for splunk.lab.internal, and the lab root is in
  no macOS trust store, so a browser warns. Scripts verify against `~/VMs/lab-ca/root/root.crt`.
  See [splunk/README.md](../../splunk/README.md).
- User: admin. The password is in the login Keychain, item `soar-lab-splunk-admin`.
- Never run `docker compose down -v`, and never remove the volumes: they hold the data and the
  configuration.

## FortiGate API token

```sh
tools/lab-token status                 # which slots hold a token; never the value
tools/lab-token set current            # paste a new token (hidden), after
                                       #   execute api-user generate-key soar-api   on the console
tools/lab-token delete old             # remove a revoked token
```

Scripts get the token only through tools/labtls.py, after the FortiGate's HTTPS key is pinned for
the session.

## Stop

```sh
tools/lab-session/lab-session stop
```

The command stops Splunk first and judges the stop by "Shutdown complete" in splunkd.log. If Splunk
did not stop cleanly, it leaves the VMs running and exits. It then prints the FortiGate console
command, which you type yourself:

```
execute shutdown
```

It waits up to 5 minutes for the FortiGate to power off, then powers off the guests through the
guest agent and lets the Mac sleep again. VMs are never left running across a Mac sleep.

## Lab CA

See [tools/lab-ca/README.md](../../tools/lab-ca/README.md). The CA lives in ~/VMs/lab-ca, outside
the repo. Its root key passphrase is only in the login Keychain.

## Back to the M0 lab

See "The M0 lab (Wazuh, Shuffle, tenzir) while M1 runs" in
[tools/lab-session/README.md](../../tools/lab-session/README.md). Raise Docker's memory first.

## Commit hygiene

- Install the scan hook once per clone with `git config core.hooksPath tools/hooks`. See
  [tools/secret-scan/README.md](../../tools/secret-scan/README.md).
- Raw evidence stays in ~/VMs/m1-evidence. Only redacted copies go in evidence/.
