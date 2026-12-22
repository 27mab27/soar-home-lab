# M1 step notes

These notes were written with my reviewer from my own answers to the concept
questions in each step. I checked each one.

## Step 1 - isolated segments

- What it does: two private segments, attacker-net and victim-net, each joining one VM
  to one FortiGate port.
- Why: the first method put the Mac on both segments, and a scan from the attacker
  found open ports on it. Socket pairs create no interface on the Mac at all.
- What breaks it: a second network adapter on either VM, which would bypass the firewall.

## Step 2 - FortiGate first boot

- What it does: sets the admin password, activates the licence, addresses port2 and
  port3, and limits management to port1 from one trusted host.
- Why: a new firewall answers on every port with a default login. Ports are matched by
  hardware address, because a wrong guess could expose the login page or lock us out.
- What breaks it: management left enabled on a lab port, or a leftover admin account.

## Step 3 - policies and logging

- What it does: two policies allow exactly two paths. Everything else hits the implicit
  deny, and all of it is logged.
- Why: order decides which policy wins, so the SOAR's deny rule gets the top slot.
  Translation is off towards the victim so its logs show the real attacker, and on
  towards Splunk because the Mac has no route back. Destinations are single hosts.
- What breaks it: a broad destination towards port1, which would expose the management
  address. Also a wrong clock, which is why check runs before every test.

## Step 4 - lab certificate authority

- What it does: issues certificates so API calls can verify which machine they reach.
- Why: encryption without verification would hand a token to whatever answers. Clients
  check the signature and the name. Only the public root certificate is shared.
- What breaks it: a leaked key, an expired certificate, or a script that skips
  verification. The firewall's web key changes at every boot, so its identity is
  anchored to its SSH key instead.

## Step 5 - the SOAR's API identity

- What it does: gives the SOAR its own token, limited to address objects, sent only
  over a connection proven through the SSH key.
- Why: a separate identity gives least privilege, a name in the logs, and a credential
  that can be cancelled alone.
- What breaks it: a leaked token, which can still edit the address objects the policies
  use. Also any step that skips the SSH key check.

## Step 6 - Splunk

- What it does: runs Splunk with its web page and API reachable only from the Mac, and
  a log input reachable only from the lab's management network.
- Why: each port is bound to the narrowest address that works. Data lives in volumes,
  configuration in the repository, secrets in the Keychain.
- What breaks it: the log input can't prove where a log came from, so anyone who
  reaches it can plant fake logs. Starting Splunk before the VMs also fails.
