# lab-ca

The lab's own certificate authority (M1 step 4). It lets lab scripts check that they are talking to
the real firewall (and later Splunk) instead of switching certificate checks off.

```
tools/lab-ca/lab-ca init                      # create the root (once)
tools/lab-ca/lab-ca issue NAME [--ip IP]      # server certificate; the IP defaults to tools/lab-hosts
tools/lab-ca/lab-ca issue NAME --client       # client certificate (M2): clientAuth only, SAN = the name
tools/lab-ca/lab-ca issue NAME ... --csr FILE # sign a request made where the key lives; subject must be CN=NAME
tools/lab-ca/lab-ca list                      # serial, name, expiry, whether the key is still on the Mac
tools/lab-ca/lab-ca verify NAME               # the certificate file: chain, name, expiry, key match
tools/lab-ca/lab-ca verify NAME --live        # TLS to NAME's address: chain to the lab root + name
     [--trust system] [--as OTHER] [--port N] # (test T1: without the lab root / under a wrong name)
tools/lab-ca/lab-ca export-p12 NAME [--legacy]  # run in YOUR terminal: asks for a one-time password
```

## Design (reviewer, step 4)

| Decision | Reason |
|---|---|
| One root, no intermediate; RSA 3072, 2 years, `CA:TRUE, pathlen:0` | Enough for a lab. Production keeps the root offline and issues from an intermediate |
| Root key AES-256 encrypted; its random passphrase generated straight into the login Keychain (item `soar-lab-ca-root-key`) | A copied or backed-up key file is useless on its own, and no password sits in a script. It does not protect against someone using your logged-in account |
| The root is **not** in any macOS trust store | A leaked lab key could otherwise impersonate any website to your browser. Only lab scripts trust it |
| Critical name constraints on the root: permitted DNS `lab.internal`, IP `192.168.64.0/24` and `10.77.0.0/16` | In M3 the root is copied to FortiSOAR, which also calls outside services (VirusTotal…). A leaked root can then vouch only for lab names and addresses. Tested: a certificate for `outside.example.com`, and one with IP 8.8.8.8, both fail verification ("permitted subtree violation") |
| Machines have names: `fgt.lab.internal`, `splunk.lab.internal` | A certificate proves a name. Scripts connect by name: the address comes from `tools/lab-hosts`, and `/etc/hosts` is not edited |
| Server certificates: RSA 2048, 1 year, `serverAuth`, SAN = name + IP | The IP is listed too, for tools that connect by address |
| Expiry warning (under 30 days) in `lab-session check` (added at test T1) | An expired certificate breaks every API call at once |
| Client certificates (M2): RSA 2048 or EC, 1 year, `clientAuth` only, keyUsage `digitalSignature`, SAN = the name only | A client certificate cannot run a server, and a server certificate is refused as a client (M2 test O1b). The client is checked by name; the victim reaches Splunk through NAT, so an address would prove nothing |
| `--csr`: the key is made on the machine that uses it, and only its request comes to the Mac | The key never leaves that machine (M2: `victim.lab.internal`). The request's signature, subject (exactly `CN=NAME`) and key size are checked; subject and extensions are set by lab-ca, not taken from the request |

## How secrets are handled

- The root passphrase goes from Python to the Keychain on the stdin of `security -i`, and from the
  Keychain to openssl through a pipe (`-pass fd:N`). It never appears on a command line, in the
  environment, on screen or in a file. A search after `init` found it in no file.
- `export-p12` refuses to run without a terminal. openssl asks the user for the export password
  directly, so Claude Code never sees it.
- Files live outside the repo in `~/VMs/lab-ca/` (mode 700); private keys are mode 400.

```
~/VMs/lab-ca/
  root/root.crt, root/root.key       the authority
  issued/<name>/cert.pem, key.pem    one folder per certificate (no key.pem when it was signed from a request)
  export/<name>.p12                  temporary: deleted after the import is verified
  index.tsv                          serial, name, expiry, SAN, fingerprint, issued, status
                                     (roots too; replaced entries stay, marked superseded)
```

The first root (no name constraints, sha256 `60:C6:29:B5:…:7A:5A`) was destroyed on 2026-12-08
with both certificates it issued, before anything was installed; its Keychain passphrase was
deleted, so no backup copy of its encrypted key can be opened.

## Limits

- **The FortiGate cannot hold a lab certificate.** Its evaluation licence runs in low-encryption
  mode, which refuses certificate keys above RSA 512 ("Incorrect certificate file key size for
  CA/LOCAL/REMOTE cert.", 3 attempts on 2026-12-08). `fgt.lab.internal` was issued, never
  installed, and destroyed (index: "not installed: licence limit"). The FortiGate keeps its own
  certificate; anything that sends it a secret goes through `tools/labtls.py` (pinned, fails
  closed). Its HTTPS key and internal CA regenerate about 30 s after every boot, so there is no
  lasting pin (see `tools/lab-pins`); how token-bearing calls get one is decided in step 5.
  The lab root is still used for Splunk (step 6) and FortiSOAR (M3).
- The FortiGate's port1 address (192.168.64.4) comes from the Mac's DHCP (UTM shared network), and
  stays that way (reviewer decision). If it changes, update only `tools/lab-hosts`. No reissue:
  scripts verify the name, not the address. (The IP in the certificate then goes stale; it only
  matters to a tool that connects by address.) `lab-session start` says so when the FortiGate does
  not answer at the listed address, and shows the address the Mac's DHCP server gave it.
- No revocation list. To withdraw a certificate, stop trusting the whole root (re-run `init`
  after moving the old one away) and re-issue.
- `export-p12` uses AES-256 by default; `--legacy` (3DES) exists for an importer that rejects it.
