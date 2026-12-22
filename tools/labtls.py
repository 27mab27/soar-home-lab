"""Pinned TLS connections to lab devices (M1 step 4). The only path for a call that carries a secret.

A device that cannot hold a lab certificate is verified by its public key instead of a certificate
chain. The pin is checked right after the handshake, before any request is sent; a missing or wrong
pin fails closed. There is no CA fallback and no fallback to an unverified connection
(tools/tests/test_secret_path.py proves it).

The FortiGate has no lasting HTTPS pin: on its evaluation licence its HTTPS key and internal CA are
regenerated about 30 s after every boot. Its pin is set per session by session_pin(), through a
chain that starts at its SSH host key in tools/lab-pins (step 5):
    SSH host key -> lab-ro reads the Fortinet_GUI_Server fingerprint over SSH ->
    the HTTPS certificate must have that fingerprint -> its key is pinned in memory -> token.
Before reading a key after a boot, use wait_key_settled().

Addresses come from tools/lab-hosts; scripts name the device, never an address.

use from a script:
    import labtls                                   # after sys.path.insert(0, <tools folder>)
    pins, info = labtls.session_pin("fgt.lab.internal")          # memory only; never write it down
    conn = labtls.PinnedHTTPSConnection("fgt.lab.internal", pins=pins)
    conn.request("GET", path, headers={"Authorization": ...}); resp = conn.getresponse()

command line:
    python3 -I tools/labtls.py check NAME     pinned connection (pin from lab-pins); TLS version and cipher
    python3 -I tools/labtls.py session NAME   session pin through the SSH anchor, then a pinned handshake
    python3 -I tools/labtls.py show NAME      what the server presents now, trusting nothing (to re-verify)
exit codes: 0 ok, 1 pin or host key missing or wrong, 2 cannot connect
"""
import base64
import datetime
import hashlib
import hmac
import http.client
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time

TOOLS = os.path.dirname(os.path.abspath(__file__))
HOSTS_FILE = os.path.join(TOOLS, "lab-hosts")
PINS_FILE = os.path.join(TOOLS, "lab-pins")
LAB_RO_USER = "lab-ro"
LAB_RO_KEY = os.path.expanduser("~/.ssh/lab_ro_ed25519")
GUI_CERT = "Fortinet_GUI_Server"


class PinError(Exception):
    """The server's key is not the pinned one, or no pin exists. Treat as a possible impostor."""


def _read_table(path):
    rows = []
    for raw in open(path):
        parts = raw.split("#", 1)[0].split()
        if len(parts) >= 2:
            rows.append(parts)
    return rows


def lab_address(name):
    for parts in _read_table(HOSTS_FILE):
        if name in parts[1:]:
            return parts[0]
    raise PinError(f"{name} is not in {HOSTS_FILE}")


def load_pins():
    """HTTPS key pins: lab-pins lines "NAME https-key sha256//..."."""
    return {p[0]: p[2] for p in _read_table(PINS_FILE) if len(p) == 3 and p[1] == "https-key"}


def load_ssh_host_keys():
    """SSH host keys: lab-pins lines "NAME ssh-host-key TYPE BASE64"."""
    return {p[0]: f"{p[2]} {p[3]}" for p in _read_table(PINS_FILE) if len(p) == 4 and p[1] == "ssh-host-key"}


# ---------------------------------------------------------------- the public key of a DER certificate

def _tlv(buf, i):
    """One DER element at i: (tag, start of content, end of element)."""
    tag, length = buf[i], buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, i, i + length


def _tbs_fields(cert_der):
    """(tag, element start, content start, end) of each tbsCertificate field, version left out:
    serial, signature, issuer, validity, subject, subjectPublicKeyInfo, ... (RFC 5280, 4.1)."""
    _, tbs, _ = _tlv(cert_der, 0)            # Certificate ::= SEQUENCE { tbsCertificate, ... }
    _, i, end = _tlv(cert_der, tbs)          # tbsCertificate ::= SEQUENCE { ... }
    fields = []
    while i < end:
        tag, content, nxt = _tlv(cert_der, i)
        fields.append((tag, i, content, nxt))
        i = nxt
    return fields[1:] if fields and fields[0][0] == 0xA0 else fields  # [0] version is optional


def spki_der(cert_der):
    """The SubjectPublicKeyInfo element of an X.509 certificate."""
    tag, start, _, end = _tbs_fields(cert_der)[5]
    if tag != 0x30:
        raise ValueError("unexpected certificate layout")
    return cert_der[start:end]


def cert_not_before(cert_der):
    """The certificate's valid-from, as a Unix time."""
    _, _, validity, _ = _tbs_fields(cert_der)[3]
    tag, content, end = _tlv(cert_der, validity)          # notBefore: UTCTime or GeneralizedTime
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    when = datetime.datetime.strptime(cert_der[content:end].decode(), fmt)
    return when.replace(tzinfo=datetime.timezone.utc).timestamp()


def key_pin(cert_der):
    return "sha256//" + base64.b64encode(hashlib.sha256(spki_der(cert_der)).digest()).decode()


def cert_sha256(cert_der):
    return ":".join(f"{b:02X}" for b in hashlib.sha256(cert_der).digest())


# ---------------------------------------------------------------- pinned connections

def _context():
    # The chain is not checked: the pin below replaces it. Nothing is sent before the pin matches.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def pinned_socket(name, port=443, timeout=5, pins=None, address=None):
    """TLS socket to NAME whose public key matches its pin. Raises PinError otherwise."""
    pins = load_pins() if pins is None else pins
    expected = pins.get(name)
    if not expected:
        raise PinError(f"no pin for {name} in {PINS_FILE}: refusing to connect without one")
    raw = socket.create_connection((address or lab_address(name), port), timeout=timeout)
    tls = _context().wrap_socket(raw, server_hostname=name)
    try:
        der = tls.getpeercert(binary_form=True)
        got = key_pin(der)
        if not hmac.compare_digest(got.encode(), expected.encode()):
            raise PinError(
                f"{name} presented a different key. Assume an impostor until proven otherwise.\n"
                f"  expected  {expected}\n"
                f"  presented {got}   (certificate SHA-256 {cert_sha256(der)})\n"
                f"  Do not copy the new value from this connection. Re-verify on the FortiGate console:\n"
                f"  get vpn certificate local details Fortinet_GUI_Server -> its Fingerprint must equal\n"
                f"  the certificate SHA-256 above. See {PINS_FILE}.")
    except BaseException:
        tls.close()
        raise
    return tls


def presented_certificate(name, port=443, timeout=5, address=None):
    """The certificate NAME presents now, as DER. Trusts nothing and sends nothing after the handshake."""
    raw = socket.create_connection((address or lab_address(name), port), timeout=timeout)
    with _context().wrap_socket(raw, server_hostname=name) as t:
        return t.getpeercert(binary_form=True)


def _utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%H:%M:%S")


def wait_key_settled(name, vm_started_at, settle_s=60, poll_s=3, give_up_s=240):
    """Before reading or pinning a key after a boot. "It answered" is not "it is ready": the FortiGate
    replaces its certificate and key about 30 s after it starts. Ready when the presented
    certificate's valid-from is after the VM start, or once settle_s seconds have passed since the
    start. Returns (certificate DER, reason). Raises OSError if it cannot be read by give_up_s."""
    nb = None
    while True:
        try:
            der = presented_certificate(name)
            nb = cert_not_before(der)
            if nb >= vm_started_at - 2:  # 2 s for the difference between the two clocks
                return der, f"certificate valid-from {_utc(nb)} is after the VM start {_utc(vm_started_at)}"
            if time.time() >= vm_started_at + settle_s:
                return der, (f"{settle_s} s since the VM start {_utc(vm_started_at)}; certificate "
                             f"valid-from {_utc(nb)} predates it (no new certificate this boot)")
        except OSError:
            if time.time() >= vm_started_at + give_up_s:
                raise
        time.sleep(poll_s)


# ---------------------------------------------------------------- session pin through the SSH anchor

_FP_RE = re.compile(r"^\s*Fingerprint:\s*((?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})\s*$", re.M)
_NAME_RE = re.compile(r"^\s*Name:\s*(\S+)\s*$", re.M)
_VALID_FROM_RE = re.compile(r"^\s*Valid from:\s*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", re.M)


def _redact(text):
    return re.sub(r"F?G?VMEV[A-Z0-9_]+", "<serial>", text)


def ssh_run(name, command, user=LAB_RO_USER, key=LAB_RO_KEY, timeout=30):
    """Run one command on NAME over SSH as USER and return the CompletedProcess, whatever the device
    answered. The host key must equal NAME's ssh-host-key in lab-pins: strict checking, no other
    known_hosts, never adds a key, no agent, no password. Raises PinError on a wrong or missing host
    key (ssh stops at the key exchange, before any login)."""
    host_key = load_ssh_host_keys().get(name)
    if not host_key:
        raise PinError(f"no ssh-host-key for {name} in {PINS_FILE}: refusing to connect without one")
    if not os.path.exists(key):
        raise PinError(f"no SSH key {key} for {user}: refusing to connect")
    with tempfile.TemporaryDirectory(prefix="labtls-") as d:
        known = os.path.join(d, "known_hosts")  # only the anchor from lab-pins; deleted afterwards
        if re.search(r"\s", known):
            raise PinError(f"temporary path contains a space, ssh cannot take it: {known}")
        with open(known, "w") as fh:
            fh.write(f"{name} {host_key}\n")
        cmd = ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-i", key,
               "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
               "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
               "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
               "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no",
               "-o", f"HostKeyAlias={name}", "-o", f"HostKeyAlgorithms={host_key.split()[0]}",
               "-o", "ConnectTimeout=5", f"{user}@{lab_address(name)}", command]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode == 255 and "Host key verification failed" in r.stderr:
        raise PinError(
            f"{name} presented an SSH host key that is not the one in {PINS_FILE}. Assume an impostor "
            f"until proven otherwise.\n  ssh stopped at the key exchange: no login was attempted, no pin "
            f"was set, no HTTPS request and no token were sent.\n  Do not copy the key from this "
            f"connection.")
    return r


def ssh_read(name, command, user=LAB_RO_USER, key=LAB_RO_KEY, timeout=30):
    """ssh_run, but any failure raises PinError (fails closed). Returns stdout."""
    r = ssh_run(name, command, user, key, timeout)
    if r.returncode != 0:
        last = _redact(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "(no message)")
        raise PinError(f"ssh as {user} to {name} failed (exit {r.returncode}): {last}\n"
                       f"  No pin was set; nothing was sent over HTTPS.")
    return r.stdout


def session_pin(name):
    """Pin NAME's HTTPS key for this session only, through the SSH anchor.
    1. ssh as lab-ro (host key from lab-pins) reads the Fortinet_GUI_Server fingerprint.
    2. The certificate NAME presents on HTTPS now must have exactly that SHA-256.
    3. The pin is that certificate's public key.
    Returns ({name: pin}, info). Keep the pin in memory; never write it to lab-pins or a log.
    Raises PinError if any link fails; nothing secret is sent by this function."""
    out = ssh_read(name, f"get vpn certificate local details {GUI_CERT}")
    names, fps = _NAME_RE.findall(out), _FP_RE.findall(out)
    if names != [GUI_CERT] or len(fps) != 1:
        raise PinError(f"unexpected answer from {name} over SSH: certificate names {names}, "
                       f"{len(fps)} fingerprint(s); expected exactly {GUI_CERT}. No pin set.")
    ssh_fp = fps[0].upper()
    vf = _VALID_FROM_RE.search(out)
    der = presented_certificate(name)
    https_fp = cert_sha256(der)
    if not hmac.compare_digest(https_fp, ssh_fp):
        raise PinError(
            f"the certificate {name} presents on HTTPS is not the one it reports over SSH. Assume an "
            f"impostor on HTTPS until proven otherwise.\n  over SSH  {ssh_fp}\n  on HTTPS  {https_fp}\n"
            f"  No pin set; nothing sent. (Within about 30 s of a boot the key is still changing: "
            f"if the boot is that recent, wait and try again.)")
    return {name: key_pin(der)}, {"fingerprint": ssh_fp, "valid_from": f"{vf[1]} GMT" if vf else "?"}


class PinnedHTTPSConnection(http.client.HTTPConnection):
    """http.client connection whose socket is a pinned TLS socket."""
    default_port = 443

    def __init__(self, name, port=443, timeout=5, pins=None, address=None):
        super().__init__(address or lab_address(name), port, timeout=timeout)
        self._name, self._pins, self._address = name, pins, address

    def connect(self):
        self.sock = pinned_socket(self._name, self.port, self.timeout, self._pins, self.host)


# ---------------------------------------------------------------- command line

def main(argv):
    if len(argv) != 3 or argv[1] not in ("check", "session", "show"):
        print(__doc__)
        return 2
    cmd, name = argv[1], argv[2]
    try:
        if cmd in ("check", "session"):
            pins = None
            if cmd == "session":
                pins, info = session_pin(name)
                print(f"{name}: SSH host key matches lab-pins; as {LAB_RO_USER} read {GUI_CERT}")
                print(f"  fingerprint over SSH  {info['fingerprint']}   valid from {info['valid_from']}")
                print(f"  HTTPS certificate has the same fingerprint")
                print(f"  session pin (memory only, not written)  {pins[name]}")
            with pinned_socket(name, pins=pins) as t:
                cipher, _, bits = t.cipher()
                print(f"{name} ({t.getpeername()[0]}): key matches its pin")
                print(f"  TLS {t.version()}, {cipher} ({bits}-bit)")
            return 0
        der = presented_certificate(name)  # show only: nothing is trusted or sent
        print(f"{name}: what the server presents now (NOT verified; compare with the console)")
        print(f"  certificate SHA-256  {cert_sha256(der)}")
        print(f"  valid from           {datetime.datetime.fromtimestamp(cert_not_before(der), datetime.timezone.utc):%Y-%m-%d %H:%M:%S} UTC")
        print(f"  key pin              {key_pin(der)}")
        print(f"  pinned in lab-pins   {load_pins().get(name, '(none)')}")
        return 0
    except PinError as e:
        print(f"labtls: {e}", file=sys.stderr)
        return 1
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"labtls: cannot connect to {name}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
