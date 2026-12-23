"""Lab certificate authority (M1 step 4; client certificates M2): init, issue, list, verify, export-p12.

One root authority, no intermediate. Its files live outside the repo, in ~/VMs/lab-ca (mode 700).
The root key is encrypted. Its passphrase was generated straight into the login Keychain and is
never displayed: it reaches openssl through a pipe, never through a command line or the environment.
The lab root is NOT added to any macOS trust store. Only lab scripts trust it.

usage:
  lab-ca init                            create the root (once)
  lab-ca issue NAME [--ip IP ...]        server certificate for NAME; IPs default to tools/lab-hosts
  lab-ca issue NAME --client             client certificate for NAME (clientAuth only, SAN = the name)
  lab-ca issue NAME ... --csr FILE       sign a request made where the key lives (the key never comes
                                         to the Mac); its subject must be CN=NAME
  lab-ca list                            issued certificates: serial, name, expiry
  lab-ca verify NAME                     check NAME's certificate file against the root
  lab-ca verify NAME --live [--trust lab|system] [--as OTHER] [--port N]
                                         TLS to NAME's address from tools/lab-hosts; verify chain and name
  lab-ca export-p12 NAME [--legacy]      in your own terminal: key + certificate + root in one file,
                                         protected by a one-time password that openssl asks you for
  lab-ca bundle NAME                     certificate + key in one file (mode 400) beside the key, for
                                         servers that read both from one path (Splunk management port)
exit codes: 0 ok, 1 verification failed, 2 error
"""
import argparse
import datetime
import ipaddress
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

CA_DIR = Path.home() / "VMs" / "lab-ca"
ROOT_DIR = CA_DIR / "root"
ROOT_KEY = ROOT_DIR / "root.key"
ROOT_CRT = ROOT_DIR / "root.crt"
ISSUED = CA_DIR / "issued"
EXPORT = CA_DIR / "export"
INDEX = CA_DIR / "index.tsv"
HOSTS_FILE = Path(__file__).resolve().parent.parent / "lab-hosts"
KC_SERVICE = "soar-lab-ca-root-key"
KC_ACCOUNT = "lab-ca"
ROOT_SUBJECT = "/O=SOAR home lab/CN=SOAR Home Lab Root CA"
ROOT_DAYS = 730
SERVER_DAYS = 365
NAME_RE = re.compile(r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+lab\.internal$")
OPENSSL_CANDIDATES = ["/usr/local/opt/openssl@3/bin/openssl", "/opt/homebrew/opt/openssl@3/bin/openssl"]
INDEX_HEADER = "serial\tname\tnot_after_utc\tsan\tsha256\tissued_utc\tstatus\n"

# The root can vouch only for lab names and lab addresses, so a leaked root cannot impersonate
# outside services (VirusTotal and the like) to a machine that trusts it, such as FortiSOAR in M3.
NAME_CONSTRAINTS = ("permitted;DNS:lab.internal, permitted;IP:192.168.64.0/255.255.255.0, "
                    "permitted;IP:10.77.0.0/255.255.0.0")
NAME_CONSTRAINTS_TXT = "DNS lab.internal; IP 192.168.64.0/24, 10.77.0.0/16"

ROOT_CNF = f"""[req]
distinguished_name = dn
[dn]
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
nameConstraints = critical, {NAME_CONSTRAINTS}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""

SERVER_EXT = """[v3_server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = {san}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""

# M2: a client proves its name to a server (the victim's forwarder to Splunk's 9997). clientAuth only,
# so a client certificate cannot be used to run a server, and a server certificate is not a client one.
# No IP in the SAN: a client is checked by name, and the victim reaches Splunk through the FortiGate's NAT.
CLIENT_EXT = """[v3_client]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = {san}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""

OPENSSL = None


def say(msg=""):
    print(msg, flush=True)


def die(msg, code=2):
    print("lab-ca: " + msg, file=sys.stderr, flush=True)
    sys.exit(code)


def find_openssl():
    for p in OPENSSL_CANDIDATES:
        if os.access(p, os.X_OK):
            v = subprocess.run([p, "version"], capture_output=True, text=True).stdout
            if v.startswith("OpenSSL 3"):
                return p
    die("OpenSSL 3 not found at " + " or ".join(OPENSSL_CANDIDATES))


def ossl(args, secret=None, interactive=False):
    """Run openssl. A secret goes through a pipe; "{fd}" in args becomes its file descriptor."""
    args = [str(a) for a in args]  # before .replace below: on a Path, .replace() would rename the file
    fds = ()
    if secret is not None:
        r, w = os.pipe()
        os.write(w, (secret + "\n").encode())
        os.close(w)
        args = [a.replace("{fd}", str(r)) for a in args]
        fds = (r,)
    try:
        res = subprocess.run([OPENSSL] + args, pass_fds=fds, text=True,
                             stdin=None if interactive else subprocess.DEVNULL,
                             capture_output=not interactive)
    finally:
        for fd in fds:
            os.close(fd)
    if res.returncode != 0:
        detail = "" if interactive else (res.stderr or res.stdout or "").strip()
        die(f"openssl {args[0]} failed (exit {res.returncode})" + (":\n" + detail if detail else ""))
    return "" if interactive else res.stdout


# ---------------------------------------------------------------- Keychain

def kc_exists():
    r = subprocess.run(["security", "find-generic-password", "-a", KC_ACCOUNT, "-s", KC_SERVICE],
                       capture_output=True)
    return r.returncode == 0


def kc_store(secret):
    # Sent on the stdin of "security -i", so the secret is never on a command line.
    cmd = f"add-generic-password -a {KC_ACCOUNT} -s {KC_SERVICE} -l {KC_SERVICE} -w {secret}\n"
    subprocess.run(["security", "-i"], input=cmd, capture_output=True, text=True)


def kc_read():
    r = subprocess.run(["security", "find-generic-password", "-a", KC_ACCOUNT, "-s", KC_SERVICE, "-w"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        die(f"the root key passphrase is not in the login Keychain (item {KC_SERVICE})")
    return r.stdout.rstrip("\n")


def kc_delete():
    subprocess.run(["security", "delete-generic-password", "-a", KC_ACCOUNT, "-s", KC_SERVICE],
                   capture_output=True)


# ---------------------------------------------------------------- helpers

def hosts():
    """tools/lab-hosts: name -> [addresses]."""
    m = {}
    for raw in HOSTS_FILE.read_text().splitlines():
        parts = raw.split("#", 1)[0].split()
        if len(parts) >= 2:
            ip = str(ipaddress.ip_address(parts[0]))
            for name in parts[1:]:
                m.setdefault(name.lower(), []).append(ip)
    return m


def check_name(name):
    name = name.lower()
    if not NAME_RE.match(name):
        die(f"{name!r}: names must end in .lab.internal")
    return name


def need_root():
    if not (ROOT_KEY.exists() and ROOT_CRT.exists()):
        die(f"no root in {ROOT_DIR}; run: lab-ca init")


def cert_info(path):
    out = ossl(["x509", "-in", path, "-noout", "-subject", "-serial", "-startdate", "-enddate",
                "-fingerprint", "-sha256", "-ext", "subjectAltName"])
    info, lines = {}, out.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif line.startswith("serial="):
            info["serial"] = line.split("=", 1)[1].strip().lower()
        elif line.startswith("notBefore="):
            info["not_before"] = utc_of(line.split("=", 1)[1])
        elif line.startswith("notAfter="):
            info["not_after"] = utc_of(line.split("=", 1)[1])
        elif "Fingerprint=" in line:
            info["sha256"] = line.split("=", 1)[1].strip()
        elif "Subject Alternative Name" in line and i + 1 < len(lines):
            info["san"] = lines[i + 1].strip()
    return info


def utc_of(openssl_date):
    return datetime.datetime.fromtimestamp(ssl.cert_time_to_seconds(openssl_date.strip()), datetime.timezone.utc)


def days_left(when):
    return (when - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400


def index_add(info, name, san, status):
    now = datetime.datetime.now(datetime.timezone.utc)
    with open(INDEX, "a") as f:
        f.write(f"{info['serial']}\t{name}\t{info['not_after']:%Y-%m-%dT%H:%M:%SZ}\t{san}\t{info['sha256']}\t"
                f"{now:%Y-%m-%dT%H:%M:%SZ}\t{status}\n")


def key_on_mac(name, serial):
    """True when this row's certificate is the current one and its private key is on the Mac."""
    crt, key = (ROOT_CRT, ROOT_KEY) if name == "root" else (ISSUED / name / "cert.pem", ISSUED / name / "key.pem")
    return key.exists() and crt.exists() and cert_info(crt)["serial"] == serial


def is_client(crt):
    """True when the certificate's extended key usage is TLS client authentication."""
    out = ossl(["x509", "-in", crt, "-noout", "-ext", "extendedKeyUsage"])
    return "TLS Web Client Authentication" in out


def check_csr(csr, name):
    """A request made elsewhere: its signature must verify, its subject must be exactly CN=name, and its
    key must be RSA of at least 2048 bits or EC. Only the public key is taken from it: subject and
    extensions are set here (x509 -req does not copy the request's extensions)."""
    ossl(["req", "-in", csr, "-noout", "-verify"])
    subj = ossl(["req", "-in", csr, "-noout", "-subject", "-nameopt", "RFC2253"]).strip()
    if subj != f"subject=CN={name}":
        die(f"the request's subject is {subj!r}, expected 'subject=CN={name}'; nothing signed")
    text = ossl(["req", "-in", csr, "-noout", "-text"])
    m = re.search(r"Public-Key: \((\d+) bit\)", text)
    bits = int(m.group(1)) if m else 0
    if "rsaEncryption" in text and bits < 2048:
        die(f"the request's RSA key is {bits} bits; at least 2048 needed; nothing signed")
    if "rsaEncryption" not in text and "id-ecPublicKey" not in text:
        die("the request's key is neither RSA nor EC; nothing signed")
    return bits


def tmpfile(text):
    f = tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False)
    f.write(text)
    f.close()
    return f.name


# ---------------------------------------------------------------- commands

def cmd_init(_):
    if ROOT_KEY.exists() or ROOT_CRT.exists():
        die(f"a root already exists in {ROOT_DIR}")
    if kc_exists():
        die(f"Keychain item {KC_SERVICE} exists but there is no root key. If it is a leftover, remove it:\n"
            f"  security delete-generic-password -a {KC_ACCOUNT} -s {KC_SERVICE}")
    os.umask(0o077)
    for d in (CA_DIR, ROOT_DIR, ISSUED, EXPORT):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        d.chmod(0o700)
    secret = secrets.token_hex(32)
    kc_store(secret)
    ok = kc_read() == secret
    del secret  # from here on, the passphrase is read from the Keychain each time it is needed
    if not ok:
        kc_delete()
        die("Keychain read-back did not match; nothing created")
    cnf = tmpfile(ROOT_CNF)
    try:
        ossl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-aes-256-cbc",
              "-pass", "fd:{fd}", "-out", ROOT_KEY], secret=kc_read())
        ROOT_KEY.chmod(0o400)
        ossl(["req", "-x509", "-new", "-key", ROOT_KEY, "-passin", "fd:{fd}", "-sha256",
              "-days", ROOT_DAYS, "-subj", ROOT_SUBJECT, "-config", cnf, "-extensions", "v3_ca",
              "-out", ROOT_CRT], secret=kc_read())
        ROOT_CRT.chmod(0o644)
    except BaseException:
        for p in (ROOT_KEY, ROOT_CRT):
            if p.exists():
                p.chmod(0o600)
                p.unlink()
        kc_delete()
        raise
    finally:
        os.unlink(cnf)
    i = cert_info(ROOT_CRT)
    if not INDEX.exists():  # keep the history of earlier roots and certificates
        INDEX.write_text(INDEX_HEADER)
    INDEX.chmod(0o600)
    index_add(i, "root", f"nameConstraints: {NAME_CONSTRAINTS_TXT}", "active")
    say(f"init: root created in {ROOT_DIR}")
    say(f"  subject     {i['subject']}")
    say(f"  name constraints (critical): permitted {NAME_CONSTRAINTS_TXT}")
    say(f"  valid until {i['not_after']:%Y-%m-%d %H:%M} UTC ({ROOT_DAYS} days)")
    say(f"  sha256      {i['sha256']}")
    say(f"  key         {ROOT_KEY} (RSA 3072, AES-256 encrypted, mode 400)")
    say(f"  passphrase  login Keychain, item {KC_SERVICE} (not shown)")
    say("  not added to any macOS trust store")
    return 0


def cmd_issue(a):
    need_root()
    name = check_name(a.name)
    if a.client:
        if a.ip:
            die("--ip is for server certificates; a client certificate names only NAME")
        ips = []
    else:
        ips = a.ip or hosts().get(name)
        if not ips:
            die(f"no address for {name}: add it to {HOSTS_FILE} or pass --ip")
        ips = [str(ipaddress.ip_address(x)) for x in ips]
    d = ISSUED / name
    key, csr, crt = d / "key.pem", d / "csr.pem", d / "cert.pem"
    if crt.exists():
        die(f"{name} is already issued ({crt}); see: lab-ca list")
    os.umask(0o077)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    if a.csr:
        bits = check_csr(a.csr, name)
        csr.write_bytes(Path(a.csr).read_bytes())
        key_txt = f"not on this Mac (made where it is used; request key {bits} bits)"
    else:
        ossl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key])
        key.chmod(0o400)
        ossl(["req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", csr])
        key_txt = f"{key} (RSA 2048, mode 400)"
    san = ", ".join([f"DNS:{name}"] + [f"IP:{ip}" for ip in ips])
    kind, section, purpose = (("client", "v3_client", "sslclient") if a.client
                              else ("server", "v3_server", "sslserver"))
    ext = tmpfile((CLIENT_EXT if a.client else SERVER_EXT).format(san=san))
    serial = secrets.randbits(127) or 1
    try:
        ossl(["x509", "-req", "-in", csr, "-CA", ROOT_CRT, "-CAkey", ROOT_KEY, "-passin", "fd:{fd}",
              "-set_serial", hex(serial), "-days", SERVER_DAYS, "-sha256",
              "-extfile", ext, "-extensions", section, "-out", crt], secret=kc_read())
    finally:
        os.unlink(ext)
        csr.unlink()
    crt.chmod(0o644)
    ossl(["verify", "-CAfile", ROOT_CRT, "-x509_strict", "-purpose", purpose, crt])
    i = cert_info(crt)
    index_add(i, name, i["san"], "issued" if kind == "server" else "issued (client)")
    say(f"issue: {name} ({kind} certificate, extended key usage {'clientAuth' if a.client else 'serverAuth'} only)")
    say(f"  serial      {i['serial']}")
    say(f"  SAN         {i['san']}")
    say(f"  valid until {i['not_after']:%Y-%m-%d %H:%M} UTC ({SERVER_DAYS} days)")
    say(f"  sha256      {i['sha256']}")
    say(f"  files       {crt} (644); key {key_txt}")
    say(f"  chain check against the root, purpose {purpose}: OK")
    return 0


def cmd_list(_):
    if not INDEX.exists():
        die("no index yet; run: lab-ca init")
    rows = [r.split("\t") for r in INDEX.read_text().splitlines()[1:] if r.strip()]
    say(f"{'name':<22} {'serial':<40} {'expires (UTC)':<17} {'days':>5}  {'key on Mac':<10} status")
    for serial, name, not_after, _san, _fp, _issued, status in rows:
        exp = datetime.datetime.strptime(not_after, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        key = "yes" if key_on_mac(name, serial) else "no"
        say(f"{name:<22} {serial:<40} {exp:%Y-%m-%d %H:%M} {days_left(exp):>5.0f}  {key:<10} {status}")
    return 0


def cmd_verify(a):
    need_root()
    name = check_name(a.name)
    if a.live:
        return verify_live(name, a.trust, a.as_name, a.port)
    crt, key = ISSUED / name / "cert.pem", ISSUED / name / "key.pem"
    if not crt.exists():
        die(f"{name} has not been issued")
    purpose = "sslclient" if is_client(crt) else "sslserver"
    r = subprocess.run([OPENSSL, "verify", "-CAfile", ROOT_CRT, "-x509_strict", "-purpose", purpose, crt],
                       capture_output=True, text=True)
    i = cert_info(crt)
    say(f"verify: {name} (certificate file, purpose {purpose})")
    say(f"  chain       {'OK' if r.returncode == 0 else 'FAILED: ' + (r.stderr or r.stdout).strip()}")
    say(f"  SAN         {i['san']}   name listed: {'yes' if f'DNS:{name}' in i['san'] else 'NO'}")
    say(f"  valid until {i['not_after']:%Y-%m-%d %H:%M} UTC ({days_left(i['not_after']):.0f} days left)")
    if key.exists():
        pub_key = ossl(["pkey", "-in", key, "-pubout"])
        pub_crt = ossl(["x509", "-in", crt, "-noout", "-pubkey"])
        say(f"  key file    present; matches the certificate: {'yes' if pub_key == pub_crt else 'NO'}")
    else:
        say("  key file    not on this Mac")
    return 0 if r.returncode == 0 and f"DNS:{name}" in i["san"] else 1


def verify_live(name, trust, as_name, port):
    addrs = hosts().get(name)
    if not addrs:
        die(f"{name} is not in {HOSTS_FILE}")
    addr, expect = addrs[0], (as_name or name).lower()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # verifies the chain and the name
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if trust == "lab":
        ctx.load_verify_locations(cafile=str(ROOT_CRT))
        trust_txt = f"lab root only ({ROOT_CRT})"
    else:
        ctx.load_default_certs()
        trust_txt = "Python's default trust store (lab root not in it)"
    say(f"verify --live: connect {addr}:{port} ({name}), expect name {expect}")
    say(f"  trust       {trust_txt}")
    try:
        with socket.create_connection((addr, port), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=expect) as t:
                cert = t.getpeercert()
                version, (cipher, _proto, bits) = t.version(), t.cipher()
    except ssl.SSLCertVerificationError as e:
        say(f"  RESULT      VERIFY FAILED: {e.verify_message} (code {e.verify_code})")
        return 1
    except (OSError, ssl.SSLError) as e:
        say(f"  RESULT      cannot connect: {e}")
        return 2
    san = ", ".join(f"{k}:{v}" for k, v in cert.get("subjectAltName", ()))
    exp = datetime.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), datetime.timezone.utc)
    say(f"  TLS         {version}, {cipher} ({bits}-bit)" + ("   BELOW TLS 1.2" if version in ("TLSv1", "TLSv1.1") else ""))
    say(f"  server cert serial {cert.get('serialNumber', '?').lower()}, SAN {san}")
    say(f"  valid until {exp:%Y-%m-%d %H:%M} UTC ({days_left(exp):.0f} days left)")
    say("  RESULT      verified: chain to the lab root, name matches")
    return 0


def cmd_export(a):
    need_root()
    name = check_name(a.name)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        die("run export-p12 in your own terminal: openssl asks you for a one-time export password there")
    key, crt = ISSUED / name / "key.pem", ISSUED / name / "cert.pem"
    if not crt.exists():
        die(f"{name} has not been issued")
    if not key.exists():
        die(f"the private key of {name} is no longer on this Mac")
    out = EXPORT / f"{name}.p12"
    if out.exists():
        die(f"{out} already exists; delete it first")
    os.umask(0o077)
    EXPORT.mkdir(mode=0o700, parents=True, exist_ok=True)
    say(f"export-p12: {name}")
    say("  openssl now asks for an export password, twice. Make up a new one for this file only.")
    say("  You will type it once more on the FortiGate's import page. It is not saved anywhere.")
    ossl(["pkcs12", "-export", "-inkey", key, "-in", crt, "-certfile", ROOT_CRT, "-name", name, "-out", out]
         + (["-legacy"] if a.legacy else []), interactive=True)
    out.chmod(0o600)
    say(f"  written     {out} (mode 600, {'legacy 3DES' if a.legacy else 'AES-256'} encryption)")
    say("  It holds the private key. It is deleted after the FortiGate import is verified.")
    return 0


def cmd_bundle(a):
    """Certificate followed by its key in one file, for servers that read both from one path
    (Splunk's management port, server.conf [sslConfig] serverCert). Stays next to the key, mode 400."""
    name = check_name(a.name)
    key, crt = ISSUED / name / "key.pem", ISSUED / name / "cert.pem"
    out = ISSUED / name / "bundle.pem"
    if not crt.exists():
        die(f"{name} has not been issued")
    if not key.exists():
        die(f"the private key of {name} is no longer on this Mac")
    pub_crt = ossl(["x509", "-in", crt, "-noout", "-pubkey"])
    pub_key = ossl(["pkey", "-in", key, "-pubout"])
    if pub_crt.strip() != pub_key.strip():
        die(f"{key} does not belong to {crt}; nothing written")
    if out.exists() and out.stat().st_mtime >= max(crt.stat().st_mtime, key.stat().st_mtime):
        say(f"bundle: {out} is already up to date")
        return 0
    os.umask(0o077)
    if out.exists():
        out.chmod(0o600)
    out.write_bytes(crt.read_bytes().rstrip(b"\n") + b"\n" + key.read_bytes())
    out.chmod(0o400)
    info = cert_info(crt)
    say(f"bundle: {name}")
    say(f"  written     {out} (mode 400): certificate, then its private key (key checked against the certificate)")
    say(f"  certificate serial {info['serial']}, expires {info['not_after']}")
    say("  It holds the private key: it stays in ~/VMs/lab-ca, outside the repo, and is only mounted read-only.")
    return 0


def main():
    global OPENSSL
    p = argparse.ArgumentParser(prog="lab-ca", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    s = sub.add_parser("issue")
    s.add_argument("name")
    s.add_argument("--ip", action="append")
    s.add_argument("--client", action="store_true", help="client certificate: clientAuth only, SAN = NAME")
    s.add_argument("--csr", help="sign this request instead of making a key on the Mac")
    sub.add_parser("list")
    s = sub.add_parser("verify")
    s.add_argument("name")
    s.add_argument("--live", action="store_true")
    s.add_argument("--trust", choices=["lab", "system"], default="lab")
    s.add_argument("--as", dest="as_name")
    s.add_argument("--port", type=int, default=443)
    s = sub.add_parser("export-p12")
    s.add_argument("name")
    s.add_argument("--legacy", action="store_true", help="3DES encryption, for importers that reject AES")
    s = sub.add_parser("bundle")
    s.add_argument("name")
    a = p.parse_args()
    OPENSSL = find_openssl()
    return {"init": cmd_init, "issue": cmd_issue, "list": cmd_list, "verify": cmd_verify,
            "export-p12": cmd_export, "bundle": cmd_bundle}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
