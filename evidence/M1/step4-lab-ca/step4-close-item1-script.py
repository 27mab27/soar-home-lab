"""Step 4 closing, item 1: console fingerprint -> session-only pin -> right-pin test.

The pin is held in this process only. tools/lab-pins is read before and after and must not change.
Nothing secret is sent: the only request is HEAD /login with no credentials, and only after the pin matches.
"""
import hashlib, os, subprocess, sys

REPO = "~/Learning SOAR with hands-on labs/soar-home-lab"
sys.path.insert(0, os.path.join(REPO, "tools"))
import labtls

NAME = "fgt.lab.internal"
OPENSSL = "/usr/local/opt/openssl@3/bin/openssl"
# From the user's console: get vpn certificate local details -> Fortinet_GUI_Server
CONSOLE_FP = "7D:B5:1C:55:A3:7D:F3:A5:F2:3E:4F:4C:BF:8E:F8:DC:ED:6B:E2:0F:25:25:A9:CB:E5:27:EF:E3:7B:7B:01:FE"
CONSOLE_VALID_FROM = "2026-12-16 19:29:46"

results = {}


def pins_file_digest():
    with open(labtls.PINS_FILE, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


print(f"lab-pins entry for {NAME} before: {labtls.load_pins().get(NAME, '(none)')}")
pins_before = pins_file_digest()

# 1a. what the FortiGate presents now, compared with the console
der = labtls.presented_certificate(NAME)
observed_fp = labtls.cert_sha256(der)
nb = labtls.cert_not_before(der)
print("=== 1a. console fingerprint vs the certificate presented now")
print(f"  console   Fortinet_GUI_Server  {CONSOLE_FP}   valid from {CONSOLE_VALID_FROM}")
print(f"  presented                      {observed_fp}   valid from {labtls._utc(nb)}")
results["1a fingerprint match"] = observed_fp == CONSOLE_FP
print(f"[1a] {'PASS: identical' if results['1a fingerprint match'] else 'FAIL: different'}")
if not results["1a fingerprint match"]:
    sys.exit("stop: the presented certificate is not the one on the console; no pin set")

# 1b. key extraction agrees with openssl (independent implementation)
pem = subprocess.run([OPENSSL, "x509", "-inform", "DER", "-pubkey", "-noout"],
                     input=der, capture_output=True, check=True).stdout
spki = subprocess.run([OPENSSL, "pkey", "-pubin", "-outform", "DER"],
                      input=pem, capture_output=True, check=True).stdout
import base64
openssl_pin = "sha256//" + base64.b64encode(hashlib.sha256(spki).digest()).decode()
session_pin = labtls.key_pin(der)
print("=== 1b. key pin of the console-verified certificate")
print(f"  labtls   {session_pin}")
print(f"  openssl  {openssl_pin}")
results["1b extraction agrees"] = session_pin == openssl_pin
print(f"[1b] {'PASS' if results['1b extraction agrees'] else 'FAIL'}")

session_pins = {NAME: session_pin}  # THIS session only: in memory, never written to lab-pins
print(f"session pin (memory only): {NAME} {session_pin}")

# 1c. right pin: the real FortiGate
print("=== 1c. right pin: pinned TLS to the real FortiGate")
try:
    t = labtls.pinned_socket(NAME, pins=session_pins)
    with t:
        cipher, _, bits = t.cipher()
        fp_on_pinned = labtls.cert_sha256(t.getpeercert(binary_form=True))
        print(f"  connected to {t.getpeername()[0]}:443, TLS {t.version()}, {cipher} ({bits}-bit)")
        print(f"  certificate on the pinned connection {fp_on_pinned}")
    c = labtls.PinnedHTTPSConnection(NAME, pins=session_pins)
    c.request("HEAD", "/login")  # no credentials, no extra headers
    r = c.getresponse()
    print(f"  over the pinned connection: HEAD /login -> HTTP {r.status} {r.reason} (no credentials sent)")
    c.close()
    results["1c right pin"] = fp_on_pinned == CONSOLE_FP
    print(f"[1c] {'PASS: pin matched, connection allowed' if results['1c right pin'] else 'FAIL'}")
except (labtls.PinError, OSError) as e:
    results["1c right pin"] = False
    print(f"[1c] FAIL: {type(e).__name__}: {e}")

# 1d. control: the same session pin with one character changed must be refused
print("=== 1d. control: session pin with one character changed (memory only)")
body = session_pin[len("sha256//"):]
wrong = "sha256//" + ("A" if body[0] != "A" else "B") + body[1:]
try:
    labtls.pinned_socket(NAME, pins={NAME: wrong}).close()
    results["1d wrong pin refused"] = False
    print("[1d] FAIL: connection allowed with a wrong pin")
except labtls.PinError as e:
    results["1d wrong pin refused"] = True
    print(f"[1d] PASS: refused: {str(e).splitlines()[0]}")

# lab-pins untouched
pins_after = pins_file_digest()
results["lab-pins unchanged"] = pins_before == pins_after and NAME not in labtls.load_pins()
print(f"lab-pins entry for {NAME} after: {labtls.load_pins().get(NAME, '(none)')}; "
      f"file unchanged: {pins_before == pins_after}")

print("item 1 summary: " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in results.items()))
sys.exit(0 if all(results.values()) else 1)
