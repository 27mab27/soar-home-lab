"""Signature size of the presented FortiGate certificate, read two ways. Sends nothing."""
import os, subprocess, sys
sys.path.insert(0, "~/Learning SOAR with hands-on labs/soar-home-lab/tools")
import labtls

OPENSSL = "/usr/local/opt/openssl@3/bin/openssl"
der = labtls.presented_certificate("fgt.lab.internal")
print(f"certificate SHA-256 {labtls.cert_sha256(der)}")

# way 1: walk the DER ourselves. Certificate ::= SEQUENCE { tbs, signatureAlgorithm, signatureValue BIT STRING }
_, s, e = labtls._tlv(der, 0)
i, parts = s, []
while i < e:
    tag, vs, ve = labtls._tlv(der, i)
    parts.append((tag, vs, ve))
    i = ve
tag, vs, ve = parts[2]
assert tag == 0x03, "third element is not a BIT STRING"
sig = der[vs + 1:ve]  # first byte = number of unused bits
print(f"way 1 (DER walk): signatureValue BIT STRING, unused bits {der[vs]}, {len(sig)} bytes = {len(sig) * 8} bits")

# way 2: openssl asn1parse, last BIT STRING at depth 1
out = subprocess.run([OPENSSL, "asn1parse", "-inform", "DER"], input=der,
                     capture_output=True, check=True).stdout.decode()
d1 = [l for l in out.splitlines() if ":d=1 " in l]
print("way 2 (openssl asn1parse, top-level elements):")
for l in d1:
    print("   " + l.strip())
