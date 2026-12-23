"""Step 4 rebuild (reviewer decision): destroy the unconstrained root, rebuild with nameConstraints,
reissue, constraint test. Uses lab_ca's own functions so secrets are handled the same way."""
import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, "~/Learning SOAR with hands-on labs/soar-home-lab/tools/lab-ca")
import lab_ca as L

L.OPENSSL = L.find_openssl()
LABCA = "~/Learning SOAR with hands-on labs/soar-home-lab/tools/lab-ca/lab-ca"
SCRATCH = "<scratch>"
NAMES = ["fgt.lab.internal", "splunk.lab.internal"]


def sh(*args):
    r = subprocess.run(list(args), capture_output=True, text=True)
    print((r.stdout + r.stderr).rstrip())
    return r.returncode


print("=== 1. old root and certificates, before destruction")
old_root = L.cert_info(L.ROOT_CRT)
print(f"old root serial {old_root['serial']}, sha256 {old_root['sha256']}, no name constraints")
for n in NAMES:
    i = L.cert_info(L.ISSUED / n / "cert.pem")
    print(f"old {n}: serial {i['serial']}")

print("\n=== 2. destroy old root key + certificate, both old certificates + keys, old Keychain item")
victims = [L.ROOT_KEY, L.ROOT_CRT] + [L.ISSUED / n / f for n in NAMES for f in ("key.pem", "cert.pem")]
for p in victims:
    p.unlink()
    print(f"deleted {str(p).replace(str(L.Path.home()), '~')}: {'GONE' if not p.exists() else 'STILL THERE'}")
L.kc_delete()
print(f"Keychain item {L.KC_SERVICE}: {'still there' if L.kc_exists() else 'removed'}")

print("\n=== 3. index: mark old entries superseded")
rows = L.INDEX.read_text().splitlines()
out = [rows[0]]
for r in rows[1:]:
    f = r.split("\t")
    if f[-1] in ("issued", "active"):
        f[-1] = "superseded"
    out.append("\t".join(f))
L.INDEX.write_text("\n".join(out) + "\n")
L.index_add(old_root, "root", "no name constraints", "superseded")
print(L.INDEX.read_text().rstrip())

print("\n=== 4. new root (with name constraints) and reissue")
for args in (["init"], ["issue", NAMES[0]], ["issue", NAMES[1]], ["list"], ["verify", NAMES[0]], ["verify", NAMES[1]]):
    rc = sh(LABCA, *args)
    print(f"[{' '.join(args)} exit={rc}]\n")

print("=== 5. root extensions")
sh(L.OPENSSL, "x509", "-in", str(L.ROOT_CRT), "-noout", "-ext", "basicConstraints,keyUsage,nameConstraints")

print("\n=== 6. constraint test: throwaway certificates signed by the new root (never in the index)")
tmp = tempfile.mkdtemp(dir=SCRATCH, prefix="nc-test-")
os.chmod(tmp, 0o700)
cases = [("outside.example.com", "DNS:outside.example.com", "required by the brief"),
         ("ip-outside.lab.internal", "DNS:ip-outside.lab.internal, IP:8.8.8.8", "extra: lab name, outside IP")]
for cn, san, why in cases:
    key, csr, crt = (os.path.join(tmp, f"{cn}.{x}") for x in ("key", "csr", "crt"))
    L.ossl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key])
    L.ossl(["req", "-new", "-key", key, "-subj", f"/CN={cn}", "-out", csr])
    ext = L.tmpfile(L.SERVER_EXT.format(san=san))
    try:
        L.ossl(["x509", "-req", "-in", csr, "-CA", L.ROOT_CRT, "-CAkey", L.ROOT_KEY, "-passin", "fd:{fd}",
                "-set_serial", "0x1d", "-days", "1", "-sha256", "-extfile", ext, "-extensions", "v3_server",
                "-out", crt], secret=L.kc_read())
    finally:
        os.unlink(ext)
    print(f"[{cn}] SAN {san} ({why}); signing succeeded (constraints are enforced by the verifier)")
    rc = sh(L.OPENSSL, "verify", "-CAfile", str(L.ROOT_CRT), "-x509_strict", "-purpose", "sslserver", crt)
    print(f"[{cn}] chain verification exit={rc}: {'FAILED as required' if rc != 0 else 'PASSED - CONSTRAINT NOT ENFORCED'}\n")
shutil.rmtree(tmp)
print(f"throwaway folder deleted: {'yes' if not os.path.exists(tmp) else 'NO'}")
