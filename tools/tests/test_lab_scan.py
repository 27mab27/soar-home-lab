"""Tests for tools/secret-scan/scan.py. Every sample is built at run time from pieces, so this file
contains no string that the scanner would flag. Touches only a temporary folder.

usage: python3 -I tools/tests/test_lab_scan.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

SCAN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "secret-scan", "scan.py")
results = []

# one fake sample per generic rule (rule name -> text); obviously not real values
SAMPLES = {
    "private-key-block": "-----BEGIN " + "PRIVATE KEY-----",
    "aws-access-key-id": "AKIA" + "Z" * 16,
    "github-token": "ghp_" + "a" * 36,
    "github-fine-grained-token": "github_pat_" + "a" * 60,
    "slack-token": "xoxb-" + "1" * 12,
    "google-api-key": "AIza" + "b" * 35,
    "anthropic-api-key": "sk-ant-" + "c" * 24,
    "openai-api-key": "sk-" + "proj-" + "d" * 40,
    "stripe-live-key": "sk_live_" + "e" * 24,
    "jwt": "eyJ" + "f" * 12 + ".eyJ" + "g" * 12 + "." + "h" * 12,
    "bearer-token": "Authorization: Bear" + "er " + "i" * 30,
    "url-credentials": "https://user" + ":fakepass" + "@example.invalid/",
    "password-assignment": "pass" + 'word = "' + "j" * 12 + '"',
    "splunk-password-literal": "SPLUNK_PASS" + "WORD=" + "k" * 10,
    "docker-auth": '"au' + 'th": "' + "l" * 24 + '"',
    "fortigate-serial": "FGVM" + "EV" + "0" * 10,
    "fortios-enc-secret": "set password EN" + "C " + "m" * 30,
    "fortios-sh2-hash": "SH" + "2" + "n" * 44,
    "splunk-licence-signature": "<signa" + "ture>" + "o" * 50,
    "home-path": "/Us" + "ers/someone/notes.txt",
    "macos-temp-path": "/var/fol" + "ders/ab/cdefgh0123456789/T/tmpx/file.txt",
    "claude-scratch-path": "/private/tmp/clau" + "de-501/s/1234/scratchpad/x.txt",
    "cgnat-address": "10" + "0.100.1.2",
}
# text that looks close but must NOT be flagged
CLEAN = "\n".join([
    'SPLUNK_PASSWORD: ${SPLUNK_PASSWORD:?set it from the Keychain}',
    'print(f"docker inspect has SPLUNK_PASSWORD: {bool(shown)}")',
    'headers = {"Authorization": f"Bearer {token}"}',
    "set password <a long random password you don't keep>",
    "hostname FGVMEV<serial>",
    "path ~/VMs/m1-evidence and /Users/Shared/x",
    "a temporary file under <tmp>/tmpx and /var/log/syslog",
    "address 192.168.64.1 and 10.77.20.10",
])


def report(name, ok, detail):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


def run(args, cwd, env):
    r = subprocess.run([sys.executable, "-I", SCAN, *args], cwd=cwd, env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def main():
    tmp = tempfile.mkdtemp(prefix="lab-scan-test-")
    try:
        files = os.path.join(tmp, "files")
        os.makedirs(files)
        for rule, text in SAMPLES.items():
            with open(os.path.join(files, f"{rule}.txt"), "w") as f:
                f.write(f"line one\n{text}\n")
        open(os.path.join(files, "bundle.p12"), "w").write("not really a keystore\n")
        personal = os.path.join(tmp, "personal.rules")
        with open(personal, "w") as f:
            f.write("fake-person = (?i)jane\\.example\n")
        env = dict(os.environ, LAB_SCAN_PERSONAL=personal)

        # G1: each generic rule fires on its own sample, at line 2
        code, out = run([files], tmp, env)
        missing = [r for r in SAMPLES if f"HIT  {r}  " not in out or f"{r}.txt:2" not in out]
        report("G1 every generic rule fires", code == 1 and not missing,
               f"exit {code}; {len(SAMPLES) - len(missing)}/{len(SAMPLES)} rules hit at the right line"
               + (f"; missing {missing}" if missing else ""))
        report("G2 key-store file name", "HIT  pkcs12-or-keystore-name  " in out, "bundle.p12 flagged by name")

        # G3: the matched text is never printed
        leaked = [r for r, t in SAMPLES.items() if t in out]
        report("G3 no matched text in the output", not leaked, f"samples found in output: {leaked or 'none'}")

        # G4: near misses are not flagged
        clean = os.path.join(tmp, "clean")
        os.makedirs(clean)
        open(os.path.join(clean, "clean.txt"), "w").write(CLEAN + "\n")
        code, out = run([clean], tmp, env)
        report("G4 near misses pass", code == 0, f"exit {code}; " + out.strip().splitlines()[-1])

        # P1: personal rule fires and is labelled; P2: --personal without the file refuses to scan
        open(os.path.join(clean, "person.txt"), "w").write("contact Jane.Example today\n")
        code, out = run([clean], tmp, env)
        report("P1 personal rule", code == 1 and "HIT  fake-person [personal]  " in out and "Jane.Example" not in out,
               f"exit {code}; labelled [personal], value not printed")
        code, out = run(["--personal", clean], tmp, dict(env, LAB_SCAN_PERSONAL=os.path.join(tmp, "none")))
        report("P2 --personal needs the file", code == 2 and "Nothing was scanned" in out, f"exit {code}")

        # H1/H2: staged mode, as the pre-commit hook runs it
        repo = os.path.join(tmp, "repo")
        os.makedirs(repo)
        genv = dict(env, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        subprocess.run(["git", "init", "-q", repo], check=True, env=genv)
        open(os.path.join(repo, "ok.txt"), "w").write("nothing here\n")
        subprocess.run(["git", "add", "ok.txt"], cwd=repo, check=True, env=genv)
        code, _ = run(["--staged"], repo, genv)
        report("H1 staged clean file", code == 0, f"exit {code}")
        open(os.path.join(repo, "bad.txt"), "w").write(SAMPLES["github-token"] + "\n")
        subprocess.run(["git", "add", "bad.txt"], cwd=repo, check=True, env=genv)
        code, out = run(["--staged"], repo, genv)
        report("H2 staged secret refused", code == 1 and "HIT  github-token  staged bad.txt:1" in out, f"exit {code}")
    finally:
        shutil.rmtree(tmp)
    print("RESULT: " + ("pass" if all(results) else "FAIL"))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
