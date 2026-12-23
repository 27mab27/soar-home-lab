"""Helpers for M2 session 1 tests: Splunk REST over 127.0.0.1:8089, verified against the lab root and the
name splunk.lab.internal. The admin password is read from the login Keychain and never printed."""
import base64, http.client, json, os, socket, ssl, subprocess, urllib.parse
ROOT = os.path.expanduser("~/VMs/lab-ca/root/root.crt")
def _ctx():
    c = ssl.create_default_context(cafile=ROOT); c.minimum_version = ssl.TLSVersion.TLSv1_2; return c
def _auth():
    pw = subprocess.run(["security", "find-generic-password", "-s", "soar-lab-splunk-admin", "-a", "admin", "-w"],
                        capture_output=True, text=True).stdout.rstrip("\n")
    return "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()
def rest(method, path, params=None, timeout=60):
    c = http.client.HTTPSConnection("127.0.0.1", 8089, timeout=timeout)
    c.sock = _ctx().wrap_socket(socket.create_connection(("127.0.0.1", 8089), timeout=timeout), server_hostname="splunk.lab.internal")
    body = urllib.parse.urlencode(params or {}) if method == "POST" else None
    if method == "GET" and params: path += "?" + urllib.parse.urlencode(params)
    c.request(method, path, body=body, headers={"Authorization": _auth(), "Content-Type": "application/x-www-form-urlencoded"})
    r = c.getresponse(); data = r.read().decode(); c.close()
    return r.status, data
def search(spl, earliest="-24h", latest="now"):
    """Run a search with export; return the list of result rows (dicts)."""
    st, data = rest("POST", "/services/search/jobs/export", {"search": spl if spl.lstrip().startswith("|") else "search " + spl,
                    "output_mode": "json", "earliest_time": earliest, "latest_time": latest}, timeout=120)
    if st != 200: raise RuntimeError(f"search HTTP {st}: {data[:200]}")
    rows = []
    for line in data.splitlines():
        if line.strip():
            o = json.loads(line)
            if "result" in o: rows.append(o["result"])
    return rows
def splunkd_log_since(ts_prefix_regex, pattern):
    r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "bash", "-c",
                        f"grep -E '{pattern}' /opt/splunk/var/log/splunk/splunkd.log | grep -E '{ts_prefix_regex}'"],
                       capture_output=True, text=True)
    return r.stdout

import re as _re
def mask(text):
    """Hide the FortiGate serial (it is also its hostname and devid) in anything printed."""
    return _re.sub(r"FGVM[A-Z0-9_]+", "<serial>", str(text))
