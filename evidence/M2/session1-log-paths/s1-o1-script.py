"""M2 session 1, test O1: from the Mac, connections to 192.168.64.1:9997 without the victim's certificate
must be refused, and nothing may reach lab_victim. Calls lab-session check first (M2 rule).
The forwarder on the victim is NOT running during this test, so lab_victim should not change at all."""
import sys, os, ssl, socket, time, datetime, secrets
repo = sys.argv[1]
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, os.path.dirname(__file__))
import lab_session as L, s1lib as S
H = os.path.expanduser("~/VMs/lab-ca")
now = lambda: datetime.datetime.now(datetime.timezone.utc)
print(f"== O1 at {now():%Y-%m-%dT%H:%M:%SZ}")
rc = L.check(); print(f"check exit {rc}")
if rc != 0: sys.exit("check failed: test not run")
code, out = L.guest_exec("m1-victim", "pgrep -a splunkd || echo 'forwarder not running'")
print("victim:", out.strip())
marker = "O1MARK" + secrets.token_hex(6)
print(f"marker sent after any handshake: {marker}")
before = S.rest("GET", "/services/data/indexes/lab_victim", {"output_mode": "json"})[1]
import json; cnt0 = json.loads(before)["entry"][0]["content"]["totalEventCount"]
t_start = time.time()

def attempt(label, certfile=None, keyfile=None, plain=False):
    s = socket.create_connection(("192.168.64.1", 9997), timeout=10)
    try:
        if plain:
            s.sendall(f"{marker} plain text, no TLS\n".encode()); s.settimeout(5)
            try: r = s.recv(200); res = f"server replied {len(r)} bytes: {r[:60]!r}" if r else "server closed the connection"
            except socket.timeout: res = "no reply in 5 s"
            except OSError as e: res = f"{type(e).__name__}: {e}"
            print(f"{label}: plain TCP, sent the marker line; {res}"); return
        ctx = ssl.create_default_context(cafile=f"{H}/root/root.crt")      # we check Splunk too
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if certfile: ctx.load_cert_chain(certfile, keyfile)
        try:
            t = ctx.wrap_socket(s, server_hostname="splunk.lab.internal")
        except ssl.SSLError as e:
            print(f"{label}: REFUSED in the TLS handshake: {e.reason or e}"); return
        peer = dict(x[0] for x in t.getpeercert()["subject"])["commonName"]
        try:
            t.sendall(f"{marker}\n".encode()); t.settimeout(5); r = t.recv(200)
            res = f"server replied {len(r)} bytes" if r else "server closed the connection"
        except (ssl.SSLError, OSError) as e:
            res = f"{type(e).__name__}: {getattr(e, 'reason', None) or e}"
        print(f"{label}: handshake completed (server {peer}, {t.version()}), then: {res}")
    finally:
        s.close()

attempt("O1a  no client certificate")
attempt("O1a' no TLS at all", plain=True)
attempt("O1b  client certificate splunk.lab.internal (lab root, serverAuth only)",
        f"{H}/issued/splunk.lab.internal/cert.pem", f"{H}/issued/splunk.lab.internal/key.pem")
attempt("O1c  client certificate o1-other.lab.internal (lab root, clientAuth; extra, beyond the brief)",
        f"{H}/issued/o1-other.lab.internal/cert.pem", f"{H}/issued/o1-other.lab.internal/key.pem")
time.sleep(20)  # let anything that did get in reach the index
after = json.loads(S.rest("GET", "/services/data/indexes/lab_victim", {"output_mode": "json"})[1])["entry"][0]["content"]["totalEventCount"]
print(f"lab_victim totalEventCount: before {cnt0}, after {after}")
rows = S.search(f'index=* "{marker}" | stats count', earliest="-30m")
print(f"search index=* for the marker (last 30 min): count {rows[0]['count'] if rows else 0}")
rows = S.search(f'index=* earliest=-30m _indextime>={int(t_start)} NOT index=_* | stats count by index', earliest="-30m")
print(f"any non-internal event indexed since the test began: {rows or 'none'}")
since = datetime.datetime.fromtimestamp(t_start - 2, datetime.timezone.utc)
mins = "|".join(sorted({(since + datetime.timedelta(seconds=k)).strftime('%H:%M') for k in range(0, 90, 30)}))
print("== splunkd.log lines about these connections (9997 / SSL):")
print(S.splunkd_log_since(f"12-23-2026 ({mins})", "SSL|9997|TcpInputProc|certificate|CommonName|AltName").strip()[:4000])
