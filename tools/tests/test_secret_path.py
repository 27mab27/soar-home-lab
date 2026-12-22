"""Proves the step 4 rule: tools/labtls.py is the only path for a call that carries a secret, it
never falls back to an unverified connection, and the unverified clock read cannot carry a secret.

Runs against throwaway TLS servers on 127.0.0.1 with a temporary self-signed certificate (deleted
afterwards). Touches no lab device.   usage: python3 -I tools/tests/test_secret_path.py
Runs on macOS (Homebrew OpenSSL 3) and in CI on Linux (system OpenSSL).
"""
import ast
import base64
import hashlib
import inspect
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # tools/, one level up from tools/tests/
sys.path.insert(0, TOOLS)
sys.path.insert(0, os.path.join(TOOLS, "lab-session"))
import labtls  # noqa: E402
import lab_session  # noqa: E402


def find_openssl():
    """Homebrew OpenSSL 3 on the Mac (macOS's own openssl is LibreSSL); the system OpenSSL on Linux CI."""
    for p in ("/usr/local/opt/openssl@3/bin/openssl", "/opt/homebrew/opt/openssl@3/bin/openssl"):
        if os.access(p, os.X_OK):
            return p
    p = shutil.which("openssl")
    if p and subprocess.run([p, "version"], capture_output=True, text=True).stdout.startswith("OpenSSL 3"):
        return p
    sys.exit("OpenSSL 3 not found")


OPENSSL = find_openssl()
TOKEN = "TEST-TOKEN-NOT-REAL-7f3a"  # a marker, not a secret: it must never reach a server
results = []


def report(name, ok, detail):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


class CaptureServer:
    """TLS server on 127.0.0.1 that records every connection and every byte received."""

    def __init__(self, cert, key, reply=None):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.reply, self.connections, self.received, self.running = reply, 0, b"", True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            self.connections += 1
            try:
                with self.ctx.wrap_socket(conn, server_side=True) as s:
                    s.settimeout(2)
                    try:
                        data = s.recv(65536)
                        self.received += data
                        if data and self.reply:
                            s.sendall(self.reply())
                    except (OSError, ssl.SSLError):
                        pass
            except (OSError, ssl.SSLError):
                pass

    def close(self):
        time.sleep(2.5)  # time for any retry or fallback connection to show up
        self.running = False
        self.thread.join(3)
        self.sock.close()


def main():
    tmp = tempfile.mkdtemp(prefix="secret-path-test-")
    os.chmod(tmp, 0o700)
    cert, key = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                    "-days", "1", "-subj", "/CN=test-impostor"], check=True, capture_output=True)
    try:
        # S1: labtls has no route to the unverified clock read, and its HTTP connection is pinned.
        src = open(labtls.__file__).read()
        tree = ast.parse(src)
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
                {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        imports = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                   for a in n.names} | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        connect_src = inspect.getsource(labtls.PinnedHTTPSConnection.connect)
        ok = ("lab_session" not in imports and "read_fgt_clock_unverified" not in names
              and "_create_unverified_context" not in names
              and "pinned_socket(" in connect_src and "_context()" not in connect_src)
        report("S1 static", ok, "labtls does not import lab_session or reference the unverified read; "
               "PinnedHTTPSConnection.connect() only uses pinned_socket()")

        # S2: the unverified read takes no arguments, so nothing can be added to it.
        params = inspect.signature(lab_session.read_fgt_clock_unverified).parameters
        try:
            lab_session.read_fgt_clock_unverified(headers={"Authorization": f"Bearer {TOKEN}"})
            refused = False
        except TypeError:
            refused = True
        report("S2 signature", not params and refused,
               f"read_fgt_clock_unverified takes {len(params)} parameters; called with headers -> "
               f"{'TypeError' if refused else 'ACCEPTED'}")

        # D1: wrong pin. The token request must fail closed: one connection, no bytes, no retry.
        srv = CaptureServer(cert, key)
        wrong = "sha256//" + base64.b64encode(hashlib.sha256(b"not this key").digest()).decode()
        try:
            c = labtls.PinnedHTTPSConnection("fgt.lab.internal", port=srv.port, address="127.0.0.1",
                                             pins={"fgt.lab.internal": wrong})
            c.request("GET", "/api/v2/monitor/system/status", headers={"Authorization": f"Bearer {TOKEN}"})
            outcome = "request SENT"
        except labtls.PinError:
            outcome = "PinError"
        srv.close()
        report("D1 wrong pin, no fallback", outcome == "PinError" and srv.connections == 1 and srv.received == b"",
               f"{outcome}; server saw {srv.connections} connection(s), {len(srv.received)} bytes; "
               f"token reached it: {TOKEN.encode() in srv.received}")

        # D2: no pin. Must refuse before even connecting.
        srv = CaptureServer(cert, key)
        try:
            c = labtls.PinnedHTTPSConnection("fgt.lab.internal", port=srv.port, address="127.0.0.1", pins={})
            c.request("GET", "/api/v2/monitor/system/status", headers={"Authorization": f"Bearer {TOKEN}"})
            outcome = "request SENT"
        except labtls.PinError:
            outcome = "PinError"
        srv.close()
        report("D2 no pin", outcome == "PinError" and srv.connections == 0,
               f"{outcome}; server saw {srv.connections} connection(s), {len(srv.received)} bytes")

        # D3: what the unverified clock read actually sends.
        def reply():
            date = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())
            return f"HTTP/1.1 200 OK\r\nDate: {date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()
        srv = CaptureServer(cert, key, reply)
        saved = lab_session.FGT_IP, lab_session.FGT_HTTPS_PORT
        lab_session.FGT_IP, lab_session.FGT_HTTPS_PORT = "127.0.0.1", srv.port
        try:
            lab_session.read_fgt_clock_unverified()
            read_ok = True
        except Exception as e:  # noqa: BLE001
            read_ok, err = False, e
        finally:
            lab_session.FGT_IP, lab_session.FGT_HTTPS_PORT = saved
        srv.close()
        head, *hdrs = srv.received.decode(errors="replace").split("\r\n\r\n")[0].split("\r\n")
        hnames = sorted(h.split(":", 1)[0].lower() for h in hdrs if ":" in h)
        ok = read_ok and head == "HEAD /login HTTP/1.1" and set(hnames) <= {"host", "accept-encoding"}
        report("D3 unverified read sends no secret", ok,
               f"request line {head!r}; headers {hnames}; read {'ok' if read_ok else f'failed: {err}'}")
    finally:
        shutil.rmtree(tmp)
    print(f"temporary certificate folder deleted: {not os.path.exists(tmp)}")
    print("RESULT: " + ("pass" if all(results) else "FAIL"))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
