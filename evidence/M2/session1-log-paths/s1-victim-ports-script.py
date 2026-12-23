"""M2 session 1, brief item 5: from m1-victim, try 192.168.64.1:5514 and :9997 and record how each
fails or succeeds. Connect only; no data is sent. Calls lab-session check first (M2 rule)."""
import sys, time, datetime
sys.path.insert(0, sys.argv[1] + "/tools/lab-session"); sys.path.insert(0, sys.argv[1] + "/tools")
import lab_session as L
label = sys.argv[2]
print(f"== victim port test ({label}) at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
rc = L.check()
print(f"check exit {rc}")
if rc != 0:
    sys.exit("check failed: test not run")
probe = r'''
import socket, time, errno
for port in (5514, 9997):
    s = socket.socket(); s.settimeout(8); t = time.monotonic()
    try:
        s.connect(("192.168.64.1", port)); res = "CONNECTED (a listener accepted)"
    except socket.timeout:
        res = "TIMEOUT (no answer at all)"
    except OSError as e:
        res = f"{errno.errorcode.get(e.errno, e.errno)}: {e.strerror}"
    finally:
        s.close()
    print(f"victim -> 192.168.64.1:{port}  {res}  after {time.monotonic() - t:.2f} s")
'''
code, out = L.guest_exec("m1-victim", "python3 - <<'PY'\n" + probe + "PY", timeout=60)
print(f"guest exit {code}\n{out.strip()}")
