"""TCP connect test to 33333-33340 on every address of every Mac interface. Prints interface names and
results only; addresses are shown only for loopback and the lab network (others are private)."""
import re, socket, subprocess

SHOW = {"127.0.0.1", "::1", "192.168.64.1"}
PORTS = range(33333, 33341)
out = subprocess.run(["/sbin/ifconfig"], capture_output=True, text=True).stdout
addrs, iface = [], None
for line in out.splitlines():
    m = re.match(r"^(\S+): flags=", line)
    if m:
        iface = m.group(1)
        continue
    m = re.match(r"\s+inet (\S+)", line)
    if m:
        addrs.append((iface, socket.AF_INET, m.group(1)))
    m = re.match(r"\s+inet6 (\S+)", line)
    if m:
        a = m.group(1).split("%")[0]
        addrs.append((iface, socket.AF_INET6, a))
for iface, fam, a in addrs:
    res = {}
    for p in PORTS:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(1.0)
        try:
            target = (a, p) if fam == socket.AF_INET else socket.getaddrinfo(
                a + ("%" + iface if a.lower().startswith("fe80") else ""), p, fam, socket.SOCK_STREAM)[0][4]
            s.connect(target)
            r = "open"
        except ConnectionRefusedError:
            r = "refused"
        except socket.timeout:
            r = "timeout"
        except OSError as e:
            r = f"error {e.errno}"
        finally:
            s.close()
        res.setdefault(r, []).append(p)
    label = a if a in SHOW else ("link-local" if a.lower().startswith("fe80") else "address hidden")
    fam_s = "IPv4" if fam == socket.AF_INET else "IPv6"
    print(f"{iface:<10} {fam_s} {label:<15} " + "; ".join(f"{k}: {len(v)}" for k, v in sorted(res.items())))
print("listeners (lsof):", subprocess.run("lsof -nP -iTCP:33333-33340 -sTCP:LISTEN | awk 'NR>1{print $1, $9}' | sort -u | tr '\\n' ' '",
                                          shell=True, capture_output=True, text=True).stdout.strip() or "none")
