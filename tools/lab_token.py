"""FortiGate REST API token in the login Keychain (M1 step 5).

The token is never printed, logged, written to a file, or put in a URL. It goes from the user's
paste (no echo) into the Keychain, and from the Keychain only into the Authorization header of a
pinned connection (tools/labtls.py). Claude Code never sees it.

Slots: "current" is the token in use. "old" exists only for the rotation test (the first token,
playing the leaked one); delete it when that test is done.

    tools/lab-token set old|current      paste a token (hidden, asked twice). Needs a terminal.
    tools/lab-token status               which slots hold a token and when stored. Never the value.
    tools/lab-token delete old|current   remove a slot. Needs a terminal.

from a script (tools folder on sys.path):
    import lab_token
    token = lab_token.read("current")    # only for the Authorization header of a labtls connection
"""
import getpass
import hmac
import os
import re
import subprocess
import sys

SERVICE = "soar-lab-fgt-api-token"
SLOTS = ("old", "current")
SECURITY = "/usr/bin/security"
# A FortiOS REST API key is letters and digits. Anything else is refused: that catches a bad paste,
# and keeps the value safe on the "security -i" command line, which is read from stdin.
TOKEN_RE = re.compile(r"[A-Za-z0-9]{20,64}")


def die(msg, code=1):
    print(f"lab-token: {msg}", file=sys.stderr)
    sys.exit(code)


def _check_slot(slot):
    if slot not in SLOTS:
        die(f"unknown slot {slot!r}; use one of: {', '.join(SLOTS)}", 2)


def _need_terminal(what):
    try:
        if not (os.isatty(0) and os.isatty(2)):
            raise OSError
        open("/dev/tty").close()
    except OSError:
        die(f"'{what}' needs a terminal: run it yourself in Terminal, not through a script or a pipe", 2)


def _attributes(slot):
    """The Keychain item's attributes (never its secret), or None if the slot is empty."""
    r = subprocess.run([SECURITY, "find-generic-password", "-a", slot, "-s", SERVICE],
                       capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


def read(slot):
    """The token in SLOT. Raises LookupError if empty. Never print or log the result."""
    if slot not in SLOTS:
        raise ValueError(f"unknown slot {slot!r}")
    r = subprocess.run([SECURITY, "find-generic-password", "-a", slot, "-s", SERVICE, "-w"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise LookupError(f"no {slot} token in the login Keychain (run: tools/lab-token set {slot})")
    return r.stdout.rstrip("\n")


def cmd_set(slot):
    _check_slot(slot)
    _need_terminal(f"set {slot}")
    first = getpass.getpass(f"paste the {slot} token, then Return (nothing is shown): ").strip()
    again = getpass.getpass("paste it again to confirm: ").strip()
    if not hmac.compare_digest(first.encode(), again.encode()):
        die("the two pastes differ; nothing stored")
    if not TOKEN_RE.fullmatch(first):
        die("that does not look like a FortiGate API token (20-64 letters and digits); nothing stored")
    existed = _attributes(slot) is not None
    # Sent on the stdin of "security -i", so the token is never on a command line. Its output is
    # not shown, in case it repeats the command.
    subprocess.run([SECURITY, "-i"], capture_output=True, text=True,
                   input=f"add-generic-password -U -a {slot} -s {SERVICE} -l {SERVICE} -w {first}\n")
    try:
        stored = read(slot)
    except LookupError:
        die("the Keychain did not store it; nothing usable stored")
    if not hmac.compare_digest(stored.encode(), first.encode()):
        die("the Keychain holds a different value after the write; run set again")
    print(f"lab-token: {slot} token stored in the login Keychain "
          f"({'replaced the previous one' if existed else 'new'}; read back and it matches).")
    print("lab-token: nothing was shown, logged or written to a file. "
          "Clear the FortiGate console screen now.")


def cmd_status():
    for slot in SLOTS:
        attrs = _attributes(slot)
        if attrs is None:
            print(f"  {slot:8} empty")
            continue
        m = re.search(r'"mdat"<timedate>=\S+\s+"(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z', attrs)
        when = f"{m[1]}-{m[2]}-{m[3]} {m[4]}:{m[5]}:{m[6]} UTC" if m else "time unknown"
        print(f"  {slot:8} holds a token (stored {when})")


def cmd_delete(slot):
    _check_slot(slot)
    _need_terminal(f"delete {slot}")
    if _attributes(slot) is None:
        print(f"lab-token: {slot} is already empty")
        return
    subprocess.run([SECURITY, "delete-generic-password", "-a", slot, "-s", SERVICE], capture_output=True)
    print(f"lab-token: {slot} {'deleted' if _attributes(slot) is None else 'NOT deleted'}")


def main(argv):
    if len(argv) == 2 and argv[1] == "status":
        cmd_status()
    elif len(argv) == 3 and argv[1] == "set":
        cmd_set(argv[2])
    elif len(argv) == 3 and argv[1] == "delete":
        cmd_delete(argv[2])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        die("cancelled; nothing stored", 130)
