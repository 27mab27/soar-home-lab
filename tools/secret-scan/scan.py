#!/usr/bin/env python3
"""lab-scan: stop secrets and personal details before they reach git.

Two rule sets, same format (one `name = regex` per line, # for comments, Python re syntax):
  generic   tools/secret-scan/rules.txt, committed. Key blocks, provider tokens, FortiGate serials
            and hashes, password assignments. CI and the hook both use it.
  personal  a file OUTSIDE the repo, on the owner's Mac only: ~/.config/lab-scan/personal.rules,
            or the path in $LAB_SCAN_PERSONAL. Account name, email, home-network addresses.
            It is never committed, so CI cannot use it.

A hit prints the rule name and the place (file:line). It never prints the matched text, so a CI
log or a terminal capture cannot leak what was found.

usage:
  scan.py --staged [--personal]   staged content of added or changed files (the pre-commit hook)
  scan.py --history               every blob and commit message reachable from any ref (CI)
  scan.py --diff BASE..HEAD       files changed in the range (content at HEAD), plus its commit messages
  scan.py --tree [REV]            every file in a commit (default HEAD)
  scan.py PATH...                 files or folders on disk
  --personal                      fail (exit 2) if the personal rules file is missing; without it the
                                  personal rules are used when present and skipped silently when not
exit: 0 no hits, 1 hits, 2 usage or configuration error
"""
import argparse
import fnmatch
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GENERIC_RULES = os.path.join(HERE, "rules.txt")
ALLOW_LIST = os.path.join(HERE, "allow.txt")
PERSONAL_RULES = os.environ.get("LAB_SCAN_PERSONAL") or os.path.expanduser("~/.config/lab-scan/personal.rules")
SKIP_DIRS = {".git", "__pycache__", "node_modules"}


def die(msg):
    print(f"lab-scan: {msg}", file=sys.stderr)
    sys.exit(2)


def load_rules(path, kind):
    """Return [(name, compiled regex, kind)]. Errors name the line number, never the line, so a bad
    personal rule cannot print a personal value."""
    rules = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            name, sep, rx = s.partition(" = ")
            if not sep or not name.strip() or not rx.strip():
                die(f"{kind} rules, line {n}: expected 'name = regex'")
            try:
                rules.append((name.strip(), re.compile(rx.strip()), kind))
            except re.error as e:
                die(f"{kind} rules, line {n}: bad regex ({e.msg})")
    return rules


def load_allow():
    """allow.txt: `rule path-glob` per line. A hit of that rule in a matching path is not reported."""
    allow = []
    if os.path.exists(ALLOW_LIST):
        with open(ALLOW_LIST, encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    rule, _, glob = s.partition(" ")
                    allow.append((rule, glob.strip()))
    return allow


class Scanner:
    def __init__(self, rules, allow):
        self.rules, self.allow = rules, allow
        self.hits, self.files, self.messages, self.binary = [], 0, 0, 0

    def _allowed(self, rule, path):
        return any(r == rule and fnmatch.fnmatch(path, g) for r, g in self.allow)

    def text(self, location, path, data):
        """Scan one blob. `path` is the repo path (for the allow list), `location` what is printed."""
        if isinstance(data, bytes):
            if b"\0" in data[:8192]:
                self.binary += 1
                self._line(f"{location} (file name)", path, path)
                return
            data = data.decode("utf-8", errors="replace")
        for n, line in enumerate(data.splitlines(), 1):
            self._line(f"{location}:{n}", path, line)
        self._line(f"{location} (file name)", path, path)

    def _line(self, where, path, line):
        for name, rx, kind in self.rules:
            if rx.search(line) and not self._allowed(name, path):
                self.hits.append((name, kind, where))


def git(*args, data=None):
    r = subprocess.run(["git", *args], input=data, capture_output=True)
    if r.returncode != 0:
        die(f"git {args[0]} failed: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def cat_blobs(shas):
    """Contents of many objects in one `git cat-file --batch` call, in order."""
    out = git("cat-file", "--batch", data="".join(s + "\n" for s in shas).encode())
    i, blobs = 0, []
    for _ in shas:
        nl = out.index(b"\n", i)
        head = out[i:nl].split()
        if len(head) < 3 or head[1] == b"missing":
            die(f"object not readable: {head[0].decode()}")
        size = int(head[2])
        blobs.append(out[nl + 1:nl + 1 + size])
        i = nl + 1 + size + 1
    return blobs


def scan_entries(sc, entries, label=""):
    """entries: [(blob sha, path)]"""
    entries = list(entries)
    for (sha, path), data in zip(entries, cat_blobs([s for s, _ in entries])):
        sc.files += 1
        sc.text(f"{label}{path}", path, data)


def scan_messages(sc, rev_args):
    out = git("log", "-z", "--format=%H%n%B", *rev_args).decode("utf-8", errors="replace")
    for entry in filter(None, out.split("\0")):
        sha, _, body = entry.partition("\n")
        sc.messages += 1
        sc.text(f"commit message {sha[:12]}", "(commit message)", body)


def tree_entries(rev, only=None):
    """[(blob sha, path)] for the blobs of a commit, optionally limited to the paths in `only`."""
    entries = []
    for item in filter(None, git("ls-tree", "-r", "-z", rev).split(b"\0")):
        meta, _, path = item.partition(b"\t")
        mode, kind, sha = meta.split()
        path = path.decode("utf-8", errors="replace")
        if kind == b"blob" and mode != b"160000" and (only is None or path in only):
            entries.append((sha.decode(), path))
    return entries


def mode_staged(sc):
    paths = set(filter(None, git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR")
                       .decode("utf-8", errors="replace").split("\0")))
    entries = []
    for item in filter(None, git("ls-files", "--stage", "-z").split(b"\0")):
        meta, _, path = item.partition(b"\t")
        path = path.decode("utf-8", errors="replace")
        mode, sha, _stage = meta.split()
        if path in paths and mode != b"160000":
            entries.append((sha.decode(), path))
    scan_entries(sc, entries, "staged ")


def mode_history(sc):
    objs = [line.split(" ", 1) for line in git("rev-list", "--objects", "--all").decode(
        "utf-8", errors="replace").splitlines()]
    objs = [(o[0], o[1] if len(o) > 1 else "") for o in objs]
    kinds = git("cat-file", "--batch-check=%(objecttype)",
                data="".join(s + "\n" for s, _ in objs).encode()).decode().split()
    blobs = [(sha, path) for (sha, path), k in zip(objs, kinds) if k == "blob"]
    scan_entries(sc, blobs, "history ")
    scan_messages(sc, ["--all"])


def mode_diff(sc, rng):
    if ".." not in rng:
        die("--diff needs BASE..HEAD")
    base, head = rng.split("..", 1)
    changed = set(filter(None, git("diff", "--name-only", "-z", "--diff-filter=ACMR", base, head)
                         .decode("utf-8", errors="replace").split("\0")))
    scan_entries(sc, tree_entries(head, changed), f"{head} ")
    scan_messages(sc, [f"{base}..{head}"])


def mode_paths(sc, paths):
    for top in paths:
        base = os.path.dirname(top) if os.path.isfile(top) else top
        walk = [(os.path.dirname(top), [], [os.path.basename(top)])] if os.path.isfile(top) else os.walk(top)
        for root, dirs, files in walk:
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in sorted(files):
                p = os.path.join(root, name)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                with open(p, "rb") as f:
                    data = f.read()
                sc.files += 1
                sc.text(p, os.path.relpath(p, base or "."), data)  # file-name rules see the relative path


def main():
    ap = argparse.ArgumentParser(description="Scan for secrets and personal details.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--staged", action="store_true")
    g.add_argument("--history", action="store_true")
    g.add_argument("--diff", metavar="BASE..HEAD")
    g.add_argument("--tree", nargs="?", const="HEAD", metavar="REV")
    ap.add_argument("--personal", action="store_true", help="require the personal rules file")
    ap.add_argument("paths", nargs="*")
    a = ap.parse_args()
    modes = sum(bool(x) for x in (a.staged, a.history, a.diff, a.tree, a.paths))
    if modes != 1:
        die("choose exactly one of --staged, --history, --diff, --tree, or paths")

    rules = load_rules(GENERIC_RULES, "generic")
    n_generic = len(rules)
    if os.path.exists(PERSONAL_RULES):
        rules += load_rules(PERSONAL_RULES, "personal")
    elif a.personal:
        die("the personal rules file is missing (default ~/.config/lab-scan/personal.rules, or set "
            "LAB_SCAN_PERSONAL). See tools/secret-scan/README.md. Nothing was scanned.")
    n_personal = len(rules) - n_generic

    sc = Scanner(rules, load_allow())
    if a.staged:
        mode = "staged"
        mode_staged(sc)
    elif a.history:
        mode = "history (all refs)"
        mode_history(sc)
    elif a.diff:
        mode = f"diff {a.diff}"
        mode_diff(sc, a.diff)
    elif a.tree:
        mode = f"tree {a.tree}"
        scan_entries(sc, tree_entries(a.tree), f"{a.tree} ")
    else:
        mode = "paths"
        mode_paths(sc, a.paths)

    for name, kind, where in sc.hits:
        print(f"HIT  {name}{' [personal]' if kind == 'personal' else ''}  {where}")
    print(f"lab-scan {mode}: {sc.files} files, {sc.messages} commit messages, {sc.binary} binary "
          f"(file name only); rules: {n_generic} generic + {n_personal} personal; hits: {len(sc.hits)}")
    if sc.hits:
        print("lab-scan: REFUSED. Matched text is not shown. Remove it, or if it is a false positive, "
              "add `rule path-glob` to tools/secret-scan/allow.txt and say why in the commit.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
