# lab-scan

Stops secrets and personal details before they reach git. It runs in two places.

| Where | Command | Rules | Scope |
|---|---|---|---|
| pre-commit hook (your Mac) | `scan.py --staged --personal` | generic + personal | the staged content of every added or changed file |
| CI (GitHub Actions) | `scan.py --history` | generic only | every blob and commit message reachable from any branch or tag |

A hit prints the rule name and the place (`file:line`), never the matched text, so a public CI log
cannot leak what it found. Exit codes: 0 no hits, 1 hits, 2 usage or configuration error.

## Rules

- **Generic**, in [rules.txt](rules.txt), committed. The rules cover private-key blocks, provider
  token formats, inline credentials, FortiGate serials and FortiOS `ENC`/`SH2` hashes, Splunk licence
  signatures, home-folder paths and CGNAT (tunnel) addresses.
- **Personal**, kept outside the repo in `~/.config/lab-scan/personal.rules` (mode 600), or the path
  in `$LAB_SCAN_PERSONAL`. The rules cover the account name, email address, hotspot and tunnel
  addresses and the Mac's host name. It is never committed, and `.gitignore` also blocks copies
  named `personal.rules`. CI cannot see it, so personal values are caught only by the hook.

Both files use the same format: one `name = regex` per line, with `#` for comments and Python `re`
syntax. Errors name a line number, never the line, so a broken personal rule cannot print a
personal value.

## Install the hook (once per clone)

A clone never brings hooks with it. Run this in the repo:

```sh
git config core.hooksPath tools/hooks
```

Then create the personal rules file. It must exist even if it is empty: the hook refuses to commit
without it, so that a missing file is never mistaken for a clean scan.

```sh
mkdir -p ~/.config/lab-scan && chmod 700 ~/.config/lab-scan
touch ~/.config/lab-scan/personal.rules && chmod 600 ~/.config/lab-scan/personal.rules
# add lines such as:  email = (?i)name\.surname@example\.com
```

Check it works: `python3 -I tools/tests/test_lab_scan.py` should end with `RESULT: pass`.

## Other modes

```sh
python3 -I tools/secret-scan/scan.py --diff main..m1 --personal   # whole diff of a branch
python3 -I tools/secret-scan/scan.py --tree HEAD                   # every file in a commit
python3 -I tools/secret-scan/scan.py --personal path/to/folder     # files on disk, before staging
```

## False positives

Prefer changing the text. If that is wrong, add `rule path-glob` to [allow.txt](allow.txt) and give
the reason in the commit message. The allow list starts empty.

## Limits

- Binary files (a NUL byte in the first 8 KB) are checked by file name only. A secret inside a PNG
  or a PDF is not seen.
- Base64-encoded content is not decoded. For example, a certificate's subject is invisible to the
  scan, which is why the FortiGate certificate PEMs were kept out of `evidence/M1/`.
- Regex rules miss secrets with no recognisable shape, such as a bare 30-character FortiOS API
  token. The rule that protects against that is upstream: tokens live only in the Keychain and are
  never printed (step 5).
- `git commit --no-verify` skips the hook. CI is the backstop for generic rules only.
