"""Build the code for phishing_triage_v4's Risk_Scoring node.

Output = phishing_scoring.py (the module the tests ran) + shuffle_inputs.py (the input lines).
Run:  python3 tests/build_shuffle_code.py      -> writes tests/risk_scoring_v4.shuffle.py
Paste the whole of that file into the Risk_Scoring node's code field.
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "risk_scoring_v4.shuffle.py")

module = open(os.path.join(HERE, "phishing_scoring.py")).read()
inputs = open(os.path.join(HERE, "shuffle_inputs.py")).read()
code = module.rstrip("\n") + "\n\n" + inputs.lstrip("\n")

compile(code, OUT, "exec")  # syntax check
open(OUT, "w").write(code)
print("wrote", os.path.relpath(OUT, os.path.dirname(HERE)), "|", len(code.splitlines()), "lines",
      "| module lines:", len(module.splitlines()), "| input lines:", len(inputs.strip("\n").splitlines()))
