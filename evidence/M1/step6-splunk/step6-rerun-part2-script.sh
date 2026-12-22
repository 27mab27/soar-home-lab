#!/bin/bash
LS="~/Learning SOAR with hands-on labs/soar-home-lab/tools/lab-session/lab-session"
T="$HOME/VMs/m1-evidence/step6-tests-script.py"
echo; echo "=== lab-session recover (Mac UTC $(date -u +%H:%M:%S)) - check failed on m1-victim only"; "$LS" recover; rc=$?; echo "recover exit=$rc (it ends with a check)"
[ $rc -eq 0 ] || { echo "recover/check failed: tests not run"; exit 1; }
echo; python3 -I "$T" CFG S1 S2 S3 S4 S6 S5; echo "tests exit=$?"
echo; echo "=== R1 last, everything running (Mac UTC $(date -u +%H:%M:%S))"; python3 -I "$T" R1; echo "R1 exit=$?"
echo "--- Mac top 12 by memory"; top -l 1 -o mem -n 12 -stats command,mem | tail -13
