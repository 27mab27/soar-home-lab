#!/bin/bash
# Step 6 rerun after D1 (instrumentation app disabled), D2 (KV store off), the alert email domain list,
# and the stop judged by splunkd.log. Order: stop, start, check, tests; R1 last with everything running.
LS="~/Learning SOAR with hands-on labs/soar-home-lab/tools/lab-session/lab-session"
T="$HOME/VMs/m1-evidence/step6-tests-script.py"
echo "=== splunk-stop with the new judgement (Mac UTC $(date -u +%H:%M:%S))"; "$LS" splunk-stop; echo "splunk-stop exit=$?"
echo "=== splunk-start (Mac UTC $(date -u +%H:%M:%S))"; "$LS" splunk-start; echo "splunk-start exit=$?"
echo "--- prep container: $(docker inspect -f '{{.State.Status}} exit {{.State.ExitCode}}' m1-splunk-prep)"
echo; echo "=== lab-session check (Mac UTC $(date -u +%H:%M:%S))"; "$LS" check; rc=$?; echo "check exit=$rc"
[ $rc -eq 0 ] || { echo "check failed: tests not run"; exit 1; }
echo; python3 -I "$T" CFG S1 S2 S3 S4 S6 S5; echo "tests exit=$?"
echo; echo "=== R1 last, everything running (Mac UTC $(date -u +%H:%M:%S))"; python3 -I "$T" R1; echo "R1 exit=$?"
echo "--- Mac top 12 by memory"; top -l 1 -o mem -n 12 -stats command,mem | tail -13
