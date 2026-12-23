#!/bin/bash
# S7: install the developer licence through the image (SPLUNK_LICENSE_URI), then a second restart
LS="~/Learning SOAR with hands-on labs/soar-home-lab/tools/lab-session/lab-session"
T="$HOME/VMs/m1-evidence/step6-tests-script.py"
lic_task() {
  docker logs m1-splunk 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -A4 -E "TASK \[splunk_common : (Ensure license path|Apply license|Restart the splunkd service)|RUNNING HANDLER" | grep -v -E "^(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday) |^--$|^\s*$" | grep -v -i password | head -16
}
for round in 1 2; do
  echo "=== S7 round $round: splunk-stop, splunk-start (Mac UTC $(date -u +%H:%M:%S))"
  "$LS" splunk-stop; echo "splunk-stop exit=$?"
  "$LS" splunk-start; echo "splunk-start exit=$?"
  echo "--- image licence tasks in docker logs:"; lic_task
  python3 -I "$T" S7; echo "S7 exit=$?"
  echo
done
