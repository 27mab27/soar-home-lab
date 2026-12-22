#!/bin/bash
# K2b second method (reviewer-approved): pause only the FortiGate VM for 2 minutes, resume,
# check must FAIL naming the FortiGate, recover as lab-ops, check must pass.
# No FortiGate configuration change except what "recover" does (ntpsync disable -> enable).
S=<scratch>
LS="~/Learning SOAR with hands-on labs/soar-home-lab/tools/lab-session/lab-session"
VM="FortiGate-7.6.9"
PAUSE_S=120
red() { sed -E 's/F?G?VMEV[A-Z0-9_]+/FGT/g'; }
ops() { ssh -i ~/.ssh/lab_fgt_ops_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile=~/.ssh/lab_fgt_known_hosts -o ConnectTimeout=5 -o LogLevel=ERROR \
        lab-ops@192.168.64.4 "$1" 2>&1 | tr -d '\r' | grep -v '^$' | red; }
status() { osascript -e "tell application \"UTM\" to get status of virtual machine \"$1\"" 2>&1; }
side_by_side() {
  echo "  Mac UTC        $(python3 -I -c "import datetime as d;print(d.datetime.now(d.timezone.utc).strftime(\"%H:%M:%S.%f\")[:12])")"
  echo "  Date header    $(curl -skI --max-time 5 https://192.168.64.4/login | tr -d '\r' | grep -i '^date:' | cut -d' ' -f2-)"
  echo "  execute time   $(ops 'execute time' | grep -E 'current|last' | sed 's/^FGT \$ //' | tr '\n' ' ')"
  echo "  Mac UTC        $(python3 -I -c "import datetime as d;print(d.datetime.now(d.timezone.utc).strftime(\"%H:%M:%S.%f\")[:12])")"
}

echo "K2b second method, run $1. Pause $VM for $PAUSE_S s; guests keep running."
echo
echo "=== 1. baseline check"
"$LS" check; echo "check exit=$?"
side_by_side
echo "VM states: FGT $(status $VM), attacker $(status m1-attacker), victim $(status m1-victim)"

echo
echo "=== 2. pause $VM"
echo "Mac UTC $(date -u +%T): suspend (to memory, not saved)"
osascript -e "tell application \"UTM\" to suspend virtual machine \"$VM\"" 2>&1
for i in $(seq 1 30); do st=$(status $VM); [ "$st" = "paused" ] && break; sleep 0.5; done
t0=$(date +%s); echo "Mac UTC $(date -u +%T): status $st"
echo "during pause: attacker $(status m1-attacker), victim $(status m1-victim); HTTPS answers: $(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 https://192.168.64.4/login || true)"
while [ $(( $(date +%s) - t0 )) -lt $PAUSE_S ]; do sleep 1; done
echo "Mac UTC $(date -u +%T): resume (start)"
osascript -e "tell application \"UTM\" to start virtual machine \"$VM\"" 2>&1
for i in $(seq 1 60); do st=$(status $VM); [ "$st" = "started" ] && break; sleep 0.5; done
echo "Mac UTC $(date -u +%T): status $st"

echo
echo "=== 3. check right after resume"
"$LS" check; rc=$?; echo "check exit=$rc"
side_by_side
if [ $rc -ne 1 ]; then
  echo
  echo "=== STOP: check did not fail (exit $rc). No drift, or it corrected itself. No other method tried."
  exit 0
fi

echo
echo "=== 4. recover as lab-ops, then check"
"$LS" recover; echo "recover exit=$?"
echo
"$LS" check; echo "check exit=$?"
side_by_side
echo "(ntpsync enabled = the 'last ntp sync' line is present in execute time)"
