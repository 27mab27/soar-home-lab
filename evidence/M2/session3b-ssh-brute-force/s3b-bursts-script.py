"""M2 session 3b, item 3: three bursts of 8 failed logins, >=12 min apart, each ending at a different
second of the minute. For each burst, count the triggered alerts it raised from Splunk's own alert
history (Triggered Alerts REST, cross-checked against _audit alert_fired and scheduler.log fired=1),
and measure latency two ways: from the 5th failed-password event, and from the last (burst end).

Ground truth for failure times = the events the detection itself reads (index=lab_victim). Ground truth
for the fire moment = _audit action=alert_fired _time (sub-second), not the minute-aligned trigger_time.

Each burst uses a unique non-existent username so its events isolate cleanly; bursts are from the one
source 10.77.10.10, so the 10-minute per-src suppression must have expired between them (hence >=12 min).

usage: s3b-bursts-script.py REPO
Writes a JSON summary to s3b-bursts.json next to this file; prints a human report.
"""
import datetime, json, os, re, secrets, subprocess, sys, time
repo = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, repo + "/tools/lab-session")
sys.path.insert(0, here)
import lab_session as L  # noqa: E402
import s1lib as S  # noqa: E402

NAME = "lab_ssh_bruteforce"
WRAPPER = repo + "/tools/lab-attack/lab-attack"
REX = ('| rex field=_raw "^Failed password for (?:invalid user )?(?<user>.*) from (?<src>\\S+) port '
       '(?<src_port>\\d+) ssh2\\s*$"')
SPACING_S = 12 * 60
TARGET_END_SECOND = [8, 33, 52]   # aim each burst to end near a different second of the minute
EST_BURST_S = 30                  # rough burst duration (D4 ~29 s), used only to pick the start second
iso = lambda ep: datetime.datetime.fromtimestamp(float(ep), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"  # noqa: E731
nowep = lambda: datetime.datetime.now(datetime.timezone.utc).timestamp()  # noqa: E731


def wait_until_second(target_s):
    """Sleep until the wall clock is at target_s seconds past a minute (so a ~30 s burst ends near a
    chosen second). Returns when within the target second."""
    while True:
        now = datetime.datetime.now(datetime.timezone.utc)
        if now.second == target_s and now.microsecond < 300000:
            return
        time.sleep(0.05)


def fired_alerts_entries():
    st, data = S.rest("GET", "/servicesNS/-/-/alerts/fired_alerts/-", {"output_mode": "json", "count": "0"})
    if st != 200:
        return []
    return [e for e in json.loads(data).get("entry", []) if e["content"].get("savedsearch_name") == NAME]


def job_results(sid):
    st, d = S.rest("GET", f"/services/search/jobs/{sid}/results", {"output_mode": "json", "count": "0"})
    return json.loads(d).get("results", []) if st == 200 else []


def run_burst(b, user):
    print(f"\n==== burst {b}  user {user!r}  launch {iso(nowep())}")
    rc = L.check(quiet=True)
    print(f"  lab-session check exit {rc}")
    if rc != 0:
        return {"burst": b, "error": f"check exit {rc}"}
    before = {e["id"] for e in fired_alerts_entries()}
    t_launch = nowep()
    p = subprocess.run([WRAPPER, "ssh-fail", "--attempts", "8", "--user", user], capture_output=True, text=True)
    out = p.stdout + p.stderr
    m = re.search(r"end (\S+Z)", out)
    tool_end = m.group(1) if m else None
    nonauth = re.search(r"rejected, as expected\): (\d+) of (\d+)", out)
    print(f"  tool exit {p.returncode}; tool-reported end {tool_end}; "
          f"rejected {nonauth.group(0) if nonauth else '?'}")
    if p.returncode != 0:
        print("  --- tool output ---"); print(out.rstrip())
        return {"burst": b, "error": f"tool exit {p.returncode}", "user": user}

    # the burst's own failed-password events, as the detection reads them
    fails = []
    for _ in range(30):
        rows = S.search(f'index=lab_victim sourcetype="lab:victim:sshd" "Failed password" "{user}" {REX} '
                        '| sort 0 _time | eval t=_time | table t src src_port user',
                        earliest=str(int(t_launch) - 60), latest="now")
        if len(rows) >= 8:
            fails = rows
            break
        time.sleep(2)
    times = [float(r["t"]) for r in fails]
    srcs = sorted({r.get("src") for r in fails})
    fifth = times[4] if len(times) >= 5 else None
    last = times[7] if len(times) >= 8 else (times[-1] if times else None)
    print(f"  indexed failed-password events: {len(times)} from src {srcs}")
    if fifth:
        print(f"  5th failure {iso(fifth)}   last(8th) failure {iso(last)}")

    # wait for the alert to fire (Splunk's own history); expect exactly one new Triggered Alert
    new = []
    fire_audit = None
    deadline = nowep() + 150
    while nowep() < deadline:
        new = [e for e in fired_alerts_entries() if e["id"] not in before]
        arows = S.search(f'index=_audit action=alert_fired ss_name="{NAME}" | where _time>={t_launch:.0f} '
                         '| eval t=_time | sort 0 t | table t trigger_time sid severity',
                         earliest=str(int(t_launch) - 60), latest="now")
        if new and arows:
            fire_audit = arows
            break
        time.sleep(3)
    # scheduler.log runs attributable to this burst (fired/suppressed), from launch to now+margin
    sched = S.search(f'index=_internal sourcetype=scheduler savedsearch_name="{NAME}" '
                     f'| where _time>={t_launch:.0f} | eval t=_time | sort 0 t '
                     '| table t scheduled_time result_count fired suppressed run_time',
                     earliest=str(int(t_launch) - 60), latest="now")
    fired_runs = [r for r in sched if r.get("fired") == "1"]
    suppressed_runs = [r for r in sched if r.get("suppressed") == "1"]

    entry = new[0] if new else None
    res = job_results(entry["content"]["sid"]) if entry else []
    event_id = res[0].get("event_id") if res else None
    failures = res[0].get("failures") if res else None
    users = res[0].get("users") if res else None
    severity = entry["content"].get("severity") if entry else None
    fire_t = float(fire_audit[0]["t"]) if fire_audit else None

    print(f"  NEW Triggered Alerts for this burst: {len(new)}  (expected 1)")
    print(f"  _audit alert_fired rows after launch: {len(fire_audit or [])}")
    print(f"  scheduler.log: fired={len(fired_runs)} suppressed={len(suppressed_runs)} "
          f"(runs seen {len(sched)})")
    if entry:
        print(f"  alert: trigger_time {entry['content'].get('trigger_time') and iso(entry['content']['trigger_time'])}"
              f"  severity {severity}  failures {failures}  users {users}  event_id {event_id}")
    if fire_t and fifth:
        print(f"  FIRE at {iso(fire_t)}")
        print(f"  latency from 5th failure : {fire_t - fifth:6.1f} s")
        print(f"  latency from burst end   : {fire_t - last:6.1f} s")
    return {"burst": b, "user": user, "src": srcs, "n_events": len(times),
            "fifth_failure": fifth and iso(fifth), "last_failure": last and iso(last),
            "tool_end": tool_end, "fire_time": fire_t and iso(fire_t),
            "new_triggered_alerts": len(new), "audit_fired_rows": len(fire_audit or []),
            "sched_fired": len(fired_runs), "sched_suppressed": len(suppressed_runs),
            "event_id": event_id, "failures": failures, "users": users, "severity": severity,
            "latency_from_5th_s": (fire_t - fifth) if (fire_t and fifth) else None,
            "latency_from_end_s": (fire_t - last) if (fire_t and last) else None}


def main():
    print(f"== three bursts for {NAME}; start {iso(nowep())}; spacing {SPACING_S // 60} min; "
          f"target end-seconds {TARGET_END_SECOND}")
    results = []
    last_start = None
    for b in (1, 2, 3):
        if last_start is not None:
            wake = last_start + SPACING_S - EST_BURST_S
            while nowep() < wake:
                time.sleep(5)
        wait_until_second((TARGET_END_SECOND[b - 1] - EST_BURST_S) % 60)
        last_start = nowep()
        user = f"br{b}x{secrets.token_hex(4)}"
        results.append(run_burst(b, user))
        json.dump(results, open(here + "/s3b-bursts.json", "w"), indent=2)
    print("\n== SUMMARY")
    hdr = ("burst", "end(UTC)", "end_s", "5th->fire", "end->fire", "alerts", "sup", "failures", "users", "sev", "event_id")
    print("  " + "  ".join(hdr))
    for r in results:
        if "error" in r:
            print(f"  {r['burst']}  ERROR {r['error']}"); continue
        end_s = r["last_failure"][17:19] if r["last_failure"] else "??"
        print(f"  {r['burst']}  {r['last_failure']}  :{end_s}  "
              f"{r['latency_from_5th_s']:.1f}s  {r['latency_from_end_s']:.1f}s  "
              f"{r['new_triggered_alerts']}  {r['sched_suppressed']}  {r['failures']}  {r['users']}  "
              f"{r['severity']}  {r['event_id']}")
    print(f"\n== done {iso(nowep())}")
    json.dump(results, open(here + "/s3b-bursts.json", "w"), indent=2)


if __name__ == "__main__":
    main()
