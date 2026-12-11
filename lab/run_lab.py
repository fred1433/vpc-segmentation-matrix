"""Builds the three-zone lab with network namespaces, applies each firewall version,
runs the planned TCP trials and stores every raw output under evidence/.
Runs inside the lab container:  docker run --rm --privileged -v "$PWD":/work seglab python3 lab/run_lab.py
"""
import json, subprocess, time, pathlib, hashlib, datetime, shutil

ROOT = pathlib.Path("/work")
PLAN = json.loads((ROOT / "lab/plan.json").read_text())
EVID = ROOT / "evidence"
ZONE_GW = {"APP": "10.10.1.254", "DAT": "10.10.2.254", "STG": "10.10.3.254"}

def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f"FAILED: {cmd}\n{r.stdout}\n{r.stderr}")
    return r.stdout

def ns(name, cmd, check=True):
    return sh(f"ip netns exec {name} {cmd}", check)

def build():
    sh("ip netns add fw")
    ns("fw", "ip link set lo up")
    ns("fw", "sysctl -qw net.ipv4.ip_forward=1")
    sh("ip netns exec fw sh -c 'test -e /proc/sys/net/bridge/bridge-nf-call-iptables && echo 0 > /proc/sys/net/bridge/bridge-nf-call-iptables || true'", check=False)
    for z, gw in ZONE_GW.items():
        b = f"br-{z.lower()}"
        ns("fw", f"ip link add {b} type bridge")
        ns("fw", f"ip addr add {gw}/24 dev {b}")
        ns("fw", f"ip link set {b} up")
    for n in PLAN["nodes"]:
        name = n["name"]
        sh(f"ip netns add {name}")
        sh(f"ip link add h-{name} netns fw type veth peer name eth0 netns {name}")
        ns("fw", f"ip link set h-{name} master br-{n['zone'].lower()}")
        ns("fw", f"ip link set h-{name} up")
        ns(name, "ip link set lo up")
        ns(name, f"ip addr add {n['ip']}/24 dev eth0")
        if not n.get("link_down"):
            ns(name, "ip link set eth0 up")
            ns(name, f"ip route add default via {ZONE_GW[n['zone']]}")

def start_listeners(run_dir):
    procs = {}
    for n in PLAN["nodes"]:
        log = open(run_dir / f"listener_{n['name']}.log", "w")
        ports = " ".join(str(p) for p in n["listen"])
        procs[n["name"]] = (subprocess.Popen(f"ip netns exec {n['name']} python3 -u /work/lab/listener.py {n['name']} {ports}",
                                             shell=True, stdout=log, stderr=subprocess.STDOUT), log)
    time.sleep(1.0)
    return procs

def counters():
    return ns("fw", "iptables -L FORWARD -v -n -x --line-numbers")

def parse_counters(text):
    out = {}
    for line in text.splitlines():
        if line.startswith("Chain FORWARD"):
            # Chain FORWARD (policy DROP 3 packets, 180 bytes)
            parts = line.split("(")[1].split()
            out["policy"] = {"target": parts[1], "packets": int(parts[2])}
        elif line[:1].isdigit():
            f = line.split()
            out[f"rule {f[0]}"] = {"target": f[3], "packets": int(f[1])}
    return out

def main():
    stamp = datetime.datetime.now(datetime.timezone.utc)
    if EVID.exists():
        shutil.rmtree(EVID)
    EVID.mkdir()
    build()
    nodes = {n["name"]: n for n in PLAN["nodes"]}
    trials = []
    for run in PLAN["runs"]:
        run_dir = EVID / run["run"]
        run_dir.mkdir()
        ns("fw", f"iptables-restore {ROOT / run['config']}")
        ruleset = ns("fw", "iptables-save -t filter")
        ruleset_clean = "\n".join(l for l in ruleset.splitlines() if not l.startswith("#")) + "\n"
        (run_dir / "ruleset.rules").write_text(ruleset_clean)
        version = hashlib.sha256(ruleset_clean.encode()).hexdigest()[:12]
        procs = start_listeners(run_dir)
        for t in run["trials"]:
            tid, src, dst, port = t[:4]
            note = t[4] if len(t) > 4 else None
            tdir = run_dir / tid
            tdir.mkdir()
            logpath = run_dir / f"listener_{dst}.log"
            before_log = logpath.read_text()
            cb = counters()
            probe = json.loads(ns(src, f"python3 /work/lab/probe.py {nodes[dst]['ip']} {port} {PLAN['probe_timeout_s']}"))
            time.sleep(0.3)
            ca = counters()
            new_log = logpath.read_text()[len(before_log):]
            control = json.loads(ns("fw", f"python3 /work/lab/probe.py {nodes[dst]['ip']} {port} {PLAN['probe_timeout_s']}"))
            time.sleep(0.3)
            (tdir / "probe.json").write_text(json.dumps(probe, indent=1) + "\n")
            (tdir / "counters_before.txt").write_text(cb)
            (tdir / "counters_after.txt").write_text(ca)
            (tdir / "listener_excerpt.log").write_text(new_log or "(no line written by the target listener during the probe)\n")
            (tdir / "control_from_firewall.json").write_text(json.dumps(control, indent=1) + "\n")
            pb, pa = parse_counters(cb), parse_counters(ca)
            deltas = {k: pa[k]["packets"] - pb.get(k, {"packets": 0})["packets"] for k in pa}
            trials.append({
                "trial_id": tid, "run": run["run"], "run_label": run["label"], "note": note,
                "config_file": run["config"], "config_version": version,
                "source": {"node": src, "zone": nodes[src]["zone"], "ip": nodes[src]["ip"]},
                "target": {"node": dst, "zone": nodes[dst]["zone"], "ip": nodes[dst]["ip"]},
                "protocol": "tcp", "port": port, "initiated_by": "source",
                "probe": probe, "control": control,
                "counter_deltas": {k: v for k, v in deltas.items() if v},
                "counter_targets": {k: v["target"] for k, v in pa.items()},
                "listener_lines": [l for l in new_log.splitlines() if l.strip()],
                "evidence_dir": f"evidence/{run['run']}/{tid}",
            })
        for p, log in procs.values():
            p.terminate(); log.close()
    meta = {"executed_utc": stamp.isoformat(timespec="seconds"), "kernel": sh("uname -sr").strip(),
            "iptables": sh("iptables --version").strip(), "access_level": "root inside a disposable local container; no credentials involved",
            "untested_sources": [n["name"] for n in PLAN["nodes"] if not n["probe_origin"]]}
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/trials.json").write_text(json.dumps({"meta": meta, "trials": trials}, indent=1) + "\n")
    for t in trials:
        print(t["trial_id"], t["source"]["node"], "->", f"{t['target']['node']}:{t['port']}", t["probe"]["result"],
              "control:", t["control"]["result"], "deltas:", t["counter_deltas"])

if __name__ == "__main__":
    main()
