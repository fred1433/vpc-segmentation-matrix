"""Builds results/matrix.json from the stored lab outputs only (results/trials.json, evidence/),
the written policy (lab/policy.json) and the tester's findings (lab/findings.json).
Every result carries five fields: policy, configuration_analysis, observed, assessment, evidence."""
import json, pathlib, sys
from segmatrix import fwmodel

ROOT = pathlib.Path(__file__).resolve().parent.parent

def policy_for(pol, src_zone, dst_zone, port):
    for st in pol["statements"]:
        if st["from"] in (src_zone, "*") and st["to"] in (dst_zone, "*") and st["port"] in (port, "*"):
            return {"id": st["id"], "decision": st["decision"], "text": st["text"]}
    return {"id": "default", "decision": "deny", "text": "Not listed in the policy, therefore denied."}

def observed_state(t):
    p, c = t["probe"], t["control"]
    drops = [k for k, v in t["counter_deltas"].items() if t["counter_targets"].get(k) in ("DROP", "REJECT") and v > 0]
    src_ip = t["source"]["ip"]
    if p["result"] == "handshake_completed":
        seen = any(f" accepted {src_ip}:" in l for l in t["listener_lines"])
        return {"state": "established",
                "summary": "TCP handshake completed" + (" and the target listener logged the source address" if seen else "; the target listener did not log it"),
                "corroboration": {"listener_logged_source": seen}}
    if p["result"] == "refused":
        return {"state": "indeterminate", "summary": "Connection refused (reset). A refusal shows the host answered; it is not evidence of segmentation.",
                "corroboration": {}}
    if p["result"] in ("timeout", "host_unreachable", "net_unreachable") and drops and c["result"] == "handshake_completed":
        return {"state": "blocked_corroborated",
                "summary": f"No answer within {p['timeout_s']:g} s; the firewall's drop counter rose ({', '.join(drops)}); the service answered a control attempt from the firewall",
                "corroboration": {"drop_counters": drops, "control": c["result"], "listener_logged_source": False}}
    accepts = {k: v for k, v in t["counter_deltas"].items() if t["counter_targets"].get(k) == "ACCEPT" and v > 0}
    ctl = f"the control attempt from the firewall also failed ({c['result']})" if c["result"] != "handshake_completed" else None
    if accepts and not drops:
        passed = ", ".join(f"{k} ACCEPT +{v}" for k, v in accepts.items())
        return {"state": "indeterminate",
                "summary": f"No answer within {p['timeout_s']:g} s ({p['result']}). The firewall passed the attempt ({passed}) and the target stayed silent" + (f"; {ctl}" if ctl else "") + ". Not filtered by the firewall; whether the service is reachable is unknown",
                "corroboration": {"drop_counters": [], "accept_counters": accepts, "control": c["result"]}}
    why = []
    if not drops: why.append("no drop counter rose")
    if ctl: why.append(ctl)
    return {"state": "indeterminate", "summary": f"No answer within {p['timeout_s']:g} s ({p['result']}); " + " and ".join(why) + ", so the cause cannot be told apart",
            "corroboration": {"drop_counters": drops, "control": c["result"]}}

def assess(policy, obs, finding):
    s, d = obs["state"], policy["decision"]
    if s == "established" and d == "deny": v = "violation"
    elif s == "established" and d == "allow": v = "conforms"
    elif s == "blocked_corroborated" and d == "deny": v = "conforms"
    elif s == "blocked_corroborated" and d == "allow": v = "legitimate path blocked"
    else: v = "inconclusive"
    out = {"verdict": v}
    if finding:
        out.update({k: finding[k] for k in ("severity", "severity_reason", "remediation") if k in finding})
    return out

def evidence_files(t):
    d = ROOT / t["evidence_dir"]
    files = sorted(p.name for p in d.iterdir())
    return {"id": f"EV-{t['trial_id'][2:]}", "dir": t["evidence_dir"],
            "files": files + [f"../ruleset.rules", f"../listener_{t['target']['node']}.log"]}

def build():
    tr = json.loads((ROOT / "results/trials.json").read_text())
    pol = json.loads((ROOT / "lab/policy.json").read_text())
    findings = json.loads((ROOT / "lab/findings.json").read_text())
    plan = json.loads((ROOT / "lab/plan.json").read_text())
    results = []
    for t in tr["trials"]:
        ruleset = (ROOT / "evidence" / t["run"] / "ruleset.rules").read_text()
        ca = fwmodel.analyse(ruleset, t["source"]["ip"], t["target"]["ip"], t["port"])
        p = policy_for(pol, t["source"]["zone"], t["target"]["zone"], t["port"])
        obs = observed_state(t)
        obs.update({"timeout_s": t["probe"]["timeout_s"], "client_result": t["probe"]["result"], "elapsed_ms": t["probe"]["elapsed_ms"], "started_utc": t["probe"]["started_utc"]})
        agree = None
        if ca["verdict"] == "unknown": agree = None
        elif obs["state"] == "established": agree = ca["verdict"] == "allowed"
        elif obs["state"] == "blocked_corroborated": agree = ca["verdict"] == "blocked"
        results.append({
            "trial_id": t["trial_id"], "run": t["run"], "run_label": t["run_label"], "note": t["note"],
            "config_version": t["config_version"], "source": t["source"], "target": t["target"],
            "protocol": t["protocol"], "port": t["port"], "initiated_by": t["initiated_by"],
            "policy": p,
            "configuration_analysis": {**ca, "config_version": t["config_version"]},
            "observed": obs,
            "config_and_observation_agree": agree,
            "assessment": assess(p, obs, findings.get(t["trial_id"])),
            "evidence": evidence_files(t),
        })
    nodes = {n["name"]: n for n in plan["nodes"]}
    services = []
    for n in plan["nodes"]:
        for port in n["listen"]:
            services.append({"zone": n["zone"], "node": n["name"], "port": port,
                             "service": {5432: "db", 22: "admin", 6379: "cache", 2049: "files", 8080: "web"}[port]})
    cells = []
    for src_zone in ("APP", "STG", "DAT"):
        for svc in services:
            if svc["zone"] == src_zone: continue
            trials = [r["trial_id"] for r in results if r["source"]["zone"] == src_zone and r["target"]["node"] == svc["node"] and r["port"] == svc["port"]]
            origin = any(n["zone"] == src_zone and n["probe_origin"] for n in plan["nodes"])
            cells.append({"cell_id": f"{src_zone}>{svc['zone']}:{svc['service']}", "source_zone": src_zone, **{"target_" + k: v for k, v in svc.items()},
                          "policy": policy_for(pol, src_zone, svc["zone"], svc["port"]),
                          "trials": trials,
                          "not_tested_reason": None if trials else ("No probe origin in this zone" if not origin else "Not in the test plan")})
    out = {"meta": tr["meta"], "policy": pol, "results": results, "cells": cells,
           "states": ["established", "blocked_corroborated", "indeterminate", "not_tested"]}
    validate(out)
    (ROOT / "results/matrix.json").write_text(json.dumps(out, indent=1) + "\n")
    return out

def validate(out):
    import jsonschema
    schema = json.loads((ROOT / "segmatrix/result.schema.json").read_text())
    for r in out["results"]:
        jsonschema.validate(r, schema)
        for f in r["evidence"]["files"]:
            if not (ROOT / r["evidence"]["dir"] / f).resolve().exists():
                raise SystemExit(f"{r['trial_id']}: missing evidence file {f}")

if __name__ == "__main__":
    o = build()
    for r in o["results"]:
        print(r["trial_id"], r["run"], f"{r['source']['node']}->{r['target']['node']}:{r['port']}",
              "policy", r["policy"]["decision"], "| config", r["configuration_analysis"]["verdict"],
              "| observed", r["observed"]["state"], "| agree", r["config_and_observation_agree"], "|", r["assessment"]["verdict"])
    for c in o["cells"]:
        if not c["trials"]: print("not tested:", c["cell_id"], "-", c["not_tested_reason"])
