"""Configuration analysis of the synthetic AWS export.
Reachability comes from Batfish (local container, Apache 2.0). This file asks Batfish one
bidirectional traceroute per path, stores its complete answer under evidence/aws/, and classifies
it with an explicit table: only a forward ACCEPTED with every reply ACCEPTED is 'allowed', only a
denial or a missing route is 'blocked', and everything else (no reply trace, insufficient
information, traffic leaving the network, traces that disagree, a resource aws_checks flags) is
'unknown'. Needs Batfish on 127.0.0.1:9996 (see README)."""
import json, pathlib, shutil, ipaddress, datetime, hashlib, subprocess, re
from segmatrix import aws_checks

ROOT = pathlib.Path(__file__).resolve().parent.parent
SNAP = ROOT / "aws_model/snapshot"
VAR = ROOT / "aws_model/snapshot_variant"
EVID = ROOT / "evidence/aws"

# Batfish flow dispositions, classified once. Anything not listed is 'unknown'.
REACHES = {"ACCEPTED"}
STOPS = {"DENIED_IN", "DENIED_OUT", "NO_ROUTE", "NULL_ROUTED"}

def instances(data):
    out = {}
    for (acct, region), d in data.items():
        for r in d.get("Reservations", []):
            for i in r["Instances"]:
                name = next(t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name")
                out[name] = {"id": i["InstanceId"], "ip": i["PrivateIpAddress"], "account": acct, "region": region,
                             "groups": [g["GroupId"] for g in i["SecurityGroups"]],
                             "enis": [n["NetworkInterfaceId"] for n in i.get("NetworkInterfaces", [])],
                             "subnet": i.get("SubnetId")}
    return out

def classify(forward, reverse):
    """forward, reverse: every disposition Batfish returned for the path (all rows, all traces)."""
    fwd, rev = set(forward), set(reverse)
    if not fwd:
        return "unknown", "Batfish returned no forward trace"
    if len(fwd) > 1:
        return "unknown", "Batfish returned forward traces that disagree (" + ", ".join(sorted(fwd)) + ")"
    f = next(iter(fwd))
    if f in STOPS:
        return "blocked", None
    if f not in REACHES:
        return "unknown", f"forward disposition {f} does not settle reachability in this model"
    if not rev:
        return "unknown", "forward ACCEPTED but Batfish returned no reply trace, so the return path is not established"
    if len(rev) > 1:
        return "unknown", "reply traces disagree (" + ", ".join(sorted(rev)) + ")"
    r = next(iter(rev))
    if r in REACHES:
        return "allowed", None
    if r in STOPS:
        return "blocked", f"the replies stop: {r}"
    return "unknown", f"reply disposition {r} does not settle reachability in this model"

def touched(issues, src, dst):
    """Issues from aws_checks that concern the source or the target (by group or by interface)."""
    groups = set(src["groups"] + dst["groups"])
    enis = set(src.get("enis", []) + dst.get("enis", []))
    return [i for i in issues if i.get("group") in groups or i.get("references") in groups or i.get("eni") in enis]

_SG = re.compile(r"^~(INGRESS|EGRESS)_ACL~(eni-[0-9a-f]+)$")
_NACL = re.compile(r"^(acl-[0-9a-f]+)_(ingress|egress)$")

def filter_text(name, action):
    """Batfish names a security group check ~INGRESS_ACL~eni-... ; this says what it is."""
    verb = {"PERMITTED": "permits", "DENIED": "denies"}.get(str(action), str(action))
    m = _SG.match(name)
    if m: return f"security group ({m.group(1).lower()}) on {m.group(2)} {verb}"
    m = _NACL.match(name)
    if m: return f"network ACL {m.group(1)} {m.group(2)} {verb}"
    return f"{name} {verb}"

def steps_of(trace):
    steps, stop = [], None
    for h in trace.hops:
        for st in h.steps:
            name = st.detail.__class__.__name__
            if name == "FilterStepDetail":
                steps.append(f"{h.node}: " + filter_text(st.detail.filter, st.action))
                if str(st.action) == "DENIED":
                    stop = ("sg" if _SG.match(st.detail.filter) else "nacl" if _NACL.match(st.detail.filter) else "filter", st.detail.filter)
            elif name == "RoutingStepDetail" and any("pcx-" in str(r) for r in getattr(st.detail, "routes", [])):
                steps.append(f"{h.node}: route via peering")
            elif str(st.action) in ("NO_ROUTE", "NULL_ROUTED"):
                steps.append(f"{h.node}: no route to the destination" if str(st.action) == "NO_ROUTE" else f"{h.node}: null route")
                stop = (str(st.action), h.node)
    return steps, stop

def explain(verdict, fwd, stop, rule, why, issues):
    """Plain sentence shown before the identifiers."""
    if issues:
        return "Unknown: the export holds a rule or resource this model cannot represent."
    if verdict == "allowed":
        return "Reachable both ways. " + (("The target's security group admits the source " + ("by group." if " from group " in rule else "by CIDR.")) if rule else "")
    if verdict == "unknown":
        return "Unknown: " + why + "."
    if stop and stop[0] == "sg":
        return "The target's security group does not admit this source." if "INGRESS" in stop[1] else "The source's security group does not let this traffic out."
    if stop and stop[0] == "nacl":
        return "A network ACL denies this traffic."
    if stop and stop[0] == "NO_ROUTE":
        return "No route from the source subnet to the destination in this snapshot."
    return f"Stopped: {fwd}."

def sg_rule_text(data, inst, src, port):
    """Display only: which ingress permission of the target admits the source (Batfish already decided)."""
    for (acct, region), d in data.items():
        for sg in d.get("SecurityGroups", []):
            if sg["GroupId"] not in inst["groups"]: continue
            for p in sg.get("IpPermissions", []):
                if p.get("IpProtocol") not in ("tcp", "-1"): continue
                if p.get("IpProtocol") == "tcp" and not (p["FromPort"] <= port <= p["ToPort"]): continue
                for rng in p.get("IpRanges", []):
                    if ipaddress.ip_address(src["ip"]) in ipaddress.ip_network(rng["CidrIp"]):
                        return f"{sg['GroupId']} ({sg['GroupName']}) ingress tcp/{port} from CIDR {rng['CidrIp']}"
                for pair in p.get("UserIdGroupPairs", []):
                    if pair["GroupId"] in src["groups"]:
                        return f"{sg['GroupId']} ({sg['GroupName']}) ingress tcp/{port} from group {pair['GroupId']}"
    return None

def snapshot_hash(snap):
    h = hashlib.sha256()
    for f in sorted(pathlib.Path(snap).rglob("*")):
        if f.is_file():
            h.update(str(f.relative_to(snap)).encode()); h.update(b"\0"); h.update(f.read_bytes())
    return h.hexdigest()

def _raw(ans):
    try:
        return json.loads(json.dumps(ans, default=str))
    except TypeError:
        return {"repr": repr(ans)}

def trace(bf, src, dst, port):
    from pybatfish.datamodel.flow import HeaderConstraints
    params = {"question": "bidirectionalTraceroute", "startLocation": src["id"], "dstIps": dst["ip"], "ipProtocols": ["tcp"], "dstPorts": str(port)}
    answer = bf.q.bidirectionalTraceroute(startLocation=src["id"],
                                          headers=HeaderConstraints(dstIps=dst["ip"], ipProtocols=["tcp"], dstPorts=str(port))).answer()
    frame = answer.frame()
    fwd, rev, first_fwd = [], [], None
    for _, row in frame.iterrows():
        for t in row["Forward_Traces"]:
            fwd.append(str(t.disposition)); first_fwd = first_fwd or t
        for t in (row["Reverse_Traces"] or []):
            rev.append(str(t.disposition))
    steps, stop = steps_of(first_fwd) if first_fwd else ([], None)
    return params, _raw(answer), fwd, rev, steps, stop, len(frame)

def analyse_snapshot(bf, snap, name, paths, data, issues, kind):
    bf.init_snapshot(str(snap), name=name, overwrite=True)
    init = bf.q.initIssues().answer().frame()
    red = [str(d)[:300] for d in init["Details"]] if len(init) else []
    inst = instances(data)
    sha = snapshot_hash(snap)
    out = []
    for pid, s, d, port in paths:
        src, dst = inst[s], inst[d]
        params, raw, fwd, rev, steps, stop, nrows = trace(bf, src, dst, port)
        ev = EVID / f"{pid}.json"
        ev.parent.mkdir(parents=True, exist_ok=True)
        ev.write_text(json.dumps({"path_id": pid, "snapshot": str(snap.relative_to(ROOT)), "snapshot_sha256": sha,
                                  "query": params, "batfish_answer": raw}, indent=1) + "\n")
        hit = touched(issues, src, dst)
        verdict, why = classify(fwd, rev)
        rule = None
        if red:
            verdict, why = "unknown", "Batfish reported conversion issues"
            conds = ["Batfish reported conversion issues: " + "; ".join(red)]
        elif hit:
            verdict = "unknown"
            conds = [t["detail"] for t in hit] + [f"(Batfish alone answered {'/'.join(sorted(set(fwd)))}; not shown as a result)"]
        else:
            conds = steps[:]
            if verdict == "allowed":
                rule = sg_rule_text(data, dst, src, port)
                if rule: conds.append("decided at the target by " + rule)
            if why: conds.append(why)
        fset, rset = sorted(set(fwd)), sorted(set(rev))
        out.append({"path_id": pid, "kind": kind, "source": s, "target": d, "port": port, "verdict": verdict,
                    "explanation": explain(verdict, "/".join(fset), stop, rule, why, hit or red),
                    "batfish_forward": "/".join(fset) or None, "batfish_reverse": "/".join(rset) or None,
                    "traces": {"rows": nrows, "forward": len(fwd), "reverse": len(rev)},
                    "conditions": conds, "evidence": f"evidence/aws/{pid}.json", "snapshot_sha256": sha})
    return out, red

def batfish_image():
    try:
        r = subprocess.run(["docker", "inspect", "--format", "{{.Config.Image}}|{{.Image}}", "segmatrix-batfish"], capture_output=True, text=True, timeout=20)
        if r.returncode == 0 and "|" in r.stdout:
            img, digest = r.stdout.strip().split("|", 1)
            return {"image": img, "image_id": digest}
    except (OSError, subprocess.SubprocessError):
        pass
    return {"image": None, "image_id": None}

def main():
    from pybatfish.client.session import Session
    paths_def = json.loads((ROOT / "aws_model/paths.json").read_text())
    data = aws_checks.load(SNAP)
    missing_default = []
    for (a, r), d in data.items():
        for acl in d.get("NetworkAcls", []):
            _, added = aws_checks.normalise_nacl(acl)
            if added: missing_default.append(f"{a}/{r} {acl['NetworkAclId']}: no rule 32767 for {', '.join(added)}")
    if missing_default:
        raise SystemExit("export without the default deny rules; run make aws-export: " + "; ".join(missing_default))
    issues = aws_checks.unsupported(data)
    if EVID.exists(): shutil.rmtree(EVID)
    bf = Session(host="127.0.0.1")
    bf.set_network("segmatrix-demo")
    base, red = analyse_snapshot(bf, SNAP, "base", paths_def["paths"], data, issues, "path")

    # invalid-input check: one rule edited by hand into the form AWS refuses across Regions
    if VAR.exists(): shutil.rmtree(VAR)
    shutil.copytree(SNAP, VAR)
    inst = instances(data)
    s, d, port = paths_def["variant"]["path"]
    f = VAR / "aws_configs" / inst[d]["account"] / inst[d]["region"] / "describe-security-groups.json"
    sgs = json.loads(f.read_text())
    for g in sgs["SecurityGroups"]:
        if g["GroupId"] in inst[d]["groups"]:
            g["IpPermissions"].append({"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [], "Ipv6Ranges": [],
                                      "PrefixListIds": [], "UserIdGroupPairs": [{"GroupId": inst[s]["groups"][0], "UserId": inst[s]["account"]}]})
    f.write_text(json.dumps(sgs, indent=1) + "\n")
    (VAR / "GENERATED_BY_EMULATOR.txt").write_text((SNAP / "GENERATED_BY_EMULATOR.txt").read_text() +
        f"EDITED BY HAND for the invalid-input check: {f.relative_to(VAR)} gains a group reference across Regions.\n")
    vdata = aws_checks.load(VAR)
    vissues = aws_checks.unsupported(vdata)
    variant, vred = analyse_snapshot(bf, VAR, "variant", [[paths_def["variant"]["id"], s, d, port]], vdata, vissues, "invalid_input_check")
    import pybatfish
    notes = (SNAP / "GENERATED_BY_EMULATOR.txt").read_text().strip().splitlines()
    summary = [notes[0]]
    if any("cross-account group reference" in n for n in notes):
        summary.append("The emulator cannot store a security-group reference to another account; the staging rule uses the staging CIDR instead.")
    if any("refused the cross-region reference" in n for n in notes):
        summary.append("The emulator refused a cross-Region group reference: check A-09 adds one by hand to a copy of the export.")
    if any("CidrBlockSet added" in n for n in notes):
        summary.append("CidrBlockSet added from CidrBlock on each peering record (the emulator leaves it out; Batfish needs it).")
    if any("prefix lists without Cidrs" in n for n in notes):
        summary.append("AWS-managed prefix lists returned without their CIDRs were left out; no rule uses them.")
    n_acl = sum("rule 32767" in n for n in notes)
    if n_acl:
        summary.append(f"Rule 32767 (deny all, both directions) written into the export for {n_acl} custom network ACL the emulator returned without it, as AWS returns it. Batfish reads it; no path in this model reaches it.")
    out = {"generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "engine": {**batfish_image(), "pybatfish": pybatfish.__version__},
           "snapshot_sha256": snapshot_hash(SNAP), "variant_snapshot_sha256": snapshot_hash(VAR),
           "dispositions": {"allowed": "forward " + "/".join(sorted(REACHES)) + " and every reply " + "/".join(sorted(REACHES)),
                            "blocked": "forward " + "/".join(sorted(STOPS)) + ", or replies " + "/".join(sorted(STOPS)),
                            "unknown": "anything else, including no reply trace, INSUFFICIENT_INFO, EXITS_NETWORK, NEIGHBOR_UNREACHABLE and traces that disagree"},
           "export_notes": notes, "export_summary": summary, "unsupported_in_base": issues, "batfish_init_issues": red,
           "tiers": paths_def["tiers"], "paths": base,
           "variant": {"edit": paths_def["variant"]["edit"], "issues": vissues, "paths": variant}}
    (ROOT / "results/aws_analysis.json").write_text(json.dumps(out, indent=1) + "\n")
    for p in base + variant:
        print(p["path_id"], p["source"], "->", p["target"], p["port"], p["verdict"], "| batfish", p["batfish_forward"], "/", p["batfish_reverse"], "|", p["explanation"])
        for c in p["conditions"]: print("     ", c)

if __name__ == "__main__":
    main()
