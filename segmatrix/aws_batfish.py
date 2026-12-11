"""Configuration analysis of the synthetic AWS export.
Reachability comes from Batfish (local container, Apache 2.0). This file only asks Batfish one
traceroute per path, keeps what it reports, and turns a path to 'unknown' when aws_checks finds
something the model cannot represent. Needs Batfish on 127.0.0.1:9996 (see README)."""
import json, pathlib, shutil, ipaddress, datetime
from segmatrix import aws_checks

ROOT = pathlib.Path(__file__).resolve().parent.parent
SNAP = ROOT / "aws_model/snapshot"

def instances(data):
    out = {}
    for (acct, region), d in data.items():
        for r in d.get("Reservations", []):
            for i in r["Instances"]:
                name = next(t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name")
                out[name] = {"id": i["InstanceId"], "ip": i["PrivateIpAddress"], "account": acct, "region": region,
                             "groups": [g["GroupId"] for g in i["SecurityGroups"]]}
    return out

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

def trace(bf, src, dst, port):
    from pybatfish.datamodel.flow import HeaderConstraints
    ans = bf.q.bidirectionalTraceroute(startLocation=src["id"],
                                       headers=HeaderConstraints(dstIps=dst["ip"], ipProtocols=["tcp"], dstPorts=str(port))).answer().frame()
    row = ans.iloc[0]
    fwd = row["Forward_Traces"][0]
    rev = row["Reverse_Traces"][0] if row["Reverse_Traces"] else None
    steps = []
    for h in fwd.hops:
        for st in h.steps:
            name = st.detail.__class__.__name__
            if name == "FilterStepDetail":
                steps.append(f"{h.node}: {st.detail.filter} {st.action}")
            elif name == "RoutingStepDetail" and any("pcx-" in str(r) for r in getattr(st.detail, "routes", [])):
                steps.append(f"{h.node}: route via peering")
            elif st.action in ("NO_ROUTE", "NULL_ROUTED", "DENIED"):
                steps.append(f"{h.node}: {name} {st.action}")
    return str(fwd.disposition), (str(rev.disposition) if rev else None), steps

def analyse_snapshot(bf, snap, name, paths, data, issues):
    bf.init_snapshot(str(snap), name=name, overwrite=True)
    init = bf.q.initIssues().answer().frame()
    red = [str(d)[:300] for d in init["Details"]] if len(init) else []
    inst = instances(data)
    affected = {i["group"] for i in issues} | {i["references"] for i in issues}
    out = []
    for pid, s, d, port in paths:
        src, dst = inst[s], inst[d]
        disp, rev, steps = trace(bf, src, dst, port)
        touched = [i for i in issues if i["group"] in src["groups"] + dst["groups"] or i["references"] in src["groups"] + dst["groups"]]
        if red:
            verdict, conds = "unknown", ["Batfish reported conversion issues: " + "; ".join(red)]
        elif touched:
            verdict, conds = "unknown", [t["detail"] for t in touched] + [f"(Batfish alone answered {disp}; not shown as a result)"]
        elif disp in ("ACCEPTED", "DELIVERED_TO_SUBNET") and rev in ("ACCEPTED", "DELIVERED_TO_SUBNET", None):
            verdict = "allowed"
            conds = steps[:]
            rule = sg_rule_text(data, dst, src, port)
            if rule: conds.append("decided at the target by " + rule)
        elif disp in ("ACCEPTED",) and rev not in ("ACCEPTED",):
            verdict, conds = "blocked", steps + [f"reply direction: {rev}"]
        else:
            verdict, conds = "blocked", steps + ([f"disposition {disp}"] if disp else [])
        out.append({"path_id": pid, "source": s, "target": d, "port": port, "verdict": verdict,
                    "batfish_forward": disp, "batfish_reverse": rev, "conditions": conds})
    return out, red

def main():
    from pybatfish.client.session import Session
    paths_def = json.loads((ROOT / "aws_model/paths.json").read_text())
    data = aws_checks.load(SNAP)
    nacl_notes = []
    for (a, r), d in data.items():
        for acl in d.get("NetworkAcls", []):
            _, added = aws_checks.normalise_nacl(acl)
            if added: nacl_notes.append(f"{a}/{r} {acl['NetworkAclId']}: implicit rule 32767 deny added for {', '.join(added)} (emulator returned none)")
    issues = aws_checks.unsupported(data)
    bf = Session(host="127.0.0.1")
    bf.set_network("segmatrix-demo")
    base, red = analyse_snapshot(bf, SNAP, "base", paths_def["paths"], data, issues)

    # variant: one rule edited by hand into the form AWS refuses across regions
    var = ROOT / "aws_model/snapshot_variant"
    if var.exists(): shutil.rmtree(var)
    shutil.copytree(SNAP, var)
    inst = instances(data)
    s, d, port = paths_def["variant"]["path"]
    f = var / "aws_configs" / inst[d]["account"] / inst[d]["region"] / "describe-security-groups.json"
    sgs = json.loads(f.read_text())
    for g in sgs["SecurityGroups"]:
        if g["GroupId"] in inst[d]["groups"]:
            g["IpPermissions"].append({"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [], "Ipv6Ranges": [],
                                      "PrefixListIds": [], "UserIdGroupPairs": [{"GroupId": inst[s]["groups"][0], "UserId": inst[s]["account"]}]})
    f.write_text(json.dumps(sgs, indent=1) + "\n")
    vdata = aws_checks.load(var)
    vissues = aws_checks.unsupported(vdata)
    variant, vred = analyse_snapshot(bf, var, "variant", [[paths_def["variant"]["id"], s, d, port]], vdata, vissues)
    import pybatfish
    notes = (SNAP / "GENERATED_BY_EMULATOR.txt").read_text().strip().splitlines()
    summary = [notes[0]]
    if any("cross-account group reference" in n for n in notes):
        summary.append("The emulator cannot store a security-group reference to another account; the staging rule uses the staging CIDR instead.")
    if any("refused the cross-region reference" in n for n in notes):
        summary.append("The emulator refused a cross-Region group reference: path A-09 adds one by hand to a copy of the export.")
    n_pcx = sum("CidrBlockSet added" in n for n in notes)
    if n_pcx: summary.append(f"CidrBlockSet added from CidrBlock in {n_pcx} peering records (the emulator leaves it out; Batfish needs it).")
    if any("prefix lists without Cidrs" in n for n in notes):
        summary.append("AWS-managed prefix lists returned without their CIDRs were left out; no rule uses them.")
    if nacl_notes: summary.append(f"Implicit rule 32767 (deny) added to {len(nacl_notes)} custom network ACL returned with no default entries.")
    out = {"generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "engine": {"batfish_image": "batfish/batfish", "pybatfish": pybatfish.__version__},
           "export_notes": (SNAP / "GENERATED_BY_EMULATOR.txt").read_text().strip().splitlines(),
           "nacl_notes": nacl_notes, "export_summary": summary, "unsupported_in_base": issues, "batfish_init_issues": red,
           "tiers": paths_def["tiers"], "paths": base,
           "variant": {"edit": paths_def["variant"]["edit"], "issues": vissues, "paths": variant}}
    (ROOT / "results/aws_analysis.json").write_text(json.dumps(out, indent=1) + "\n")
    for p in base + variant:
        print(p["path_id"], p["source"], "->", p["target"], p["port"], p["verdict"], "| batfish", p["batfish_forward"], "/", p["batfish_reverse"])
        for c in p["conditions"]: print("     ", c)

if __name__ == "__main__":
    main()
