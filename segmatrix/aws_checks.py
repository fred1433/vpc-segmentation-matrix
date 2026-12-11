"""Checks run on an AWS export before any reachability answer is shown.
They do not compute reachability (Batfish does); they decide when an answer must be 'unknown'."""
import json, pathlib

AWS_DEFAULT_DENY = 32767

def load(snapshot):
    data = {}
    for f in pathlib.Path(snapshot).glob("aws_configs/*/*/*.json"):
        acct, region = f.parent.parent.name, f.parent.name
        data.setdefault((acct, region), {}).update(json.loads(f.read_text()))
    return data

def normalise_nacl(acl):
    """AWS returns rule 32767 (deny all) in each direction; an emulator may return no entries.
    Both forms mean the same thing; this adds the implicit rules when absent and says so."""
    added = []
    entries = list(acl.get("Entries", []))
    for egress in (False, True):
        if not any(e["RuleNumber"] == AWS_DEFAULT_DENY and e["Egress"] == egress for e in entries):
            entries.append({"RuleNumber": AWS_DEFAULT_DENY, "Egress": egress, "Protocol": "-1",
                            "RuleAction": "deny", "CidrBlock": "0.0.0.0/0"})
            added.append("egress" if egress else "ingress")
    return {**acl, "Entries": sorted(entries, key=lambda e: (e["Egress"], e["RuleNumber"]))}, added

def nacl_decides(acl, egress, ip_in_cidr, port):
    """First matching rule in number order; stateless, so callers check both directions."""
    acl, _ = normalise_nacl(acl)
    for e in acl["Entries"]:
        if e["Egress"] != egress or "CidrBlock" not in e: continue
        if not ip_in_cidr(e["CidrBlock"]): continue
        if e["Protocol"] not in ("-1", "6"): continue
        pr = e.get("PortRange")
        if pr and not (pr["From"] <= port <= pr["To"]): continue
        return e
    return None

def unsupported(data):
    """Conditions the model cannot represent faithfully. Each makes affected paths 'unknown'."""
    issues = []
    groups = {(a, r): {g["GroupId"] for g in d.get("SecurityGroups", [])} for (a, r), d in data.items()}
    all_groups = {g: (a, r) for (a, r), gs in groups.items() for g in gs}
    for (acct, region), d in data.items():
        for sg in d.get("SecurityGroups", []):
            for direction in ("IpPermissions", "IpPermissionsEgress"):
                for perm in sg.get(direction, []):
                    for pair in perm.get("UserIdGroupPairs", []):
                        ref = pair["GroupId"]
                        if ref in groups[(acct, region)]:
                            continue
                        where = all_groups.get(ref)
                        if where and where[1] != region:
                            issues.append({"kind": "cross_region_group_reference", "group": sg["GroupId"], "references": ref,
                                           "detail": "A security group in another Region cannot be referenced across an inter-Region peering; AWS requires the peer VPC CIDR. The export holds a rule AWS would not accept, so the paths through this group are unknown."})
                        elif where:
                            continue  # same region, other account: valid form account/sg-id
                        elif pair.get("UserId") and pair["UserId"] != acct:
                            issues.append({"kind": "group_in_account_not_exported", "group": sg["GroupId"], "references": ref,
                                           "detail": f"References a group in account {pair['UserId']} whose export is missing."})
                        else:
                            issues.append({"kind": "unknown_group_reference", "group": sg["GroupId"], "references": ref,
                                           "detail": "References a group that is not in the export."})
                    for pl in perm.get("PrefixListIds", []):
                        known = any(p["PrefixListId"] == pl["PrefixListId"] for dd in data.values() for p in dd.get("PrefixLists", []))
                        if not known:
                            issues.append({"kind": "prefix_list_without_entries", "group": sg["GroupId"], "references": pl["PrefixListId"],
                                           "detail": "Prefix list entries are not in the export (get-managed-prefix-list-entries)."})
        for eni in d.get("NetworkInterfaces", []):
            if eni.get("InterfaceType", "interface") not in ("interface",):
                issues.append({"kind": "interface_type_not_modelled", "group": None, "references": eni["NetworkInterfaceId"], "eni": eni["NetworkInterfaceId"],
                               "detail": f"Interface type {eni.get('InterfaceType')} is outside what this demo checks."})
    return issues
