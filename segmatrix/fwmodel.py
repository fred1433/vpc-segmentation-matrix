"""Configuration analysis for the lab firewall: reads an iptables-save ruleset (filter table,
FORWARD chain) and says whether a new TCP connection is allowed, blocked or unknown,
with every condition that decides it. Anything it cannot read makes the answer 'unknown'."""
import ipaddress, shlex

SUPPORTED_MATCH_MODULES = {"tcp", "conntrack", "comment"}

def parse(text):
    policy, rules, n = None, [], 0
    for line in text.splitlines():
        if line.startswith(":FORWARD"):
            policy = line.split()[1]
        if not line.startswith("-A FORWARD"):
            continue
        n += 1
        tok = shlex.split(line)[2:]
        r = {"n": n, "line": line, "unsupported": []}
        i = 0
        while i < len(tok):
            t = tok[i]
            val = tok[i + 1] if i + 1 < len(tok) else None
            if t == "-s": r["src"] = ipaddress.ip_network(val)
            elif t == "-d": r["dst"] = ipaddress.ip_network(val)
            elif t == "-p": r["proto"] = val
            elif t == "--dport": r["dport"] = int(val)
            elif t == "--ctstate": r["ctstate"] = set(val.split(","))
            elif t == "--comment": r["comment"] = val
            elif t == "-j": r["target"] = val
            elif t == "-m":
                if val not in SUPPORTED_MATCH_MODULES: r["unsupported"].append(f"-m {val}")
            else:
                r["unsupported"].append(t); i += 1; continue
            i += 2
        rules.append(r)
    return policy, rules

def _matches(r, src, dst, port, state):
    if "ctstate" in r and state not in r["ctstate"]: return False
    if "src" in r and ipaddress.ip_address(src) not in r["src"]: return False
    if "dst" in r and ipaddress.ip_address(dst) not in r["dst"]: return False
    if "proto" in r and r["proto"] != "tcp": return False
    if "dport" in r and r["dport"] != port: return False
    return True

def describe(r):
    parts = []
    if "src" in r: parts.append(f"from {r['src']}")
    if "dst" in r: parts.append(f"to {r['dst']}")
    if "dport" in r: parts.append(f"tcp/{r['dport']}")
    if "ctstate" in r: parts.append("state " + ",".join(sorted(r["ctstate"])))
    c = f' ("{r["comment"]}")' if r.get("comment") else ""
    return f"FORWARD rule {r['n']}: {r.get('target')} " + " ".join(parts) + c

def analyse(text, src, dst, port):
    policy, rules = parse(text)
    conditions = []
    if policy is None:
        return {"verdict": "unknown", "conditions": ["FORWARD chain policy not found in the ruleset"]}
    for r in rules:
        if r["unsupported"]:
            return {"verdict": "unknown", "conditions": [f"FORWARD rule {r['n']} uses {', '.join(r['unsupported'])}, which this analysis does not read"]}
        if _matches(r, src, dst, port, "NEW"):
            if r.get("target") == "ACCEPT":
                conditions.append(describe(r))
                ret = [x for x in rules if x.get("target") == "ACCEPT" and "ESTABLISHED" in x.get("ctstate", set())
                       and _matches({k: v for k, v in x.items() if k not in ("src", "dst", "dport")}, dst, src, port, "ESTABLISHED")]
                if not ret:
                    return {"verdict": "blocked", "conditions": conditions + ["no rule accepts the replies (ESTABLISHED), so the handshake cannot complete"]}
                conditions.append(describe(ret[0]) + " carries the replies")
                return {"verdict": "allowed", "conditions": conditions}
            if r.get("target") in ("DROP", "REJECT"):
                return {"verdict": "blocked", "conditions": [describe(r)]}
            if r.get("target") not in ("ACCEPT", "DROP", "REJECT"):
                return {"verdict": "unknown", "conditions": [f"FORWARD rule {r['n']} jumps to {r.get('target')}, which this analysis does not follow"]}
    return {"verdict": "allowed" if policy == "ACCEPT" else "blocked",
            "conditions": [f"no FORWARD rule matches; chain policy {policy} applies"]}
