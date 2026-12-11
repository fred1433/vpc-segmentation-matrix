"""Configuration analysis for the lab firewall: reads an iptables-save ruleset (filter table,
FORWARD chain) and says whether a new TCP connection is allowed, blocked or unknown,
with every condition that decides it. Anything it cannot read makes the answer 'unknown':
an unsupported match, a jump to another chain, a nat/mangle/raw table holding rules, a reply
that only a stateless rule would carry, or a reply rule that depends on the client's port."""
import ipaddress, shlex

SUPPORTED_MATCH_MODULES = {"tcp", "conntrack", "comment"}
TCP_NAMES = {"tcp", "6", "all", "0"}          # -p values that include TCP

def _ports(val):
    """'22' or '20:30' (iptables range) -> (low, high)."""
    lo, _, hi = val.partition(":")
    lo = int(lo) if lo else 0
    hi = int(hi) if hi else (65535 if _ else lo)
    return lo, hi

def parse(text):
    policy, rules, n, table, other_tables = None, [], 0, None, []
    for line in text.splitlines():
        if line.startswith("*"):
            table = line[1:].strip(); continue
        if table != "filter":
            if line.startswith("-A ") and table not in other_tables:
                other_tables.append(table)
            continue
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
            elif t == "-p": r["proto"] = val.lower()
            elif t == "--dport":
                try: r["dport"] = _ports(val)
                except ValueError: r["unsupported"].append(f"--dport {val}")
            elif t == "--sport":
                try: r["sport"] = _ports(val)
                except ValueError: r["unsupported"].append(f"--sport {val}")
            elif t == "--ctstate": r["ctstate"] = set(val.split(","))
            elif t == "--comment": r["comment"] = val
            elif t == "-j": r["target"] = val
            elif t == "-m":
                if val not in SUPPORTED_MATCH_MODULES: r["unsupported"].append(f"-m {val}")
            else:
                r["unsupported"].append(t); i += 1; continue
            i += 2
        rules.append(r)
    return policy, rules, other_tables

def _in(port, rng): return rng[0] <= port <= rng[1]

def _addr_match(r, src, dst):
    if "src" in r and ipaddress.ip_address(src) not in r["src"]: return False
    if "dst" in r and ipaddress.ip_address(dst) not in r["dst"]: return False
    return True

def _matches_new(r, src, dst, port):
    if "ctstate" in r and "NEW" not in r["ctstate"]: return False
    if "proto" in r and r["proto"] not in TCP_NAMES: return False
    if "dport" in r and not _in(port, r["dport"]): return False
    if "sport" in r: return None            # the client's source port is not known in advance
    return _addr_match(r, src, dst)

def _port_text(rng): return str(rng[0]) if rng[0] == rng[1] else f"{rng[0]}-{rng[1]}"

def describe(r):
    parts = []
    if "src" in r: parts.append(f"from {r['src']}")
    if "dst" in r: parts.append(f"to {r['dst']}")
    if r.get("proto") and r["proto"] not in ("tcp", "6"): parts.append(f"protocol {r['proto']}")
    if "dport" in r: parts.append(f"tcp/{_port_text(r['dport'])}")
    if "sport" in r: parts.append(f"source port {_port_text(r['sport'])}")
    if "ctstate" in r: parts.append("state " + ",".join(sorted(r["ctstate"])))
    c = f' ("{r["comment"]}")' if r.get("comment") else ""
    return f"FORWARD rule {r['n']}: {r.get('target')} " + " ".join(parts) + c

def _unknown(why): return {"verdict": "unknown", "conditions": [why]}

def _reply(rules, policy, src, dst, port):
    """Walks the chain, in order, for the replies (dst -> src, from tcp/port, state ESTABLISHED)."""
    for r in rules:
        if "ctstate" in r and "ESTABLISHED" not in r["ctstate"]: continue
        if "proto" in r and r["proto"] not in TCP_NAMES: continue
        if "sport" in r and not _in(port, r["sport"]): continue
        if not _addr_match(r, dst, src): continue
        if "dport" in r:
            return "unknown", f"FORWARD rule {r['n']} matches replies on a destination port, which is the client's ephemeral port: not decidable from the ruleset"
        t = r.get("target")
        if t == "ACCEPT":
            if "ESTABLISHED" in r.get("ctstate", set()):
                return "allowed", describe(r) + " carries the replies"
            return "unknown", describe(r) + " would accept the replies without connection tracking; this analysis does not settle stateless returns"
        if t in ("DROP", "REJECT"):
            return "blocked", describe(r) + " drops the replies, so the handshake cannot complete"
        return "unknown", f"FORWARD rule {r['n']} jumps to {t} for the replies, which this analysis does not follow"
    if policy == "ACCEPT":
        return "allowed", "replies fall to chain policy ACCEPT"
    return "blocked", "no rule accepts the replies (ESTABLISHED), so the handshake cannot complete"

def analyse(text, src, dst, port):
    policy, rules, other_tables = parse(text)
    if other_tables:
        return _unknown(f"the ruleset holds rules in the {', '.join(other_tables)} table, which can rewrite or untrack packets; this analysis reads the filter table only")
    if policy is None:
        return _unknown("FORWARD chain policy not found in the ruleset")
    bad = [r for r in rules if r["unsupported"]]
    if bad:
        r = bad[0]
        return _unknown(f"FORWARD rule {r['n']} uses {', '.join(r['unsupported'])}, which this analysis does not read")
    conditions = None
    for r in rules:
        m = _matches_new(r, src, dst, port)
        if m is None:
            return _unknown(f"FORWARD rule {r['n']} matches on the client's source port, which is not known in advance")
        if not m: continue
        t = r.get("target")
        if t == "ACCEPT":
            conditions = [describe(r)]; break
        if t in ("DROP", "REJECT"):
            return {"verdict": "blocked", "conditions": [describe(r)]}
        return _unknown(f"FORWARD rule {r['n']} jumps to {t}, which this analysis does not follow")
    if conditions is None:
        if policy != "ACCEPT":
            return {"verdict": "blocked", "conditions": [f"no FORWARD rule matches; chain policy {policy} applies"]}
        conditions = ["no FORWARD rule matches; chain policy ACCEPT applies"]
    verdict, why = _reply(rules, policy, src, dst, port)
    return {"verdict": verdict, "conditions": conditions + [why]}
