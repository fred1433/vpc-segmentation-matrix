import pathlib
from segmatrix import fwmodel
R = pathlib.Path(__file__).resolve().parent.parent / "lab/config"
V1, V2 = (R / "fw_v1.rules").read_text(), (R / "fw_v2.rules").read_text()

def test_v1_admin_port_allowed_by_temporary_rule_and_return_rule():
    a = fwmodel.analyse(V1, "10.10.1.10", "10.10.2.20", 22)
    assert a["verdict"] == "allowed"
    assert "temporary: data migration" in a["conditions"][0]
    assert "replies" in a["conditions"][1]

def test_v2_admin_port_falls_to_policy_drop():
    a = fwmodel.analyse(V2, "10.10.1.10", "10.10.2.20", 22)
    assert a["verdict"] == "blocked" and "policy DROP" in a["conditions"][0]

def test_staging_blocked_by_explicit_rule():
    a = fwmodel.analyse(V2, "10.10.3.10", "10.10.2.20", 5432)
    assert a["verdict"] == "blocked" and "rule 5" in a["conditions"][0]

def test_unsupported_match_is_unknown_never_allowed_or_blocked():
    text = V2.replace("-m tcp --dport 5432", "-m tcp --dport 5432 -m recent --rcheck")
    assert fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 5432)["verdict"] == "unknown"

def test_jump_to_user_chain_is_unknown():
    text = V2.replace("-A FORWARD -m conntrack", "-A FORWARD -j CUSTOM\n-A FORWARD -m conntrack")
    assert fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 5432)["verdict"] == "unknown"

def test_missing_return_rule_blocks_handshake():
    text = "\n".join(l for l in V2.splitlines() if "ESTABLISHED" not in l)
    a = fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 5432)
    assert a["verdict"] == "blocked" and "replies" in a["conditions"][-1]

# Bounds of the analyser: each case below used to come out wrong instead of 'unknown' or right.
def _with(extra_before_return="", drop_return=False, extra_rules=""):
    lines = V2.splitlines()
    if drop_return: lines = [l for l in lines if "ESTABLISHED" not in l]
    out = []
    for l in lines:
        if l.startswith("-A FORWARD") and extra_before_return and not out[-1].startswith("-A FORWARD"):
            out.append(extra_before_return)
        if l == "COMMIT" and extra_rules: out.append(extra_rules)
        out.append(l)
    return "\n".join(out)

def test_protocol_all_and_6_are_read_as_tcp():
    for p in ("all", "6"):
        text = _with(extra_rules=f"-A FORWARD -s 10.10.1.0/24 -d 10.10.2.20/32 -p {p} -j ACCEPT")
        assert fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 22)["verdict"] == "allowed", p

def test_port_range_is_read():
    text = _with(extra_rules="-A FORWARD -s 10.10.1.0/24 -d 10.10.2.20/32 -p tcp -m tcp --dport 20:30 -j ACCEPT")
    assert fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 22)["verdict"] == "allowed"
    assert fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 31)["verdict"] == "blocked"

def test_stateless_return_rule_is_unknown_not_blocked():
    text = _with(drop_return=True, extra_rules="-A FORWARD -s 10.10.2.0/24 -d 10.10.1.0/24 -j ACCEPT")
    assert fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 5432)["verdict"] == "unknown"

def test_nat_table_makes_the_answer_unknown():
    text = V2 + "\n*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -d 10.10.2.20/32 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 10.10.2.21:6379\nCOMMIT\n"
    assert fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 5432)["verdict"] == "unknown"

def test_drop_placed_before_the_return_rule_blocks_the_replies():
    text = _with(extra_before_return="-A FORWARD -s 10.10.2.20/32 -d 10.10.1.0/24 -j DROP")
    a = fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 5432)
    assert a["verdict"] == "blocked" and "replies" in a["conditions"][-1]

def test_return_rule_for_other_hosts_does_not_carry_the_replies():
    text = "\n".join(l.replace("-A FORWARD -m conntrack", "-A FORWARD -s 10.10.9.0/24 -m conntrack") for l in V2.splitlines())
    assert fwmodel.analyse(text, "10.10.1.10", "10.10.2.20", 5432)["verdict"] == "blocked"
