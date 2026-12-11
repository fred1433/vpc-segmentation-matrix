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
