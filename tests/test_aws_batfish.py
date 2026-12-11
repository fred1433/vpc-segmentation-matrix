"""Classification of Batfish answers and naming of its steps; runs without Batfish."""
import json, pathlib
from segmatrix import aws_batfish as ab, aws_checks
ROOT = pathlib.Path(__file__).resolve().parent.parent
AWS = json.loads((ROOT / "results/aws_analysis.json").read_text())

def test_classification_table():
    c = lambda f, r: ab.classify(f, r)[0]
    assert c(["ACCEPTED"], ["ACCEPTED"]) == "allowed"
    assert c(["ACCEPTED"], []) == "unknown"                 # no reply trace
    assert c(["ACCEPTED"], ["DENIED_IN"]) == "blocked"
    assert c(["ACCEPTED"], ["INSUFFICIENT_INFO"]) == "unknown"
    for d in ("DENIED_IN", "DENIED_OUT", "NO_ROUTE", "NULL_ROUTED"):
        assert c([d], []) == "blocked", d
    for d in ("INSUFFICIENT_INFO", "EXITS_NETWORK", "NEIGHBOR_UNREACHABLE", "DELIVERED_TO_SUBNET", "LOOP", "SOMETHING_NEW"):
        assert c([d], []) == "unknown", d
    assert c(["ACCEPTED", "DENIED_IN"], ["ACCEPTED"]) == "unknown"   # traces disagree
    assert c([], []) == "unknown"

def test_interface_issue_reaches_the_path_through_its_eni():
    issues = aws_checks.unsupported({("111", "r"): {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-b", "InterfaceType": "branch"}]}})
    src = {"groups": ["sg-1"], "enis": ["eni-a"]}
    dst = {"groups": ["sg-2"], "enis": ["eni-b"]}
    assert [i["kind"] for i in ab.touched(issues, src, dst)] == ["interface_type_not_modelled"]
    assert ab.touched(issues, src, {"groups": ["sg-2"], "enis": ["eni-c"]}) == []

def test_batfish_filter_names_are_said_plainly():
    assert ab.filter_text("~INGRESS_ACL~eni-0abc", "DENIED") == "security group (ingress) on eni-0abc denies"
    assert ab.filter_text("acl-12_egress", "PERMITTED") == "network ACL acl-12 egress permits"
    for p in AWS["paths"]:
        assert not any("~INGRESS_ACL~" in x or "~EGRESS_ACL~" in x for x in p["conditions"]), p["path_id"]

def test_export_carries_the_default_deny_batfish_reads():
    data = aws_checks.load(ROOT / "aws_model/snapshot")
    acls = [a for d in data.values() for a in d.get("NetworkAcls", [])]
    assert acls and all(aws_checks.normalise_nacl(a)[1] == [] for a in acls)
    assert not any("added to" in x and "32767" in x for x in AWS["export_summary"])

def test_every_aws_result_keeps_the_complete_batfish_answer():
    for p in AWS["paths"] + AWS["variant"]["paths"]:
        ev = json.loads((ROOT / p["evidence"]).read_text())
        assert ev["query"]["startLocation"] and ev["snapshot_sha256"] == p["snapshot_sha256"]
        assert ev["batfish_answer"] and "Forward_Traces" in json.dumps(ev["batfish_answer"])
        assert p["explanation"] and not p["explanation"].startswith(("i-", "sg-", "eni-"))
    assert AWS["variant"]["paths"][0]["kind"] == "invalid_input_check"
    assert (ROOT / "aws_model/snapshot_variant/GENERATED_BY_EMULATOR.txt").exists()

def test_a08_is_described_by_what_batfish_returned():
    a08 = next(p for p in AWS["paths"] if p["path_id"] == "A-08")
    assert a08["batfish_forward"] == "NO_ROUTE" and "No route" in a08["explanation"]
    for f in ("README.md", "site/app.js"):
        t = (ROOT / f).read_text()
        assert "crosses two peerings" not in t and "across two peerings" not in t, f
