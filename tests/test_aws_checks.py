import json, pathlib, copy, ipaddress
from segmatrix import aws_checks
F = pathlib.Path(__file__).resolve().parent / "fixtures"

def test_aws_doc_nacls_already_carry_rule_32767():
    doc = json.loads((F / "aws_cli_doc_describe_network_acls.json").read_text())
    for acl in doc["NetworkAcls"]:
        _, added = aws_checks.normalise_nacl(acl)
        assert added == []

def test_emulator_empty_nacl_gets_both_implicit_denies():
    norm, added = aws_checks.normalise_nacl({"NetworkAclId": "acl-x", "Entries": []})
    assert added == ["ingress", "egress"]
    assert all(e["RuleAction"] == "deny" and e["RuleNumber"] == 32767 for e in norm["Entries"])

def test_both_forms_decide_the_same():
    doc = json.loads((F / "aws_cli_doc_describe_network_acls.json").read_text())["NetworkAcls"][0]
    stripped = copy.deepcopy(doc); stripped["Entries"] = [e for e in doc["Entries"] if e["RuleNumber"] != 32767]
    inside = lambda c: ipaddress.ip_address("10.0.0.5") in ipaddress.ip_network(c)
    for egress in (False, True):
        assert aws_checks.nacl_decides(doc, egress, inside, 443) == aws_checks.nacl_decides(stripped, egress, inside, 443)

def _sg(gid, pairs):
    return {"GroupId": gid, "GroupName": gid, "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 1, "ToPort": 1, "UserIdGroupPairs": pairs}]}

def test_cross_region_group_reference_is_flagged():
    data = {("111", "region-a"): {"SecurityGroups": [_sg("sg-a", [{"GroupId": "sg-b"}])]},
            ("111", "region-b"): {"SecurityGroups": [_sg("sg-b", [])]}}
    kinds = [i["kind"] for i in aws_checks.unsupported(data)]
    assert kinds == ["cross_region_group_reference"]

def test_same_region_other_account_reference_is_accepted():
    data = {("111", "region-a"): {"SecurityGroups": [_sg("sg-a", [{"GroupId": "sg-c", "UserId": "222"}])]},
            ("222", "region-a"): {"SecurityGroups": [_sg("sg-c", [])]}}
    assert aws_checks.unsupported(data) == []

def test_reference_to_unexported_account_is_flagged():
    data = {("111", "region-a"): {"SecurityGroups": [_sg("sg-a", [{"GroupId": "sg-z", "UserId": "333"}])]}}
    assert aws_checks.unsupported(data)[0]["kind"] == "group_in_account_not_exported"
