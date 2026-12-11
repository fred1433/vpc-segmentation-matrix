import json, pathlib
from segmatrix import lab_matrix
ROOT = pathlib.Path(__file__).resolve().parent.parent
M = json.loads((ROOT / "results/matrix.json").read_text())

def _t(result, drops=None, control="handshake_completed", lines=()):
    return {"probe": {"result": result, "timeout_s": 3}, "control": {"result": control},
            "counter_deltas": drops or {}, "counter_targets": {"policy": "DROP", "rule 1": "ACCEPT"},
            "source": {"ip": "10.10.1.10"}, "listener_lines": list(lines)}

def test_four_states_present():
    states = {r["observed"]["state"] for r in M["results"]}
    assert {"established", "blocked_corroborated", "indeterminate"} <= states
    assert any(not c["trials"] for c in M["cells"])

def test_timeout_without_drop_counter_is_never_blocked():
    assert lab_matrix.observed_state(_t("timeout"))["state"] == "indeterminate"
    assert lab_matrix.observed_state(_t("timeout", {"rule 1": 2}))["state"] == "indeterminate"

def test_timeout_with_failed_control_is_never_blocked():
    assert lab_matrix.observed_state(_t("timeout", {"policy": 3}, control="timeout"))["state"] == "indeterminate"

def test_refused_is_not_segmentation_evidence():
    assert lab_matrix.observed_state(_t("refused"))["state"] == "indeterminate"

def test_concordance_with_violation_case_exists():
    assert any(r["config_and_observation_agree"] and r["assessment"]["verdict"] == "violation" for r in M["results"])

def test_every_observed_result_points_to_existing_raw_files():
    for r in M["results"]:
        for f in r["evidence"]["files"]:
            assert (ROOT / r["evidence"]["dir"] / f).resolve().exists()

def test_no_cell_filled_from_reverse_direction():
    for c in M["cells"]:
        for tid in c["trials"]:
            r = next(x for x in M["results"] if x["trial_id"] == tid)
            assert r["source"]["zone"] == c["source_zone"] and r["target"]["node"] == c["target_node"]

def test_timeout_passed_by_the_firewall_is_said_so():
    o = lab_matrix.observed_state(_t("timeout", {"rule 1": 3}, control="timeout"))
    assert o["state"] == "indeterminate" and "passed the attempt" in o["summary"] and "rule 1 ACCEPT +3" in o["summary"]
    t04 = next(r for r in M["results"] if r["trial_id"] == "T-04")
    assert "passed the attempt (rule 4 ACCEPT +3)" in t04["observed"]["summary"]
