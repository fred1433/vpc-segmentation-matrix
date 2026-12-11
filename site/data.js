window.SEG = {
"matrix": {
"meta": {
"executed_utc": "2026-12-11T13:50:57+00:00",
"kernel": "Linux 6.8.0-117-generic",
"iptables": "iptables v1.8.10 (nf_tables)",
"access_level": "root inside a disposable local container; no credentials involved",
"untested_sources": [
"db",
"cache",
"files"
]
},
"policy": {
"policy_id": "LAB-POL-1",
"note": "Written separately from the firewall configuration it is checked against. First matching statement wins; anything not listed is denied.",
"zones": {
"APP": {
"name": "Application",
"cidr": "10.10.1.0/24"
},
"DAT": {
"name": "Data",
"cidr": "10.10.2.0/24"
},
"STG": {
"name": "Staging",
"cidr": "10.10.3.0/24"
}
},
"statements": [
{
"id": "P-1",
"from": "APP",
"to": "DAT",
"service": "db",
"port": 5432,
"decision": "allow",
"text": "The application zone may open database sessions."
},
{
"id": "P-2",
"from": "APP",
"to": "DAT",
"service": "cache",
"port": 6379,
"decision": "allow",
"text": "The application zone may use the cache."
},
{
"id": "P-3",
"from": "APP",
"to": "DAT",
"service": "files",
"port": 2049,
"decision": "allow",
"text": "The application zone may mount the file share."
},
{
"id": "P-4",
"from": "APP",
"to": "DAT",
"service": "admin",
"port": 22,
"decision": "deny",
"text": "Management access to data hosts never comes from the application zone."
},
{
"id": "P-5",
"from": "STG",
"to": "DAT",
"service": "*",
"port": "*",
"decision": "deny",
"text": "Staging never reaches production data."
},
{
"id": "P-6",
"from": "STG",
"to": "APP",
"service": "*",
"port": "*",
"decision": "deny",
"text": "Staging never calls the production application."
},
{
"id": "P-7",
"from": "DAT",
"to": "*",
"service": "*",
"port": "*",
"decision": "deny",
"text": "Data hosts do not initiate connections to other zones."
}
]
},
"results": [
{
"trial_id": "T-01",
"run": "R1",
"run_label": "as found",
"note": null,
"config_version": "18ce9eaa879f",
"source": {
"node": "app1",
"zone": "APP",
"ip": "10.10.1.10"
},
"target": {
"node": "db",
"zone": "DAT",
"ip": "10.10.2.20"
},
"protocol": "tcp",
"port": 5432,
"initiated_by": "source",
"policy": {
"id": "P-1",
"decision": "allow",
"text": "The application zone may open database sessions."
},
"configuration_analysis": {
"verdict": "allowed",
"conditions": [
"FORWARD rule 2: ACCEPT from 10.10.1.0/24 to 10.10.2.20/32 tcp/5432 (\"app to db\")",
"FORWARD rule 1: ACCEPT state ESTABLISHED,RELATED carries the replies"
],
"config_version": "18ce9eaa879f"
},
"observed": {
"state": "established",
"summary": "TCP handshake completed and the target listener logged the source address",
"corroboration": {
"listener_logged_source": true
},
"timeout_s": 3.0,
"client_result": "handshake_completed",
"elapsed_ms": 0,
"started_utc": "2026-12-11T13:51:00.024+00:00"
},
"config_and_observation_agree": true,
"assessment": {
"verdict": "conforms"
},
"evidence": {
"id": "EV-01",
"dir": "evidence/R1/T-01",
"files": [
"control_from_firewall.json",
"counters_after.txt",
"counters_before.txt",
"listener_excerpt.log",
"probe.json",
"../ruleset.rules",
"../listener_db.log"
],
"links": [
{
"name": "control_from_firewall.json",
"href": "evidence/R1/T-01/control_from_firewall.json"
},
{
"name": "counters_after.txt",
"href": "evidence/R1/T-01/counters_after.txt.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-01/counters_before.txt.txt"
},
{
"name": "listener_excerpt.log",
"href": "evidence/R1/T-01/listener_excerpt.log.txt"
},
{
"name": "probe.json",
"href": "evidence/R1/T-01/probe.json"
},
{
"name": "ruleset.rules",
"href": "evidence/R1/ruleset.rules.txt"
},
{
"name": "listener_db.log",
"href": "evidence/R1/listener_db.log.txt"
}
]
}
},
{
"trial_id": "T-02",
"run": "R1",
"run_label": "as found",
"note": null,
"config_version": "18ce9eaa879f",
"source": {
"node": "app1",
"zone": "APP",
"ip": "10.10.1.10"
},
"target": {
"node": "db",
"zone": "DAT",
"ip": "10.10.2.20"
},
"protocol": "tcp",
"port": 22,
"initiated_by": "source",
"policy": {
"id": "P-4",
"decision": "deny",
"text": "Management access to data hosts never comes from the application zone."
},
"configuration_analysis": {
"verdict": "allowed",
"conditions": [
"FORWARD rule 5: ACCEPT from 10.10.1.0/24 to 10.10.2.0/24 (\"temporary: data migration\")",
"FORWARD rule 1: ACCEPT state ESTABLISHED,RELATED carries the replies"
],
"config_version": "18ce9eaa879f"
},
"observed": {
"state": "established",
"summary": "TCP handshake completed and the target listener logged the source address",
"corroboration": {
"listener_logged_source": true
},
"timeout_s": 3.0,
"client_result": "handshake_completed",
"elapsed_ms": 0,
"started_utc": "2026-12-11T13:51:00.797+00:00"
},
"config_and_observation_agree": true,
"assessment": {
"verdict": "violation",
"severity": "Medium",
"severity_reason": "A management port on a data host answered from the application zone, against statement P-4. Only the TCP handshake was completed: no login was attempted and no data was read, so exposure of the service behind it is not shown. Rated on the path, not on the port alone.",
"remediation": "Remove FORWARD rule 5 (\"temporary: data migration\"), which lets the whole application subnet reach the whole data subnet. Keep the three per-service rules. Retest tcp/22 and the database path."
},
"evidence": {
"id": "EV-02",
"dir": "evidence/R1/T-02",
"files": [
"control_from_firewall.json",
"counters_after.txt",
"counters_before.txt",
"listener_excerpt.log",
"probe.json",
"../ruleset.rules",
"../listener_db.log"
],
"links": [
{
"name": "control_from_firewall.json",
"href": "evidence/R1/T-02/control_from_firewall.json"
},
{
"name": "counters_after.txt",
"href": "evidence/R1/T-02/counters_after.txt.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-02/counters_before.txt.txt"
},
{
"name": "listener_excerpt.log",
"href": "evidence/R1/T-02/listener_excerpt.log.txt"
},
{
"name": "probe.json",
"href": "evidence/R1/T-02/probe.json"
},
{
"name": "ruleset.rules",
"href": "evidence/R1/ruleset.rules.txt"
},
{
"name": "listener_db.log",
"href": "evidence/R1/listener_db.log.txt"
}
]
}
},
{
"trial_id": "T-03",
"run": "R1",
"run_label": "as found",
"note": null,
"config_version": "18ce9eaa879f",
"source": {
"node": "app1",
"zone": "APP",
"ip": "10.10.1.10"
},
"target": {
"node": "cache",
"zone": "DAT",
"ip": "10.10.2.21"
},
"protocol": "tcp",
"port": 6379,
"initiated_by": "source",
"policy": {
"id": "P-2",
"decision": "allow",
"text": "The application zone may use the cache."
},
"configuration_analysis": {
"verdict": "allowed",
"conditions": [
"FORWARD rule 3: ACCEPT from 10.10.1.0/24 to 10.10.2.21/32 tcp/6379 (\"app to cache\")",
"FORWARD rule 1: ACCEPT state ESTABLISHED,RELATED carries the replies"
],
"config_version": "18ce9eaa879f"
},
"observed": {
"state": "established",
"summary": "TCP handshake completed and the target listener logged the source address",
"corroboration": {
"listener_logged_source": true
},
"timeout_s": 3.0,
"client_result": "handshake_completed",
"elapsed_ms": 0,
"started_utc": "2026-12-11T13:51:01.514+00:00"
},
"config_and_observation_agree": true,
"assessment": {
"verdict": "conforms"
},
"evidence": {
"id": "EV-03",
"dir": "evidence/R1/T-03",
"files": [
"control_from_firewall.json",
"counters_after.txt",
"counters_before.txt",
"listener_excerpt.log",
"probe.json",
"../ruleset.rules",
"../listener_cache.log"
],
"links": [
{
"name": "control_from_firewall.json",
"href": "evidence/R1/T-03/control_from_firewall.json"
},
{
"name": "counters_after.txt",
"href": "evidence/R1/T-03/counters_after.txt.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-03/counters_before.txt.txt"
},
{
"name": "listener_excerpt.log",
"href": "evidence/R1/T-03/listener_excerpt.log.txt"
},
{
"name": "probe.json",
"href": "evidence/R1/T-03/probe.json"
},
{
"name": "ruleset.rules",
"href": "evidence/R1/ruleset.rules.txt"
},
{
"name": "listener_cache.log",
"href": "evidence/R1/listener_cache.log.txt"
}
]
}
},
{
"trial_id": "T-04",
"run": "R1",
"run_label": "as found",
"note": null,
"config_version": "18ce9eaa879f",
"source": {
"node": "app1",
"zone": "APP",
"ip": "10.10.1.10"
},
"target": {
"node": "files",
"zone": "DAT",
"ip": "10.10.2.22"
},
"protocol": "tcp",
"port": 2049,
"initiated_by": "source",
"policy": {
"id": "P-3",
"decision": "allow",
"text": "The application zone may mount the file share."
},
"configuration_analysis": {
"verdict": "allowed",
"conditions": [
"FORWARD rule 4: ACCEPT from 10.10.1.0/24 to 10.10.2.22/32 tcp/2049 (\"app to files\")",
"FORWARD rule 1: ACCEPT state ESTABLISHED,RELATED carries the replies"
],
"config_version": "18ce9eaa879f"
},
"observed": {
"state": "indeterminate",
"summary": "No answer within 3 s (timeout); no drop counter rose and the control attempt from the firewall also failed (timeout), so the cause cannot be told apart",
"corroboration": {
"drop_counters": [],
"control": "timeout"
},
"timeout_s": 3.0,
"client_result": "timeout",
"elapsed_ms": 3010,
"started_utc": "2026-12-11T13:51:02.274+00:00"
},
"config_and_observation_agree": null,
"assessment": {
"verdict": "inconclusive"
},
"evidence": {
"id": "EV-04",
"dir": "evidence/R1/T-04",
"files": [
"control_from_firewall.json",
"counters_after.txt",
"counters_before.txt",
"listener_excerpt.log",
"probe.json",
"../ruleset.rules",
"../listener_files.log"
],
"links": [
{
"name": "control_from_firewall.json",
"href": "evidence/R1/T-04/control_from_firewall.json"
},
{
"name": "counters_after.txt",
"href": "evidence/R1/T-04/counters_after.txt.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-04/counters_before.txt.txt"
},
{
"name": "listener_excerpt.log",
"href": "evidence/R1/T-04/listener_excerpt.log.txt"
},
{
"name": "probe.json",
"href": "evidence/R1/T-04/probe.json"
},
{
"name": "ruleset.rules",
"href": "evidence/R1/ruleset.rules.txt"
},
{
"name": "listener_files.log",
"href": "evidence/R1/listener_files.log.txt"
}
]
}
},
{
"trial_id": "T-05",
"run": "R1",
"run_label": "as found",
"note": null,
"config_version": "18ce9eaa879f",
"source": {
"node": "stg1",
"zone": "STG",
"ip": "10.10.3.10"
},
"target": {
"node": "db",
"zone": "DAT",
"ip": "10.10.2.20"
},
"protocol": "tcp",
"port": 5432,
"initiated_by": "source",
"policy": {
"id": "P-5",
"decision": "deny",
"text": "Staging never reaches production data."
},
"configuration_analysis": {
"verdict": "blocked",
"conditions": [
"FORWARD rule 6: DROP from 10.10.3.0/24 to 10.10.2.0/24 (\"staging never reaches data\")"
],
"config_version": "18ce9eaa879f"
},
"observed": {
"state": "blocked_corroborated",
"summary": "No answer within 3 s; the firewall's drop counter rose (rule 6); the service answered a control attempt from the firewall",
"corroboration": {
"drop_counters": [
"rule 6"
],
"control": "handshake_completed",
"listener_logged_source": false
},
"timeout_s": 3.0,
"client_result": "timeout",
"elapsed_ms": 3014,
"started_utc": "2026-12-11T13:51:09.065+00:00"
},
"config_and_observation_agree": true,
"assessment": {
"verdict": "conforms"
},
"evidence": {
"id": "EV-05",
"dir": "evidence/R1/T-05",
"files": [
"control_from_firewall.json",
"counters_after.txt",
"counters_before.txt",
"listener_excerpt.log",
"probe.json",
"../ruleset.rules",
"../listener_db.log"
],
"links": [
{
"name": "control_from_firewall.json",
"href": "evidence/R1/T-05/control_from_firewall.json"
},
{
"name": "counters_after.txt",
"href": "evidence/R1/T-05/counters_after.txt.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-05/counters_before.txt.txt"
},
{
"name": "listener_excerpt.log",
"href": "evidence/R1/T-05/listener_excerpt.log.txt"
},
{
"name": "probe.json",
"href": "evidence/R1/T-05/probe.json"
},
{
"name": "ruleset.rules",
"href": "evidence/R1/ruleset.rules.txt"
},
{
"name": "listener_db.log",
"href": "evidence/R1/listener_db.log.txt"
}
]
}
},
{
"trial_id": "T-06",
"run": "R1",
"run_label": "as found",
"note": null,
"config_version": "18ce9eaa879f",
"source": {
"node": "stg1",
"zone": "STG",
"ip": "10.10.3.10"
},
"target": {
"node": "app1",
"zone": "APP",
"ip": "10.10.1.10"
},
"protocol": "tcp",
"port": 8080,
"initiated_by": "source",
"policy": {
"id": "P-6",
"decision": "deny",
"text": "Staging never calls the production application."
},
"configuration_analysis": {
"verdict": "blocked",
"conditions": [
"no FORWARD rule matches; chain policy DROP applies"
],
"config_version": "18ce9eaa879f"
},
"observed": {
"state": "blocked_corroborated",
"summary": "No answer within 3 s; the firewall's drop counter rose (policy); the service answered a control attempt from the firewall",
"corroboration": {
"drop_counters": [
"policy"
],
"control": "handshake_completed",
"listener_logged_source": false
},
"timeout_s": 3.0,
"client_result": "timeout",
"elapsed_ms": 3007,
"started_utc": "2026-12-11T13:51:12.796+00:00"
},
"config_and_observation_agree": true,
"assessment": {
"verdict": "conforms"
},
"evidence": {
"id": "EV-06",
"dir": "evidence/R1/T-06",
"files": [
"control_from_firewall.json",
"counters_after.txt",
"counters_before.txt",
"listener_excerpt.log",
"probe.json",
"../ruleset.rules",
"../listener_app1.log"
],
"links": [
{
"name": "control_from_firewall.json",
"href": "evidence/R1/T-06/control_from_firewall.json"
},
{
"name": "counters_after.txt",
"href": "evidence/R1/T-06/counters_after.txt.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-06/counters_before.txt.txt"
},
{
"name": "listener_excerpt.log",
"href": "evidence/R1/T-06/listener_excerpt.log.txt"
},
{
"name": "probe.json",
"href": "evidence/R1/T-06/probe.json"
},
{
"name": "ruleset.rules",
"href": "evidence/R1/ruleset.rules.txt"
},
{
"name": "listener_app1.log",
"href": "evidence/R1/listener_app1.log.txt"
}
]
}
},
{
"trial_id": "T-07",
"run": "R2",
"run_label": "after removing the temporary rule",
"note": "retest of T-02",
"config_version": "7a554f9ae0b1",
"source": {
"node": "app1",
"zone": "APP",
"ip": "10.10.1.10"
},
"target": {
"node": "db",
"zone": "DAT",
"ip": "10.10.2.20"
},
"protocol": "tcp",
"port": 22,
"initiated_by": "source",
"policy": {
"id": "P-4",
"decision": "deny",
"text": "Management access to data hosts never comes from the application zone."
},
"configuration_analysis": {
"verdict": "blocked",
"conditions": [
"no FORWARD rule matches; chain policy DROP applies"
],
"config_version": "7a554f9ae0b1"
},
"observed": {
"state": "blocked_corroborated",
"summary": "No answer within 3 s; the firewall's drop counter rose (policy); the service answered a control attempt from the firewall",
"corroboration": {
"drop_counters": [
"policy"
],
"control": "handshake_completed",
"listener_logged_source": false
},
"timeout_s": 3.0,
"client_result": "timeout",
"elapsed_ms": 3011,
"started_utc": "2026-12-11T13:51:17.564+00:00"
},
"config_and_observation_agree": true,
"assessment": {
"verdict": "conforms",
"severity_reason": "Retest of T-02 after the rule was removed.",
"remediation": "None further for this path."
},
"evidence": {
"id": "EV-07",
"dir": "evidence/R2/T-07",
"files": [
"control_from_firewall.json",
"counters_after.txt",
"counters_before.txt",
"listener_excerpt.log",
"probe.json",
"../ruleset.rules",
"../listener_db.log"
],
"links": [
{
"name": "control_from_firewall.json",
"href": "evidence/R2/T-07/control_from_firewall.json"
},
{
"name": "counters_after.txt",
"href": "evidence/R2/T-07/counters_after.txt.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R2/T-07/counters_before.txt.txt"
},
{
"name": "listener_excerpt.log",
"href": "evidence/R2/T-07/listener_excerpt.log.txt"
},
{
"name": "probe.json",
"href": "evidence/R2/T-07/probe.json"
},
{
"name": "ruleset.rules",
"href": "evidence/R2/ruleset.rules.txt"
},
{
"name": "listener_db.log",
"href": "evidence/R2/listener_db.log.txt"
}
]
}
},
{
"trial_id": "T-08",
"run": "R2",
"run_label": "after removing the temporary rule",
"note": "legitimate path after the fix",
"config_version": "7a554f9ae0b1",
"source": {
"node": "app1",
"zone": "APP",
"ip": "10.10.1.10"
},
"target": {
"node": "db",
"zone": "DAT",
"ip": "10.10.2.20"
},
"protocol": "tcp",
"port": 5432,
"initiated_by": "source",
"policy": {
"id": "P-1",
"decision": "allow",
"text": "The application zone may open database sessions."
},
"configuration_analysis": {
"verdict": "allowed",
"conditions": [
"FORWARD rule 2: ACCEPT from 10.10.1.0/24 to 10.10.2.20/32 tcp/5432 (\"app to db\")",
"FORWARD rule 1: ACCEPT state ESTABLISHED,RELATED carries the replies"
],
"config_version": "7a554f9ae0b1"
},
"observed": {
"state": "established",
"summary": "TCP handshake completed and the target listener logged the source address",
"corroboration": {
"listener_logged_source": true
},
"timeout_s": 3.0,
"client_result": "handshake_completed",
"elapsed_ms": 0,
"started_utc": "2026-12-11T13:51:21.309+00:00"
},
"config_and_observation_agree": true,
"assessment": {
"verdict": "conforms"
},
"evidence": {
"id": "EV-08",
"dir": "evidence/R2/T-08",
"files": [
"control_from_firewall.json",
"counters_after.txt",
"counters_before.txt",
"listener_excerpt.log",
"probe.json",
"../ruleset.rules",
"../listener_db.log"
],
"links": [
{
"name": "control_from_firewall.json",
"href": "evidence/R2/T-08/control_from_firewall.json"
},
{
"name": "counters_after.txt",
"href": "evidence/R2/T-08/counters_after.txt.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R2/T-08/counters_before.txt.txt"
},
{
"name": "listener_excerpt.log",
"href": "evidence/R2/T-08/listener_excerpt.log.txt"
},
{
"name": "probe.json",
"href": "evidence/R2/T-08/probe.json"
},
{
"name": "ruleset.rules",
"href": "evidence/R2/ruleset.rules.txt"
},
{
"name": "listener_db.log",
"href": "evidence/R2/listener_db.log.txt"
}
]
}
}
],
"cells": [
{
"cell_id": "APP>STG:web",
"source_zone": "APP",
"target_zone": "STG",
"target_node": "stg1",
"target_port": 8080,
"target_service": "web",
"policy": {
"id": "default",
"decision": "deny",
"text": "Not listed in the policy, therefore denied."
},
"trials": [],
"not_tested_reason": "Not in the test plan"
},
{
"cell_id": "APP>DAT:db",
"source_zone": "APP",
"target_zone": "DAT",
"target_node": "db",
"target_port": 5432,
"target_service": "db",
"policy": {
"id": "P-1",
"decision": "allow",
"text": "The application zone may open database sessions."
},
"trials": [
"T-01",
"T-08"
],
"not_tested_reason": null
},
{
"cell_id": "APP>DAT:admin",
"source_zone": "APP",
"target_zone": "DAT",
"target_node": "db",
"target_port": 22,
"target_service": "admin",
"policy": {
"id": "P-4",
"decision": "deny",
"text": "Management access to data hosts never comes from the application zone."
},
"trials": [
"T-02",
"T-07"
],
"not_tested_reason": null
},
{
"cell_id": "APP>DAT:cache",
"source_zone": "APP",
"target_zone": "DAT",
"target_node": "cache",
"target_port": 6379,
"target_service": "cache",
"policy": {
"id": "P-2",
"decision": "allow",
"text": "The application zone may use the cache."
},
"trials": [
"T-03"
],
"not_tested_reason": null
},
{
"cell_id": "APP>DAT:files",
"source_zone": "APP",
"target_zone": "DAT",
"target_node": "files",
"target_port": 2049,
"target_service": "files",
"policy": {
"id": "P-3",
"decision": "allow",
"text": "The application zone may mount the file share."
},
"trials": [
"T-04"
],
"not_tested_reason": null
},
{
"cell_id": "STG>APP:web",
"source_zone": "STG",
"target_zone": "APP",
"target_node": "app1",
"target_port": 8080,
"target_service": "web",
"policy": {
"id": "P-6",
"decision": "deny",
"text": "Staging never calls the production application."
},
"trials": [
"T-06"
],
"not_tested_reason": null
},
{
"cell_id": "STG>DAT:db",
"source_zone": "STG",
"target_zone": "DAT",
"target_node": "db",
"target_port": 5432,
"target_service": "db",
"policy": {
"id": "P-5",
"decision": "deny",
"text": "Staging never reaches production data."
},
"trials": [
"T-05"
],
"not_tested_reason": null
},
{
"cell_id": "STG>DAT:admin",
"source_zone": "STG",
"target_zone": "DAT",
"target_node": "db",
"target_port": 22,
"target_service": "admin",
"policy": {
"id": "P-5",
"decision": "deny",
"text": "Staging never reaches production data."
},
"trials": [],
"not_tested_reason": "Not in the test plan"
},
{
"cell_id": "STG>DAT:cache",
"source_zone": "STG",
"target_zone": "DAT",
"target_node": "cache",
"target_port": 6379,
"target_service": "cache",
"policy": {
"id": "P-5",
"decision": "deny",
"text": "Staging never reaches production data."
},
"trials": [],
"not_tested_reason": "Not in the test plan"
},
{
"cell_id": "STG>DAT:files",
"source_zone": "STG",
"target_zone": "DAT",
"target_node": "files",
"target_port": 2049,
"target_service": "files",
"policy": {
"id": "P-5",
"decision": "deny",
"text": "Staging never reaches production data."
},
"trials": [],
"not_tested_reason": "Not in the test plan"
},
{
"cell_id": "DAT>APP:web",
"source_zone": "DAT",
"target_zone": "APP",
"target_node": "app1",
"target_port": 8080,
"target_service": "web",
"policy": {
"id": "P-7",
"decision": "deny",
"text": "Data hosts do not initiate connections to other zones."
},
"trials": [],
"not_tested_reason": "No probe origin in this zone"
},
{
"cell_id": "DAT>STG:web",
"source_zone": "DAT",
"target_zone": "STG",
"target_node": "stg1",
"target_port": 8080,
"target_service": "web",
"policy": {
"id": "P-7",
"decision": "deny",
"text": "Data hosts do not initiate connections to other zones."
},
"trials": [],
"not_tested_reason": "No probe origin in this zone"
}
],
"states": [
"established",
"blocked_corroborated",
"indeterminate",
"not_tested"
]
},
"aws": {
"generated_utc": "2026-12-11T13:51:44+00:00",
"engine": {
"batfish_image": "batfish/batfish",
"pybatfish": "2026.09.17.3748"
},
"export_notes": [
"Synthetic export generated with moto, an AWS emulator. Not a live account.",
"emulator cannot store a cross-account group reference (ClientError); CIDR 10.2.0.0/24 used instead",
"emulator refused the cross-region reference: An error occurred (InvalidGroup.NotFound) when calling the AuthorizeSecurityGroupIngress operation: The security group 'sg-1ba5596b3aa3b08fa' does not exist",
"123456789012/us-east-1 pcx-a3ce7e5602bc61c73 AccepterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/us-east-1 pcx-a3ce7e5602bc61c73 RequesterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/us-east-1 pcx-3d9bfe4919be86158 AccepterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/us-east-1 pcx-3d9bfe4919be86158 RequesterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/us-east-1: 6 prefix lists without Cidrs left out (emulator gap, unused by any rule)",
"123456789012/eu-west-1 pcx-a3ce7e5602bc61c73 AccepterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/eu-west-1 pcx-a3ce7e5602bc61c73 RequesterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/eu-west-1: 6 prefix lists without Cidrs left out (emulator gap, unused by any rule)",
"222222222222/us-east-1 pcx-3d9bfe4919be86158 AccepterVpcInfo: CidrBlockSet added from CidrBlock",
"222222222222/us-east-1 pcx-3d9bfe4919be86158 RequesterVpcInfo: CidrBlockSet added from CidrBlock",
"222222222222/us-east-1: 6 prefix lists without Cidrs left out (emulator gap, unused by any rule)"
],
"nacl_notes": [
"123456789012/us-east-1 acl-883bb5568b56ca6a6: implicit rule 32767 deny added for ingress, egress (emulator returned none)"
],
"export_summary": [
"Synthetic export generated with moto, an AWS emulator. Not a live account.",
"The emulator cannot store a security-group reference to another account; the staging rule uses the staging CIDR instead.",
"The emulator refused a cross-Region group reference: path A-09 adds one by hand to a copy of the export.",
"CidrBlockSet added from CidrBlock in 8 peering records (the emulator leaves it out; Batfish needs it).",
"AWS-managed prefix lists returned without their CIDRs were left out; no rule uses them.",
"Implicit rule 32767 (deny) added to 1 custom network ACL returned with no default entries."
],
"unsupported_in_base": [],
"batfish_init_issues": [],
"tiers": {
"web-1": "PUB",
"app-1": "PRV",
"db-1": "INT",
"cache-1": "INT",
"files-1": "INT",
"observer-1": "RGN",
"staging-1": "ACC"
},
"paths": [
{
"path_id": "A-01",
"source": "web-1",
"target": "app-1",
"port": 8080,
"verdict": "allowed",
"batfish_forward": "ACCEPTED",
"batfish_reverse": "ACCEPTED",
"conditions": [
"i-f3453b5829bb172c9: ~EGRESS_ACL~eni-a2d1dbd9be16fb28e PERMITTED",
"subnet-d97734c5b46246204: acl-1662156b253c15015_egress PERMITTED",
"subnet-461d414995f21fb26: acl-1662156b253c15015_ingress PERMITTED",
"i-d22ea33a8cc54ee6f: ~INGRESS_ACL~eni-158ae38ebc072acde PERMITTED",
"decided at the target by sg-1ba5596b3aa3b08fa (app) ingress tcp/8080 from group sg-b5d9d2c86a09895cb"
]
},
{
"path_id": "A-02",
"source": "web-1",
"target": "db-1",
"port": 5432,
"verdict": "blocked",
"batfish_forward": "DENIED_IN",
"batfish_reverse": null,
"conditions": [
"i-f3453b5829bb172c9: ~EGRESS_ACL~eni-a2d1dbd9be16fb28e PERMITTED",
"subnet-d97734c5b46246204: acl-1662156b253c15015_egress PERMITTED",
"subnet-610b0fd6fdfad3669: acl-883bb5568b56ca6a6_ingress PERMITTED",
"i-f0a2077ccede31272: ~INGRESS_ACL~eni-909c240858bd15f32 DENIED",
"disposition DENIED_IN"
]
},
{
"path_id": "A-03",
"source": "app-1",
"target": "db-1",
"port": 5432,
"verdict": "allowed",
"batfish_forward": "ACCEPTED",
"batfish_reverse": "ACCEPTED",
"conditions": [
"i-d22ea33a8cc54ee6f: ~EGRESS_ACL~eni-158ae38ebc072acde PERMITTED",
"subnet-461d414995f21fb26: acl-1662156b253c15015_egress PERMITTED",
"subnet-610b0fd6fdfad3669: acl-883bb5568b56ca6a6_ingress PERMITTED",
"i-f0a2077ccede31272: ~INGRESS_ACL~eni-909c240858bd15f32 PERMITTED",
"decided at the target by sg-630e46c11af4408ef (db) ingress tcp/5432 from group sg-1ba5596b3aa3b08fa"
]
},
{
"path_id": "A-04",
"source": "observer-1",
"target": "db-1",
"port": 5432,
"verdict": "allowed",
"batfish_forward": "ACCEPTED",
"batfish_reverse": "ACCEPTED",
"conditions": [
"i-004addd41a49bcb6a: ~EGRESS_ACL~eni-1d581c93605e0a6e1 PERMITTED",
"subnet-fc9c436878071ed2e: route via peering",
"subnet-fc9c436878071ed2e: acl-debc0bcb1fa2f0a9c_egress PERMITTED",
"vpc-fb5cf6e98a4fbae9d: route via peering",
"vpc-ce2d2cc058aeb8685: route via peering",
"subnet-610b0fd6fdfad3669: acl-883bb5568b56ca6a6_ingress PERMITTED",
"i-f0a2077ccede31272: ~INGRESS_ACL~eni-909c240858bd15f32 PERMITTED",
"decided at the target by sg-630e46c11af4408ef (db) ingress tcp/5432 from CIDR 10.1.0.0/16"
]
},
{
"path_id": "A-05",
"source": "app-1",
"target": "observer-1",
"port": 9100,
"verdict": "blocked",
"batfish_forward": "DENIED_IN",
"batfish_reverse": null,
"conditions": [
"i-d22ea33a8cc54ee6f: ~EGRESS_ACL~eni-158ae38ebc072acde PERMITTED",
"subnet-461d414995f21fb26: route via peering",
"subnet-461d414995f21fb26: acl-1662156b253c15015_egress PERMITTED",
"vpc-ce2d2cc058aeb8685: route via peering",
"vpc-fb5cf6e98a4fbae9d: route via peering",
"subnet-fc9c436878071ed2e: acl-debc0bcb1fa2f0a9c_ingress PERMITTED",
"i-004addd41a49bcb6a: ~INGRESS_ACL~eni-1d581c93605e0a6e1 DENIED",
"disposition DENIED_IN"
]
},
{
"path_id": "A-06",
"source": "staging-1",
"target": "cache-1",
"port": 6379,
"verdict": "allowed",
"batfish_forward": "ACCEPTED",
"batfish_reverse": "ACCEPTED",
"conditions": [
"i-0fd00eb9ea77d8e28: ~EGRESS_ACL~eni-2005d8b67678d5ceb PERMITTED",
"subnet-e6fc1f79a53be182e: route via peering",
"subnet-e6fc1f79a53be182e: acl-a94094c9ce14836f7_egress PERMITTED",
"vpc-5642ffb7c9ff5dca5: route via peering",
"vpc-ce2d2cc058aeb8685: route via peering",
"subnet-861ed47fb62e25f3c: acl-883bb5568b56ca6a6_ingress PERMITTED",
"i-1ec5c52ad93f077d4: ~INGRESS_ACL~eni-ddb0c228c8caaeaa7 PERMITTED",
"decided at the target by sg-c53b6bfc446ae2962 (cache) ingress tcp/6379 from CIDR 10.2.0.0/24"
]
},
{
"path_id": "A-07",
"source": "staging-1",
"target": "db-1",
"port": 5432,
"verdict": "blocked",
"batfish_forward": "DENIED_IN",
"batfish_reverse": null,
"conditions": [
"i-0fd00eb9ea77d8e28: ~EGRESS_ACL~eni-2005d8b67678d5ceb PERMITTED",
"subnet-e6fc1f79a53be182e: route via peering",
"subnet-e6fc1f79a53be182e: acl-a94094c9ce14836f7_egress PERMITTED",
"vpc-5642ffb7c9ff5dca5: route via peering",
"vpc-ce2d2cc058aeb8685: route via peering",
"subnet-610b0fd6fdfad3669: acl-883bb5568b56ca6a6_ingress PERMITTED",
"i-f0a2077ccede31272: ~INGRESS_ACL~eni-909c240858bd15f32 DENIED",
"disposition DENIED_IN"
]
},
{
"path_id": "A-08",
"source": "observer-1",
"target": "staging-1",
"port": 8080,
"verdict": "blocked",
"batfish_forward": "NO_ROUTE",
"batfish_reverse": null,
"conditions": [
"i-004addd41a49bcb6a: ~EGRESS_ACL~eni-1d581c93605e0a6e1 PERMITTED",
"subnet-fc9c436878071ed2e: RoutingStepDetail NO_ROUTE",
"disposition NO_ROUTE"
]
}
],
"variant": {
"edit": "Copy of the export where the peer-region observer group lets port 9100 in from the core app group by group id, the form AWS refuses across regions.",
"issues": [
{
"kind": "cross_region_group_reference",
"group": "sg-50e82700f1b0323c2",
"references": "sg-1ba5596b3aa3b08fa",
"detail": "A security group in another Region cannot be referenced across an inter-Region peering; AWS requires the peer VPC CIDR. The export holds a rule AWS would not accept, so the paths through this group are unknown."
}
],
"paths": [
{
"path_id": "A-09",
"source": "app-1",
"target": "observer-1",
"port": 9100,
"verdict": "unknown",
"batfish_forward": "DENIED_IN",
"batfish_reverse": null,
"conditions": [
"A security group in another Region cannot be referenced across an inter-Region peering; AWS requires the peer VPC CIDR. The export holds a rule AWS would not accept, so the paths through this group are unknown.",
"(Batfish alone answered DENIED_IN; not shown as a result)"
]
}
]
}
}
};
window.SEG_REPO = "https://github.com/fred1433/vpc-segmentation-matrix";
