window.SEG = {
"matrix": {
"meta": {
"executed_utc": "2026-12-11T14:19:09+00:00",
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
"started_utc": "2026-12-11T14:19:15.138+00:00"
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
"href": "evidence/R1/T-01/counters_after.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-01/counters_before.txt"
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
"started_utc": "2026-12-11T14:19:16.582+00:00"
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
"href": "evidence/R1/T-02/counters_after.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-02/counters_before.txt"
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
"started_utc": "2026-12-11T14:19:17.554+00:00"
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
"href": "evidence/R1/T-03/counters_after.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-03/counters_before.txt"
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
"summary": "No answer within 3 s (timeout). The firewall passed the attempt (rule 4 ACCEPT +3) and the target stayed silent; the control attempt from the firewall also failed (timeout). Not filtered by the firewall; whether the service is reachable is unknown",
"corroboration": {
"drop_counters": [],
"accept_counters": {
"rule 4": 3
},
"control": "timeout"
},
"timeout_s": 3.0,
"client_result": "timeout",
"elapsed_ms": 3007,
"started_utc": "2026-12-11T14:19:18.355+00:00"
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
"href": "evidence/R1/T-04/counters_after.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-04/counters_before.txt"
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
"elapsed_ms": 3005,
"started_utc": "2026-12-11T14:19:25.045+00:00"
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
"href": "evidence/R1/T-05/counters_after.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-05/counters_before.txt"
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
"started_utc": "2026-12-11T14:19:28.741+00:00"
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
"href": "evidence/R1/T-06/counters_after.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R1/T-06/counters_before.txt"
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
"elapsed_ms": 3007,
"started_utc": "2026-12-11T14:19:33.770+00:00"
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
"href": "evidence/R2/T-07/counters_after.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R2/T-07/counters_before.txt"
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
"started_utc": "2026-12-11T14:19:37.528+00:00"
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
"href": "evidence/R2/T-08/counters_after.txt"
},
{
"name": "counters_before.txt",
"href": "evidence/R2/T-08/counters_before.txt"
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
"generated_utc": "2026-12-11T14:21:34+00:00",
"engine": {
"image": "batfish/batfish@sha256:7909378197c5a3974f2e8180af58cef0ca17b74d1cd9ba39f2d1fddb64737e55",
"image_id": "sha256:7909378197c5a3974f2e8180af58cef0ca17b74d1cd9ba39f2d1fddb64737e55",
"pybatfish": "2026.09.17.3748"
},
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b",
"variant_snapshot_sha256": "5d458893cf5653174c8f353b085748f29f62287a1e17ada340b21bcab2911a6e",
"dispositions": {
"allowed": "forward ACCEPTED and every reply ACCEPTED",
"blocked": "forward DENIED_IN/DENIED_OUT/NO_ROUTE/NULL_ROUTED, or replies DENIED_IN/DENIED_OUT/NO_ROUTE/NULL_ROUTED",
"unknown": "anything else, including no reply trace, INSUFFICIENT_INFO, EXITS_NETWORK, NEIGHBOR_UNREACHABLE and traces that disagree"
},
"export_notes": [
"Synthetic export generated with moto, an AWS emulator. Not a live account.",
"emulator cannot store a cross-account group reference (ClientError); CIDR 10.2.0.0/24 used instead",
"emulator refused the cross-region reference: An error occurred (InvalidGroup.NotFound) when calling the AuthorizeSecurityGroupIngress operation: The security group 'sg-6a1b91bdd5c07a2e6' does not exist",
"123456789012/us-east-1 acl-8533a632cdd5b7f9f: rule 32767 deny written for 2 direction(s) (emulator returned none)",
"123456789012/us-east-1 pcx-0d862b6fe0f78619f AccepterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/us-east-1 pcx-0d862b6fe0f78619f RequesterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/us-east-1 pcx-f9c1eaa1bb3e3a71d AccepterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/us-east-1 pcx-f9c1eaa1bb3e3a71d RequesterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/us-east-1: 6 prefix lists without Cidrs left out (emulator gap, unused by any rule)",
"123456789012/eu-west-1 pcx-0d862b6fe0f78619f AccepterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/eu-west-1 pcx-0d862b6fe0f78619f RequesterVpcInfo: CidrBlockSet added from CidrBlock",
"123456789012/eu-west-1: 6 prefix lists without Cidrs left out (emulator gap, unused by any rule)",
"222222222222/us-east-1 pcx-f9c1eaa1bb3e3a71d AccepterVpcInfo: CidrBlockSet added from CidrBlock",
"222222222222/us-east-1 pcx-f9c1eaa1bb3e3a71d RequesterVpcInfo: CidrBlockSet added from CidrBlock",
"222222222222/us-east-1: 6 prefix lists without Cidrs left out (emulator gap, unused by any rule)"
],
"export_summary": [
"Synthetic export generated with moto, an AWS emulator. Not a live account.",
"The emulator cannot store a security-group reference to another account; the staging rule uses the staging CIDR instead.",
"The emulator refused a cross-Region group reference: check A-09 adds one by hand to a copy of the export.",
"CidrBlockSet added from CidrBlock on each peering record (the emulator leaves it out; Batfish needs it).",
"AWS-managed prefix lists returned without their CIDRs were left out; no rule uses them.",
"Rule 32767 (deny all, both directions) written into the export for 1 custom network ACL the emulator returned without it, as AWS returns it. Batfish reads it; no path in this model reaches it."
],
"unsupported_in_base": [],
"batfish_init_issues": [],
"tiers": {
"web-1": "PUB",
"app-1": "PRV",
"db-1": "INT",
"cache-1": "INT",
"files-1": "INT",
"peer-1": "RGN",
"staging-1": "ACC"
},
"paths": [
{
"path_id": "A-01",
"kind": "path",
"source": "web-1",
"target": "app-1",
"port": 8080,
"verdict": "allowed",
"explanation": "Reachable both ways. The target's security group admits the source by group.",
"batfish_forward": "ACCEPTED",
"batfish_reverse": "ACCEPTED",
"traces": {
"rows": 1,
"forward": 1,
"reverse": 1
},
"conditions": [
"i-47bb3e606a18f089f: security group (egress) on eni-628c7ffe39f4a24b3 permits",
"subnet-61d1f6e4464dc5215: network ACL acl-3309be0efae53e81f egress permits",
"subnet-a4e2b1ed87d3fd02a: network ACL acl-3309be0efae53e81f ingress permits",
"i-fa4fbb4693c5906f8: security group (ingress) on eni-c6f73351d2e4c5dfc permits",
"decided at the target by sg-6a1b91bdd5c07a2e6 (app) ingress tcp/8080 from group sg-ebc54cb46f30d4aef"
],
"evidence": "evidence/aws/A-01.json",
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b"
},
{
"path_id": "A-02",
"kind": "path",
"source": "web-1",
"target": "db-1",
"port": 5432,
"verdict": "blocked",
"explanation": "The target's security group does not admit this source.",
"batfish_forward": "DENIED_IN",
"batfish_reverse": null,
"traces": {
"rows": 1,
"forward": 1,
"reverse": 0
},
"conditions": [
"i-47bb3e606a18f089f: security group (egress) on eni-628c7ffe39f4a24b3 permits",
"subnet-61d1f6e4464dc5215: network ACL acl-3309be0efae53e81f egress permits",
"subnet-48c0340c1783e19aa: network ACL acl-8533a632cdd5b7f9f ingress permits",
"i-f5c57439903f163f6: security group (ingress) on eni-b63af1c17db4d3683 denies"
],
"evidence": "evidence/aws/A-02.json",
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b"
},
{
"path_id": "A-03",
"kind": "path",
"source": "app-1",
"target": "db-1",
"port": 5432,
"verdict": "allowed",
"explanation": "Reachable both ways. The target's security group admits the source by group.",
"batfish_forward": "ACCEPTED",
"batfish_reverse": "ACCEPTED",
"traces": {
"rows": 1,
"forward": 1,
"reverse": 1
},
"conditions": [
"i-fa4fbb4693c5906f8: security group (egress) on eni-c6f73351d2e4c5dfc permits",
"subnet-a4e2b1ed87d3fd02a: network ACL acl-3309be0efae53e81f egress permits",
"subnet-48c0340c1783e19aa: network ACL acl-8533a632cdd5b7f9f ingress permits",
"i-f5c57439903f163f6: security group (ingress) on eni-b63af1c17db4d3683 permits",
"decided at the target by sg-6e5ce3df5e12599e4 (db) ingress tcp/5432 from group sg-6a1b91bdd5c07a2e6"
],
"evidence": "evidence/aws/A-03.json",
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b"
},
{
"path_id": "A-04",
"kind": "path",
"source": "peer-1",
"target": "db-1",
"port": 5432,
"verdict": "allowed",
"explanation": "Reachable both ways. The target's security group admits the source by CIDR.",
"batfish_forward": "ACCEPTED",
"batfish_reverse": "ACCEPTED",
"traces": {
"rows": 1,
"forward": 1,
"reverse": 1
},
"conditions": [
"i-e19e2b2fbd9b74741: security group (egress) on eni-e8372612d6ae3cf99 permits",
"subnet-4eb70afe8f6afbb91: route via peering",
"subnet-4eb70afe8f6afbb91: network ACL acl-79fbd7a2449e84dd5 egress permits",
"vpc-bcc3b205880d96fd6: route via peering",
"vpc-5432864b4e94fca21: route via peering",
"subnet-48c0340c1783e19aa: network ACL acl-8533a632cdd5b7f9f ingress permits",
"i-f5c57439903f163f6: security group (ingress) on eni-b63af1c17db4d3683 permits",
"decided at the target by sg-6e5ce3df5e12599e4 (db) ingress tcp/5432 from CIDR 10.1.0.0/16"
],
"evidence": "evidence/aws/A-04.json",
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b"
},
{
"path_id": "A-05",
"kind": "path",
"source": "app-1",
"target": "peer-1",
"port": 9100,
"verdict": "blocked",
"explanation": "The target's security group does not admit this source.",
"batfish_forward": "DENIED_IN",
"batfish_reverse": null,
"traces": {
"rows": 1,
"forward": 1,
"reverse": 0
},
"conditions": [
"i-fa4fbb4693c5906f8: security group (egress) on eni-c6f73351d2e4c5dfc permits",
"subnet-a4e2b1ed87d3fd02a: route via peering",
"subnet-a4e2b1ed87d3fd02a: network ACL acl-3309be0efae53e81f egress permits",
"vpc-5432864b4e94fca21: route via peering",
"vpc-bcc3b205880d96fd6: route via peering",
"subnet-4eb70afe8f6afbb91: network ACL acl-79fbd7a2449e84dd5 ingress permits",
"i-e19e2b2fbd9b74741: security group (ingress) on eni-e8372612d6ae3cf99 denies"
],
"evidence": "evidence/aws/A-05.json",
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b"
},
{
"path_id": "A-06",
"kind": "path",
"source": "staging-1",
"target": "cache-1",
"port": 6379,
"verdict": "allowed",
"explanation": "Reachable both ways. The target's security group admits the source by CIDR.",
"batfish_forward": "ACCEPTED",
"batfish_reverse": "ACCEPTED",
"traces": {
"rows": 1,
"forward": 1,
"reverse": 1
},
"conditions": [
"i-173a2fa513551e6ef: security group (egress) on eni-b1d7dd7536e535a67 permits",
"subnet-6ad90d1e88c1ecbea: route via peering",
"subnet-6ad90d1e88c1ecbea: network ACL acl-bff1e02aded824b75 egress permits",
"vpc-a3c1b113156ffe16d: route via peering",
"vpc-5432864b4e94fca21: route via peering",
"subnet-c5409eea37638f72e: network ACL acl-8533a632cdd5b7f9f ingress permits",
"i-4220e840cfef2645f: security group (ingress) on eni-6faacae7611ac7a60 permits",
"decided at the target by sg-d22e7bba4af716c59 (cache) ingress tcp/6379 from CIDR 10.2.0.0/24"
],
"evidence": "evidence/aws/A-06.json",
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b"
},
{
"path_id": "A-07",
"kind": "path",
"source": "staging-1",
"target": "db-1",
"port": 5432,
"verdict": "blocked",
"explanation": "The target's security group does not admit this source.",
"batfish_forward": "DENIED_IN",
"batfish_reverse": null,
"traces": {
"rows": 1,
"forward": 1,
"reverse": 0
},
"conditions": [
"i-173a2fa513551e6ef: security group (egress) on eni-b1d7dd7536e535a67 permits",
"subnet-6ad90d1e88c1ecbea: route via peering",
"subnet-6ad90d1e88c1ecbea: network ACL acl-bff1e02aded824b75 egress permits",
"vpc-a3c1b113156ffe16d: route via peering",
"vpc-5432864b4e94fca21: route via peering",
"subnet-48c0340c1783e19aa: network ACL acl-8533a632cdd5b7f9f ingress permits",
"i-f5c57439903f163f6: security group (ingress) on eni-b63af1c17db4d3683 denies"
],
"evidence": "evidence/aws/A-07.json",
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b"
},
{
"path_id": "A-08",
"kind": "path",
"source": "peer-1",
"target": "staging-1",
"port": 8080,
"verdict": "blocked",
"explanation": "No route from the source subnet to the destination in this snapshot.",
"batfish_forward": "NO_ROUTE",
"batfish_reverse": null,
"traces": {
"rows": 1,
"forward": 1,
"reverse": 0
},
"conditions": [
"i-e19e2b2fbd9b74741: security group (egress) on eni-e8372612d6ae3cf99 permits",
"subnet-4eb70afe8f6afbb91: no route to the destination"
],
"evidence": "evidence/aws/A-08.json",
"snapshot_sha256": "eeca6bf8fa10a99b420c29289089ddcb02020fcdd885a56d0f60ee52226eb58b"
}
],
"variant": {
"edit": "Copy of the export where the peer-Region group lets port 9100 in from the core app group by group id, the form AWS refuses across regions.",
"issues": [
{
"kind": "cross_region_group_reference",
"group": "sg-532f744c92cba91a6",
"references": "sg-6a1b91bdd5c07a2e6",
"detail": "A security group in another Region cannot be referenced across an inter-Region peering; AWS requires the peer VPC CIDR. The export holds a rule AWS would not accept, so the paths through this group are unknown."
}
],
"paths": [
{
"path_id": "A-09",
"kind": "invalid_input_check",
"source": "app-1",
"target": "peer-1",
"port": 9100,
"verdict": "unknown",
"explanation": "Unknown: the export holds a rule or resource this model cannot represent.",
"batfish_forward": "DENIED_IN",
"batfish_reverse": null,
"traces": {
"rows": 1,
"forward": 1,
"reverse": 0
},
"conditions": [
"A security group in another Region cannot be referenced across an inter-Region peering; AWS requires the peer VPC CIDR. The export holds a rule AWS would not accept, so the paths through this group are unknown.",
"(Batfish alone answered DENIED_IN; not shown as a result)"
],
"evidence": "evidence/aws/A-09.json",
"snapshot_sha256": "5d458893cf5653174c8f353b085748f29f62287a1e17ada340b21bcab2911a6e"
}
]
}
}
};
window.SEG_REPO = "https://github.com/fred1433/vpc-segmentation-matrix";
