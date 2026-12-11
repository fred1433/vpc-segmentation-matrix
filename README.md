# vpc-segmentation-matrix

A segmentation register where every cell is traced to its evidence: the written policy, what the configuration allows, what a trial observed, the assessment, and the raw files.

Live page: https://theaipipe.com/demos/vpc-segmentation-matrix/

Two parts, kept apart on purpose:

1. **Local lab (observed).** Three zones (Application, Data, Staging) built with network namespaces inside one disposable container, a firewall in the middle, and eight TCP trials. Run R1 uses a ruleset with one leftover "temporary" rule that opens the whole data subnet to the application subnet; run R2 removes it and retests. Every value on the page comes from the files this run writes.
2. **AWS export (configuration analysis only, not observed).** A synthetic export generated with [moto](https://github.com/getmoto/moto), an AWS emulator, not a live account: a VPC with public, private and internal subnets over three Availability Zones, a peer VPC in another Region, a peer VPC in another account. Reachability is computed by [Batfish](https://github.com/batfish/batfish) (Apache 2.0) running locally. This repository only adds the matrix, the conditions behind each cell, the checks that force a cell to `unknown`, and an empty "observed live" column.

## Commands

Requirements: Docker, Python 3. Nothing reaches a cloud account; every container listens on 127.0.0.1 or has no network.

```sh
make setup        # .venv with moto, boto3, pybatfish, jsonschema, pytest
make lab          # builds the lab, runs the trials, writes evidence/ and results/trials.json
make matrix       # results/matrix.json, from stored outputs only (schema-validated)
make batfish-up   # Batfish on 127.0.0.1:9996, image pinned by digest
make aws          # synthetic export, then results/aws_analysis.json and evidence/aws/
make batfish-down
make site         # site/data.js and the raw files the page links to
make test         # pytest; the page checks run when Playwright is installed
```

## Data model

Each trial carries source, target, protocol, port, direction, ruleset version, trial id and evidence id, plus five fields: `policy`, `configuration_analysis`, `observed`, `assessment`, `evidence` (schema: `segmatrix/result.schema.json`). The policy (`lab/policy.json`) is written separately from the ruleset it is checked against. Severity is a tester's call recorded in `lab/findings.json`, never derived from an open port.

Observed states:

| State | Rule |
|---|---|
| Connection established | handshake completed; the entry says whether the target listener logged the source address |
| Blocked, corroborated | no answer **and** a drop counter on the firewall rose **and** a control attempt from the firewall reached the service |
| Inconclusive | anything else: a timeout without corroboration, or a refusal (a reset shows the host answered; it is not segmentation evidence). When an ACCEPT counter rose, the entry says the firewall passed the attempt and the target stayed silent |
| Not tested | no trial; never filled from the reverse direction or from another zone |

A completed handshake is reported as a handshake: no payload, no login, no data read. Lateral movement and privilege escalation are listed as "not performed".

## What Batfish handled here (checked by running it)

- Inter-Region and inter-account peerings converted only once each peering record carried `CidrBlockSet`, which moto leaves out; `aws_model/make_export.py` adds it and records the change.
- A-08 has no route to its destination in this snapshot (`NO_ROUTE` in the source subnet). AWS VPC peering does not support transitive routing ([AWS documentation](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html)).
- moto returns a custom network ACL without the two rule-32767 denies AWS returns; `aws_model/make_export.py` writes them into the export, so Batfish reads the same rules (no path in this model reaches them). `segmatrix/aws_batfish.py` refuses to run on an export that lacks them.
- AWS does not accept a security-group reference across an inter-Region peering ([AWS documentation](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html)). Invalid-input check A-09 runs on a copy of the export edited to contain one (`aws_model/snapshot_variant/`, committed); Batfish alone answers `DENIED_IN`; this tool reports the path as `unknown` instead.
- moto returns AWS-managed prefix lists without their CIDRs; they are left out of the snapshot (no rule uses them). Customer-managed prefix list entries come from `get-managed-prefix-list-entries`, which is not read: a rule using one is reported as `unknown`.

## How a Batfish answer becomes a verdict

One `bidirectionalTraceroute` per path. `allowed` only when every forward trace is `ACCEPTED` and every reply trace is `ACCEPTED`; `blocked` when the forward traces are `DENIED_IN`, `DENIED_OUT`, `NO_ROUTE` or `NULL_ROUTED` (or the replies are); `unknown` for anything else: no reply trace, `INSUFFICIENT_INFO`, `EXITS_NETWORK`, `NEIGHBOR_UNREACHABLE`, traces that disagree, or a resource `aws_checks.py` flags (by security group or by network interface). The complete answer, with the query and the snapshot's SHA-256, is kept in `evidence/aws/<path>.json`; the engine image id is recorded in `results/aws_analysis.json`.

The lab analyser (`segmatrix/fwmodel.py`) is bounded the same way: it reads the filter table's FORWARD chain, walks the replies through the chain in order, and answers `unknown` for a nat, mangle or raw table holding rules, an unsupported match, a jump to another chain, a reply that only a stateless rule would carry, or a rule on the client's port.

## What this cannot see

- Kubernetes NetworkPolicies and pod-level enforcement are outside this demo's model. Pod security groups may appear on EC2 branch interfaces, but that does not establish complete Kubernetes reachability.
- With restricted access, a timeout remains inconclusive unless independent evidence corroborates the filtering.
- Identity policies: a blocked network path says nothing about what a role can call through an AWS API.
- Paths through managed services and endpoints that do not appear as a network interface in the export.

## Method references

NIST SP 800-115 (final, September 2008): §3.3 Ruleset Review (configuration analysis), §4.1 Network Discovery and §4.2 Network Port and Service Identification (observed column), §5.2.1 Penetration Testing Phases (lateral movement, privilege escalation: not performed here), §8.2 Reporting (report entry). Section numbers checked in the official PDF on 11 Dec 2026. PTES: [Vulnerability Analysis](https://pentest-standard.readthedocs.io/en/latest/vulnerability_analysis.html), [Reporting](https://pentest-standard.readthedocs.io/en/latest/reporting.html).

## License

Apache 2.0.
