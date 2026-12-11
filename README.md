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
make batfish-up   # Batfish on 127.0.0.1:9996
make aws          # synthetic export, then results/aws_analysis.json
make batfish-down
make site         # site/data.js and the raw files the page links to
make test
```

## Data model

Each trial carries source, target, protocol, port, direction, ruleset version, trial id and evidence id, plus five fields: `policy`, `configuration_analysis`, `observed`, `assessment`, `evidence` (schema: `segmatrix/result.schema.json`). The policy (`lab/policy.json`) is written separately from the ruleset it is checked against. Severity is a tester's call recorded in `lab/findings.json`, never derived from an open port.

Observed states:

| State | Rule |
|---|---|
| Connection established | handshake completed; the target listener logs the source address |
| Blocked, corroborated | no answer **and** a drop counter on the firewall rose **and** a control attempt from the firewall reached the service |
| Inconclusive | anything else: a timeout without corroboration, or a refusal (a reset shows the host answered; it is not segmentation evidence) |
| Not tested | no trial; never filled from the reverse direction or from another zone |

A completed handshake is reported as a handshake: no payload, no login, no data read. Lateral movement and privilege escalation are listed as "not performed".

## What Batfish handled here (checked by running it)

- Inter-Region and inter-account peerings converted only once each peering record carried `CidrBlockSet`, which moto leaves out; `aws_model/make_export.py` adds it and records the change.
- A path across two peerings returns `NO_ROUTE` (peering is not transitive).
- moto returns a custom network ACL with no entries, where AWS returns the two rule-32767 denies; `segmatrix/aws_checks.py` treats both forms alike (tested against the example output in the AWS CLI documentation).
- AWS does not accept a security-group reference across an inter-Region peering ([AWS documentation](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html)). On a copy of the export edited to contain one, Batfish alone answers `DENIED_IN`; this tool reports the path as `unknown` instead.
- moto returns AWS-managed prefix lists without their CIDRs; they are left out of the snapshot (no rule uses them). Customer-managed prefix list entries come from `get-managed-prefix-list-entries`, which is not read: a rule using one is reported as `unknown`.

## What this cannot see

- Rules enforced inside a Kubernetes cluster (network policies, security groups for pods).
- Identity policies: a blocked network path says nothing about what a role can call through an AWS API.
- Paths through managed services and endpoints that do not appear as a network interface in the export.

## Method references

NIST SP 800-115 (final, September 2008): §3.3 Ruleset Review (configuration analysis), §4.1 Network Discovery and §4.2 Network Port and Service Identification (observed column), §5.2.1 Penetration Testing Phases (lateral movement, privilege escalation: not performed here), §8.2 Reporting (report entry). Section numbers checked in the official PDF on 11 Dec 2026.

## License

Apache 2.0.
